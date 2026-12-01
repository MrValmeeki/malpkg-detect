"""Frozen-protocol retrospective active-learning pilot. Never runs sample code."""
import argparse
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from scipy.sparse import vstack
import sklearn
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import (sha256, feature_matrix, historical_idf, transform, fit_model,
                   validation_threshold, metrics, choose_batch, Oracle, save_model)
from prepare_pilot import assert_split, SIMILARITY


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--splits', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    splits = args.splits.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'results'):
        parser.error('Choose a NEW directory under results')
    upstream = json.loads((splits / 'run.json').read_text())
    similarity = json.loads((SIMILARITY / 'run.json').read_text())
    if upstream['status'] != 'complete' or similarity['status'] != 'complete':
        raise ValueError('Incomplete upstream run')
    for name, digest in upstream['output_sha256'].items():
        if sha256(splits / name) != digest:
            raise ValueError('Split inputs changed')
    for name, digest in upstream['input_and_code_sha256'].items():
        if sha256(ROOT / name) != digest:
            raise ValueError('Preparation source or inputs changed')
    if sha256(SIMILARITY / 'signatures.jsonl.gz') != similarity['output_sha256']['signatures.jsonl.gz']:
        raise ValueError('Signatures changed')
    config = json.loads((splits / 'protocol.json').read_text())
    paths = [splits / 'run.json', splits / 'splits.csv', splits / 'protocol.json',
             SIMILARITY / 'run.json', SIMILARITY / 'signatures.jsonl.gz',
             ROOT / 'models/pilot.py', Path(__file__).resolve(), ROOT / 'eval/prepare_pilot.py']
    expected = {str(p.relative_to(ROOT)): sha256(p) for p in paths}
    assignments = pd.read_csv(splits / 'splits.csv', keep_default_na=False)
    needed = set(assignments[assignments.partition.ne('excluded')].record_id)
    ids, signatures = [], []
    with gzip.open(SIMILARITY / 'signatures.jsonl.gz', 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            if row['record_id'] in needed:
                ids.append(row['record_id'])
                signatures.append(row['views']['python']['shingles'])
    matrix = feature_matrix(signatures, config['feature_dimensions'])
    del signatures
    positions = {key: i for i, key in enumerate(ids)}
    if set(ids) != needed:
        raise ValueError('Missing feature rows')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'code_snapshot').mkdir()
    for path in [ROOT / 'models/pilot.py', Path(__file__).resolve(), ROOT / 'eval/prepare_pilot.py']:
        (output / 'code_snapshot' / path.name).write_bytes(path.read_bytes())
    (output / 'protocol.json').write_bytes((splits / 'protocol.json').read_bytes())
    run = dict(status='running', command=[sys.executable, *sys.argv],
               utc_started=datetime.now(timezone.utc).isoformat(), input_and_code_sha256=expected,
               sklearn=sklearn.__version__, numpy=np.__version__, python=sys.version,
               retrospective_only=True, threads=1, no_sample_execution=True)
    manifest = output / 'run.json'
    manifest.write_text(json.dumps(run, indent=2) + '\n')
    measured, predictions, query_log = [], [], []
    try:
        with threadpool_limits(limits=1):
            for (target, seed), frame in assignments.groupby(['target_group', 'seed'], sort=True):
                assert_split(frame, config['history_end'], config['validation_end'])
                partitions = {part: frame[frame.partition.eq(part)].sort_values('record_id')
                              for part in ['train', 'validation', 'pool', 'evaluation']}
                raw = {part: matrix[[positions[key] for key in rows.record_id]] for part, rows in partitions.items()}
                labels = {part: rows.label.to_numpy(dtype=int) for part, rows in partitions.items()}
                idf = historical_idf(raw['train'])
                features = {part: transform(x, idf) for part, x in raw.items()}
                pool_ids = partitions['pool'].record_id.tolist()
                target_mask = partitions['evaluation'].is_target.to_numpy(dtype=bool)
                initial = fit_model(features['train'], labels['train'], int(seed), config)

                def evaluate(model, strategy, budget, acquired_count):
                    validation_p = model.predict_proba(features['validation'])[:, 1]
                    threshold = validation_threshold(labels['validation'], validation_p, config['validation_fpr_ceiling'])
                    probabilities = model.predict_proba(features['evaluation'])[:, 1]
                    prefix = dict(target_group=target, seed=int(seed), strategy=strategy, budget=budget,
                                  acquired_labels=acquired_count, historical_labels=len(labels['train']))
                    measured.append(dict(**prefix, **metrics(labels['evaluation'], probabilities, threshold, target_mask)))
                    for key, label, p, is_target in zip(partitions['evaluation'].record_id, labels['evaluation'], probabilities, target_mask):
                        predictions.append(dict(**prefix, record_id=key, label=int(label), probability=float(p),
                                                prediction=int(p >= threshold), threshold=threshold, is_target=bool(is_target)))
                    return threshold

                initial_threshold = evaluate(initial, 'frozen', 0, 0)
                if target == upstream['target_groups'][0] and int(seed) == config['seeds'][0]:
                    save_model(output / 'historical_model.npz', initial, idf, initial_threshold,
                        dict(scope=config['claim_scope'], model_role='historical baseline; not selected on evaluation',
                             protocol_sha256=sha256(output / 'protocol.json'),
                             training_records=partitions['train'].record_id.tolist(),
                             validation_records=partitions['validation'].record_id.tolist(),
                             representation='python_hashed_fivegrams_65536', reader_policy='static-reader-v3',
                             inspection_version='source-inspection-v1',
                             reader_sha256=sha256(ROOT / 'extract/bounded_reader.py'),
                             inspection_sha256=sha256(ROOT / 'extract/inspect_source.py'),
                             negative_labels='presumed only', validation_fpr_ceiling=config['validation_fpr_ceiling']))
                for strategy in config['strategies']:
                    oracle = Oracle(dict(zip(pool_ids, labels['pool'])))
                    acquired, acquired_y = [], []
                    model = initial
                    rng = np.random.default_rng(int(seed))
                    for budget in config['budgets']:
                        if budget:
                            remaining = [i for i in range(len(pool_ids)) if i not in acquired]
                            labeled = vstack([features['train'], features['pool'][acquired]], format='csr')
                            selected = choose_batch(strategy, model, features['pool'][remaining], labeled,
                                                    [pool_ids[i] for i in remaining], config['batch_size'], rng)
                            chosen = [remaining[i] for i in selected]
                            answers = oracle.reveal([pool_ids[i] for i in chosen])
                            for i, answer in zip(chosen, answers):
                                query_log.append(dict(target_group=target, seed=int(seed), strategy=strategy,
                                    budget=budget, record_id=pool_ids[i], acquired_label=int(answer)))
                            acquired.extend(chosen)
                            acquired_y.extend(answers.tolist())
                            if len(acquired) != budget:
                                raise ValueError('Budget accounting mismatch')
                            model = fit_model(vstack([features['train'], features['pool'][acquired]], format='csr'),
                                              np.r_[labels['train'], acquired_y], int(seed), config)
                        evaluate(model, strategy, budget, len(oracle.queried))
                all_model = fit_model(vstack([features['train'], features['pool']], format='csr'),
                                      np.r_[labels['train'], labels['pool']], int(seed), config)
                evaluate(all_model, 'all_pool', len(pool_ids), len(pool_ids))
                message = f'Completed target={target} seed={seed}; pool={len(pool_ids)} evaluation={len(target_mask)}'
                print(message, flush=True)
                with (output / 'progress.log').open('a') as stream:
                    stream.write(message + '\n')
        pd.DataFrame(measured).to_csv(output / 'metrics.csv', index=False)
        pd.DataFrame(predictions).to_csv(output / 'predictions.csv', index=False)
        pd.DataFrame(query_log).to_csv(output / 'queries.csv', index=False)
        if any(sha256(ROOT / p) != h for p, h in expected.items()):
            raise ValueError('Inputs or source changed during experiments')
        run.update(status='complete', configurations=len(measured), target_groups=upstream['target_groups'],
                   output_sha256={p.name: sha256(p) for p in output.iterdir() if p.is_file() and p.name != 'run.json'})
    except BaseException as error:
        run.update(status='failed', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        run['utc_finished'] = datetime.now(timezone.utc).isoformat()
        manifest.write_text(json.dumps(run, indent=2) + '\n')
    print(f'complete: {len(measured)} evaluations, {len(query_log)} charged queries')


if __name__ == '__main__':
    main()
