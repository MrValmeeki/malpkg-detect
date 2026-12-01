"""Expanded predeclared campaign/control and npm experiments with charged oracles."""
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from scipy.sparse import vstack
from sklearn.naive_bayes import MultinomialNB
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import (sha256, feature_matrix, historical_idf, transform, fit_model, validation_threshold,
                   metrics, choose_batch, Oracle, save_model)
from prepare_extension import validate


def main():
    inputs = ROOT / 'reports/extension_v1/experiment_inputs_v2'
    output = ROOT / 'results/extension_v1'
    if output.exists():
        raise FileExistsError(output)
    previous = json.loads((inputs / 'run.json').read_text())
    if previous['status'] != 'complete':
        raise ValueError('Inputs incomplete')
    for name, digest in previous['output_sha256'].items():
        if sha256(inputs / name) != digest:
            raise ValueError('Prepared output changed')
    for name, digest in previous['input_sha256'].items():
        if sha256(ROOT / name) != digest:
            raise ValueError('Preparation input changed')
    config = json.loads((inputs / 'protocol.json').read_text())
    assignments = pd.read_csv(inputs / 'splits.csv', keep_default_na=False)
    required = set(assignments[assignments.partition.ne('excluded')].record_id)
    ids, signatures = [], []
    with gzip.open(inputs / 'signatures.jsonl.gz', 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            if row['record_id'] in required:
                ids.append(row['record_id'])
                signatures.append(row['shingles'])
    matrix = feature_matrix(signatures)
    del signatures
    positions = {key: n for n, key in enumerate(ids)}
    if set(ids) != required:
        raise ValueError('Missing source features')
    output.mkdir(parents=True, exist_ok=False)
    paths = [inputs / 'run.json', inputs / 'splits.csv', inputs / 'protocol.json', inputs / 'signatures.jsonl.gz',
             Path(__file__).resolve(), ROOT / 'models/pilot.py', ROOT / 'eval/prepare_extension.py']
    expected = {str(p.relative_to(ROOT)): sha256(p) for p in paths}
    (output / 'code_snapshot').mkdir()
    for path in paths[-3:]:
        (output / 'code_snapshot' / path.name).write_bytes(path.read_bytes())
    (output / 'protocol.json').write_bytes((inputs / 'protocol.json').read_bytes())
    run = dict(status='running', utc_started=datetime.now(timezone.utc).isoformat(),
               input_sha256=expected, scope=config['scope'], threads=1)
    manifest = output / 'run.json'
    manifest.write_text(json.dumps(run, indent=2) + '\n')
    measured, predictions, queries, scenarios = [], [], [], []
    saved = set()
    try:
        with threadpool_limits(limits=1):
            for (experiment, seed), frame in assignments.groupby(['experiment', 'seed'], sort=True):
                component = frame.target_component.iloc[0] or None
                validate(frame, component)
                parts = {part: frame[frame.partition.eq(part)].sort_values('record_id') for part in ['train', 'validation', 'pool', 'evaluation']}
                raw = {part: matrix[[positions[key] for key in rows.record_id]] for part, rows in parts.items()}
                idf = historical_idf(raw['train'])
                features = {part: transform(x, idf) for part, x in raw.items()}
                labels = {part: rows.label.to_numpy(dtype=int) for part, rows in parts.items()}
                pool_ids = parts['pool'].record_id.tolist()
                opaque_pool_ids = [hashlib.sha256(f'{seed}:{key}'.encode()).hexdigest() for key in pool_ids]
                allowed_budgets = [b for b in config['budgets'] if b <= len(pool_ids)]
                mask = parts['evaluation'].is_target.to_numpy(dtype=bool)
                ecosystem = frame.ecosystem.iloc[0]
                scenarios.append(dict(experiment=experiment, seed=int(seed), ecosystem=ecosystem,
                    pool_records=len(pool_ids), evaluation_records=len(mask), evaluation_negatives=int((labels['evaluation'] == 0).sum()),
                    max_budget=max(allowed_budgets), historical_labels=len(labels['train'])))
                initial = fit_model(features['train'], labels['train'], int(seed), config)

                def evaluate(model, strategy, budget, acquired):
                    threshold = validation_threshold(labels['validation'], model.predict_proba(features['validation'])[:, 1], config['validation_fpr_ceiling'])
                    probabilities = model.predict_proba(features['evaluation'])[:, 1]
                    prefix = dict(experiment=experiment, ecosystem=ecosystem, seed=int(seed), strategy=strategy,
                                  budget=budget, acquired_labels=acquired, historical_labels=len(labels['train']))
                    measured.append(dict(**prefix, **metrics(labels['evaluation'], probabilities, threshold, mask)))
                    for key, label, p, target in zip(parts['evaluation'].record_id, labels['evaluation'], probabilities, mask):
                        predictions.append(dict(**prefix, record_id=key, label=int(label), probability=float(p), threshold=threshold,
                                                prediction=int(p >= threshold), is_target=bool(target)))
                    return threshold

                threshold = evaluate(initial, 'frozen', 0, 0)
                if ecosystem not in saved:
                    inspection = 'inspect_npm.py' if ecosystem == 'npm' else 'inspect_source.py'
                    save_model(output / f'{ecosystem}_model.npz', initial, idf, threshold,
                        dict(ecosystem=ecosystem, scope=config['scope'], model_role='first-seed training baseline, selected before outcomes',
                             training_records=parts['train'].record_id.tolist(), validation_records=parts['validation'].record_id.tolist(),
                             reader_sha256=sha256(ROOT / 'extract/bounded_reader.py'),
                             inspection_sha256=sha256(ROOT / 'extract' / inspection),
                             negative_labels='source-reported presumed controls; not independently clean',
                             protocol_sha256=sha256(output / 'protocol.json')))
                    saved.add(ecosystem)
                naive = MultinomialNB(alpha=1.).fit(features['train'], labels['train'])
                evaluate(naive, 'multinomial_nb', 0, 0)
                for strategy in config['strategies']:
                    acquired, acquired_y = [], []
                    oracle = Oracle(dict(zip(pool_ids, labels['pool'])))
                    rng = np.random.default_rng(int(seed))
                    model = initial
                    for budget in allowed_budgets:
                        if budget:
                            remaining = [n for n in range(len(pool_ids)) if n not in acquired]
                            labeled = vstack([features['train'], features['pool'][acquired]], format='csr')
                            chosen = choose_batch(strategy, model, features['pool'][remaining], labeled,
                                                  [opaque_pool_ids[n] for n in remaining], config['batch_size'], rng)
                            selected = [remaining[n] for n in chosen]
                            answers = oracle.reveal([pool_ids[n] for n in selected])
                            for n, answer in zip(selected, answers):
                                queries.append(dict(experiment=experiment, ecosystem=ecosystem, seed=int(seed), strategy=strategy,
                                                    budget=budget, record_id=pool_ids[n], acquired_label=int(answer)))
                            acquired.extend(selected)
                            acquired_y.extend(answers.tolist())
                            if len(acquired) != budget:
                                raise ValueError('Query-budget accounting mismatch')
                            model = fit_model(vstack([features['train'], features['pool'][acquired]], format='csr'),
                                              np.r_[labels['train'], acquired_y], int(seed), config)
                        evaluate(model, strategy, budget, len(oracle.queried))
                all_model = fit_model(vstack([features['train'], features['pool']], format='csr'), np.r_[labels['train'], labels['pool']], int(seed), config)
                evaluate(all_model, 'all_pool', len(pool_ids), len(pool_ids))
                message = f'Completed {experiment} seed={seed}; train={len(labels["train"])} pool={len(pool_ids)} evaluation={len(mask)} negatives={int((labels["evaluation"] == 0).sum())}'
                print(message, flush=True)
                with (output / 'progress.log').open('a') as stream:
                    stream.write(message + '\n')
        pd.DataFrame(measured).to_csv(output / 'metrics.csv', index=False)
        pd.DataFrame(predictions).to_csv(output / 'predictions.csv', index=False)
        pd.DataFrame(queries).to_csv(output / 'queries.csv', index=False)
        pd.DataFrame(scenarios).to_csv(output / 'scenarios.csv', index=False)
        if any(sha256(ROOT / p) != digest for p, digest in expected.items()):
            raise ValueError('Inputs or sources changed')
        run.update(status='complete', evaluations=len(measured), scenarios=len(scenarios),
                   output_sha256={p.name: sha256(p) for p in output.iterdir() if p.is_file() and p.name != 'run.json'})
    except BaseException as error:
        run.update(status='failed', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        run['utc_finished'] = datetime.now(timezone.utc).isoformat()
        manifest.write_text(json.dumps(run, indent=2) + '\n')
    print(f'Complete: {len(measured)} evaluations, {len(queries)} charged queries')


if __name__ == '__main__':
    main()
