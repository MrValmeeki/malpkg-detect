"""Pretrained code-model baseline for extension v3 (run on a machine with a GPU and HuggingFace access).

What it does
1. Reads each eligible PyPI record with the project's bounded, in-memory reader (nothing is
   installed, extracted to disk or executed) and builds the same Python text view as the main model.
2. Embeds the text with a pretrained code encoder (default: microsoft/unixcoder-base):
   up to --chunks windows of 512 tokens, mean-pooled, then averaged; L2-normalised.
3. Trains a logistic-regression head on the embeddings and evaluates it on exactly the same
   scenarios, thresholds and metrics as run_extension_v3.py:
      frozen (0 added labels), random@100 and diversity@100 (re-using the label sets that
      run_extension_v3.py acquired, which do not depend on the model), and all-pool.
   It also runs the active-learning loop for uncertainty sampling *in embedding space*
   (budgets 0..100, batch 10), because uncertainty selection depends on the model.

Inputs it needs (all produced by the v3 pipeline):
   results/extension_v3/{splits.csv.gz, base_splits.csv, queries.csv, targets.csv}
   reports/extension_v1/experiment_inputs_v2/index.csv, reports/extension_v3/controls_inventory.csv
   and the raw archives (DataDog dataset at the frozen commit + downloaded controls).

Usage (from code/):
   pip install torch transformers scikit-learn pandas numpy
   python eval/codemodel_baseline_v3.py --model microsoft/unixcoder-base --device cuda
   # optional second model:
   python eval/codemodel_baseline_v3.py --model microsoft/codebert-base --device cuda

Outputs: results/extension_v3_codemodel/<model-name>/{embeddings.npz, metrics.csv}
Runtime: ~6,000-9,000 packages x 4 chunks; roughly 20-40 min on one recent GPU.
"""
import argparse
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'eval'))
from bounded_reader import read_archive  # noqa: E402
from pilot import validation_threshold  # noqa: E402
from run_extension_v3 import FPR_POINTS, operating_metrics  # noqa: E402


def python_view(path):
    result = read_archive(path, include_text=True)
    texts = result.pop('texts', {})
    members = [m for m in result.get('members', []) if m['outcome'] == 'accepted' and not m['is_metadata'] and m['is_python']]
    names = sorted(str(Path(json.loads(m['name_json'])).as_posix()) for m in members)
    return '\n'.join(texts[n] for n in names if n in texts)


def record_paths():
    inv = pd.read_csv(ROOT / 'data/pypi_inventory.csv', dtype=str)
    inv['record_id'] = [f'r{n:05d}' for n in range(len(inv))]
    frames = [inv[['record_id', 'path']]]
    for p in ['reports/extension_v1/acquisition/inventory.csv', 'reports/extension_v1/historical_controls/inventory.csv',
              'reports/extension_v3/controls_inventory.csv']:
        frames.append(pd.read_csv(ROOT / p, dtype=str, keep_default_na=False)[['record_id', 'path']])
    paths = dict(pd.concat(frames).dropna().values)
    # The recorded v3 inventory holds the collecting machine's paths; prefer the hash-verified local
    # copies written by extract/redownload_controls_v3.py when they exist.
    local = ROOT / 'reports/extension_v3/controls_local_paths.csv'
    if local.exists():
        loc = pd.read_csv(local, dtype=str, keep_default_na=False)
        paths.update({k: v for k, v in zip(loc.record_id, loc.local_path) if v})
    return paths


def embed(ids, paths, model_name, device, chunks, batch):
    import torch
    from transformers import AutoModel, AutoTokenizer
    tok = AutoTokenizer.from_pretrained(model_name)
    enc = AutoModel.from_pretrained(model_name).to(device).eval()
    out = np.zeros((len(ids), enc.config.hidden_size), dtype=np.float32)
    for n, rid in enumerate(ids):
        text = python_view(paths[rid]) or ' '
        tokens = tok(text, add_special_tokens=False)['input_ids']
        windows = [tokens[i:i + 510] for i in range(0, max(len(tokens), 1), 510)][:chunks] or [[]]
        vecs = []
        for start in range(0, len(windows), batch):
            group = [[tok.cls_token_id] + w + [tok.sep_token_id] for w in windows[start:start + batch]]
            width = max(map(len, group))
            ids_t = torch.tensor([g + [tok.pad_token_id] * (width - len(g)) for g in group], device=device)
            mask = (ids_t != tok.pad_token_id).long()
            with torch.no_grad():
                h = enc(input_ids=ids_t, attention_mask=mask).last_hidden_state
            pooled = (h * mask.unsqueeze(-1)).sum(1) / mask.sum(1, keepdim=True)
            vecs.append(pooled.float().cpu().numpy())
        v = np.concatenate(vecs).mean(0)
        out[n] = v / (np.linalg.norm(v) + 1e-12)
        if (n + 1) % 500 == 0:
            print(f'embedded {n + 1}/{len(ids)}', flush=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--model', default='microsoft/unixcoder-base')
    parser.add_argument('--device', default='cuda')
    parser.add_argument('--chunks', type=int, default=4)
    parser.add_argument('--batch', type=int, default=8)
    args = parser.parse_args()
    v3 = ROOT / 'results/extension_v3'
    out = ROOT / 'results/extension_v3_codemodel' / args.model.replace('/', '__')
    out.mkdir(parents=True, exist_ok=True)
    splits = pd.read_csv(v3 / 'splits.csv.gz')
    base = pd.read_csv(v3 / 'base_splits.csv')
    queries = pd.read_csv(v3 / 'queries.csv')

    index = pd.read_csv(ROOT / 'reports/extension_v1/experiment_inputs_v2/index.csv', dtype=str, keep_default_na=False)
    positives = set(index[index.label == '1'].record_id)
    ids = sorted(set(splits.record_id) | set(base.record_id))
    cache = out / 'embeddings.npz'
    if cache.exists():
        z = np.load(cache, allow_pickle=False)
        assert list(z['ids']) == ids
        E = z['E']
    else:
        E = embed(ids, record_paths(), args.model, args.device, args.chunks, args.batch)
        np.savez_compressed(cache, ids=np.array(ids), E=E)
    row = {k: n for n, k in enumerate(ids)}
    y_of = lambda ks: np.array([int(k in positives) for k in ks])  # noqa: E731
    tr = list(base[base.partition == 'train'].record_id)
    va = list(base[base.partition == 'validation'].record_id)
    rows = []

    def fit(keys):
        return LogisticRegression(C=10.0, class_weight='balanced', max_iter=2000).fit(E[[row[k] for k in keys]], y_of(keys))

    for (target, seed), frame in splits.groupby(['target', 'seed']):
        pool = list(frame[frame.partition == 'pool'].record_id)
        ev = list(frame[frame.partition == 'evaluation'].record_id)
        q = queries[(queries.target == target) & (queries.seed == seed)]
        members = _family_members(target)
        mask = np.array([k in members for k in ev])
        Xv, Xe, yv, ye = E[[row[k] for k in va]], E[[row[k] for k in ev]], y_of(va), y_of(ev)

        def record(strategy, budget, model):
            sv, se = model.predict_proba(Xv)[:, 1], model.predict_proba(Xe)[:, 1]
            th = {k: validation_threshold(yv, sv, v) for k, v in FPR_POINTS.items()}
            rows.append(dict(target=target, seed=seed, model=args.model, strategy=strategy, budget=budget,
                             **operating_metrics(ye, se, mask, th)))

        record('frozen', 0, fit(tr))
        for strategy in ['random', 'diversity']:
            acquired = list(q[q.strategy == strategy].sort_values('budget').record_id)
            record(strategy, len(acquired), fit(tr + acquired))
        # Uncertainty sampling in embedding space, batch 10 up to 100 labels.
        model, acquired = fit(tr), []
        for budget in range(10, 101, 10):
            rest = [k for k in pool if k not in set(acquired)]
            p = model.predict_proba(E[[row[k] for k in rest]])[:, 1]
            order = np.argsort(np.abs(p - 0.5), kind='stable')[:10]
            acquired += [rest[i] for i in order]
            model = fit(tr + acquired)
        record('uncertainty', 100, model)
        record('all_pool', len(pool), fit(tr + pool))
        print(target, seed, flush=True)
    pd.DataFrame(rows).to_csv(out / 'metrics.csv', index=False)
    print('wrote', out / 'metrics.csv')


_FAMILY_CACHE = {}


def _family_members(target):
    """Records of a target family, as written by run_extension_v3.py (families.csv)."""
    if not _FAMILY_CACHE:
        fam = pd.read_csv(ROOT / 'results/extension_v3/families.csv', dtype=str)
        for name, group in fam.groupby('target'):
            _FAMILY_CACHE[name] = set(group.record_id)
    return _FAMILY_CACHE.get(target, set())


if __name__ == '__main__':
    main()
