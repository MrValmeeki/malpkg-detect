"""Shared deterministic static representation and label-blind query strategies."""
import hashlib
import json
from pathlib import Path
import warnings

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix
from sklearn.preprocessing import normalize

ROOT = Path(__file__).resolve().parents[1]


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(part)
    return h.hexdigest()


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def feature_matrix(signatures, dimensions=65536):
    if dimensions != 65536:
        raise ValueError('This representation requires 65536 columns')
    indices, offsets = [], [0]
    for signature in signatures:
        indices.extend(sorted({int(token[:4], 16) for token in signature}))
        offsets.append(len(indices))
    return csr_matrix((np.ones(len(indices), dtype=np.float64), indices, offsets),
                      shape=(len(signatures), dimensions))


def historical_idf(matrix):
    return np.log((1 + matrix.shape[0]) / (1 + np.asarray((matrix > 0).sum(axis=0)).ravel())) + 1


def transform(matrix, idf):
    return normalize(matrix.multiply(idf).tocsr(), norm='l2', copy=False)


def fit_model(x, y, seed, config):
    params = {k: v for k, v in config['model'].items() if k != 'family'}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always', ConvergenceWarning)
        model = SGDClassifier(random_state=seed, **params).fit(x, y)
    if any(issubclass(item.category, ConvergenceWarning) for item in caught):
        raise RuntimeError('Classifier did not converge under frozen protocol')
    return model


def validation_threshold(y, probabilities, fpr_ceiling):
    if set(np.unique(y)) != {0, 1}:
        raise ValueError('Validation requires both classes')
    best = None
    for threshold in np.r_[np.unique(probabilities), np.nextafter(1., 2.)]:
        predicted = probabilities >= threshold
        recall = float(predicted[y == 1].mean())
        fpr = float(predicted[y == 0].mean())
        if fpr <= fpr_ceiling:
            candidate = (recall, float(threshold))
            if best is None or candidate > best:
                best = candidate
    return best[1]


def metrics(y, probabilities, threshold, target_mask):
    predictions = probabilities >= threshold
    tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[0, 1]).ravel()
    target_count = int(target_mask.sum())
    return dict(records=len(y), positives=int((y == 1).sum()), negatives=int((y == 0).sum()),
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
                recall=float(tp / (tp + fn)) if tp + fn else None,
                precision=float(tp / (tp + fp)) if tp + fp else 0.,
                fpr=float(fp / (fp + tn)) if fp + tn else None,
                target_records=target_count,
                target_recall=float(predictions[target_mask].mean()) if target_count else None,
                average_precision=float(average_precision_score(y, probabilities)),
                brier=float(brier_score_loss(y, probabilities)), threshold=float(threshold))


def choose_batch(strategy, model, pool_features, labeled_features, pool_ids, batch_size, rng):
    """Only features and opaque record IDs enter selection; labels stay at oracle."""
    n = min(batch_size, len(pool_ids))
    if strategy == 'random':
        return list(rng.choice(len(pool_ids), n, replace=False))
    probability = np.clip(model.predict_proba(pool_features)[:, 1], 1e-15, 1 - 1e-15)
    entropy = -probability * np.log(probability) - (1 - probability) * np.log(1 - probability)
    uncertainty = sorted(range(len(pool_ids)), key=lambda i: (-entropy[i], pool_ids[i]))
    if strategy == 'uncertainty':
        return uncertainty[:n]
    if strategy not in ('diversity', 'hybrid'):
        raise ValueError('Unknown strategy')
    candidates = uncertainty[:5 * n] if strategy == 'hybrid' else list(range(len(pool_ids)))
    # Sparse cosine products, reducing to one nearest-center value per candidate.
    nearest = (pool_features[candidates] @ labeled_features.T).max(axis=1).toarray().ravel()
    chosen = []
    for _ in range(n):
        available = [i for i in range(len(candidates)) if candidates[i] not in chosen]
        position = min(available, key=lambda i: (nearest[i], pool_ids[candidates[i]]))
        selected = candidates[position]
        chosen.append(selected)
        similarities = (pool_features[candidates] @ pool_features[selected].T).toarray().ravel()
        nearest = np.maximum(nearest, similarities)
    return chosen


class Oracle:
    def __init__(self, labels):
        self._labels = dict(labels)
        self.queried = set()

    def reveal(self, ids):
        if len(ids) != len(set(ids)) or any(key not in self._labels or key in self.queried for key in ids):
            raise ValueError('Oracle query repeats an ID or leaves the adaptation pool')
        self.queried.update(ids)
        return np.asarray([self._labels[key] for key in ids], dtype=int)


def save_model(path, classifier, idf, threshold, metadata):
    """Numeric NPZ + plain JSON only; loading never requires pickle."""
    np.savez_compressed(path, coef=classifier.coef_, intercept=classifier.intercept_,
                        idf=idf, threshold=np.asarray([threshold]))
    path.with_suffix('.json').write_text(json.dumps(dict(metadata, model_sha256=sha256(path)), indent=2) + '\n')


def load_model(path):
    metadata = json.loads(path.with_suffix('.json').read_text())
    if sha256(path) != metadata['model_sha256']:
        raise ValueError('Model checksum mismatch')
    with np.load(path, allow_pickle=False) as data:
        model = {key: data[key].copy() for key in ('coef', 'intercept', 'idf', 'threshold')}
    if model['coef'].shape != (1, 65536) or model['idf'].shape != (65536,):
        raise ValueError('Unsupported model dimensions')
    if not all(np.isfinite(v).all() for v in model.values()):
        raise ValueError('Invalid numeric model')
    return model, metadata


def numeric_probability(features, model):
    from scipy.special import expit
    return expit(np.asarray(transform(features, model['idf']) @ model['coef'].T).ravel() + model['intercept'][0])
