"""Evaluate recorded binary predictions without a training dependency."""
from math import isfinite


def pairs(labels, scores):
    items = list(zip(labels, scores, strict=True))
    if not items or any(y not in (0, 1) or not isfinite(s) for y, s in items):
        raise ValueError('Expected binary labels and finite scores')
    return items


def compute_binary_metrics(labels, predictions):
    cm = [[0, 0], [0, 0]]
    for y, p in pairs(labels, predictions):
        if p not in (0, 1):
            raise ValueError('Expected binary predictions')
        cm[int(y)][int(p)] += 1
    (tn, fp), (fn, tp) = cm
    n = tn + fp + fn + tp
    return dict(precision=tp / (tp + fp or 1), recall=tp / (tp + fn or 1),
                F1=2 * tp / (2 * tp + fp + fn or 1),
                F2=5 * tp / (5 * tp + fp + 4 * fn or 1),
                accuracy=(tp + tn) / n, positive_prevalence=(tp + fn) / n,
                confusion_matrix=cm)


def recall_at_k(labels, scores, k):
    ranked = sorted(pairs(labels, scores), key=lambda x: x[1], reverse=True)
    if k < 0:
        raise ValueError('Negative k')
    return sum(y for y, _ in ranked[:k]) / (sum(y for y, _ in ranked) or 1)


def threshold_sweep(labels, scores, thresholds):
    items = pairs(labels, scores)
    return [dict(threshold=t, **compute_binary_metrics(
        [y for y, _ in items], [s >= t for _, s in items])) for t in thresholds]
