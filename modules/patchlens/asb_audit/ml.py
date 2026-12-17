"""Backward-compatible imports used by the audit and experiment modules."""
from fs_ml.fs_ml import ROOT, SEED, enrich, predict, vector, train_head, LABELS


__all__ = ["ROOT", "SEED", "enrich", "predict", "fit"]


def fit(rows):
    """Compatibility adapter for v2 topic-only training."""
    try:
        return {"topic":train_head([(vector(r),r["label"]) for r in rows],LABELS)}
    except ValueError:
        return None
