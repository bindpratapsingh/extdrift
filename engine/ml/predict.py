"""Apply a trained model to a single update at analysis time.

This is the bridge from the ML tier back into the live pipeline: if a model has been
trained and saved (engine/ml/models/winner.joblib), `predict_pair` returns its probability
for a new (v1, v2) pair so the report can show rules + ML side by side. If no model is
present, it returns None and the pipeline simply falls back to the rule score — so the
capture/report path never hard-depends on the ML stack.
"""

from __future__ import annotations

from pathlib import Path

MODEL_PATH = Path(__file__).with_name("models") / "winner.joblib"


_loaded: dict = {"mtime": None, "bundle": None}


def load_model():
    """Load the saved winner, or return None if it/its dependencies are unavailable.

    Cached by file modification time, so a retrain is picked up without a restart and an
    unchanged model is not re-read from disk for every prediction."""
    try:
        import joblib
    except ImportError:
        return None
    try:
        mtime = MODEL_PATH.stat().st_mtime
    except OSError:
        return None
    if _loaded["mtime"] == mtime:
        return _loaded["bundle"]
    try:
        bundle = joblib.load(MODEL_PATH)
    except Exception:
        bundle = None
    _loaded.update(mtime=mtime, bundle=bundle)
    return bundle


def model_info() -> dict | None:
    """What the saved model is and what it was trained on, for display; None if absent.

    ``tracks_training_set`` is False for a model saved before the bake-off recorded its
    training pairs: such a model cannot say whether a pair is in-sample."""
    bundle = load_model()
    if bundle is None:
        return None
    meta = bundle.get("meta") or {}
    holdout = meta.get("holdout") or {}
    return {"name": bundle.get("name"), "trained_at": meta.get("trained_at"),
            "rows": meta.get("rows"), "tracks_training_set": "train_pair_ids" in meta,
            "holdout_rows": len(holdout.get("pair_ids") or []),
            "holdout_metrics": holdout.get("metrics_at_threshold") or holdout.get("metrics"),
            "threshold": meta.get("threshold", 0.5)}


def training_status(pair_id: str | None) -> str:
    """``"trained"`` if the saved model was fitted on this dataset pair, ``"held_out"`` if
    it was deliberately kept out, ``"not_in_training"`` if the pair is not one it saw,
    ``"unknown"`` if the model predates training-set tracking, ``"no_model"`` if none."""
    bundle = load_model()
    if bundle is None:
        return "no_model"
    meta = bundle.get("meta") or {}
    if "train_pair_ids" not in meta:
        return "unknown"
    if pair_id and pair_id in set((meta.get("holdout") or {}).get("pair_ids") or []):
        return "held_out"
    if pair_id and pair_id in set(meta["train_pair_ids"]):
        return "trained"
    return "not_in_training"


def _feature_row(trace_v1: dict, trace_v2: dict, feature_names) -> list[float]:
    """Build the model's feature vector for a pair, matching engine.batch column order."""
    from engine.features.delta import behavioral_delta
    from engine.batch import _static_features
    delta = behavioral_delta(trace_v1, trace_v2)
    row = dict(delta["numeric"])
    row.update(_static_features(trace_v1, trace_v2))
    return [float(row.get(name, 0.0)) for name in feature_names]


def predict_pair(trace_v1: dict, trace_v2: dict) -> dict | None:
    """Return {scorer, probability, verdict} for the pair, or None if no model is available."""
    bundle = load_model()
    if bundle is None:
        return None
    try:
        x = [_feature_row(trace_v1, trace_v2, bundle["features"])]
        proba = float(bundle["model"].predict_proba(x)[0][1])
    except Exception:
        return None
    # A model saved by scripts/train_xgboost.py carries the threshold it was tuned to (a
    # false-positive budget chosen on cross-validation); older bundles use 0.5.
    threshold = float((bundle.get("meta") or {}).get("threshold", 0.5))
    return {
        "scorer": f"ml-{bundle['name']}",
        "probability": round(proba, 4),
        "threshold": threshold,
        "verdict": "MALICIOUS" if proba >= threshold else "BENIGN",
    }
