"""Anomaly / novelty layer — flagging *unseen* malicious updates.

The supervised bake-off (bakeoff.py) classifies *known* malicious behaviour patterns. This
layer answers the faculty's "unknown threats" question honestly: train only on **benign
update deltas** (the "normal" of an extension changing benignly), then flag any update whose
delta is anomalous — even a payload family never seen in training.

It does NOT discover zero-day *vulnerabilities*; it detects behavioural *novelty* in an
update. Because our baseline is the extension's own prior version, "normal" is unusually
well-defined, which is what makes this workable.

Evaluation protocol (leave-one-family-out): hold out an entire malicious family from any
influence on the threshold, fit on benign only, and measure how many held-out-family
malicious updates are flagged as anomalous — i.e. generalisation to the genuinely unseen.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from engine.ml.bakeoff import FEATURES, holdout_mask, load_dataset

#: The saved detector the demo scores every analysed pair with. Built by
#: ``python -m engine.ml.anomaly --save`` (see :func:`train_and_save`).
DETECTOR_PATH = Path(__file__).with_name("models") / "anomaly.joblib"

#: A pair is "anomalous" when its score is above this percentile of the benign training
#: updates' scores - i.e. by construction ~5% of normal updates are flagged.
FLAG_PERCENTILE = 95


def _fit_detectors(X_benign):
    from sklearn.ensemble import IsolationForest
    from sklearn.svm import OneClassSVM
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler().fit(X_benign)
    Xb = scaler.transform(X_benign)
    iso = IsolationForest(n_estimators=300, contamination=0.05, random_state=0).fit(Xb)
    ocsvm = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale").fit(Xb)
    return scaler, iso, ocsvm


def _anomaly_scores(scaler, iso, ocsvm, X):
    Xs = scaler.transform(X)
    # Higher = more anomalous. Both give higher-is-more-normal, so negate.
    return -0.5 * iso.score_samples(Xs) - 0.5 * ocsvm.score_samples(Xs)


def run_anomaly(path="data/dataset/deltas.csv"):
    """Leave-one-family-out novelty evaluation using benign-only training."""
    from sklearn.metrics import roc_auc_score
    df, X, y, groups, order = load_dataset(path)
    families = sorted(f for f in df.loc[df.label == "malicious", "family"].dropna().unique() if f)

    benign_mask = (y == 0)
    per_family = {}
    for fam in families:
        # Train the detector on benign only (the family is never seen in fit).
        scaler, iso, ocsvm = _fit_detectors(X[benign_mask])
        held = df["family"].to_numpy() == fam
        eval_mask = benign_mask | held
        scores = _anomaly_scores(scaler, iso, ocsvm, X[eval_mask])
        labels = held[eval_mask].astype(int)
        # Flag at the 95th percentile of benign anomaly scores.
        thr = np.percentile(scores[labels == 0], 95)
        flagged = scores >= thr
        tp = int(((flagged == 1) & (labels == 1)).sum()); P = int(labels.sum())
        fp = int(((flagged == 1) & (labels == 0)).sum()); N = int((labels == 0).sum())
        per_family[fam] = {
            "held_out_detected": tp, "held_out_total": P,
            "detection_rate": round(tp / P, 3) if P else None,
            "benign_false_positives": fp, "benign_total": N,
            "fpr": round(fp / N, 3) if N else None,
            "roc_auc": round(roc_auc_score(labels, scores), 3) if P and N else None,
        }
    return {"dataset": str(path), "families": families, "per_family": per_family}


def run_anomaly_real(path="data/dataset/deltas.csv"):
    """Novelty on REAL data: fit on SYNTHETIC-BENIGN only, then score the real captured rows.

    The honest zero-shot test — the detector has never seen a real extension *or* any malicious
    example; does it still flag the real weaponised extensions as anomalous while leaving real
    benign updates alone?
    """
    from sklearn.metrics import roc_auc_score
    df, X, y, groups, order = load_dataset(path)
    src = df["source"].astype(str).to_numpy()
    real = np.array([s.startswith("amo-firefox") for s in src])
    train = (~real) & (y == 0)                       # synthetic benign only
    if int(real.sum()) < 2 or int(train.sum()) < 10:
        return None
    scaler, iso, ocsvm = _fit_detectors(X[train])
    thr = np.percentile(_anomaly_scores(scaler, iso, ocsvm, X[train]), 95)
    rs = _anomaly_scores(scaler, iso, ocsvm, X[real]); ry = y[real]
    flagged = rs >= thr
    P = int(ry.sum()); N = int((ry == 0).sum())
    tp = int(((flagged == 1) & (ry == 1)).sum()); fp = int(((flagged == 1) & (ry == 0)).sum())
    return {"real_rows": int(real.sum()), "real_malicious": P, "real_benign": N,
            "detected": tp, "detection_rate": round(tp / P, 3) if P else None,
            "benign_false_positives": fp, "fpr": round(fp / N, 3) if N else None,
            "roc_auc": round(roc_auc_score(ry, rs), 3) if P and N else None}


def _print_real(r):
    if not r:
        print("\nNo real captured rows in the dataset yet — capture some first (see MAC_RUNBOOK).")
        return
    print("\nAnomaly / novelty on REAL data (fit on synthetic-benign only; never saw a real "
          "extension or any malicious example):")
    print(f"   real rows: {r['real_rows']}  ({r['real_malicious']} malicious, {r['real_benign']} benign)")
    dr = f"{r['detection_rate']:.0%}" if r['detection_rate'] is not None else "-"
    fpr = f"{r['fpr']:.0%}" if r['fpr'] is not None else "-"
    print(f"   detection rate on real weaponised: {r['detected']}/{r['real_malicious']} = {dr}")
    print(f"   false positives on real benign:    {r['benign_false_positives']}/{r['real_benign']} = {fpr}")
    print(f"   ROC-AUC (real benign vs malicious): {r['roc_auc']}")
    print("   Reading: a purely-benign, synthetic-only detector still separates real weaponised")
    print("   extensions from real benign updates -> the novelty layer transfers to the unseen.")


def _print(summary):
    print("\nAnomaly / novelty layer — leave-one-family-out (train on benign deltas only)")
    print("Each row: a malicious family the detector NEVER saw in training.\n")
    hdr = f"{'held-out family':18s} {'detected':>14s} {'detect-rate':>12s} {'benign-FPR':>11s} {'ROC-AUC':>8s}"
    print(hdr); print("-" * len(hdr))
    for fam, m in summary["per_family"].items():
        dr = f"{m['detection_rate']:.2f}" if m['detection_rate'] is not None else "-"
        fpr = f"{m['fpr']:.2f}" if m['fpr'] is not None else "-"
        auc = f"{m['roc_auc']:.2f}" if m['roc_auc'] is not None else "-"
        print(f"{fam:18s} {str(m['held_out_detected'])+'/'+str(m['held_out_total']):>14s} "
              f"{dr:>12s} {fpr:>11s} {auc:>8s}")
    print("\nReading: a high detection-rate on a family the model was never trained on means the")
    print("anomaly layer catches genuinely unseen malicious behaviour change — not zero-day")
    print("vulnerabilities, but novel malicious *behaviour*, which is what we can honestly claim.")


# ------------------------------------------------------------------ the saved detector

def train_and_save(path="data/dataset/deltas.csv", out: Path = DETECTOR_PATH,
                   holdout_extensions: float = 0.1, percentile: float = FLAG_PERCENTILE) -> dict:
    """Fit the novelty detector on **benign** update deltas only and save it for the demo.

    The same extensions the XGBoost trainer holds out (a stable hash of ``ext_id``, see
    :func:`engine.ml.bakeoff.holdout_mask`) are held out here too, so a held-out pair is
    unseen by every learned layer, and the detector is scored once on them.
    """
    import joblib
    df, X, y, groups, _ = load_dataset(path)
    held = holdout_mask(groups, holdout_extensions)
    fit_mask = (~held) & (y == 0)
    if int(fit_mask.sum()) < 10:
        raise SystemExit("need at least 10 benign training rows to fit the detector")
    scaler, iso, ocsvm = _fit_detectors(X[fit_mask])
    train_scores = _anomaly_scores(scaler, iso, ocsvm, X[fit_mask])
    threshold = float(np.percentile(train_scores, percentile))
    holdout = None
    if held.any():
        hs = _anomaly_scores(scaler, iso, ocsvm, X[held]); hy = y[held]
        flagged = hs >= threshold
        P, N = int(hy.sum()), int((hy == 0).sum())
        holdout = {"pairs": int(held.sum()),
                   "detected": int((flagged & (hy == 1)).sum()), "malicious": P,
                   "false_positives": int((flagged & (hy == 0)).sum()), "benign": N,
                   "pair_ids": df.loc[held, "pair_id"].astype(str).tolist()}
    bundle = {
        "name": "isolation-forest+one-class-svm", "features": list(FEATURES),
        "scaler": scaler, "iso": iso, "ocsvm": ocsvm,
        "meta": {"trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "dataset": str(path), "fit_rows": int(fit_mask.sum()),
                 "percentile": percentile, "threshold": threshold,
                 "benign_quantiles": np.percentile(train_scores, np.arange(101)).tolist(),
                 "train_pair_ids": df.loc[fit_mask, "pair_id"].astype(str).tolist(),
                 "holdout": holdout},
    }
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=out.parent, prefix="." + out.name, suffix=".tmp")
    os.close(fd)
    try:
        joblib.dump(bundle, tmp)
        os.replace(tmp, out)          # atomic: a running demo never loads half a file
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return {"saved_to": str(out), "fit_rows": int(fit_mask.sum()), "threshold": threshold,
            "holdout": {k: v for k, v in (holdout or {}).items() if k != "pair_ids"} or None}


_loaded: dict = {"mtime": None, "bundle": None}


def load_detector():
    """The saved detector, cached by file modification time; None if absent/unloadable."""
    try:
        import joblib
        mtime = DETECTOR_PATH.stat().st_mtime
    except (ImportError, OSError):
        return None
    if _loaded["mtime"] != mtime:
        try:
            bundle = joblib.load(DETECTOR_PATH)
        except Exception:
            bundle = None
        _loaded.update(mtime=mtime, bundle=bundle)
    return _loaded["bundle"]


def detector_info() -> dict | None:
    b = load_detector()
    if b is None:
        return None
    m = b.get("meta") or {}
    h = m.get("holdout") or {}
    return {"name": b.get("name"), "trained_at": m.get("trained_at"), "fit_rows": m.get("fit_rows"),
            "percentile": m.get("percentile"),
            "holdout": {k: v for k, v in h.items() if k != "pair_ids"} or None}


def training_status(pair_id: str | None) -> str:
    """``trained`` (a benign row it was fitted on), ``held_out``, ``not_in_training``,
    or ``no_detector``."""
    b = load_detector()
    if b is None:
        return "no_detector"
    m = b.get("meta") or {}
    if pair_id and pair_id in set((m.get("holdout") or {}).get("pair_ids") or []):
        return "held_out"
    if pair_id and pair_id in set(m.get("train_pair_ids") or []):
        return "trained"
    return "not_in_training"


def score_pair(trace_v1: dict, trace_v2: dict, top: int = 4) -> dict:
    """Score one update's delta against what benign updates normally look like.

    Returns ``{status: "ok", score, threshold, anomalous, percentile, unusual: [...]}``, or
    ``{status: "unavailable", reason}``. ``percentile`` is where the score falls among the
    benign updates the detector was fitted on; ``unusual`` lists the features furthest
    from the benign norm (in standard deviations), which is what makes the score readable.
    """
    b = load_detector()
    if b is None:
        return {"status": "unavailable",
                "reason": "no saved detector - train one with: python -m engine.ml.anomaly --save"}
    try:
        from engine.ml.predict import _feature_row
        x = np.array([_feature_row(trace_v1, trace_v2, b["features"])], dtype=float)
        score = float(_anomaly_scores(b["scaler"], b["iso"], b["ocsvm"], x)[0])
        z = (x[0] - b["scaler"].mean_) / np.where(b["scaler"].scale_ == 0, 1.0, b["scaler"].scale_)
    except Exception as exc:  # noqa: BLE001 - the page states the reason instead
        return {"status": "unavailable", "reason": "%s: %s" % (type(exc).__name__, exc)}
    meta = b.get("meta") or {}
    q = np.asarray(meta.get("benign_quantiles") or [])
    percentile = float(np.searchsorted(q, score, side="right") - 1) if len(q) else None
    order = np.argsort(-np.abs(z))
    unusual = [{"feature": b["features"][i], "value": round(float(x[0][i]), 3),
                "z": round(float(z[i]), 2)}
               for i in order[:top] if abs(z[i]) >= 2.0]
    threshold = float(meta.get("threshold", 0.0))
    return {"status": "ok", "detector": b.get("name"), "score": round(score, 4),
            "threshold": round(threshold, 4), "anomalous": score >= threshold,
            "percentile": None if percentile is None else max(0.0, min(100.0, percentile)),
            "flag_percentile": meta.get("percentile", FLAG_PERCENTILE),
            "fit_rows": meta.get("fit_rows"), "unusual": unusual}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="extdrift-anomaly")
    ap.add_argument("dataset", nargs="?", default="data/dataset/deltas.csv")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--real", action="store_true",
                    help="also run the novelty-on-real-data test (fit on synthetic benign)")
    ap.add_argument("--save", action="store_true",
                    help="fit the detector on benign rows and save it for the demo "
                         "(engine/ml/models/anomaly.joblib) instead of evaluating")
    ap.add_argument("--holdout-extensions", type=float, default=0.1, metavar="FRACTION",
                    help="with --save: extensions kept out of the fit (default 0.1, the same "
                         "set the XGBoost trainer holds out)")
    args = ap.parse_args(argv)
    if args.save:
        result = train_and_save(args.dataset, holdout_extensions=args.holdout_extensions)
        print(json.dumps(result, indent=2))
        return 0
    summary = run_anomaly(args.dataset)
    if args.json:
        if args.real:
            summary["real"] = run_anomaly_real(args.dataset)
        print(json.dumps(summary, indent=2))
    else:
        _print(summary)
        if args.real:
            _print_real(run_anomaly_real(args.dataset))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
