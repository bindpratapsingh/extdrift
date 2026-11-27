#!/usr/bin/env python3
"""Train the XGBoost model on the current dataset and save it for the website.

    python scripts/train_xgboost.py                         # train + save (recommended)
    python scripts/train_xgboost.py --dry-run               # train + report, save nothing
    python scripts/train_xgboost.py --holdout-extensions 0  # train on everything

What it does, in order:

1. Loads ``data/dataset/deltas.csv`` (every labelled pair: real AMO updates, real releases
   with code injected by us, synthetic pairs, the built-in sample).
2. **Holds out whole extensions** (default 10%, chosen by a stable hash of ``ext_id``, so
   the same extensions are held out on every run and new data never moves one across).
   Every pair of a held-out extension - its genuine update and all its injected variants -
   stays unseen, so the held-out score is a fair test, not a memory test.
3. Cross-validates on the rest with ``StratifiedGroupKFold`` grouped by ``ext_id`` (all
   pairs of one extension in one fold) and picks a **decision threshold** from the
   out-of-fold scores: the lowest score that keeps the false-positive rate at or below
   ``--target-fpr`` (default 1%). A benign update wrongly flagged is the costly mistake.
4. Fits the final model on all training rows, scores it once on the held-out pairs, and
   saves it - atomically, after backing up the previous model - to
   ``engine/ml/models/winner.joblib`` with ``metrics.json`` beside it.

The saved bundle is the format :mod:`engine.ml.predict` already loads::

    {"name": "xgboost", "features": [...29 names...], "model": XGBClassifier,
     "meta": {"threshold", "trained_at", "dataset", "dataset_sha256", "rows", "positives",
              "train_pair_ids", "holdout": {...}, "params", "cv_metrics", ...}}

so the website (``demo/server.py`` -> ``demo/analysis.py`` -> ``predict_pair``) picks it up on
the next analysis, without a restart. The rules stay the primary scorer; the model is the
second opinion. See docs/XGBOOST_MODEL.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

from engine.ml.bakeoff import FEATURES, _metrics, holdout_mask, load_dataset  # noqa: E402

DEFAULT_DATA = ROOT / "data" / "dataset" / "deltas.csv"
DEFAULT_OUT = ROOT / "engine" / "ml" / "models" / "winner.joblib"

#: The same hyper-parameters the bake-off compares XGBoost with, so the numbers here and
#: in ``engine.ml.bakeoff`` describe the same model. ``scale_pos_weight`` is set from the
#: data (negatives / positives) because the dataset is ~75% malicious.
PARAMS = dict(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
              colsample_bytree=0.9, eval_metric="logloss", random_state=0, n_jobs=-1)


def make_model(y_train: np.ndarray, balance: bool = True):
    import xgboost as xgb
    params = dict(PARAMS)
    if balance:
        pos = int(y_train.sum())
        neg = int(len(y_train) - pos)
        params["scale_pos_weight"] = round(neg / pos, 4) if pos else 1.0
    return xgb.XGBClassifier(**params), params


def pick_threshold(y: np.ndarray, scores: np.ndarray, target_fpr: float) -> float:
    """The lowest threshold whose false-positive rate is <= *target_fpr* (highest recall
    under the FPR budget). Chosen on out-of-fold scores, never on the held-out set."""
    neg = scores[y == 0]
    if len(neg) == 0:
        return 0.5
    best = 1.0
    for t in sorted(set(np.round(scores, 6)), reverse=True):
        if float((neg >= t).mean()) <= target_fpr:
            best = float(t)
        else:
            break
    return round(best, 6)


def cross_validate(X, y, groups, folds: int, balance: bool) -> np.ndarray:
    """Out-of-fold probabilities, grouped by extension so no extension straddles folds."""
    from sklearn.model_selection import StratifiedGroupKFold
    n = max(2, min(folds, len(np.unique(groups)), int(y.sum()), int((1 - y).sum())))
    skf = StratifiedGroupKFold(n_splits=n, shuffle=True, random_state=0)
    oof = np.zeros(len(y), dtype=float)
    for tr, te in skf.split(X, y, groups):
        model, _ = make_model(y[tr], balance)
        model.fit(X[tr], y[tr])
        oof[te] = model.predict_proba(X[te])[:, 1]
    return oof


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write(path: Path, write) -> None:
    """Write via a temp file + rename, so a running website never loads a half-written
    model (predict.py re-loads the file whenever its modification time changes)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name, suffix=".tmp")
    os.close(fd)
    try:
        write(Path(tmp))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def train(data: Path = DEFAULT_DATA, out: Path = DEFAULT_OUT, *, holdout: float = 0.1,
          target_fpr: float = 0.01, folds: int = 5, balance: bool = True,
          save: bool = True, backup: bool = True, quiet: bool = False) -> dict:
    say = (lambda *a: None) if quiet else print
    df, X_all, y_all, groups_all, _ = load_dataset(data)
    if len(set(y_all)) < 2:
        raise SystemExit("the dataset needs both benign and malicious rows to train on")
    held = holdout_mask(groups_all, holdout)
    X, y, groups = X_all[~held], y_all[~held], groups_all[~held]
    say("dataset   : %s" % data)
    say("rows      : %d labelled pairs (%d malicious) from %d extensions" % (
        len(y_all), int(y_all.sum()), len(np.unique(groups_all))))
    say("held out  : %d pairs from %d extensions (%.0f%% of extensions, never trained on)" % (
        int(held.sum()), len(np.unique(groups_all[held])), holdout * 100))
    say("training  : %d pairs (%d malicious)" % (len(y), int(y.sum())))

    # 1. cross-validation on the training portion -> honest CV numbers + the threshold
    oof = cross_validate(X, y, groups, folds, balance)
    threshold = pick_threshold(y, oof, target_fpr)
    cv_default = _metrics(y, oof, threshold=0.5)
    cv_tuned = _metrics(y, oof, threshold=threshold)
    say("\ncross-validation (grouped by extension), training portion:")
    say("  PR-AUC %.4f  ROC-AUC %.4f  FPR@90%%recall %s" % (
        cv_default["pr_auc"], cv_default["roc_auc"], cv_default["fpr_at_recall90"]))
    say("  at 0.5          : precision %.4f  recall %.4f  confusion %s" % (
        cv_default["precision"], cv_default["recall"], cv_default["confusion"]))
    say("  at %.4f (FPR<=%.0f%%): precision %.4f  recall %.4f  confusion %s" % (
        threshold, target_fpr * 100, cv_tuned["precision"], cv_tuned["recall"],
        cv_tuned["confusion"]))

    # 2. the final model, on every training row
    model, params = make_model(y, balance)
    model.fit(X, y)

    # 3. one look at the held-out extensions
    holdout_info = None
    if held.any():
        scores = model.predict_proba(X_all[held])[:, 1]
        yh = y_all[held]
        def _breakdown(column: str) -> dict:
            out = {}
            if column not in df.columns:
                return out
            for key in sorted(set(df.loc[held, column].fillna("").astype(str))):
                mask = (df.loc[held, column].fillna("").astype(str) == key).to_numpy()
                if not mask.any():
                    continue
                pred = scores[mask] >= threshold
                out[key or "(none)"] = {"pairs": int(mask.sum()),
                                        "malicious": int(yh[mask].sum()),
                                        "correct_at_threshold": int((pred == (yh[mask] == 1)).sum())}
            return out

        by_source = _breakdown("source")
        by_browser = _breakdown("browser")
        holdout_info = {
            "fraction": holdout,
            "pair_ids": df.loc[held, "pair_id"].astype(str).tolist(),
            "metrics": _metrics(yh, scores, threshold=0.5) if len(set(yh)) == 2 else None,
            "metrics_at_threshold": _metrics(yh, scores, threshold=threshold)
            if len(set(yh)) == 2 else None,
            "by_source": by_source,
            "by_browser": by_browser,
        }
        m = holdout_info["metrics_at_threshold"]
        if m:
            # In the wild malicious updates are rare, so accuracy/precision on a ~75%-malicious
            # test set flatter the model. Report precision at a realistic prevalence from the
            # held-out TPR and FPR: precision = TPR·p / (TPR·p + FPR·(1−p)).
            tn, fp, fn, tp = (m["confusion"][0][0], m["confusion"][0][1],
                              m["confusion"][1][0], m["confusion"][1][1])
            tpr = tp / (tp + fn) if (tp + fn) else 0.0
            fpr = fp / (fp + tn) if (fp + tn) else 0.0
            prevalence_precision = {}
            for p in (0.01, 0.05, 0.10):
                denom = tpr * p + fpr * (1 - p)
                prevalence_precision[f"{p:.2f}"] = round(tpr * p / denom, 4) if denom else None
            holdout_info["prevalence_precision"] = prevalence_precision
            holdout_info["tpr"] = round(tpr, 4)
            holdout_info["fpr"] = round(fpr, 4)

            say("\nheld-out extensions (fair test), at threshold %.4f:" % threshold)
            say("  accuracy %.4f  precision %.4f  recall %.4f  PR-AUC %.4f  confusion %s" % (
                m["accuracy"], m["precision"], m["recall"], m["pr_auc"], m["confusion"]))
            say("  recall(TPR) %.4f  FPR %.4f" % (tpr, fpr))
            say("  precision at realistic prevalence: " + "  ".join(
                f"{k}->{v}" for k, v in prevalence_precision.items()))
            if by_browser:
                say("  by browser:")
                for b, s in by_browser.items():
                    say("    %-10s %4d pairs (%4d malicious), %4d correct"
                        % (b, s["pairs"], s["malicious"], s["correct_at_threshold"]))
            say("  by source:")
            for source, s in by_source.items():
                say("    %-26s %4d pairs, %4d correct" % (source, s["pairs"], s["correct_at_threshold"]))

    gain = model.feature_importances_
    importances = [{"feature": FEATURES[i], "importance": round(float(gain[i]), 4)}
                   for i in np.argsort(gain)[::-1][:12]]
    say("\ntop features (XGBoost gain):")
    for f in importances[:8]:
        say("  %-26s %.4f" % (f["feature"], f["importance"]))

    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "trainer": "scripts/train_xgboost.py",
        "dataset": str(Path(data).resolve().relative_to(ROOT)) if Path(data).resolve().is_relative_to(ROOT) else str(data),
        "dataset_sha256": _sha256(Path(data)),
        "rows": int(len(y)), "positives": int(y.sum()),
        "threshold": threshold, "target_fpr": target_fpr,
        "params": {k: v for k, v in params.items() if k != "n_jobs"},
        "cv_metrics": cv_default, "cv_metrics_at_threshold": cv_tuned,
        "train_pair_ids": df.loc[~held, "pair_id"].astype(str).tolist(),
        "holdout": holdout_info,
        "importances": importances,
    }
    summary = {"threshold": threshold, "cv": cv_default, "cv_at_threshold": cv_tuned,
               "holdout": {k: v for k, v in (holdout_info or {}).items() if k != "pair_ids"},
               "importances": importances, "rows": len(y), "saved_to": None}
    if not save:
        say("\n--dry-run: nothing saved")
        return summary

    import joblib
    out = Path(out)
    if backup and out.exists():
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        bdir = out.parent / ("backup-%s" % stamp)
        bdir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(out, bdir / out.name)
        if (out.parent / "metrics.json").exists():
            shutil.copy2(out.parent / "metrics.json", bdir / "metrics.json")
        say("\nbacked up the previous model to %s" % bdir)

    bundle = {"name": "xgboost", "features": list(FEATURES), "model": model, "meta": meta}
    _atomic_write(out, lambda p: joblib.dump(bundle, p))
    metrics_doc = {   # same top-level shape as engine.ml.bakeoff writes
        "winner": "xgboost",
        "results": {"xgboost": {"cv": cv_default, "time_split": None}},
        "importances": importances,
        "trained_at": meta["trained_at"], "trainer": meta["trainer"],
        "rows": meta["rows"], "threshold": threshold, "target_fpr": target_fpr,
        "cv_at_threshold": cv_tuned,
        "holdout": summary["holdout"] or None,
        "dataset_sha256": meta["dataset_sha256"],
    }
    _atomic_write(out.parent / "metrics.json",
                  lambda p: p.write_text(json.dumps(metrics_doc, indent=2), encoding="utf-8"))
    summary["saved_to"] = str(out)
    say("saved     : %s  (+ metrics.json)" % out)
    say("the website loads it on its next analysis; no restart needed")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA,
                    help="the dataset CSV (default: %(default)s)")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT,
                    help="where to save the model (default: %(default)s - what the website loads)")
    ap.add_argument("--holdout-extensions", type=float, default=0.1, metavar="FRACTION",
                    help="fraction of extensions kept out of training entirely (default: 0.1)")
    ap.add_argument("--target-fpr", type=float, default=0.01,
                    help="false-positive-rate budget used to pick the threshold (default: 0.01)")
    ap.add_argument("--folds", type=int, default=5, help="cross-validation folds (default: 5)")
    ap.add_argument("--no-balance", action="store_true",
                    help="do not reweight classes (the dataset is ~75%% malicious)")
    ap.add_argument("--no-backup", action="store_true", help="do not back up the previous model")
    ap.add_argument("--dry-run", action="store_true", help="train and report, but save nothing")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    args = ap.parse_args(argv)
    if not 0 <= args.holdout_extensions < 1:
        ap.error("--holdout-extensions must be in [0, 1)")
    if not 0 < args.target_fpr < 1:
        ap.error("--target-fpr must be in (0, 1)")
    summary = train(args.data, args.out, holdout=args.holdout_extensions,
                    target_fpr=args.target_fpr, folds=args.folds,
                    balance=not args.no_balance, save=not args.dry_run,
                    backup=not args.no_backup, quiet=args.json)
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
