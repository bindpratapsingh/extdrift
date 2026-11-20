"""scripts/train_xgboost.py: trains on a dataset CSV, holds extensions out, and saves a
bundle the website's predict bridge loads and applies with the tuned threshold."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_script():
    spec = importlib.util.spec_from_file_location("train_xgboost", ROOT / "scripts" / "train_xgboost.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _have_ml() -> bool:
    return all(importlib.util.find_spec(m) for m in ("xgboost", "sklearn", "joblib", "pandas"))


@unittest.skipUnless(_have_ml(), "xgboost/sklearn/joblib/pandas not installed")
class TrainXGBoostTests(unittest.TestCase):
    def test_trains_saves_and_the_website_bridge_uses_it(self):
        import joblib
        from engine.batch import build
        from engine.ml import predict
        from engine.synth.generate import generate_corpus
        trainer = _load_script()
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            data = tmp / "deltas.csv"
            build(n_extensions=40, updates_per_ext=3, seed=7, out=str(data))
            out = tmp / "models" / "winner.joblib"
            summary = trainer.train(data, out, holdout=0.2, quiet=True)

            self.assertTrue(out.is_file())
            self.assertTrue((out.parent / "metrics.json").is_file())
            bundle = joblib.load(out)
            self.assertEqual(bundle["name"], "xgboost")
            meta = bundle["meta"]
            self.assertEqual(meta["threshold"], summary["threshold"])
            held, trained = set(meta["holdout"]["pair_ids"]), set(meta["train_pair_ids"])
            self.assertTrue(held and trained and not (held & trained))
            self.assertEqual(json.loads((out.parent / "metrics.json").read_text())["winner"], "xgboost")

            # The website's bridge loads it and applies its threshold.
            rec = generate_corpus(n_extensions=1, updates_per_ext=1, seed=3)[0]
            with mock.patch.object(predict, "MODEL_PATH", out), \
                 mock.patch.dict(predict._loaded, {"mtime": None, "bundle": None}):
                result = predict.predict_pair(rec["trace_v1"], rec["trace_v2"])
                self.assertEqual(result["scorer"], "ml-xgboost")
                self.assertEqual(result["threshold"], meta["threshold"])
                self.assertEqual(result["verdict"], "MALICIOUS"
                                 if result["probability"] >= meta["threshold"] else "BENIGN")
                self.assertIn(predict.training_status(rec["pair_id"]),
                              ("trained", "held_out", "not_in_training"))

    def test_dry_run_saves_nothing(self):
        from engine.batch import build
        trainer = _load_script()
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            data = tmp / "deltas.csv"
            build(n_extensions=30, updates_per_ext=3, seed=9, out=str(data))
            out = tmp / "models" / "winner.joblib"
            trainer.train(data, out, holdout=0.0, save=False, quiet=True)
            self.assertFalse(out.exists())

    def test_threshold_respects_the_false_positive_budget(self):
        import numpy as np
        trainer = _load_script()
        y = np.array([0] * 100 + [1] * 100)
        scores = np.r_[np.linspace(0, 0.9, 100), np.linspace(0.5, 1.0, 100)]
        t = trainer.pick_threshold(y, scores, 0.05)
        self.assertLessEqual(float((scores[y == 0] >= t).mean()), 0.05)


if __name__ == "__main__":
    unittest.main()
