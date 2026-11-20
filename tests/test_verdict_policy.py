"""The three-layer verdict: rules first, the XGBoost model as secondary scorer with the
review rule, the anomaly detector reported beside them - and the demo pipeline wiring."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from engine.scoring.verdict_policy import VETO_PROBABILITY, decide


def _ml(p: float, thr: float = 0.8) -> dict:
    return {"scorer": "ml-xgboost", "probability": p, "threshold": thr,
            "verdict": "MALICIOUS" if p >= thr else "BENIGN"}


class PolicyTableTests(unittest.TestCase):
    """One case per row of the table in engine/scoring/verdict_policy.py."""

    def check(self, rules, ml, verdict, decided_by, changed=True):
        d = decide(rules, ml, changed=changed)
        self.assertEqual((d["verdict"], d["decided_by"]), (verdict, decided_by), d["reason"])
        self.assertTrue(d["reason"])

    def test_no_change_is_not_scored(self):
        self.check("BENIGN", _ml(0.99), "NO CHANGE", "none", changed=False)

    def test_without_a_model_the_rules_decide_alone(self):
        for rules in ("MALICIOUS", "SUSPICIOUS", "BENIGN"):
            self.check(rules, None, rules, "rules")

    def test_model_strongly_disagreeing_sends_rules_malicious_to_review_never_clears_it(self):
        self.check("MALICIOUS", _ml(VETO_PROBABILITY / 2), "SUSPICIOUS", "rules-vs-model")

    def test_rules_malicious_stands_otherwise(self):
        self.check("MALICIOUS", _ml(0.99), "MALICIOUS", "rules")
        self.check("MALICIOUS", _ml(0.30), "MALICIOUS", "rules")          # unsure, not a veto
        self.check("MALICIOUS", _ml(VETO_PROBABILITY), "MALICIOUS", "rules")  # boundary

    def test_model_settles_a_suspicious_rules_verdict(self):
        self.check("SUSPICIOUS", _ml(0.95), "MALICIOUS", "rules+model")
        self.check("SUSPICIOUS", _ml(0.80), "MALICIOUS", "rules+model")   # at the threshold
        self.check("SUSPICIOUS", _ml(0.40), "SUSPICIOUS", "rules")

    def test_model_alone_raises_for_review_but_never_says_malicious(self):
        self.check("BENIGN", _ml(0.99), "SUSPICIOUS", "model")
        self.check("BENIGN", _ml(0.10), "BENIGN", "rules+model")

    def test_the_model_never_produces_malicious_on_its_own(self):
        for p in (0.0, 0.5, 0.81, 1.0):
            self.assertNotEqual(decide("BENIGN", _ml(p))["verdict"], "MALICIOUS")


class ClassifyTests(unittest.TestCase):
    def test_classify_without_a_model_is_the_rules_verdict_as_before(self):
        from demo.analysis import classify
        out = classify({"net_posts": 1.0}, {"verdict": "SUSPICIOUS"}, ["k"], [])
        self.assertEqual((out["label"], out["class"], out["decided_by"]), ("SUSPICIOUS", "suspicious", "rules"))
        for key in ("headline", "detail", "rules_verdict", "reason", "model_role"):
            self.assertIn(key, out)

    def test_classify_applies_the_policy_when_given_the_model(self):
        from demo.analysis import classify
        out = classify({"net_posts": 1.0}, {"verdict": "SUSPICIOUS"}, ["k"], [], _ml(0.97))
        self.assertEqual((out["label"], out["rules_verdict"], out["decided_by"]),
                         ("MALICIOUS", "SUSPICIOUS", "rules+model"))
        out = classify({}, {"verdict": "BENIGN"}, [], [], _ml(0.97))
        self.assertEqual(out["label"], "NO CHANGE")


def _have_ml() -> bool:
    return all(importlib.util.find_spec(m) for m in ("sklearn", "joblib", "pandas"))


@unittest.skipUnless(_have_ml(), "sklearn/joblib/pandas not installed")
class AnomalyDetectorTests(unittest.TestCase):
    def test_saved_detector_scores_a_pair_and_reports_its_training_set(self):
        from engine.batch import build
        from engine.ml import anomaly
        from engine.synth.generate import generate_corpus
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "deltas.csv"
            build(n_extensions=40, updates_per_ext=3, seed=5, out=str(data))
            out = Path(tmp) / "anomaly.joblib"
            result = anomaly.train_and_save(str(data), out, holdout_extensions=0.2)
            self.assertTrue(out.is_file())
            self.assertGreater(result["fit_rows"], 10)
            rec = generate_corpus(n_extensions=1, updates_per_ext=1, seed=11)[0]
            with mock.patch.object(anomaly, "DETECTOR_PATH", out), \
                 mock.patch.dict(anomaly._loaded, {"mtime": None, "bundle": None}):
                s = anomaly.score_pair(rec["trace_v1"], rec["trace_v2"])
                self.assertEqual(s["status"], "ok")
                self.assertEqual(s["anomalous"], s["score"] >= s["threshold"])
                self.assertTrue(0 <= s["percentile"] <= 100)
                for u in s["unusual"]:
                    self.assertGreaterEqual(abs(u["z"]), 2.0)
                self.assertIn(anomaly.training_status(rec["pair_id"]),
                              ("trained", "held_out", "not_in_training"))
                self.assertIsNotNone(anomaly.detector_info())

    def test_missing_detector_is_reported_not_raised(self):
        from engine.ml import anomaly
        with mock.patch.object(anomaly, "DETECTOR_PATH", Path("does-not-exist.joblib")), \
             mock.patch.dict(anomaly._loaded, {"mtime": None, "bundle": None}):
            self.assertEqual(anomaly.score_pair({}, {})["status"], "unavailable")
            self.assertEqual(anomaly.training_status("x"), "no_detector")


@unittest.skipUnless(_have_ml(), "sklearn/joblib/pandas not installed")
class PipelineWiringTests(unittest.TestCase):
    def _run(self):
        from demo.analysis import analyse_traces
        from engine.synth.generate import generate_corpus
        rec = next(r for r in generate_corpus(n_extensions=6, updates_per_ext=2, seed=1234)
                   if r["label"] == "malicious")
        events = []
        record = analyse_traces(rec["trace_v1"], rec["trace_v2"],
                                lambda kind, **f: events.append((kind, f)), source="test")
        return record, events

    def test_record_carries_all_three_layers_and_the_decision(self):
        record, events = self._run()
        self.assertIn("anomaly", record)
        self.assertIn("decision", record)
        dec = record["decision"]
        self.assertEqual(dec["final_verdict"], record["briefing"]["verdict"])
        self.assertIn(dec["decided_by"], ("rules", "rules+model", "model", "rules-vs-model", "none"))
        verdict = [f for k, f in events if k == "verdict"][0]
        self.assertEqual(verdict["outcome"]["label"], dec["final_verdict"])
        self.assertTrue(any(k == "log" and f["text"].startswith("decision:") for k, f in events))

    def test_without_model_or_detector_the_rules_decide_and_nothing_breaks(self):
        from engine.ml import anomaly, predict
        with mock.patch.object(predict, "MODEL_PATH", Path("nope.joblib")), \
             mock.patch.dict(predict._loaded, {"mtime": None, "bundle": None}), \
             mock.patch.object(anomaly, "DETECTOR_PATH", Path("nope.joblib")), \
             mock.patch.dict(anomaly._loaded, {"mtime": None, "bundle": None}):
            record, _ = self._run()
        self.assertEqual(record["decision"]["decided_by"], "rules")
        self.assertEqual(record["decision"]["final_verdict"], record["verdict"])
        self.assertEqual(record["anomaly"]["status"], "unavailable")
        self.assertNotIn("ml", record)

    def test_report_renders_the_three_layers(self):
        from demo.report import render_report_html
        record, _ = self._run()
        html = render_report_html(record)
        for heading in ("How the verdict was reached", "1. Rule-based scoring",
                        "2. Anomaly detection", "3. ML model"):
            self.assertIn(heading, html)


if __name__ == "__main__":
    unittest.main()
