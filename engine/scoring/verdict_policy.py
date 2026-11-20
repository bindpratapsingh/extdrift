"""How the final verdict is reached from the three layers: rules, anomaly, ML model.

The **rules decide first**: they are transparent and cite literature-grounded evidence. The
**ML model (XGBoost)** is the secondary scorer: it settles cases the rules are unsure about,
can raise a case the rules missed to human review, and can send a rules MALICIOUS to review
when it strongly disagrees - but on its own it never produces a MALICIOUS verdict and never
clears a rules finding. The **anomaly detector** is reported beside them and does not change
the verdict (on held-out data it flags only ~61% of attacks at ~14% false alarms, so it is a
"this looks unusual" signal, not a decision).

Measured on the 325 held-out pairs (231 attacks, 94 benign), final MALICIOUS:
rules alone 156/231 caught, 13 false alarms; this policy 220/231 caught, 5 false alarms.
See docs/XGBOOST_MODEL.md section 4.

| Rules      | Model (probability vs its threshold) | Final      | decided_by       |
|------------|--------------------------------------|------------|------------------|
| (no change)| -                                    | NO CHANGE  | none             |
| any        | no model available                   | = rules    | rules            |
| MALICIOUS  | prob < VETO_PROBABILITY              | SUSPICIOUS | rules-vs-model   |
| MALICIOUS  | otherwise                            | MALICIOUS  | rules            |
| SUSPICIOUS | prob >= threshold                    | MALICIOUS  | rules+model      |
| SUSPICIOUS | below threshold                      | SUSPICIOUS | rules            |
| BENIGN     | prob >= threshold                    | SUSPICIOUS | model            |
| BENIGN     | below threshold                      | BENIGN     | rules+model      |
"""

from __future__ import annotations

#: Below this probability the model is said to *strongly* disagree with a rules MALICIOUS.
VETO_PROBABILITY = 0.05


def decide(rules_verdict: str, ml: dict | None, *, changed: bool = True) -> dict:
    """Combine the rules verdict with the model's output.

    *ml* is :func:`engine.ml.predict.predict_pair`'s result (``probability``, ``threshold``)
    or None. Returns ``{verdict, decided_by, model_role, reason}``; ``model_role`` says what
    the model did in this decision, for the page and the report.
    """
    if not changed:
        return {"verdict": "NO CHANGE", "decided_by": "none", "model_role": "not consulted",
                "reason": "The two versions behaved identically, so there is nothing to score."}
    if not ml or ml.get("probability") is None:
        return {"verdict": rules_verdict, "decided_by": "rules", "model_role": "unavailable",
                "reason": "No trained model is available, so the rules decide alone."}

    p = float(ml["probability"])
    thr = float(ml.get("threshold", 0.5))
    flagged = p >= thr
    ps = "%.3f" % p
    ts = "%.3f" % thr

    if rules_verdict == "MALICIOUS":
        if p < VETO_PROBABILITY:
            return {"verdict": "SUSPICIOUS", "decided_by": "rules-vs-model", "model_role": "challenged",
                    "reason": "The rules flagged an attack, but the model strongly disagrees "
                              "(probability %s < %.2f). Sent to human review rather than cleared." % (
                                  ps, VETO_PROBABILITY)}
        return {"verdict": "MALICIOUS", "decided_by": "rules",
                "model_role": "corroborated" if flagged else "did not corroborate",
                "reason": "The rules found an attack pattern; the model %s (probability %s, "
                          "threshold %s)." % ("agrees" if flagged else "is less sure", ps, ts)}
    if rules_verdict == "SUSPICIOUS":
        if flagged:
            return {"verdict": "MALICIOUS", "decided_by": "rules+model", "model_role": "escalated",
                    "reason": "The rules were unsure (SUSPICIOUS); the model is confident it is "
                              "malicious (probability %s >= threshold %s), so it escalates." % (ps, ts)}
        return {"verdict": "SUSPICIOUS", "decided_by": "rules", "model_role": "did not escalate",
                "reason": "The rules were unsure and the model does not reach its threshold "
                          "(probability %s < %s); a human should look." % (ps, ts)}
    if flagged:
        return {"verdict": "SUSPICIOUS", "decided_by": "model", "model_role": "raised for review",
                "reason": "No rule fired strongly enough, but the model flags this update "
                          "(probability %s >= threshold %s). Raised for review - the model alone "
                          "never makes a MALICIOUS verdict." % (ps, ts)}
    return {"verdict": "BENIGN", "decided_by": "rules+model", "model_role": "agreed",
            "reason": "Neither the rules nor the model found a problem (probability %s < "
                      "threshold %s)." % (ps, ts)}
