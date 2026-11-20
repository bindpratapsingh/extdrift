# XGBoost model + demo work — status, commands, integration

_Last updated: 2026-11-20._ This page records the work done on the demo website and the model
in the 2026-11-20 sessions, the commands to (re)train the XGBoost model, and how to wire it
into the website as the **secondary scorer after the rules**.

---

## 1. Train the model

All commands run from the repository root, using the project virtualenv.

```bash
# Train on the current dataset and save it where the website loads it (recommended)
.venv/bin/python scripts/train_xgboost.py

# Train and print the numbers, but save nothing
.venv/bin/python scripts/train_xgboost.py --dry-run

# Machine-readable summary
.venv/bin/python scripts/train_xgboost.py --json

# Stricter false-positive budget for the decision threshold (default 1%)
.venv/bin/python scripts/train_xgboost.py --target-fpr 0.005

# Train on every extension (no held-out set; you lose the fair test - not recommended)
.venv/bin/python scripts/train_xgboost.py --holdout-extensions 0

# Run the script's tests
.venv/bin/python -m pytest tests/test_train_xgboost.py -q
```

| Option | Default | Meaning |
|---|---|---|
| `--data` | `data/dataset/deltas.csv` | Dataset to train on |
| `--out` | `engine/ml/models/winner.joblib` | Where the model is saved (what the website loads) |
| `--holdout-extensions` | `0.1` | Fraction of **extensions** kept out of training entirely |
| `--target-fpr` | `0.01` | False-positive budget used to choose the decision threshold |
| `--folds` | `5` | Cross-validation folds (grouped by extension) |
| `--no-balance` | off | Don't reweight classes (the dataset is ~75% malicious) |
| `--no-backup` | off | Don't back up the previous model first |
| `--dry-run` | off | Train and report only |

Training takes about 2 seconds on the current 3,840 rows.

### When to retrain

After the dataset changes, i.e. after `data/dataset/deltas.csv` is rebuilt (`capture_scale.sh`
and `capture_all.sh` rebuild it at every checkpoint). Note those two scripts still end by
running `engine.ml.bakeoff --holdout-extensions 0.1`, which saves the bake-off *winner*
(currently RF), not necessarily XGBoost. **After a capture run finishes, re-run
`scripts/train_xgboost.py`** to put XGBoost back, or change the last line of those scripts to
call it.

---

## 2. What the script does

1. Loads every labelled pair from `deltas.csv`, using the same 29 features as the bake-off
   (26 behavioural-delta features + 3 static manifest features).
2. **Holds out 10% of extensions** — every pair of each, both the genuine update and all of
   its injected variants — chosen by a stable hash of `ext_id`. The same extensions are held
   out on every run and on every machine, and new data never moves one across.
3. Cross-validates on the rest with `StratifiedGroupKFold` grouped by `ext_id`, so no
   extension appears in both train and test folds.
4. Chooses a **decision threshold** from the out-of-fold scores: the lowest score that keeps
   the false-positive rate within `--target-fpr`. It never sees the held-out set.
5. Fits the final model on all training rows and scores it **once** on the held-out
   extensions.
6. Backs up the old model to `engine/ml/models/backup-<timestamp>/`, then saves atomically
   (temp file + rename, so the running website never loads a half-written model):
   - `engine/ml/models/winner.joblib`:
     `{"name": "xgboost", "features": [...], "model": XGBClassifier, "meta": {...}}`
   - `engine/ml/models/metrics.json`: the same top-level shape the bake-off writes.

`meta` records `threshold`, `trained_at`, `dataset_sha256`, `params`, the CV metrics, the
held-out metrics with a per-source breakdown, feature importances, `train_pair_ids`, and the
held-out `pair_ids`. That is what lets the website say, for any pair, whether the model was
trained on it.

Hyper-parameters match the bake-off's XGBoost: 300 trees, depth 4, learning rate 0.1,
subsample 0.9, colsample 0.9. On top of that, `scale_pos_weight = negatives / positives`.

### Result of the current run (2026-11-20, 3,840 rows)

| | Value |
|---|---|
| Training pairs | 3,515 (2,649 malicious), 571 extensions |
| Held-out pairs | 325 from 57 extensions, never trained on |
| CV PR-AUC / ROC-AUC | 0.998 / 0.994 |
| Threshold (FPR ≤ 1% on CV) | **0.817** |
| CV at threshold | precision 0.997, recall 0.959 |
| **Held-out at threshold** | accuracy 0.951, precision 0.991, recall 0.939; 2 false positives, 14 missed |
| Held-out by source | real AMO updates 30/30 · real + injected 182/189 · synthetic 95/104 · sample 2/2 |
| Top features (gain) | `net_lowrep_hosts`, `api_distinct`, `dom_sensitive_reads`, `api_high_risk`, `net_upload_bytes` |

The previous model (RF from the bake-off) is in `engine/ml/models/backup-20261120-133210/`.
The original 2026-11-19 model is in `engine/ml/models/backup-2026-11-19/`.

---

## 3. How the website uses it today

```
demo/server.py ─► demo/analysis.py::_conclude()
                     ├─ engine.scoring.rules.score_delta(delta)    → rules score + VERDICT  (primary)
                     └─ engine.ml.predict.predict_pair(v1, v2)     → {scorer: "ml-xgboost",
                                                                      probability, threshold, verdict}
                  engine.report.render.build_record(delta, scored, ml)
                     → record["scores"] = {"weighted-rules": …, "ml-xgboost": …}
                     → record["scorer_agreement"] = rules verdict == model verdict
```

- `engine/ml/predict.py` loads `winner.joblib`, caches it, and reloads it whenever the file
  changes, so **no restart is needed after retraining**. It applies the model's own
  `threshold` (0.5 for older bundles).
- The page shows the model's score beside the rules score. The header badge shows the model
  name and its number of training rows.
- After the verdict, the "What the dataset says" panel shows whether the model **trained on
  that pair**, or whether the pair is **held out** (a fair test). It uses
  `predict.training_status(pair_id)`.
- **The verdict itself is still decided by the rules alone** (`classify()` in
  `demo/analysis.py` uses `scored["verdict"]`). The model is displayed, not used.

---

## 4. Wiring it in as the secondary scorer (to do)

The intent: **rules first** (transparent, cite their evidence), and **the model as the
fallback** when the rules are not decisive. A suggested policy:

Measured on the 325 held-out pairs (231 attacks, 94 benign), counting a final MALICIOUS:

| Policy | Attacks caught | False alarms |
|---|---|---|
| Rules alone | 156 / 231 | 13 / 94 (14%) |
| Model alone (threshold 0.817) | 217 / 231 | 2 / 94 |
| Rules first, model decides SUSPICIOUS/BENIGN, rules' MALICIOUS final | 221 / 231 | 14 / 94 |
| **Same, plus the model can downgrade a rules MALICIOUS to SUSPICIOUS when prob < 0.05** | **220 / 231** | **5 / 94** |

Pure "rules first" inherits the rules' false alarms. The model must be able to question a
rules MALICIOUS, sending it to human review, never clearing it. Hence the first row:

| Rules say | Model says (prob vs `threshold`) | Final verdict | Shown as |
|---|---|---|---|
| MALICIOUS | prob < 0.05 (strong disagreement) | SUSPICIOUS | "rules flagged, model disagrees — needs review" |
| MALICIOUS | otherwise | MALICIOUS | "rules"; model shown as corroboration |
| SUSPICIOUS | ≥ threshold | MALICIOUS | "rules + model" |
| SUSPICIOUS | < threshold | SUSPICIOUS | "needs review" |
| BENIGN, behaviour changed | ≥ threshold | SUSPICIOUS | "model only — needs review", never MALICIOUS on the model alone |
| BENIGN | < threshold | BENIGN | "rules + model agree" |
| NO CHANGE | — | NO CHANGE | (the model is not consulted) |
| any | no model on disk | rules verdict | "rules only" (today's behaviour) |

Where to change it:

1. **`demo/analysis.py` → `classify()`**: take `ml` as an argument and apply the table above,
   returning `decided_by` (`"rules"`, `"rules+model"`, `"model"`) alongside the label.
2. **`engine/report/render.py` → `build_record()`**: store the final verdict and `decided_by`.
   Keep `scores` and `scorer_agreement` as they are.
3. **`demo/ui/app.js` → `verdict()`**: show `decided_by` under the verdict, plus a probability
   bar with the threshold marked.
4. **Tests**: one case per row of the table, using a stub `ml` dict, so no model is needed.

Sketch:

```python
def combine(rules_verdict: str, ml: dict | None, changed: bool) -> tuple[str, str]:
    if not changed:
        return "NO CHANGE", "none"
    if ml is None:
        return rules_verdict, "rules"
    flagged = ml["probability"] >= ml["threshold"]
    if rules_verdict == "MALICIOUS":
        if ml["probability"] < 0.05:                 # model strongly disagrees
            return "SUSPICIOUS", "rules-vs-model"    # needs review, never cleared
        return "MALICIOUS", "rules"
    if rules_verdict == "SUSPICIOUS":
        return ("MALICIOUS", "rules+model") if flagged else ("SUSPICIOUS", "rules")
    return ("SUSPICIOUS", "model") if flagged else ("BENIGN", "rules+model")
```

Before switching it on, worth adding:

- **Calibration**: XGBoost outputs 0.99+ on most malicious pairs. Fit isotonic calibration on
  the CV folds, so "probability" means something.
- **Per-prediction explanation**: `shap.TreeExplainer(model)` gives the top features behind
  one score. Show them next to the rule indicators, so a model-driven flag is explained.
- **Model card in the UI**: training date, rows, held-out metrics. All of it is already in
  `meta`.

---

## 5. Caveats — read before quoting numbers

- **The held-out number is the honest one, not CV.** A CV PR-AUC of 0.998 is a red flag: every
  malicious AMO pair is one of 4 payload templates we wrote, all beaconing to our own
  `collect-*.test` hosts. The top feature, `net_lowrep_hosts`, may be recognising *our
  payload*, not malice in general. The 17-extension **real-malware validation set** (see
  `docs/STATUS.md`) has not been run against this model yet. That is the test that matters.
- **Most dataset pairs are in-sample.** About 90% of pairs were trained on, so replaying them
  in the demo shows memorised scores. The page labels this per pair. For a fair demo, use
  held-out pairs (both built-in sample pairs are held out) or new extensions run live.
- **Unrealistic class balance.** About 75% of pairs are malicious; in the real world
  malicious updates are rare. Quote false-positive rate and precision at a realistic
  prevalence, not accuracy.
- **No temporal validation.** All 2,838 AMO rows have an empty `collected_at`, so "train
  earlier, test later" is impossible until AMO release dates are recorded.
- **Browser mismatch.** The model learned from Firefox captures plus synthetic traces. A
  Chromium upload in the demo is out of distribution.
- **Missed attacks on held-out data: 14 of 231 at the tuned threshold.** Those pairs need
  inspecting, by family, before claiming the model catches an attack type.

---

## 6. Work done in the 2026-11-20 sessions

**Dataset status.** 3,840 labelled pairs in `data/dataset/deltas.csv`:

| Source | Pairs |
|---|---|
| Real AMO updates | 377 |
| Real releases + code injected by us | 2,461 |
| Synthetic | 1,000 |
| Built-in sample | 2 |

The scale-up run (`scripts/capture_scale.sh`) has 322 of 2,000 extensions usable and is
resumable. Nothing from it is committed yet. Stage the captures with
`scripts/scale_stage.sh`, not plain `git add`.

**Demo website (`demo/`).**

- One neutral, searchable, paginated table lists **every dataset pair** (3,840), plus 37 real
  pairs on disk that aren't in the dataset yet. Built by the new `demo/catalogue.py`. It shows
  only who wrote each version (real / real + injected by us / synthetic / built-in sample).
  The label, attack family, verdict agreement and the model's training status appear **after**
  the verdict, in the page and in the HTML report.
- Each row runs **live** (same browser and scenario as recorded; injected versions rebuilt per
  run from the real release) or **replays** its recorded traces through the same pipeline.
- New **Firefox sandbox** support: most AMO add-ons are MV2 and don't run in Chromium at all.
- The upload-your-own flow is kept under "Advanced".
- Fixes:
  - Path traversal through client-supplied run/upload ids.
  - Run directories reused between analyses.
  - A server error on a malformed cursor or `Content-Length`.
  - Overlapping polls double-rendering events.
  - Colliding refs for extensions with several update pairs.
  - A duplicate `pick()` in `app.js`.
  - Proxy-refused hosts reported as "contacted".

**Model pipeline (`engine/ml/`).**

- `bakeoff.py` got `--holdout-extensions` and now records the training pairs in the bundle.
- `predict.py` got `model_info()`, `training_status()`, a model cache, and use of the model's
  own threshold.
- New `scripts/train_xgboost.py` (this page) and `tests/test_train_xgboost.py`.
- `capture_scale.sh` and `capture_all.sh` retrain with a 10% held-out set.

**Run the demo.**

```bash
.venv/bin/python demo/server.py              # opens http://127.0.0.1:8765/
.venv/bin/python demo/server.py --port 8799 --no-browser
.venv/bin/python -m pytest -q                # full suite
```

---

## 7. What remains

1. Implement the rules-then-model policy in §4, with calibration and per-prediction
   explanations.
2. Run the real-malware validation set against this model, and report the result by family.
3. Record AMO release dates (`collected_at`) so temporal validation is possible again.
4. Finish the scale-up run, stage the captures, and commit them with `deltas.csv`.
5. Add a "held-out only" filter to the demo table, for fair live demos.
6. Small gaps:
   - 13 half-finished capture folders.
   - 8 injected rows that can't run live because their source was pruned.
   - `obfuscated` is never true for AMO rows.
   - The header of `docs/STATUS.md` is outdated.
7. Still open from STATUS: P4 (real-malicious live capture), P6 (GNN), the 24% empty-capture
   problem, and the written deliverables.
