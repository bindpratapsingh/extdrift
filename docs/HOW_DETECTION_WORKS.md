# How extdrift's detection works: rules, anomaly detection, XGBoost, and the dataset

_Written 2026-11-20. A plain-language explanation of the three detection layers and of exactly
how the dataset they use was built._

**The short version.** The sandbox runs an extension's old and new versions and measures what
changed. Three layers then judge that change:

- **rules** written by us;
- an **anomaly detector** that knows only what normal updates look like;
- an **XGBoost model** that learned from labelled examples.

You need all three because each one covers a weakness of the others.

---

## 1. What every layer looks at

1. The **old version (N)** and the **new version (N+1)** each run in the sealed sandbox, on the
   same fake web pages, with the same scripted clicks and typing.
2. Our instrumentation records everything the extension does: websites contacted, uploads, page
   fields read, cookie and storage calls, and browser-API calls.
3. That recording is turned into **26 behaviour numbers** per version. The **delta** is new
   minus old: what the update changed.
4. **3 static numbers** come from the manifest: new high-risk permissions, a widening to "all
   sites", and new site permissions.

**29 numbers in total.** The rules, the anomaly detector and XGBoost all read this same delta.

| Area | The 26 behaviour numbers |
|---|---|
| Network | requests, distinct hosts, third-party hosts, requests made by the extension, POST uploads, total upload bytes, largest upload, encoded URL data, service-worker requests, uploads to random-looking domains |
| Page (DOM) | page reads, password/secret field reads, email/username reads, things injected into the page |
| Storage | storage calls, cookie reads, whole-cookie-jar reads |
| Extension APIs | API calls, distinct APIs, high-risk API calls, messages between parts of the extension |
| Permissions | number of permissions, high-risk permissions, "can run on every site" |
| Exfiltration | "read something sensitive, then sent data out", and the same where the destination is a third party |

Code: `engine/features/extract.py` (the features), `engine/features/delta.py` (new minus old),
`engine/batch.py` (the 3 static numbers).

---

## 2. Rule-based scoring (`engine/scoring/rules.py`)

**Simple idea:** a checklist of 12 dangerous changes, each taken from a research paper or a
real attack.

| Rule | Fires when the update newly… | Weight | Source |
|---|---|---|---|
| R01 | reads something sensitive, then sends it to a third party | 0.75 | ExtPrivA S&P'23; Cyberhaven Dec'24 |
| R04 | uploads data to a website the old version never used | 0.60 | Hulk USENIX'14; ExtPrivA S&P'23 |
| R02 | reads the whole cookie jar | 0.55 | Cyberhaven Dec'24 |
| R03 | reads password, token or seed-phrase fields | 0.50 | ExtPrivA S&P'23; VEX NDSS'10 |
| R05 | hides encoded data inside URLs | 0.45 | WRIT TDSC'24 |
| R06 | asks for a high-risk permission | 0.40 | VEX NDSS'10; MV3 permission model |
| R09 | sends traffic from its background service worker to a new host | 0.40 | Karami NDSS'21 |
| R07 | widens its site access (for example to all sites) | 0.35 | VEX NDSS'10 |
| R08 | calls high-risk browser APIs | 0.35 | Hulk USENIX'14 |
| R10 | uploads at least 1 KB more than before | 0.30 | Hulk USENIX'14 |
| R11 | injects new content into web pages | 0.25 | VEX NDSS'10 |
| R12 | contacts 2 or more new third-party hosts | 0.20 | ExtPrivA S&P'23 |

High-risk permissions (R06): `browsingData`, `clipboardRead`, `contentSettings`, `cookies`,
`debugger`, `declarativeNetRequest`, `declarativeNetRequestWithHostAccess`, `downloads`,
`history`, `identity`, `management`, `nativeMessaging`, `privacy`, `proxy`, `scripting`, `tabs`,
`webNavigation`, `webRequest`, `webRequestBlocking`.

**How the score is made:**

- The fired weights are combined as `score = 1 − (1−w₁)(1−w₂)…`. Each rule is independent
  evidence: evidence adds up, the score never passes 1, and silent rules don't water down the
  ones that fired.
- **0.70 or more is MALICIOUS, 0.35 or more is SUSPICIOUS, anything lower is BENIGN.**
- Example: R04 alone gives 0.60 (SUSPICIOUS). R01 + R02 + R03 + R04 + R06 together give 0.987.

**Good:** no training data needed, and every verdict comes with reasons.

**Bad:** the weights are our expert guesses, not learned from data. On the test set it wrongly
called 13 of 94 safe updates MALICIOUS.

---

## 3. Anomaly detection (`engine/ml/anomaly.py`)

**Simple idea:** it learns what a *normal, safe* update looks like and flags anything that
looks very different. It has never seen an attack.

| Setting | Value |
|---|---|
| Trained on | 866 benign updates only (the held-out 10% of extensions excluded) |
| Preparation | `StandardScaler`: every number rescaled to a common scale |
| Model 1 | **Isolation Forest**: 300 trees, contamination 0.05, random_state 0. Strange points get separated by random cuts quickly. |
| Model 2 | **One-Class SVM**: RBF kernel, nu 0.05, gamma "scale". Draws a boundary around normal updates. |
| Score | the average of the two models' "how abnormal" scores |
| Flag | **above the 95th percentile of normal updates means "unusual"**, so about 5% of normal updates get flagged by design |
| Explanation | features 2 or more standard deviations away from normal |
| Saved to | `engine/ml/models/anomaly.joblib` |

**Good:** it can notice a new kind of attack nobody wrote a rule or a training example for.

**Bad:** it's noisy. It caught 141 of 231 attacks and flagged 13 of 94 safe updates, and
"unusual" isn't the same as "malicious". So **it's shown on the page but does not decide**.

Command:

```bash
python -m engine.ml.anomaly --save
```

---

## 4. XGBoost model (`scripts/train_xgboost.py`)

**Simple idea:** it learns from 3,515 examples where we know the right answer. It builds many
small decision trees, and each new tree corrects the mistakes of the ones before it.

| Step | What happens |
|---|---|
| 1. Data | all 3,840 labelled pairs in `data/dataset/deltas.csv`, with the 29 numbers |
| 2. Hold out | 10% of *extensions* (57 extensions, 325 pairs), picked by a fixed hash of the extension id. Never trained on, so they give a fair test. |
| 3. Settings | 300 trees, depth 4, learning rate 0.1, subsample 0.9, column sample 0.9. `scale_pos_weight = safe ÷ malicious` ≈ 0.33, because 75% of the data is malicious. |
| 4. Cross-validation | 5 folds, grouped by extension, so the same extension is never in both training and testing |
| 5. Threshold | the lowest score that keeps false alarms at 1% or below: **0.817** |
| 6. Final model | trained on all 3,515 training pairs and saved to `engine/ml/models/winner.joblib` |
| 7. Fair test | on the 325 held-out pairs: **caught 217 of 231 attacks, 2 false alarms out of 94** |

The most important features were uploads to random-looking domains, number of distinct APIs,
password-field reads, and high-risk API calls.

**Good:** the most accurate of the three layers.

**Bad:** it only knows attacks that look like its training examples. For example, it missed
most of the clipboard-stealing pairs, and the rules caught them.

Command:

```bash
python scripts/train_xgboost.py
```

More detail: [XGBOOST_MODEL.md](XGBOOST_MODEL.md).

---

## 5. How the three combine, and why you need all of them

**The rules decide first.** The model can then:

- turn a rules SUSPICIOUS into MALICIOUS;
- raise a case the rules called safe to "needs review";
- send a rules MALICIOUS to review when it strongly disagrees (probability below 0.05).

The model alone never says MALICIOUS. The anomaly result is shown but never changes the
verdict. Code: `engine/scoring/verdict_policy.py`.

| | Rules | XGBoost | Anomaly |
|---|---|---|---|
| Learns from data? | No, written by us | Yes, safe + malicious examples | Yes, safe examples only |
| Explains itself? | Fully | Partly (feature importance) | Partly (unusual features) |
| Catches new attack types? | Only if a rule matches | Poorly | **Yes, that's its job** |
| Accuracy on known attacks | Medium | **Best** | Low |

Together: **220 of 231 attacks caught with 5 false alarms out of 94**, against 156 and 13 for
the rules alone (325 held-out pairs).

---

## 6. Exactly how the dataset was made (3,840 pairs)

| Part | Pairs | Label |
|---|---|---|
| **Synthetic** | 1,000 (418 malicious) | from the generator |
| **Real updates** | 377 | benign (assumed) |
| **Real + injected** | 2,461 | malicious |
| **Built-in sample** | 2 | benign / malicious |

**Synthetic pairs** come from `engine/synth/generate.py`, seed 1234:

- 250 fake extensions × 4 updates.
- 12 fake extension types, such as reader, shopper, password manager and weather.
- 40% of updates get an attack from 9 families: cookie theft, credential theft,
  service-worker beacon, ad affiliate, keylogger, history exfil, form-jacking, redirect
  hijack, clipboard steal.
- 35% of attacks are "stealthy": small upload, a host that looks harmless, no permission
  request.
- About a third of safe updates are "hard": they add analytics or a new host that looks
  suspicious but is fine.
- Random noise is added to every number, so nothing is clear-cut.

**Real updates:**

- The most popular Firefox add-ons are listed from the Mozilla store (AMO), and their **two
  newest versions** downloaded.
- Both versions run in the **Firefox sandbox** (Selenium, extension installed as a temporary
  add-on, our recording code injected into its scripts) under the scenario
  `honeypage-harvest`: a fake page with a login form and a session cookie.
- A capture proxy answers the fake `.test` websites and blocks the real internet.

**Real + injected:**

- The real new version is captured as the baseline.
- `engine/weaponiser` copies it, injects one attack into the extension's own scripts, adds
  the permission the attack needs, and bumps the version.
- The copy is captured the same way, so the pair is "real release" against "real release +
  attack".
- 4 attack families: history exfil, ad affiliate, cookie theft, credential theft.
- Plus 3 of them again with an **evasion layer** copied from real malware: IP-address lookup
  and data smuggled out over DNS-over-HTTPS.
- That makes **7 variants per extension**.

**Built-in sample:** our hand-written Reader Lite extension, one ordinary update and one with
a payload, captured in Chromium.

Finally, `engine/batch.py` turns each pair into one row of `deltas.csv`: who and what, the
label, the rules score, the 29 numbers, and (since 2026-11-25) three extra columns: `browser`
(firefox / chromium / synthetic), `variant` (which fitted attack was injected), and `fired`
(whether an injected attack actually ran — a malicious row that never fired is kept for
analysis but excluded from training).

### Scaling the dataset (2026-11-25 onward)

To grow the real data toward ~50,000 rows without just repeating the same template, the
capture tool (`scripts/capture_50k.sh`) adds two things, both built to stop the model learning
*our* template instead of malice:

- **Version chains.** Instead of one benign pair per extension, it captures the ~6 newest
  versions once each and makes ~5 consecutive real benign pairs — the cheap way to get many
  real benign rows.
- **Fitted, varied injection.** The attack is chosen to suit each extension — a shopping
  extension tends to get ad-affiliate; one that already has the `tabs` or `cookies` permission
  gets the attack that reuses it (no new permission, the stealthier case). Each injected
  attack beacons to a *different* host drawn from a pool of 24 (half look like ordinary
  vendor telemetry, half look throwaway), so the "uploads to random-looking domains" feature
  sees a realistic spread instead of two fixed names. Each attack also varies *how* it sends
  the stolen data — a POST body, a GET with the data encoded in the URL, or an image-pixel
  beacon — so the malicious rows are not all one network shape. The data that leaves is
  identical; only the destination and transport vary. Code: `engine/weaponiser/selection.py`,
  `engine/weaponiser/payloads.py` (`COLLECTOR_POOL`, `SEND_MODES`).

Everything else — the sealed sandbox, the same scenario for both versions, nothing leaving the
machine — is unchanged. See [MAC_SCALE_50K.md](MAC_SCALE_50K.md).

Capture scripts: `scripts/capture_all.sh` (top extensions) and `scripts/capture_scale.sh`
(the scale-up run). The rows are rebuilt with:

```bash
python -m engine.batch --extensions 250 --updates 4 --captured data/dataset/captured
```

---

## 7. Three honest limits

- **The "malicious" real pairs are attacks we wrote**, from 4 templates. That's why scores look
  so high. The real test is real malware, which hasn't been run against this model yet.
- **"Real updates are benign" is an assumption.** We did not check each one.
- **The dataset is 75% malicious.** In the real world malicious updates are rare, so expect
  more false alarms in practice than the test numbers suggest.
