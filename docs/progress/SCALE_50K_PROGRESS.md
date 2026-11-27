# 50k dataset scale-up — progress log

_Running log of the work to scale `data/dataset/deltas.csv` from ~3,840 rows toward ~50,000
(Firefox + Chromium, ~50/50 benign/malicious), started 2026-11-25. Newest work at the bottom.
Decisions are recorded with the **why**, so this doubles as the rationale record._

Plan: `~/.claude/plans/oh-ok-i-understand-*.md`. Runbook: [../MAC_SCALE_50K.md](../MAC_SCALE_50K.md).
Dataset/model explanation: [../HOW_DETECTION_WORKS.md](../HOW_DETECTION_WORKS.md).

---

## Goal and constraints

- Grow from ~3,840 rows to ~50,000, include Chromium rows, aim ~50/50 benign/malicious.
- 4-day budget, **free sources only**, on the Mac (12 cores, 18 GB).
- The real bottleneck is capture time (~20 s/capture), not finding extensions — published
  research datasets (You've Changed, Did I Vet You Before?, It's Not Easy, Manifest V3
  Unveiled, mallorybowes) give IDs/labels/features, not runnable pairs, so they are for ID
  lists and validation only.

## Design decisions (with why)

1. **Version chains (K=6) for benign volume.** Capturing the 6 newest versions of an
   extension once each yields 5 real benign pairs. This is the only cheap way to reach ~25k
   real benign rows; capturing 1 pair/extension would need ~25k extensions (too many
   downloads, higher empty-capture tax).
2. **Drop the duplicate baseline capture.** The old flow re-captured v2 before injecting; the
   new flow reuses the cached benign trace as the malicious baseline. Saves ~1 capture/ext.
3. **Fitted + varied injection (user's explicit choice).** Attacks are chosen per extension
   (category + held permissions) and each beacons to a different pooled host, so the model
   can't key on one collector string. See the host-pool and selection modules.
4. **`fired` flag + exclusion.** An injected attack that never ran (no leak, no behaviour
   change) is an unbacked "malicious" label; kept for analysis, excluded from training.
5. **Honest evaluation.** Held-out metrics are broken down per browser and precision is
   reported at a realistic 1/5/10% prevalence (on the current data: precision 0.31 at 1%
   malicious vs 0.99 on the skewed set).
6. **Backward compatibility.** Every new capability is flag-gated; with default flags the tool
   reproduces the legacy 1-benign + 7-malicious recipe exactly, so the in-flight 322-extension
   run and all tests are untouched. Each extension's plan is persisted in the ledger so
   resume/reconcile stay correct when the expected folder set is data-dependent.

## Dropped / deferred (with why)

- **Timing variation:** no timing feature exists among the 26, so it changes no feature value,
  and longer delays risk the payload not firing in the capture window. No upside. Dropped.
- **CWS Chromium corpus:** needs a `cws_` folder prefix (Firefox `amo_<slug>` would collide)
  and a verified CWS download path; most AMO add-ons are MV2 so Firefox carries the bulk.
  Deferred to a separate, pilot-gated runner (scaffolded in the runbook).

---

## Log

### 2026-11-25 — attack-variety foundation (DONE, tested)
- `engine/weaponiser/payloads.py`: `COLLECTOR_POOL` (24 `.test` hosts = 12 plausible + 12
  low-rep, verified against `domain_low_reputation`), `pick_collector(seed)`,
  `render(collector=)`, and generic base64 obfuscation of any `.test` URL literal.
- `engine/sandbox/testsite.py`: the whole pool is registered in `COLLECTOR_HOSTS` (no import
  cycle), so every pooled host records leaks as ground truth and nothing leaves the machine.
- `engine/weaponiser/selection.py` (new): `choose_variants()` fits family to category +
  permissions, deterministic in a seed, 15% per-family floor.
- `engine/weaponiser/weaponise.py`: `weaponise(collector=)` threads the pooled host and records
  it in the manifest stamp + return dict.
- Tests: `tests/test_weaponiser_variants.py` (11 tests) — pool classification, selection
  determinism/fit/floor, pooled clean-vs-obfuscated end-to-end.

### 2026-11-25 — capture orchestration (DONE, pure logic tested; capture glue pilot-gated)
- `experiments/scale_amo_capture.py`: flags `--chain`, `--mal-per-ext`, `--fitted`,
  `--browser {firefox,chromium}`; new steps `prepare_chain`/`capver`/`assemble`/`malv`;
  `build_plan()` persisted at `e["pair"]["plan"]`; `want_folders()` reads the plan else the
  legacy recipe; chain folders `amo_<slug>__c<i>` (slug_of_folder strips the suffix). Each
  capture is still its own killable subprocess with its own timeout.
- Tests added to `tests/test_scale_capture.py`: default plan == legacy recipe, chain pairs,
  determinism, chain-folder slug recovery, reconcile honours a stored plan.

### 2026-11-25 — dataset + training (DONE, tested)
- `engine/batch.py`: `browser` / `variant` / `fired` columns; `_fired()` and `_infer_browser()`.
- `engine/ml/bakeoff.py` `load_dataset`: drops `fired==False` (back-compat if the column is
  absent).
- `scripts/train_xgboost.py`: per-browser held-out breakdown + precision at realistic
  prevalence. Verified on a scratch rebuild (did NOT touch the committed `deltas.csv`).

### 2026-11-25 — launcher + docs (DONE)
- `scripts/capture_50k.sh` (new): Firefox chains + fitted, `caffeinate -dimsu`, retrains with
  `train_xgboost.py`. Leaves the existing `capture_scale.sh` untouched.
- `docs/MAC_SCALE_50K.md` (new): day-0 pilot + go/no-go (firing rate ≥ 0.90, ≥ ~550 rows/hr).
- `docs/HOW_DETECTION_WORKS.md`: dataset section notes the new columns + scaling method.
- Full suite green: 285 passed, 38 skipped.

### 2026-11-25 — send-method variation (DONE, tested incl. live sandbox)
- All payloads now exfiltrate through one shared helper `__extdrift_send(url, data)` whose
  definition is prepended per injected file (`engine/weaponiser/payloads.py` `_SEND_HELPERS`,
  `send_helper`, `pick_send_mode`, `SEND_MODES`). Three modes:
  - `post_json`  → POST a JSON body (loads `net_posts`, `net_upload_bytes`).
  - `get_query`  → GET with the data base64'd into a `?d=` param (loads `net_encoded_params`).
  - `beacon_img` → image-pixel GET; **falls back to a GET fetch where `Image` is absent** (an
    MV3 service worker), so it always fires.
- `weaponise(send_mode=)` threads it; the default stays `post_json`, so the static-vs-dynamic
  head-to-head test and every pre-fitted capture are unchanged. `choose_variants` assigns a
  mode per variant (`pick_send_mode`), carried through `build_plan` → `step_malv` → label.json
  (`send_mode`, folded into the `variant` string).
- **Why this matters:** previously every malicious row was one POST shape, so the model could
  learn the shape. Now the transport varies while the exfiltrated data is identical.
- **Verified in the sealed Chromium sandbox** (all 6 clean/obfuscated × 3 modes fire, 1 leak
  each; leak ground-truth works for GET too, so `fired` stays True). Feature spread confirmed:

  | mode | net_posts | net_upload_bytes | net_encoded_params | net_lowrep_hosts |
  |---|---|---|---|---|
  | post_json | 1 | 63 | 0 | 1 |
  | get_query | 0 | 0 | 1 | 1 |
  | beacon_img | 0 | 0 | 1 | 1 |

- Tests: `tests/test_weaponiser_variants.py` (+5, CI-safe string-level). Full suite: **290
  passed, 38 skipped**.

### 2026-11-25 — day-0 pilot run (GO)
- Ran the pilot in isolated scratch dirs (did not touch the committed dataset). First attempt:
  all extensions failed — the pilot surfaced a real bug: `publish()` did `os.rename(stage,
  dest)` without creating the `captured/` root, so a brand-new `--captured` dir hit ENOENT.
  The captures themselves had succeeded. Fixed `publish()` to `mkdir(dest.parent)` first;
  added `tests/test_scale_capture.py::test_publish_creates_missing_captured_root`.
- Re-ran clean (2 extensions, chain 4, mal-per-ext 3, fitted). Result:
  - **Firing rate 6/6 = 100 %** (go/no-go wanted ≥ 0.90).
  - **Throughput 116 s/extension → 186 rows/hr/worker**; 4 workers ≈ 744 rows/hr, 6 ≈ 1116
    (go/no-go wanted ≥ 550). ~45k new rows in ~40–60 h → within 4 days with headroom.
  - Chains worked (foxyproxy 9.6→9.7→9.8→9.9 = 3 real benign pairs). Fitted families + varied
    hosts (plausible + low-rep buckets) + send-methods (post_json & get_query seen) all present.
  - **Feature spread confirmed in deltas.csv:** get_query variant → `net_encoded_params=3,
    net_posts=0`; post_json variants → `net_posts≥1, net_upload_bytes=63–123`; low-rep flag
    varies by host bucket. `browser=firefox`, `fired=True` on every row.
- **Verdict: GO.** Caveat: these two were MV2 and installed cleanly; MV3 service-worker AMO
  add-ons fail to install in Firefox (handled as a skip) and the ~24% empty-capture tax applies,
  so the real run may land ~35–45k rather than exactly 50k — the honest fallback in the plan.

### 2026-11-25 — pilot on the collaborator's real ledger (3 new extensions)
- **Firing rate = 1.0 (9/9 fitted rows `fired=True`).** The per-extension log counts only
  collector leaks and undercounts: trend-micro-toolbar showed "leak 0/4" yet all 4 rows fired
  (behaviour changed without a recorded beacon). So firing is a clear GO.
- **Bug caught + fixed:** non-ASCII AMO slugs (Cyrillic/CJK — fastproxy-россия, госплагин,
  腾讯翻译, доступ-к-рутрекеру) crashed `prepare_chain` with UnicodeEncodeError because the slug
  was not percent-encoded in the AMO URL. Fixed in `engine/collector/amo.py::amo_versions`
  (`quote(slug, safe='')`); verified live (fastproxy-россия → 6 versions). Recovers a real
  slice of the popular list.
- **Throughput is the watch item.** On the heavy head of the list captures ran ~25–60 s each
  (keeper 8m48s, yandex 18m30s with timeouts) — ~3× the throwaway pilot. On 1 worker that
  misses the 4-day budget; the lever is 6+ workers + lighter extensions further down the list.
  Realistic outcome may be ~30–40k rows, the plan's stated fallback. Decide after measuring
  `avg per extension` at 6 workers over ~20–30 extensions.

### Current status summary
- **Done + tested:** attack-variety (hosts + fitted selection + send-method), capture
  orchestration (chains, drop-baseline, per-browser) pure logic, dataset columns + training
  reporting, launcher + runbook.
- **Pilot-gated (needs a browser the dev box can't drive end-to-end at scale):** the full
  Firefox chain run; the per-variant firing rate at scale.
- **Deferred:** CWS Chromium corpus (separate `cws_`-prefixed runner).
- **Next candidates:** run the day-0 pilot per the runbook; scaffold the CWS runner.
