# extdrift — Mac job: add ~2,000 NEW real extensions to the dataset

This is the follow-on to [MAC_STEP3_WEAPONISER.md](MAC_STEP3_WEAPONISER.md). That job captured
the top AMO extensions with `scripts/capture_all.sh`. This one continues **down the AMO
popularity list** and adds about **2,000 more** real extensions, using the same capture recipe and
the same folder layout. It doesn't re-capture or overwrite anything that already exists.

**The short version:**

```bash
cd ~/Desktop/extdrift && source .venv/bin/activate
bash scripts/capture_scale.sh 5 5 3          # confidence pass, ~5 min
bash scripts/capture_scale.sh 2000 10 3      # the full job; Ctrl-C any time, re-run to continue
```

Run it and let it go for a few hours. Press Ctrl-C when you need the machine. Later, run
`bash scripts/capture_scale.sh 2000 10 3` again to continue. Finished work is never lost or redone.

---

## 1. What was already in the dataset (audited before writing any code)

| | Count |
|---|---|
| Real extensions with rows in `deltas.csv` | **53** |
| `data/dataset/captured/amo_*` folders | **410** (397 complete + 13 incomplete leftovers) |
| `deltas.csv` rows | **1,399** = 1,000 synthetic + 2 fixtures + **397 real** (53 benign + 344 malicious) |
| Real malicious rows by family | ad_affiliate 100 · cookie_theft 97 · history_exfil 94 · credential_theft 53 |

**Which extensions are captured.** 51 slugs come from `data/real/amo/pairs.json`, which is the pool
`capture_all.sh` crawled: AMO popularity ranks 1–50 plus `i-dont-care-about-cookies`. Three more
come from an earlier commit: `single-file`, `old-reddit-redirect` and `foxyproxy-standard`. That
makes **54 slugs that the new job always skips**. 47 of them have all 8 folders. The others:

* `browsec` has only a half-finished benign folder holding one **75 MB** `v1.trace.json`. It has no
  dataset row.
* `noscript`, `traduzir-paginas-web` and `video-background-play-fix` are missing their
  `history_exfil` and `cookie_theft` captures, both plain and evasion. There are 12 empty folders
  where those captures failed.
* `single-file`, `old-reddit-redirect` and `foxyproxy-standard` are older captures that used only
  the original two families.

**Why you got 51 extensions and not 100.** `engine/collector/amo.py → amo_top_slugs()` asks AMO for
`page_size=min(n, 50)` and reads only page 1. So `capture_all.sh 100 10` could never get past the
top 50. I did **not** change that file, so `capture_all.sh` behaves exactly as before. The new
crawler pages through the AMO results itself, from page 1 up to page 600. AMO lists about 120,000
extensions, so there are plenty of candidates.

---

## 2. What I added (no existing file's behaviour changed)

| File | What it is |
|---|---|
| `experiments/scale_amo_capture.py` | **New driver.** It crawls AMO by popularity, skips everything already captured, downloads each new extension's two newest versions, captures the 8 folders, saves a progress ledger after every extension, and rebuilds `deltas.csv` at checkpoints. |
| `scripts/capture_scale.sh` | **The one command you run.** It wraps the driver, keeps the Mac awake while it runs, and when it finishes it retrains and prints the git steps. |
| `scripts/scale_stage.sh` | Stages the results for git safely at this size (see §7). It never commits. |
| `tests/test_scale_capture.py` | 8 fast tests for the safety guarantees. They need no browser or network, so they also run in CI. |
| `docs/MAC_SCALE_2000.md` | This file. |
| `docs/STATUS.md` | One table row and one changelog line (that file asks for an update on every change). |

Nothing in `engine/`, `capture_all.sh`, `capture_amo_behavioural.py`,
`capture_weaponised_behavioural.py`, `batch.py` or `bakeoff.py` was modified. The full test suite
still passes: **241 passed, 38 skipped**, which is the old 233 plus the 8 new tests.

### Each new extension gets exactly what `capture_all.sh` produces

```
data/dataset/captured/amo_<slug>/                                  real benign update (v1 -> v2)
data/dataset/captured/amo_<slug>_mal_{history_exfil,ad_affiliate,cookie_theft,credential_theft}/
data/dataset/captured/amo_<slug>_mal_{history_exfil,ad_affiliate,cookie_theft}_evasion/
```

These are the same 8 folders, the same `honeypage-harvest` scenario, the same weaponiser call
(`obfuscated=False`), the same `label.json` fields and the same `source` values (`amo-firefox` /
`amo-firefox-weaponised`). So `engine.batch`, the bake-off, `real_behavioural_eval` and the anomaly
layer all pick the new rows up with no change. I checked this on two live test extensions: the
trace keys and label fields matched the existing data exactly.

There is one added field: every `label.json` written by this job carries `"collection": "amo-scale"`.
`engine.batch` ignores unknown keys, so the CSV is unaffected. The field marks the folder as made by
this job. If the progress ledger is ever deleted, the job can still tell its own folders apart from
the pre-existing ones.

---

## 3. How it guarantees "nothing is lost, redone or overwritten"

* **Pre-existing extensions are excluded up front.** A slug is skipped if any `amo_<slug>*` folder
  exists that this job didn't make, or if it appears in the original `data/real/amo/` pool.
* **Captures are atomic.** Each capture is built in `out/ff-work-scale/<slug>/stage_*` and moved into
  `data/dataset/captured/` with one rename, and only if the destination doesn't exist yet. A folder
  is therefore either absent or complete; it is never half-written. If a destination already exists
  that this job didn't make, the job refuses to touch it.
* **Progress is checkpointed after every extension.** The ledger `data/real/amo_scale/state.json` is
  rewritten atomically. A half-done extension resumes at its next missing family; finished families
  are never captured again.
* **The dataset is checkpointed every CHUNK extensions.** `deltas.csv` is rebuilt from
  1,000 synthetic rows plus every captured pair, with the same parameters as `capture_all.sh`
  (`--extensions 250 --updates 4`, seed 1234). The rebuild is written to a temp file and swapped in
  atomically. **A rebuild that would shrink the table is refused.** The pre-scale table is backed up
  once to `out/scale-backup/deltas.before-scale.csv`. Before writing any code, I confirmed that a
  rebuild today is byte-identical to your current `deltas.csv`.
* **Ctrl-C (or closing the terminal) is an orderly pause.** The job kills the in-flight captures
  (Firefox included, no orphans), saves the ledger, writes a dataset checkpoint and exits. Those
  extensions resume next time. Pressing Ctrl-C a second time during that checkpoint just skips the
  rebuild; the next run does it.
* **Hangs can't stall an overnight run.** Each capture runs in its own process with a 10-minute
  timeout, and a failed capture gets one retry. An extension whose captures all fail is recorded as
  failed and replaced by the next candidate.
* **There's a circuit breaker.** If 5 extensions in a row fail completely (which usually means
  Firefox is broken) or downloads keep failing (no network), the job **stops**. It puts those
  extensions back in the queue instead of marking them failed, so nothing is lost.
* **Two copies can't run at once.** A lock file refuses a second simultaneous run.
* **Third-party code is never committed.** Downloads go to `data/real/amo_scale/` and are
  git-ignored by the existing `data/real/*` rule. Instrumented and weaponised copies go to
  `out/ff-work-scale/` (git-ignored) and are deleted after each extension.

**What counts toward the 2,000.** An extension counts once it produced at least one complete
folder. "done" means all 8 folders; "partial" means some of them, like `noscript` today. Extensions
with fewer than two downloadable versions on AMO are marked *ineligible* and skipped, and so are
broken packages and extensions that fail completely. None of those count; the next candidate takes
their place. **The target is cumulative across sittings**: `2000` means 2,000 new extensions in
total, however many times you stop and restart.

---

## 4. Commands, step by step

### 4.0 Once per sitting

```bash
cd ~/Desktop/extdrift
source .venv/bin/activate        # capture_scale.sh also activates .venv by itself if you forget
```

Optional sanity check (~1 minute; should end with 241 passed):
```bash
python -m pytest tests/ -q
```

### 4.1 Confidence pass (about 5 minutes)

```bash
bash scripts/capture_scale.sh 5 5 3
```

You should see lines like:
```
[scale] start #52 coupert  (211368 users)
[scale] 1/5 · #53 violentmonkey: DONE (8/8 folders, payload leak seen in 7/7, 2m51s) · ETA ~...
[checkpoint] data/dataset/deltas.csv: 1439 rows · 309 extensions · labels {...}
```
"payload leak seen in 7/7" means the sealed collector caught the injected malware's exfil in all
7 malicious captures. That's the evidence we want. When the pass finishes, it prints a status
summary and the model table. The 5 extensions count toward the 2,000, so none of this work is
wasted.

### 4.2 The full job

```bash
bash scripts/capture_scale.sh 2000 10 3
```

* `2000`: new extensions to add, counted in total across all sittings.
* `10`: rebuild `deltas.csv` every 10 finished extensions (the checkpoint).
* `3`: capture 3 extensions in parallel. **Use `1` to run exactly like `capture_all.sh`, one at a
  time.** Each capture is still a separate, sealed Firefox, so captures don't share state. I measured
  that per-capture timings with parallel workers match the serial ones (≈16–17 s per capture either
  way). On this Mac (12 cores, 18 GB RAM), 3 workers is comfortable.

**Pause:** press Ctrl-C. Wait for `Paused. Re-run the SAME command to continue` (a few seconds).
**Resume:** run `bash scripts/capture_scale.sh 2000 10 3` again.

> Keep the **same three numbers** every time you resume. Changing `3` to `1` (or back) is fine and
> safe; it only changes speed.

### 4.3 Check progress at any time (safe while it runs, from a second terminal)

```bash
python -m experiments.scale_amo_capture status
```
```
  usable so far          : 412  (done 398 = all 8 folders, partial 14)
  new capture folders    : 3241
  failed / ineligible    : 6 / 31  (replaced by the next candidate; ...)
  last checkpoint        : 2026-11-21 03:12:40  deltas.csv = 4640 rows
  avg per extension      : 2m55s  ->  remaining ~77h with 1 worker (~26h with 3)
```
Each extension's full capture log is in `out/scale-logs/<slug>.log`.

### 4.4 Useful extras (you normally don't need these)

| Command | When |
|---|---|
| `python -m experiments.scale_amo_capture rebuild` | Rebuild `deltas.csv` right now (atomic, never shrinks). |
| `python -m experiments.scale_amo_capture run --target 2000 --retry-failed` | Near the end: give failed or partial new extensions one more try. Finished folders are kept. |
| `python -m experiments.scale_amo_capture run --target 2000 --workers 3 --prune-sources` | Low on disk: delete each extension's downloaded `.xpi` and unpacked source once it's finished. |
| `python -m experiments.scale_amo_capture run --target 1 --workers 1 --show` | Watch a capture happen in a visible Firefox window. |
| `python -m experiments.scale_amo_capture run --help` | All options, including `--step-timeout` and `--chunk`. |

---

## 5. How long it takes

From your existing captures and my test runs: **one Firefox capture ≈ 16–17 s**, and one extension
needs 10 of them (benign v1 + v2, one baseline, 7 malicious). That's **≈ 3 minutes per extension**
when running one at a time. Big extensions like ad-blockers take longer, and most of the long tail
is small.

| Workers | 2,000 extensions | In sittings of 8 hours |
|---|---|---|
| `1` | ≈ 100–110 hours | ≈ 13–14 sittings |
| `3` (recommended) | ≈ 35–40 hours | ≈ 5 sittings |

The ETA on each progress line and in `status` is computed from your own machine's measured speed.
Trust it over this table.

**Disk:** downloads in `data/real/amo_scale/` use roughly 10–30 GB for 2,000 long-tail extensions
(you have ~575 GB free). Use `--prune-sources` if you want them deleted as you go. The new
committed traces add roughly 1–2 GB to `data/dataset/captured/`, because the median capture folder
is ~40 KB.

---

## 6. What the codebase will look like when the run is complete

| | Before | After (≈, depends on partials/failures) |
|---|---|---|
| Real extensions in the dataset | 53 | **≈ 2,053** |
| `captured/amo_*` folders | 410 | **≈ 16,400** (about +8 per new extension) |
| Real rows in `deltas.csv` | 397 (53 benign / 344 malicious) | **≈ 16,400** (≈ 2,050 benign / ≈ 14,350 malicious) |
| Total `deltas.csv` rows | 1,399 | **≈ 17,400** (the 1,000 synthetic + 2 fixtures are unchanged) |
| Extensions (incl. 250 synthetic) | 304 | **≈ 2,300** |
| Malicious families on real data | 4 + evasion | same, now on ~40× more extensions |

Also on disk, all git-ignored: `data/real/amo_scale/` (ledger + downloads), `out/scale-logs/`,
`out/scale-backup/deltas.before-scale.csv` (your pre-scale table), and the retrained model in
`engine/ml/models/` (don't push it).

**Something for Bind to know (not a bug).** The recipe is 1 benign row to 7 malicious rows per
extension, the same as `capture_all.sh`. So the real data stays about 1:7 benign to malicious, as
the 2026-11-07 STATUS note already flags. The bake-off already handles imbalance
(`class_weight="balanced"`, optional `--smote`) and cross-validates grouped by extension. If the
team wants more benign rows later, a second real update pair per extension is the natural next
step, not part of this job.

---

## 7. Sending the results back

You can push part-way through, which is recommended about once a day, and push again later. Only
new files are added, so it always merges cleanly. Run this while the capture is paused, or even
while it runs: folders appear atomically, so you never stage a half-written one.

```bash
git checkout mac-captures                 # your existing branch (it exists locally and on origin)
bash scripts/scale_stage.sh               # stages deltas.csv + every COMPLETE amo_* folder
git status | head                         # only data/dataset/... should be staged
git commit -m "Mac: +N real extensions (benign + 4 families + evasion)"
git push -u origin mac-captures
```

Why `scale_stage.sh` and not the old `git add data/dataset/captured/amo_*`: with ~16,000 folders
that glob can exceed macOS's 1 MB argument limit and fail. The stager also leaves out incomplete
folders (no `label.json`, so no dataset row) and any folder holding a file over 50 MB, which GitHub
warns about and rejects above 100 MB. That covers today's `amo_browsec/v1.trace.json` (75 MB,
incomplete).

Your working tree also has **uncommitted results from the first job** (`deltas.csv`, a modified
`amo_malwarebytes/v1.trace.json` and the new `amo_*` folders). `git checkout mac-captures` carries
them along, and the stager includes them, which is what you want.

**Never** `git add` anything under `data/real/` (third-party code) or `out/` (scratch). Never push
`engine/ml/models/winner.joblib`.

---

## 8. If something goes wrong

| Symptom | What to do |
|---|---|
| `STOPPED: 5 extensions in a row failed completely` | Firefox or geckodriver is broken (often a Firefox update). Run `python -m experiments.firefox_spike`, fix it, then re-run the same command. The affected extensions were put back in the queue. |
| `STOPPED: downloads keep failing` / `Could not reach AMO` | No internet, or AMO is down. Re-run later. |
| `Another scale run is already active` | A previous run is still shutting down, or running in another terminal. Wait a few seconds or close it. |
| One extension seems stuck | Do nothing. After 10 minutes the capture is killed, retried once, and the job moves on. |
| You closed the lid / lost power | Re-run the same command. At worst the extensions that were mid-capture redo their current family. |
| `ModuleNotFoundError` | `source .venv/bin/activate && pip install -r requirements.txt` |
| `Firefox not found` | `brew install --cask firefox` |
| `[checkpoint] REFUSED: rebuild has N rows < current M` | Something deleted capture folders. `deltas.csv` was left untouched; check `git status data/dataset/captured`. |
| Want to start completely fresh (rarely needed) | Don't delete `data/dataset/captured/`. Deleting `data/real/amo_scale/` only forces re-downloads: the job re-adopts its finished folders from their `label.json` marker and never counts them as pre-existing. |

---

## 9. Cheat-sheet

```bash
cd ~/Desktop/extdrift && source .venv/bin/activate
bash scripts/capture_scale.sh 5 5 3                 # confidence pass (~5 min)
bash scripts/capture_scale.sh 2000 10 3             # full job — Ctrl-C to pause, same command to resume
python -m experiments.scale_amo_capture status      # progress (any time)
git checkout mac-captures && bash scripts/scale_stage.sh
git commit -m "Mac: +N real extensions" && git push -u origin mac-captures
```
