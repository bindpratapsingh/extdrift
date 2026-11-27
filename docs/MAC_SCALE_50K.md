# Mac runbook — scaling the dataset toward ~50,000 rows in ~4 days

_Written 2026-11-25._ This grows `data/dataset/deltas.csv` from ~3,840 rows toward ~50,000,
with real Firefox **version chains** (many real benign pairs per extension) and **fitted,
varied** attack injection (attacks chosen per extension, each beaconing to a different host).
It runs in sittings, is resumable, and shares the ledger with the existing scale run.

See the model/ dataset explanation in [HOW_DETECTION_WORKS.md](HOW_DETECTION_WORKS.md) and the
XGBoost details in [XGBOOST_MODEL.md](XGBOOST_MODEL.md).

---

## What changed from the 2,000-extension run

| | capture_scale.sh (old) | **capture_50k.sh (this run)** |
|---|---|---|
| Benign pairs / extension | 1 (newest v1→v2) | **K−1** from a K-version chain (default K=6 → 5) |
| Malicious / extension | 7 fixed families | **M fitted** variants (default 4), attack chosen by category + permissions |
| Beacon host | one fixed `.test` host | a **different pooled `.test` host** per variant |
| Baseline capture | a separate capture | **reused** from the benign chain (no duplicate) |
| Rows / extension | ~8 | **~9** (5 benign + 4 malicious), from ~10 captures |

Everything stays in the sealed offline sandbox; nothing is re-captured or overwritten.

---

## 1. One-time check (about 5 minutes)

```bash
cd ~/Desktop/extdrift
source .venv/bin/activate
python -m pytest tests/test_scale_capture.py tests/test_weaponiser_variants.py -q   # expect all pass
python -m experiments.scale_amo_capture status                                      # current ledger
```

## 2. Day-0 pilot — REQUIRED before the long run (about 1 hour)

The pilot proves the throughput and that the injected attacks actually fire.

> **`--target` is cumulative, not incremental.** It is the *total* usable extensions you want
> across all sittings, counting every one already captured. If `status` shows 322 usable,
> `--target 5` is already satisfied and the run exits doing nothing — set the target to
> `(current usable) + (new you want)`. Run `python -m experiments.scale_amo_capture status`
> first and read `usable so far`.

```bash
# Capture ~3 NEW extensions with the real flags. Replace 322 with YOUR current usable count.
python -m experiments.scale_amo_capture run --target 325 --chunk 5 --workers 1 \
    --chain 6 --mal-per-ext 4 --fitted
```

Then check the pilot. Only the new fitted rows carry a `variant`, so filter on it (counting
every Firefox row would include the thousands from earlier runs):

```bash
python - <<'PY'
import csv, collections
rows = list(csv.DictReader(open("data/dataset/deltas.csv")))
newmal = [r for r in rows if r.get("variant")]                 # new fitted malicious rows only
fired = [r for r in newmal if str(r.get("fired")).lower() == "true"]
print("new fitted malicious rows:", len(newmal))
print("firing rate:", round(len(fired)/max(1,len(newmal)), 3))        # want >= 0.90
print("send-methods:", collections.Counter(r["variant"].split("_")[-1] for r in newmal))
print("families:", collections.Counter(r["family"] for r in newmal))
PY
```

**Go / no-go:**
- **Firing rate ≥ 0.90.** If a particular variant fires less often, note it (it is excluded
  from training automatically via the `fired` flag) or drop it with a smaller `--mal-per-ext`.
- **Throughput.** Watch `status` for `avg per extension`. At ~10 captures/extension you need
  roughly **550 rows/hour** to reach ~45k new rows in 4 days. Find the worker count that hits
  it (try 4, 6, 8 — watch Activity Monitor; stop raising workers when RAM paging starts or the
  empty-capture rate climbs).

## 3. The run (overnight sittings)

```bash
# TARGET CHUNK WORKERS CHAIN MAL_PER_EXT  — pick WORKERS from the pilot.
# TARGET is cumulative (see the note above): 5000 total usable - ~322 already done
# ≈ 4,680 new extensions × ~9 rows ≈ 46k new rows, landing near 50k.
bash scripts/capture_50k.sh 5000 10 6 6 4
```

- Keep the Mac plugged in. `caffeinate -dimsu` keeps it awake while the script runs.
- **Pause:** Ctrl-C, wait for `Paused. Re-run the SAME command to continue`.
- **Resume:** re-run the exact same command. Nothing is lost or redone.
- A checkpoint rebuilds `deltas.csv` every `CHUNK` extensions, on Ctrl-C, and at the end.
- Each capture has a 10-minute kill-and-retry, so one hang can't stall the run.

Watch metrics without stopping the run:

```bash
python scripts/train_xgboost.py --dry-run     # held-out metrics per browser + realistic prevalence
```

## 4. Finishing (day 3)

```bash
python scripts/train_xgboost.py                         # retrain + save the model locally
python experiments/capture_real_malicious.py            # the 17-extension real-malware validation
```

Then stage and send back (never commit `data/real/**` or `out/**`):

```bash
git checkout -b mac-captures-50k
bash scripts/scale_stage.sh
git commit -m "Mac: scale to ~50k (chains + fitted injection)"
git push -u origin HEAD
```

## 5. Class balance

The target is ~50/50. Chains supply the benign half (~5 benign/extension); fitted injection
supplies the malicious half (~4/extension). If after a merge the mix is off, adjust the next
sitting's `--mal-per-ext` (lower = more benign-leaning) rather than re-capturing. Always quote
the false-positive rate and the **precision at a realistic prevalence** (the dry-run prints it),
not accuracy on the ~50/50 set.

---

## Chromium (pilot-gated, not in the default run)

The capture tool accepts `--browser chromium`, which routes through the Chromium engine
(`engine/sandbox/capture.py`). Two caveats keep it out of the default 50k run:

1. **Most AMO add-ons are MV2** and do not load in Chromium, so the Firefox chain is where the
   real Firefox benign pairs come from.
2. A Chromium benign folder for a slug would collide with that slug's Firefox `amo_<slug>`
   folder.

The Chrome Web Store corpus (download the current version of top CWS extensions, inject the
fitted variants — CWS has no public version history, so these are malicious-only rows under a
`cws_` prefix) is the right place for Chromium volume. Scaffold it as a separate runner that
reuses `engine/collector/chrome.py` (`chrome_current_crx`), the CRX3 verification in
`engine/unpack/crx.py`, and `engine/weaponiser/selection.choose_variants`, and validate it in
the same day-0 pilot before a long run.

---

## Honest limits to keep stating

- ~50k rows come from ~5,000 extensions; the independent-sample count is the **extension**
  count, which is why the held-out split groups by `ext_id`.
- The malicious rows are still **injected** attacks (now fitted and varied, but ours). The
  17-extension real-malware validation remains the real test.
- The ~24% empty-capture rate still applies and lowers the yield.
