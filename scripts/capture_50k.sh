#!/usr/bin/env bash
# capture_50k.sh — scale the dataset toward ~50,000 rows, RESUMABLE, Firefox version chains.
#
# This is the 50k-scale-up launcher. Unlike capture_scale.sh (1 benign + 7 malicious per
# extension), it captures a version CHAIN and fits the injected attacks to each extension:
#   * --chain K      : capture the K newest versions ONCE each  -> K-1 real benign pairs
#   * --fitted       : attacks chosen by the extension's category + permissions, each with a
#                      varied beacon host (so the model can't key on one collector string)
#   * --mal-per-ext M: M fitted malicious variants per extension
#   * no duplicate baseline capture — each malicious variant reuses the cached benign trace
#
# Folders made:  captured/amo_<slug>[, _c1.._c{K-2}]  (benign pairs)
#                captured/amo_<slug>_mal_<variant>     (malicious)
# It never re-captures or overwrites anything already on disk, and shares the resume ledger
# with capture_scale.sh (data/real/amo_scale/state.json). Re-run the SAME command to continue.
#
# Usage:  bash scripts/capture_50k.sh [TARGET_EXT] [CHUNK] [WORKERS] [CHAIN] [MAL_PER_EXT]
#           TARGET_EXT   = NEW extensions to add across all sittings      (default 5000)
#           CHUNK        = rebuild deltas.csv every CHUNK extensions       (default 10)
#           WORKERS      = extensions captured in parallel                 (default 4)
#           CHAIN        = versions per chain (K-1 benign pairs each)       (default 6)
#           MAL_PER_EXT  = fitted malicious variants per extension          (default 4)
#
# At ~9 rows/extension, 5000 extensions ≈ 45k new rows on top of the existing ~3.8k.
# Progress at any time:  python -m experiments.scale_amo_capture status
# Safe: everything runs in the sealed offline sandbox. It never commits or pushes.

set -uo pipefail
TARGET="${1:-5000}"
CHUNK="${2:-10}"
WORKERS="${3:-4}"
CHAIN="${4:-6}"
MALPEREXT="${5:-4}"
cd "$(dirname "$0")/.." || exit 1
export PYTHONWARNINGS=ignore

for v in "$TARGET" "$CHUNK" "$WORKERS" "$CHAIN" "$MALPEREXT"; do
  case "$v" in
    ''|*[!0-9]*|0) echo "usage: bash scripts/capture_50k.sh [TARGET] [CHUNK] [WORKERS] [CHAIN] [MAL_PER_EXT]  (positive numbers)"; exit 2 ;;
  esac
done

if [ -z "${VIRTUAL_ENV:-}" ] && [ -f .venv/bin/activate ]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

# Keep the Mac fully awake for an overnight run: -d display, -i idle, -m disk, -s system,
# -u user-active. -w ties it to this script's lifetime.
CAFF=""
if command -v caffeinate >/dev/null 2>&1; then
  caffeinate -dimsu -w $$ >/dev/null 2>&1 &
  CAFF="caffeinate active"
fi

echo "=================================================================="
echo " extdrift 50k scale-up  |  +$TARGET extensions  |  chain=$CHAIN  mal/ext=$MALPEREXT"
echo " workers=$WORKERS  chunk=$CHUNK  $CAFF"
echo " $(date)"
echo "=================================================================="

python -m experiments.scale_amo_capture run \
  --target "$TARGET" --chunk "$CHUNK" --workers "$WORKERS" \
  --chain "$CHAIN" --mal-per-ext "$MALPEREXT" --fitted
rc=$?
if [ "$rc" -ne 0 ]; then
  echo
  echo "Stopped before the target (exit $rc). Everything finished so far is saved."
  echo "Continue later with exactly:   bash scripts/capture_50k.sh $TARGET $CHUNK $WORKERS $CHAIN $MALPEREXT"
  exit "$rc"
fi

echo; python -m experiments.scale_amo_capture status --target "$TARGET"

echo; echo "== Retrain XGBoost on the grown dataset (10% of extensions held out; do NOT push the model) =="
# train_xgboost.py (not bakeoff) is what the website loads; it reports per-browser held-out
# metrics and precision at a realistic prevalence. See docs/XGBOOST_MODEL.md.
python scripts/train_xgboost.py

echo
echo "=================================================================="
echo " DONE — toward 50k. To send results back (see docs/MAC_SCALE_50K.md):"
echo "   git checkout -b mac-captures-50k"
echo "   bash scripts/scale_stage.sh      # stages deltas.csv + every COMPLETE amo_* folder"
echo "   git commit -m 'Mac: +$TARGET real extensions (chains + fitted injection)'"
echo "   git push -u origin HEAD"
echo " Do NOT git add anything under data/real/ or out/ (third-party code / scratch)."
echo "=================================================================="
