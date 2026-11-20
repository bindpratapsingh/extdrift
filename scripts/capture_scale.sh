#!/usr/bin/env bash
# capture_scale.sh — add ~2,000 NEW real Firefox extensions to the dataset (chunked, RESUMABLE).
#
# Continues where scripts/capture_all.sh stopped: it walks the AMO popularity list PAST every
# extension that is already captured (or in the original data/real/amo pool) and, for each NEW
# extension, captures exactly the same 8 folders capture_all.sh makes:
#   * the real BENIGN update                         -> captured/amo_<slug>/
#   * MALICIOUS, 4 families                          -> captured/amo_<slug>_mal_<family>/
#       history_exfil, ad_affiliate, cookie_theft, credential_theft
#   * MALICIOUS + EVASION, 3 families                -> captured/amo_<slug>_mal_<family>_evasion/
#
# It never re-captures or overwrites anything that already exists. The dataset
# (data/dataset/deltas.csv) is rebuilt every CHUNK finished extensions, on Ctrl-C, and at the end.
#
# Run it, let it go for a few hours, Ctrl-C when you need the machine, and re-run the SAME
# command later to continue. Nothing is lost or redone.
#
# Usage:   bash scripts/capture_scale.sh [TARGET] [CHUNK] [WORKERS]
#            TARGET  = NEW extensions to add, counted across all sittings   (default 2000)
#            CHUNK   = rebuild the dataset every CHUNK finished extensions  (default 10)
#            WORKERS = extensions captured in parallel (1 = like capture_all.sh; 3 ≈ 3x faster)
#
# Progress at any time (safe while it runs):  python -m experiments.scale_amo_capture status
# Safe: everything runs in the sealed offline sandbox. It never commits or pushes.

set -uo pipefail
TARGET="${1:-2000}"
CHUNK="${2:-10}"
WORKERS="${3:-1}"
cd "$(dirname "$0")/.." || exit 1
export PYTHONWARNINGS=ignore

for v in "$TARGET" "$CHUNK" "$WORKERS"; do
  case "$v" in
    ''|*[!0-9]*|0) echo "usage: bash scripts/capture_scale.sh [TARGET] [CHUNK] [WORKERS]  (positive numbers)"; exit 2 ;;
  esac
done

# Use the project venv if the caller forgot to activate it.
if [ -z "${VIRTUAL_ENV:-}" ] && [ -f .venv/bin/activate ]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

# Keep the Mac from idle-sleeping while this script runs (closing the lid still sleeps it;
# that is fine — it simply continues on wake, or re-run the command).
if command -v caffeinate >/dev/null 2>&1; then
  caffeinate -i -w $$ >/dev/null 2>&1 &
fi

echo "=================================================================="
echo " extdrift scale-up  |  +$TARGET new extensions  |  chunk=$CHUNK  workers=$WORKERS"
echo " $(date)"
echo "=================================================================="

python -m experiments.scale_amo_capture run --target "$TARGET" --chunk "$CHUNK" --workers "$WORKERS"
rc=$?
if [ "$rc" -ne 0 ]; then
  echo
  echo "Stopped before reaching the target (exit $rc). Everything finished so far is saved."
  echo "Continue later with exactly:   bash scripts/capture_scale.sh $TARGET $CHUNK $WORKERS"
  exit "$rc"
fi

echo; python -m experiments.scale_amo_capture status --target "$TARGET"

echo; echo "== Train + show the model table (regenerates the model locally; do NOT push it) =="
python -m engine.ml.bakeoff data/dataset/deltas.csv --holdout-extensions 0.1   # 10% of extensions stay unseen

echo
echo "=================================================================="
echo " DONE — $TARGET new extensions captured. To send the results back:"
echo
echo "   git checkout mac-captures           # (or: git checkout -b mac-captures-scale)"
echo "   bash scripts/scale_stage.sh         # stages deltas.csv + every COMPLETE amo_* folder"
echo "   git commit -m 'Mac: +$TARGET real extensions (benign + 4 families + evasion)'"
echo "   git push -u origin HEAD"
echo
echo " Do NOT git add anything under data/real/ or out/ (third-party code / scratch)."
echo "=================================================================="
