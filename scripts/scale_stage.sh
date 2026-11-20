#!/usr/bin/env bash
# scale_stage.sh — stage the capture results for a commit. Never commits, never pushes.
#
# Stages exactly what the runbooks say to push — data/dataset/deltas.csv and the
# data/dataset/captured/amo_* folders — but safely at the scale of thousands of folders:
#   * only COMPLETE folders (v1.trace.json + v2.trace.json + label.json); a half-finished or
#     failed folder (no label.json) is left out, it carries no dataset row anyway;
#   * any folder holding a file over 50 MB is left out and listed (GitHub rejects >100 MB and
#     warns >50 MB);
#   * paths are passed to git through a file, so ~16,000 folders cannot overflow the shell's
#     argument limit (a plain `git add data/dataset/captured/amo_*` can, at this size).
#
# Safe to run while a capture is running (folders appear atomically) and as often as you like.
#
# Usage:  bash scripts/scale_stage.sh

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

LIST="$(mktemp)"
BIG="$(mktemp)"
trap 'rm -f "$LIST" "$BIG"' EXIT

find data/dataset/captured -maxdepth 2 -type f -size +50M > "$BIG"

echo "data/dataset/deltas.csv" > "$LIST"
complete=0; incomplete=0; big=0
for d in data/dataset/captured/amo_*/; do
  d="${d%/}"
  [ -d "$d" ] || continue
  if [ ! -f "$d/v1.trace.json" ] || [ ! -f "$d/v2.trace.json" ] || [ ! -f "$d/label.json" ]; then
    incomplete=$((incomplete + 1)); continue
  fi
  if [ -s "$BIG" ] && grep -qF "$d/" "$BIG"; then
    big=$((big + 1)); echo "  left out (a file >50 MB): $d"; continue
  fi
  echo "$d" >> "$LIST"
  complete=$((complete + 1))
done

git add --pathspec-from-file="$LIST" || exit 1

echo
echo "Staged deltas.csv + $complete complete amo_* folders."
[ "$incomplete" -gt 0 ] && echo "Left out $incomplete incomplete folder(s) (no label.json: failed/unfinished, no dataset row)."
[ "$big" -gt 0 ] && echo "Left out $big folder(s) with a file >50 MB (see above)."
echo
echo "Check that ONLY data/dataset/ is staged (nothing under data/real/ or out/):"
git diff --cached --name-only | awk -F/ '{print $1"/"$2"/"$3}' | sort | uniq -c
echo
echo "Next:  git commit -m 'Mac: scaled real dataset'   &&   git push -u origin HEAD"
