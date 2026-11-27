"""Scale the REAL behavioural dataset with ~2,000 NEW Firefox extensions — resumable + checkpointed.

`scripts/capture_all.sh` captured the top AMO extensions (its crawl returns at most 50 slugs,
because the AMO search API serves 50 per page and `amo_top_slugs` reads only page 1). This
driver continues *past* that set, down the popularity list, and captures each NEW extension
with exactly the same recipe and output layout:

    data/dataset/captured/amo_<slug>/                       real benign update   (source amo-firefox)
    data/dataset/captured/amo_<slug>_mal_<family>/          4 plain families     (amo-firefox-weaponised)
    data/dataset/captured/amo_<slug>_mal_<family>_evasion/  3 evasion families

so `engine.batch`, `engine.ml.bakeoff`, `experiments.real_behavioural_eval` and the git push
instructions all pick the new rows up with no change.

Guarantees
----------
* **Never re-captures or overwrites existing data.** Every slug that already has any
  `amo_<slug>*` folder (and every slug in the original `data/real/amo/` pool) is excluded up
  front. A capture is staged under `out/` and moved into `data/dataset/captured/` with one
  atomic rename, and only if the destination does not exist — a folder is either absent or
  complete, never half-written. Folders made by this tool carry `"collection": "amo-scale"` in
  their `label.json`, so ownership is recoverable from disk alone.
* **Resumable.** Ctrl-C (or a closed terminal) kills the in-flight captures, saves the ledger,
  writes a dataset checkpoint and stops. Re-running the same command skips every finished
  extension and every finished family of a half-done one.
* **Checkpointed.** `data/dataset/deltas.csv` is rebuilt every CHUNK finished extensions (and on
  Ctrl-C and at the end). It is written to a temp file and atomically swapped in, and a rebuild
  that would *shrink* the table is refused. The pre-scale table is backed up once to
  `out/scale-backup/deltas.before-scale.csv`.
* **Unattended-safe.** Each capture runs in its own subprocess with a timeout, so one hanging
  extension cannot stall a multi-day run; a circuit breaker stops the run (without marking
  anything failed) if Firefox or the network is broken rather than burning the candidate list.

Run (normally via scripts/capture_scale.sh):
    python -m experiments.scale_amo_capture run --target 2000 --chunk 10 --workers 1
    python -m experiments.scale_amo_capture status
    python -m experiments.scale_amo_capture rebuild
"""

from __future__ import annotations

import argparse
import csv
import errno
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

CAPTURED = Path("data/dataset/captured")
LEGACY_AMO = Path("data/real/amo")            # the original capture_all.sh pool (excluded)
STATE_DIR = Path("data/real/amo_scale")       # git-ignored (data/real/*): ledger + downloads
SCRATCH = Path("out")                         # git-ignored; holds the three folders below
WORK_NAME = "ff-work-scale"                   # per-extension instrumented/weaponised copies
LOGS_NAME = "scale-logs"                      # one log per extension
BACKUP_NAME = "scale-backup"                  # pre-scale deltas.csv + rebuild temp files
DATASET = Path("data/dataset/deltas.csv")

#: Marker written into every label.json this tool creates (ownership survives a lost ledger).
COLLECTION = "amo-scale"

# Same recipe as scripts/capture_all.sh: the 4 families with a content-script component
# (they run even on an MV2 extension whose background is preserved), and 3 with evasion.
PLAIN_FAMILIES = ["history_exfil", "ad_affiliate", "cookie_theft", "credential_theft"]
EVASION_FAMILIES = ["history_exfil", "ad_affiliate", "cookie_theft"]

# The same synthetic-part parameters capture_all.sh rebuilds with, so the table is identical
# in everything except the new real rows.
BATCH_EXTENSIONS, BATCH_UPDATES, BATCH_SEED = 250, 4, 1234

SEARCH_API = "https://addons.mozilla.org/api/v5/addons/search/"
PAGE_SIZE = 50                 # AMO's maximum page size
MAX_PAGE = 600                 # AMO serves at most 600 pages (30,000 results) per query

TRACE_FILES = ("v1.trace.json", "v2.trace.json", "label.json")

# Exit codes of the `_step` subprocess.
RC_OK, RC_ERROR, RC_INELIGIBLE, RC_CAPTURE_FAILED, RC_TRANSIENT, RC_EXISTS, RC_NO_BASE = \
    0, 1, 3, 4, 5, 6, 7
RC_TIMEOUT, RC_INTERRUPTED = -100, -200

FINAL_STATES = {"done", "partial", "failed", "ineligible", "skipped_existing", "conflict"}
USABLE_STATES = {"done", "partial"}


# --------------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------------

def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _complete(dest: Path) -> bool:
    return all((dest / f).exists() for f in TRACE_FILES)


def _tag(fam: str, evasion: bool) -> str:
    # Same rule as experiments.capture_weaponised_behavioural._tag (kept local so this module
    # imports nothing heavy in the parent process).
    return f"{fam}_evasion" if evasion else fam


def expected_folders(slug: str, plain=PLAIN_FAMILIES, evasion=EVASION_FAMILIES) -> list[str]:
    names = [f"amo_{slug}"]
    names += [f"amo_{slug}_mal_{_tag(f, False)}" for f in plain]
    names += [f"amo_{slug}_mal_{_tag(f, True)}" for f in evasion]
    return names


# --------------------------------------------------------------------------------------------
# Version-chain + fitted-injection plan (50k scale-up). A plan is DATA-DEPENDENT (it needs the
# downloaded manifest and version list), so it is generated once in `step_prepare`, persisted
# in the ledger entry as e["want"] (the expected folder names), and read back by `reconcile`.
# When chain==2 and not fitted, the plan equals expected_folders() exactly, so the default
# path and every pre-chain capture stay byte-for-byte valid.
# --------------------------------------------------------------------------------------------

def benign_pair_folders(slug: str, n_pairs: int) -> list[str]:
    """Folder names for *n_pairs* consecutive benign pairs of a version chain.

    The newest pair keeps the bare ``amo_<slug>`` name (so a pre-chain capture is still the
    newest pair); each older pair gets an ``__c<i>`` suffix.
    """
    names = [f"amo_{slug}"]
    names += [f"amo_{slug}__c{i}" for i in range(1, max(1, n_pairs))]
    return names[:max(1, n_pairs)]


def mal_folder(slug: str, spec: dict, index: int) -> str:
    """Folder name for one fitted malicious variant. The chain index keeps a repeated
    family unique across the chain; a single occurrence keeps the plain ``_mal_<tag>`` name
    so it matches the pre-fitted recipe."""
    tag = _tag(spec["family"], spec.get("evasion", False))
    return f"amo_{slug}_mal_{tag}" if index == 0 else f"amo_{slug}_mal_{tag}__c{index}"


def build_plan(slug: str, manifest: dict, versions: list[str], *, chain: int,
               mal_per_ext: int, fitted: bool, category: str | None = None,
               plain=PLAIN_FAMILIES, evasion=EVASION_FAMILIES) -> dict:
    """Return a deterministic capture plan for one extension.

    ``{"benign": [pair folder names], "mal": [{folder, version_idx, family, evasion,
    obfuscated, collector}]}``. Deterministic in the slug, so a re-run reproduces it.
    With ``chain==2 and not fitted`` the plan reproduces the legacy 1-benign + 7-mal recipe.
    """
    n_versions = len(versions)
    n_pairs = max(1, min(chain, n_versions) - 1) if n_versions >= 2 else 1
    benign = benign_pair_folders(slug, n_pairs)

    if not fitted:
        specs = ([{"family": f, "evasion": False} for f in plain]
                 + [{"family": f, "evasion": True} for f in evasion])
        mal = []
        for s in specs:
            mal.append({"folder": mal_folder(slug, s, 0), "version_idx": 0,
                        "family": s["family"], "evasion": s["evasion"],
                        "obfuscated": False, "collector": None})
        return {"benign": benign, "mal": mal}

    from engine.weaponiser.selection import choose_variants, stable_seed
    specs = choose_variants(manifest, mal_per_ext, stable_seed(slug, "mal"), category=category)
    # Spread variants across the chain's versions (newest first), and disambiguate a repeated
    # family with the per-family occurrence index so folder names stay unique.
    seen: dict[str, int] = {}
    mal = []
    for i, s in enumerate(specs):
        tag = _tag(s["family"], s.get("evasion", False))
        occ = seen.get(tag, 0)
        seen[tag] = occ + 1
        mal.append({"folder": mal_folder(slug, s, occ), "version_idx": i % max(1, n_pairs),
                    "family": s["family"], "evasion": s["evasion"],
                    "obfuscated": s["obfuscated"], "collector": s["collector"],
                    "send_mode": s.get("send_mode")})
    return {"benign": benign, "mal": mal}


def plan_folders(plan: dict) -> list[str]:
    """All expected folder names for a persisted plan (benign pairs + malicious variants)."""
    return list(plan.get("benign", [])) + [m["folder"] for m in plan.get("mal", [])]


def want_folders(slug: str, e: dict, plain=PLAIN_FAMILIES, evasion=EVASION_FAMILIES) -> list[str]:
    """Expected folders for a ledger entry: its persisted plan, else the legacy recipe.

    The plan lives in the entry's downloaded-pair record (``e["pair"]["plan"]``), written by
    step_prepare_chain; entries with no plan (every pre-chain extension) fall back to the
    fixed recipe, so they stay valid.
    """
    plan = e.get("plan") or (e.get("pair") or {}).get("plan")
    if plan:
        return plan_folders(plan)
    return expected_folders(slug, plain, evasion)


def slug_of_folder(name: str) -> str | None:
    """`amo_<slug>` / `amo_<slug>_mal_<tag>` / `amo_<slug>__c<i>` -> `<slug>`.

    Returns None for non-AMO folders. The ``__c<i>`` suffix marks an extra benign pair
    from a version chain (chain index i >= 1); the newest pair keeps the bare ``amo_<slug>``
    name so pre-chain captures stay valid. As with the existing ``_mal_`` split, a real
    slug literally ending in ``__c<digits>`` would be misread — AMO slugs almost never do,
    and the chosen token is deliberately distinctive.
    """
    if not name.startswith("amo_"):
        return None
    core = name[4:].split("_mal_")[0]
    core = re.sub(r"__c\d+$", "", core)
    return core or None


def _read_label(folder: Path) -> dict:
    try:
        return json.loads((folder / "label.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def scan_captured(captured: Path) -> tuple[set[str], set[str]]:
    """Return (slugs with ANY pre-existing folder, slugs owned by this tool).

    A slug is "ours" only if every one of its folders carries our collection marker; a single
    folder made by anything else (capture_all.sh, an older run, a half-written folder with no
    label) makes the whole slug pre-existing, so it is never touched.
    """
    foreign, ours = set(), set()
    if not captured.exists():
        return foreign, ours
    for d in captured.iterdir():
        if not d.is_dir():
            continue
        slug = slug_of_folder(d.name)
        if slug is None:
            continue
        if _read_label(d).get("collection") == COLLECTION:
            ours.add(slug)
        else:
            foreign.add(slug)
    return foreign, ours - foreign


def legacy_slugs(legacy_amo: Path = LEGACY_AMO) -> set[str]:
    """Every slug of the original top-N pool (pairs.json + downloaded folders)."""
    out: set[str] = set()
    pj = legacy_amo / "pairs.json"
    if pj.exists():
        try:
            out |= {p.get("slug") for p in json.loads(pj.read_text(encoding="utf-8")) if p.get("slug")}
        except Exception:
            pass
    if legacy_amo.exists():
        out |= {d.name for d in legacy_amo.iterdir() if d.is_dir()}
    return out


def _atomic_write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _csv_rows(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open(newline="", encoding="utf-8") as fh:
        return max(0, sum(1 for _ in csv.reader(fh)) - 1)


def publish(stage: Path, dest: Path) -> bool:
    """Move a finished capture into the dataset with one atomic rename. Never overwrites."""
    if dest.exists():
        return False
    # The captured/ root may not exist yet on a fresh run (a brand-new --captured dir), and
    # os.rename raises ENOENT when the destination's parent is missing. Create it first.
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.rename(stage, dest)
        return True
    except OSError as exc:
        if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
            return False
        if exc.errno != errno.EXDEV:
            raise
    # Different filesystem (unusual): copy the traces first and label.json LAST — every
    # reader treats a folder without label.json as incomplete.
    dest.mkdir(parents=True, exist_ok=False)
    for f in ("v1.trace.json", "v2.trace.json", "label.json"):
        shutil.copy2(stage / f, dest / f)
    shutil.rmtree(stage, ignore_errors=True)
    return True


# --------------------------------------------------------------------------------------------
# Dataset checkpoint
# --------------------------------------------------------------------------------------------

def checkpoint(captured: Path = CAPTURED, dataset: Path = DATASET, quiet: bool = False,
               scratch: Path = SCRATCH) -> dict:
    """Rebuild deltas.csv from synthetic + ALL captured pairs; atomic, never shrinks."""
    from engine.batch import build
    tmp = scratch / BACKUP_NAME / "deltas.rebuild.tmp.csv"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    summary = build(BATCH_EXTENSIONS, BATCH_UPDATES, BATCH_SEED,
                    captured_dir=str(captured), out=str(tmp))
    old = _csv_rows(dataset)
    if summary["rows"] < old:
        rejected = tmp.parent / "deltas.rejected.csv"
        os.replace(tmp, rejected)
        _say(f"[checkpoint] REFUSED: rebuild has {summary['rows']} rows < current {old}; "
             f"{dataset} left untouched (rejected table at {rejected}).")
        return {**summary, "written": False}
    dataset.parent.mkdir(parents=True, exist_ok=True)
    os.replace(tmp, dataset)
    if not quiet:
        _say(f"[checkpoint] {dataset}: {summary['rows']} rows · {summary['extensions']} "
             f"extensions · labels {summary['labels']}")
    return {**summary, "written": True}


# --------------------------------------------------------------------------------------------
# Candidate crawl (parent process)
# --------------------------------------------------------------------------------------------

def _http_json(url: str, tries: int = 4) -> dict:
    from engine.collector.amo import _get
    delay = 5
    for attempt in range(tries):
        try:
            return json.loads(_get(url))
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == tries - 1:
                raise
        time.sleep(delay)
        delay *= 3
    raise RuntimeError("unreachable")


def crawl_page(state: dict, exclude: set[str]) -> int:
    """Fetch the next AMO popularity page into the candidate list. Returns slugs added."""
    cand = state["candidates"]
    page = cand["next_page"]
    if page > MAX_PAGE:
        cand["exhausted"] = True
        return 0
    url = (f"{SEARCH_API}?app=firefox&type=extension&sort=users"
           f"&page_size={PAGE_SIZE}&page={page}")
    data = _http_json(url)
    results = data.get("results", [])
    added = 0
    for i, a in enumerate(results):
        slug = a.get("slug")
        if not slug or slug in state["ext"] or a.get("is_disabled"):
            continue
        name = a.get("name")
        if isinstance(name, dict):
            name = name.get("en-US") or next(iter(name.values()), "")
        entry = {"rank": (page - 1) * PAGE_SIZE + i + 1, "users": a.get("average_daily_users"),
                 "name": name or "", "guid": a.get("guid"), "status": "pending",
                 "attempts": 0, "net_errors": 0}
        if slug in exclude:
            entry["status"] = "skipped_existing"
        else:
            added += 1
        state["ext"][slug] = entry
        cand["order"].append(slug)
    cand["next_page"] = page + 1
    if not results or not data.get("next"):
        cand["exhausted"] = True
    return added


# --------------------------------------------------------------------------------------------
# State / ledger
# --------------------------------------------------------------------------------------------

class Ctx:
    def __init__(self, args):
        self.captured = Path(args.captured)
        self.state_dir = Path(args.state_dir)
        self.state_path = self.state_dir / "state.json"
        self.dataset = Path(args.dataset)
        self.target = args.target
        self.chunk = max(1, args.chunk)
        self.workers = max(1, args.workers)
        self.step_timeout = args.step_timeout
        self.plain = list(args.plain_families)
        self.evasion = list(args.evasion_families)
        # 50k scale-up knobs. Defaults reproduce the legacy 1-benign + 7-mal recipe exactly,
        # so an existing run and every test are unchanged unless these are passed.
        self.chain = max(2, getattr(args, "chain", 2))
        self.mal_per_ext = getattr(args, "mal_per_ext", None) or (len(self.plain) + len(self.evasion))
        self.fitted = bool(getattr(args, "fitted", False))
        self.browser = getattr(args, "browser", "firefox") or "firefox"
        self.headless = not args.show
        self.prune = args.prune_sources
        self.rebuild = not args.no_rebuild
        self.extra_exclude = [Path(p) for p in (args.extra_exclude_dir or [])]
        self.scratch = Path(args.scratch_dir)
        self.work_root = self.scratch / WORK_NAME
        self.logs = self.scratch / LOGS_NAME
        self.backup = self.scratch / BACKUP_NAME / "deltas.before-scale.csv"
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.active: dict[int, subprocess.Popen] = {}
        self.deferred: set[str] = set()      # download hiccup this session: retry next run
        self.crawl_error: str | None = None


def load_state(ctx: Ctx) -> dict:
    if ctx.state_path.exists():
        return json.loads(ctx.state_path.read_text(encoding="utf-8"))
    return {"version": 1, "created": _now(), "preexisting_slugs": [],
            "candidates": {"next_page": 1, "exhausted": False, "order": []}, "ext": {},
            "checkpoints": []}


def save_state(ctx: Ctx, state: dict) -> None:
    state["updated"] = _now()
    _atomic_write_json(ctx.state_path, state)


def exclusion_set(ctx: Ctx) -> tuple[set[str], set[str]]:
    foreign, ours = scan_captured(ctx.captured)
    for extra in ctx.extra_exclude:
        f2, o2 = scan_captured(extra)
        foreign |= f2 | o2
    excl = foreign | legacy_slugs()
    return excl - ours, ours


def reconcile(ctx: Ctx, state: dict) -> None:
    """Make the ledger agree with the disk (the disk is the source of truth)."""
    excl, ours = exclusion_set(ctx)
    if not state["preexisting_slugs"]:
        state["preexisting_slugs"] = sorted(excl)
    for slug in ours:                       # ledger lost / older than the disk: adopt
        state["ext"].setdefault(slug, {"rank": None, "users": None, "name": "",
                                       "status": "pending", "attempts": 0, "net_errors": 0})
    for slug, e in state["ext"].items():
        if slug in excl and e["status"] not in FINAL_STATES:
            e["status"] = "skipped_existing"
        if slug in ours and e["status"] in ("skipped_existing",):
            e["status"] = "pending"
        wf = want_folders(slug, e, ctx.plain, ctx.evasion)
        want = len(wf)
        n = sum(_complete(ctx.captured / f) for f in wf)
        e["complete"] = n
        if e["status"] in ("pending", "done", "partial", "failed") and n == want:
            e["status"] = "done"             # incl. adopted from disk after a lost ledger
        if e["status"] == "done" and n < want:
            e["status"] = "pending"          # families added later, or a folder deleted


def counts(state: dict) -> dict:
    c: dict[str, int] = {}
    for e in state["ext"].values():
        c[e["status"]] = c.get(e["status"], 0) + 1
    return c


def usable(state: dict) -> int:
    return sum(1 for e in state["ext"].values() if e["status"] in USABLE_STATES)


# --------------------------------------------------------------------------------------------
# Running one step in a killable subprocess
# --------------------------------------------------------------------------------------------

def run_step(ctx: Ctx, slug: str, argv: list[str], timeout: float) -> int:
    if ctx.stop.is_set():
        return RC_INTERRUPTED
    ctx.logs.mkdir(parents=True, exist_ok=True)
    log = ctx.logs / f"{slug}.log"
    cmd = [sys.executable, "-m", "experiments.scale_amo_capture", "_step", *argv]
    if not ctx.headless:
        cmd.append("--show")
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"\n===== {_now()}  {' '.join(argv)}\n")
        fh.flush()
        env = dict(os.environ, PYTHONWARNINGS="ignore")
        # Own session: Ctrl-C reaches only the parent, which then kills each step's whole
        # process group (python + geckodriver + Firefox) deliberately.
        p = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=str(REPO),
                             env=env, start_new_session=True)
        with ctx.lock:
            ctx.active[p.pid] = p
        if ctx.stop.is_set():                # Ctrl-C landed while we were starting it
            _kill_group(p)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_group(p)
            fh.write(f"===== TIMEOUT after {timeout:.0f}s — killed\n")
            rc = RC_TIMEOUT
        finally:
            with ctx.lock:
                ctx.active.pop(p.pid, None)
        if ctx.stop.is_set() and rc != RC_OK:
            return RC_INTERRUPTED
        return rc


def _kill_group(p: subprocess.Popen) -> None:
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        p.wait(timeout=30)
    except Exception:
        pass


def kill_all(ctx: Ctx) -> None:
    with ctx.lock:
        procs = list(ctx.active.values())
    for p in procs:
        _kill_group(p)


# --------------------------------------------------------------------------------------------
# One extension, end to end (runs in a worker thread of the parent)
# --------------------------------------------------------------------------------------------

def _pair_ok(pair: dict | None) -> bool:
    return bool(pair) and all((Path(pair[k]) / "manifest.json").exists() for k in ("v1_dir", "v2_dir"))


def _process_extension_chain(ctx: Ctx, slug: str, entry: dict) -> dict:
    """Chain + fitted path: capture each of the N newest versions once, publish N-1 real
    benign pairs, then inject the fitted malicious variants (reusing the cached benign
    traces as baselines). Each capture is its own killable subprocess, as in the legacy path.
    """
    work = ctx.work_root / slug
    steps: dict[str, str] = {}
    sd = str(ctx.state_dir)

    def attempt(name: str, argv: list[str], timeout: float, tries: int = 2) -> int:
        rc = RC_ERROR
        for _ in range(tries):
            rc = run_step(ctx, slug, argv, timeout)
            if rc in (RC_OK, RC_INTERRUPTED, RC_EXISTS, RC_INELIGIBLE, RC_NO_BASE):
                break
        steps[name] = {RC_OK: "ok", RC_TIMEOUT: "timeout", RC_EXISTS: "exists"}.get(rc, f"rc{rc}")
        return rc

    # 1. download the chain + build/persist the plan
    pair = entry.get("pair")
    if not (_pair_ok(pair) and pair.get("plan") and pair.get("version_dirs")):
        argv = ["prepare_chain", "--slug", slug, "--state-dir", sd,
                "--chain", str(ctx.chain), "--mal-per-ext", str(ctx.mal_per_ext)]
        if ctx.fitted:
            argv.append("--fitted")
        rc = run_step(ctx, slug, argv, timeout=max(600, ctx.step_timeout))
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted"}
        if rc == RC_INELIGIBLE:
            return {"status": "ineligible", "reason": _last_log_line(ctx, slug)}
        if rc != RC_OK:
            return {"status": "transient", "reason": f"prepare_chain rc={rc}"}
        pair = json.loads((ctx.state_dir / "downloads" / slug / "pair.json").read_text(encoding="utf-8"))

    plan = pair["plan"]
    common = ["--slug", slug, "--captured", str(ctx.captured), "--work", str(work),
              "--state-dir", sd, "--browser", ctx.browser]
    n_versions = len(pair["version_dirs"])

    # 2. capture every chain version once (skips any already cached)
    for i in range(n_versions):
        rc = attempt(f"v{i}", ["capver", *common, "--idx", str(i),
                               "--version-dir", pair["version_dirs"][i]], ctx.step_timeout)
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted", "pair": pair}

    # 3. publish all benign pairs from the cache (no capture)
    if any(not _complete(ctx.captured / f) for f in plan["benign"]):
        rc = attempt("assemble", ["assemble", *common], ctx.step_timeout)
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted", "pair": pair}
        if rc == RC_EXISTS:
            return {"status": "conflict", "pair": pair, "steps": steps}

    # 4. fitted malicious variants (reuse the cached baseline for each version)
    for mi, spec in enumerate(plan["mal"]):
        if _complete(ctx.captured / spec["folder"]):
            continue
        rc = attempt(spec["folder"].split("_mal_")[-1],
                     ["malv", *common, "--mal-idx", str(mi)], ctx.step_timeout)
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted", "pair": pair}
        if rc == RC_EXISTS:
            return {"status": "conflict", "pair": pair, "steps": steps}

    names = plan_folders(plan)
    n = sum(_complete(ctx.captured / f) for f in names)
    leaks = []
    for f in (m["folder"] for m in plan["mal"]):
        lab = _read_label(ctx.captured / f)
        if lab:
            leaks.append(int(lab.get("collector_leak_events", 0) or 0))
    shutil.rmtree(work, ignore_errors=True)
    if ctx.prune:
        shutil.rmtree(ctx.state_dir / "downloads" / slug, ignore_errors=True)
        pair = None
    status = "done" if n == len(names) else ("partial" if n else "failed")
    return {"status": status, "pair": pair, "steps": steps, "complete": n,
            "expected": len(names), "leaks": leaks}


def process_extension(ctx: Ctx, slug: str, entry: dict) -> dict:
    """Capture one extension; every result carries the seconds spent (even if interrupted)."""
    t0 = time.monotonic()
    res = _process_extension(ctx, slug, entry)
    res["secs"] = round(time.monotonic() - t0, 1)
    return res


def _process_extension(ctx: Ctx, slug: str, entry: dict) -> dict:
    if ctx.fitted or ctx.chain > 2:
        return _process_extension_chain(ctx, slug, entry)
    work = ctx.work_root / slug
    steps: dict[str, str] = {}

    def attempt(name: str, argv: list[str], timeout: float, tries: int = 2) -> int:
        rc = RC_ERROR
        for _ in range(tries):
            rc = run_step(ctx, slug, argv, timeout)
            if rc in (RC_OK, RC_INTERRUPTED, RC_EXISTS, RC_INELIGIBLE):
                break
        steps[name] = {RC_OK: "ok", RC_TIMEOUT: "timeout", RC_EXISTS: "exists"}.get(rc, f"rc{rc}")
        return rc

    # 1. download + unpack the two most recent versions (same pair rule as engine.collector.amo)
    pair = entry.get("pair")
    if not _pair_ok(pair):
        rc = run_step(ctx, slug, ["prepare", "--slug", slug, "--state-dir", str(ctx.state_dir)],
                      timeout=max(600, ctx.step_timeout))
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted"}
        if rc == RC_INELIGIBLE:
            return {"status": "ineligible", "reason": _last_log_line(ctx, slug)}
        if rc != RC_OK:
            return {"status": "transient", "reason": f"prepare rc={rc}"}
        pair = json.loads((ctx.state_dir / "downloads" / slug / "pair.json").read_text(encoding="utf-8"))

    common = ["--slug", slug, "--captured", str(ctx.captured), "--work", str(work)]

    # 2. real benign update (v1 -> v2)
    if not _complete(ctx.captured / f"amo_{slug}"):
        rc = attempt("benign", ["benign", *common, "--v1", pair["v1_dir"], "--v2", pair["v2_dir"]],
                     timeout=2 * ctx.step_timeout)
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted", "pair": pair}
        if rc == RC_EXISTS:
            return {"status": "conflict", "pair": pair, "steps": steps}

    # 3. weaponised: one real-v2 baseline, then every missing family
    todo = [(f, False) for f in ctx.plain] + [(f, True) for f in ctx.evasion]
    todo = [(f, ev) for f, ev in todo
            if not _complete(ctx.captured / f"amo_{slug}_mal_{_tag(f, ev)}")]
    if todo:
        rc = attempt("baseline", ["baseline", *common, "--v2", pair["v2_dir"]], ctx.step_timeout)
        if rc == RC_INTERRUPTED:
            return {"status": "interrupted", "pair": pair}
        if rc == RC_OK:
            for fam, ev in todo:
                argv = ["mal", *common, "--v2", pair["v2_dir"], "--family", fam]
                if ev:
                    argv.append("--evasion")
                rc = attempt(_tag(fam, ev), argv, ctx.step_timeout)
                if rc == RC_INTERRUPTED:
                    return {"status": "interrupted", "pair": pair}
                if rc == RC_EXISTS:
                    return {"status": "conflict", "pair": pair, "steps": steps}

    names = expected_folders(slug, ctx.plain, ctx.evasion)
    n = sum(_complete(ctx.captured / f) for f in names)
    leaks = []
    for f in names[1:]:
        lab = _read_label(ctx.captured / f)
        if lab:
            leaks.append(int(lab.get("collector_leak_events", 0) or 0))
    shutil.rmtree(work, ignore_errors=True)        # never keep third-party / weaponised source
    if ctx.prune:
        shutil.rmtree(ctx.state_dir / "downloads" / slug, ignore_errors=True)
        pair = None
    status = "done" if n == len(names) else ("partial" if n else "failed")
    return {"status": status, "pair": pair, "steps": steps, "complete": n,
            "expected": len(names), "leaks": leaks}


def _last_log_line(ctx: Ctx, slug: str) -> str:
    try:
        lines = [l for l in (ctx.logs / f"{slug}.log").read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.startswith("=====")]
        return lines[-1][:160] if lines else ""
    except Exception:
        return ""


# --------------------------------------------------------------------------------------------
# The run loop (parent)
# --------------------------------------------------------------------------------------------

def _acquire_lock(state_dir: Path):
    state_dir.mkdir(parents=True, exist_ok=True)
    fh = (state_dir / ".run.lock").open("w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("Another scale run is already active on this machine (or still shutting down). "
              "Wait for it to finish, then re-run.", file=sys.stderr)
        sys.exit(2)
    fh.write(str(os.getpid()))
    fh.flush()
    return fh


def _preflight() -> None:
    try:
        import selenium  # noqa: F401
    except ImportError:
        sys.exit("selenium is not installed — run: source .venv/bin/activate && "
                 "pip install -r requirements.txt")
    if sys.platform == "darwin" and not any(
            p.exists() for p in (Path("/Applications/Firefox.app"),
                                 Path.home() / "Applications" / "Firefox.app")):
        sys.exit("Firefox not found at /Applications/Firefox.app — run: brew install --cask firefox")


def _fmt_h(seconds: float) -> str:
    total = int(seconds)
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m:02d}m" if h else f"{m}m{s:02d}s"


def _say(*parts) -> None:
    """print() that never raises (the terminal may be gone after a SIGHUP)."""
    try:
        print(*parts, flush=True)
    except (OSError, ValueError):
        pass


def next_candidate(ctx: Ctx, state: dict, busy: set[str], excl: set[str]) -> str | None:
    skip = busy | ctx.deferred
    while True:
        for slug in state["candidates"]["order"]:
            e = state["ext"][slug]
            if e["status"] != "pending" or slug in skip:
                continue
            if slug in excl:
                e["status"] = "skipped_existing"
                continue
            return slug
        # Ledger-adopted slugs (no rank) that are still pending.
        for slug, e in state["ext"].items():
            if e["status"] == "pending" and slug not in skip and slug not in excl \
                    and slug not in state["candidates"]["order"]:
                return slug
        if state["candidates"]["exhausted"] or ctx.crawl_error:
            return None
        try:
            crawl_page(state, excl)
        except Exception as exc:  # noqa: BLE001 - AMO unreachable: finish in-flight work, stop
            ctx.crawl_error = f"{type(exc).__name__}: {exc}"
            _say(f"[scale] could not fetch the next AMO page ({ctx.crawl_error})")
            return None
        save_state(ctx, state)


def run(ctx: Ctx, retry_failed: bool = False) -> int:
    lock = _acquire_lock(ctx.state_dir)  # noqa: F841 - held for the life of the process
    _preflight()
    state = load_state(ctx)
    reconcile(ctx, state)
    if retry_failed:
        for e in state["ext"].values():
            if e["status"] in ("failed", "partial"):
                e["status"], e["attempts"], e["net_errors"] = "pending", 0, 0
    save_state(ctx, state)

    if ctx.rebuild and ctx.dataset.exists() and not ctx.backup.exists():
        ctx.backup.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ctx.dataset, ctx.backup)
        _say(f"[scale] backed up the pre-scale dataset -> {ctx.backup}")

    _say(f"[scale] {_now()}  target {ctx.target} NEW extensions · {ctx.workers} worker(s) · "
         f"checkpoint every {ctx.chunk}")
    _say(f"[scale] excluded (already captured / original pool): "
         f"{len(state['preexisting_slugs'])} extensions")
    _say(f"[scale] progress so far: {usable(state)}/{ctx.target} usable · {counts(state)}")

    # A closed terminal (SIGHUP) or `kill` (SIGTERM) takes the same orderly path as Ctrl-C.
    # Ctrl-C is installed explicitly: a process started from a script's background job
    # inherits SIGINT as *ignored*, and the pause-and-resume contract must hold regardless.
    def _to_kbi(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, _to_kbi)
    signal.signal(signal.SIGHUP, _to_kbi)

    pool = ThreadPoolExecutor(max_workers=ctx.workers)
    inflight: dict = {}
    excl, _ = exclusion_set(ctx)
    t_session = time.monotonic()
    v = {"since_ckpt": 0, "session_done": 0, "dead": 0, "net": 0}
    dead_slugs: list[str] = []
    interrupted = False
    abort_reason = None

    def handle(slug: str, res: dict) -> None:
        e = state["ext"][slug]
        if res.get("pair"):
            e["pair"] = res["pair"]
        elif "pair" in res and res["pair"] is None:
            e.pop("pair", None)
        e["secs_total"] = round(e.get("secs_total", 0) + res.get("secs", 0), 1)
        st = res["status"]
        if st == "interrupted":
            return                                    # stays pending; resumes next run
        if st == "transient":
            # A download hiccup is not the extension's fault: defer it to the next run.
            e["net_errors"] = e.get("net_errors", 0) + 1
            ctx.deferred.add(slug)
            v["net"] += 1
            if e["net_errors"] >= 3:
                e["status"], e["reason"] = "failed", res.get("reason", "download kept failing")
            _say(f"[scale] {slug}: download problem ({res.get('reason')}); retried next run")
            return
        v["net"] = 0
        e["status"] = st
        e["attempts"] = e.get("attempts", 0) + 1
        for k in ("steps", "complete", "reason", "leaks", "secs"):
            if k in res:
                e[k] = res[k]
        e["finished_at"] = _now()
        if st == "failed":
            v["dead"] += 1
            dead_slugs.append(slug)
        elif st in USABLE_STATES:
            v["dead"] = 0
            dead_slugs.clear()
            v["session_done"] += 1
            v["since_ckpt"] += 1
        u = usable(state)
        eta = ""
        if v["session_done"]:
            per_ext = (time.monotonic() - t_session) / v["session_done"]   # wall s / usable ext
            eta = f" · ETA ~{_fmt_h(per_ext * max(0, ctx.target - u))}"
        if st in ("done", "partial", "failed"):
            lk = res.get("leaks") or []
            extra = (f" ({res.get('complete')}/{res.get('expected')} folders, payload leak "
                     f"seen in {sum(1 for x in lk if x)}/{len(lk)}, {_fmt_h(e['secs_total'])})")
        else:
            extra = f" ({res['reason']})" if res.get("reason") else ""
        _say(f"[scale] {u}/{ctx.target} · #{e.get('rank')} {slug}: {st.upper()}{extra}{eta}")

    def collect(block: bool) -> None:
        finished, _ = wait(list(inflight), timeout=None if block else 1.0,
                           return_when=FIRST_COMPLETED)
        for fut in finished:
            slug = inflight.pop(fut)
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001 - a bug for one ext must not sink the run
                res = {"status": "failed", "reason": f"{type(exc).__name__}: {exc}"}
            handle(slug, res)
            save_state(ctx, state)

    try:
        while True:
            if abort_reason is None and v["dead"] >= 5:
                abort_reason = ("5 extensions in a row failed completely — usually Firefox / "
                                "geckodriver is broken, not the extensions")
            if abort_reason is None and v["net"] >= 5:
                abort_reason = "downloads keep failing — AMO or the network is unreachable"
            if abort_reason:
                ctx.stop.set()                        # finish in-flight steps, start nothing new
            u = usable(state)
            while (not ctx.stop.is_set() and len(inflight) < ctx.workers
                   and u + len(inflight) < ctx.target):
                slug = next_candidate(ctx, state, set(inflight.values()), excl)
                if slug is None:
                    break
                e = state["ext"][slug]
                _say(f"[scale] start #{e.get('rank')} {slug}  ({e.get('users') or '?'} users)")
                inflight[pool.submit(process_extension, ctx, slug, dict(e))] = slug
            if not inflight:
                break
            collect(block=False)
            if v["since_ckpt"] >= ctx.chunk and ctx.rebuild:
                _do_checkpoint(ctx, state)
                v["since_ckpt"] = 0
    except KeyboardInterrupt:
        interrupted = True
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # don't let a 2nd Ctrl-C orphan Firefox
        _say("\n[scale] Ctrl-C — stopping the captures in progress (they resume next run) ...")
        ctx.stop.set()
        kill_all(ctx)
        while inflight:
            collect(block=True)
        signal.signal(signal.SIGINT, signal.default_int_handler)
    except BaseException:
        ctx.stop.set()
        kill_all(ctx)
        save_state(ctx, state)
        raise
    finally:
        pool.shutdown(wait=True)

    if abort_reason:
        for slug in dead_slugs:                       # un-fail them: nothing is lost
            state["ext"][slug]["status"] = "pending"
            state["ext"][slug]["attempts"] = 0
    save_state(ctx, state)

    if ctx.rebuild:
        try:
            _do_checkpoint(ctx, state)
        except KeyboardInterrupt:
            _say("[scale] checkpoint skipped (second Ctrl-C); the next run rebuilds it.")
    save_state(ctx, state)
    _say(f"[scale] {_now()}  usable {usable(state)}/{ctx.target} · {counts(state)}")

    if interrupted:
        _say("[scale] Paused. Re-run the SAME command to continue — nothing finished is redone.")
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGINT)           # exit "by Ctrl-C" so the wrapper stops too
    if abort_reason:
        _say(f"\n[scale] STOPPED: {abort_reason}. Check the newest logs in {ctx.logs}/ (and try "
             "`python -m experiments.firefox_spike`). Affected extensions were put back in the "
             "queue; re-run the same command when fixed.")
        return 3
    if usable(state) < ctx.target:
        if ctx.crawl_error:
            _say("[scale] Could not reach AMO for more candidates. Re-run later to continue.")
            return 5
        _say("[scale] AMO candidate list exhausted before the target was reached.")
        return 4
    return 0


def _do_checkpoint(ctx: Ctx, state: dict) -> None:
    s = checkpoint(ctx.captured, ctx.dataset, scratch=ctx.scratch)
    state.setdefault("checkpoints", []).append(
        {"at": _now(), "rows": s["rows"], "written": s["written"], "usable": usable(state)})
    state["checkpoints"] = state["checkpoints"][-50:]
    save_state(ctx, state)


# --------------------------------------------------------------------------------------------
# `_step` — the work done inside one subprocess
# --------------------------------------------------------------------------------------------

def _amo_retry(fn, tries=3):
    delay = 5
    for attempt in range(tries):
        try:
            return fn()
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == tries - 1:
                raise
        time.sleep(delay)
        delay *= 4


def step_prepare(slug: str, state_dir: Path) -> int:
    """Download + unpack the two most recent versions: <state>/downloads/<slug>/{v1,v2}.

    Same pair rule as engine.collector.amo.amo_consecutive_pairs (newest two listed versions).
    The version folders are named v1/v2 directly under <slug>/ so that, for an extension with
    no Gecko id, the capture's fallback ext_id is the slug for the benign AND weaponised rows.
    """
    from engine.collector.amo import amo_versions, download_version
    from engine.unpack.crx import unpack_extension

    base = state_dir / "downloads" / slug
    pj = base / "pair.json"
    if pj.exists():
        try:
            pair = json.loads(pj.read_text(encoding="utf-8"))
            if _pair_ok(pair):
                print(f"pair already downloaded: {pair['v1']} -> {pair['v2']}")
                return RC_OK
        except Exception:
            pass
    try:
        versions = _amo_retry(lambda: amo_versions(slug, page_size=5))
    except urllib.error.HTTPError as exc:
        print(f"version list HTTP {exc.code}")
        return RC_INELIGIBLE if exc.code in (401, 403, 404, 410, 451) else RC_TRANSIENT
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        print(f"network error: {exc}")
        return RC_TRANSIENT
    if len(versions) < 2:
        print("ineligible: fewer than two downloadable versions on AMO")
        return RC_INELIGIBLE
    newer, older = versions[0], versions[1]           # newest-first
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    try:
        x1 = _amo_retry(lambda: download_version(older["url"], base / "v1.xpi"))
        x2 = _amo_retry(lambda: download_version(newer["url"], base / "v2.xpi"))
    except urllib.error.HTTPError as exc:
        print(f"download HTTP {exc.code}")
        return RC_INELIGIBLE if exc.code in (401, 403, 404, 410, 451) else RC_TRANSIENT
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        print(f"network error: {exc}")
        return RC_TRANSIENT
    try:
        unpack_extension(x1, base / "v1")
        i2 = unpack_extension(x2, base / "v2")
    except Exception as exc:  # noqa: BLE001 - a malformed package is simply not usable
        print(f"ineligible: could not unpack ({type(exc).__name__}: {exc})")
        return RC_INELIGIBLE
    if not ((base / "v1" / "manifest.json").exists() and (base / "v2" / "manifest.json").exists()):
        print("ineligible: package has no manifest.json")
        return RC_INELIGIBLE
    pair = {"slug": slug, "source": "amo", "v1": older["version"], "v2": newer["version"],
            "v1_dir": str(base / "v1"), "v2_dir": str(base / "v2"),
            "mv": i2["manifest"].get("manifest_version"), "name": i2["manifest"].get("name")}
    _atomic_write_json(pj, pair)
    print(f"downloaded {older['version']} -> {newer['version']} (MV{pair['mv']})")
    return RC_OK


def _clean(path: Path) -> Path:
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def step_benign(slug, v1, v2, captured: Path, work: Path, headless: bool) -> int:
    from engine.sandbox.firefox_capture import capture_firefox
    from experiments.capture_amo_behavioural import SCENARIO

    dest = captured / f"amo_{slug}"
    if _complete(dest):
        return RC_OK
    if dest.exists():
        print(f"refusing to touch {dest}: it exists and was not made by this run")
        return RC_EXISTS
    stage = _clean(work / "stage_benign")
    t1 = capture_firefox(v1, SCENARIO, out_path=stage / "v1.trace.json",
                         work_dir=work / "v1", headless=headless)
    t2 = capture_firefox(v2, SCENARIO, out_path=stage / "v2.trace.json",
                         work_dir=work / "v2", headless=headless)
    (stage / "label.json").write_text(json.dumps({
        "label": "benign", "family": "", "obfuscated": False,
        "source": "amo-firefox", "collected_at": "", "collection": COLLECTION}), encoding="utf-8")
    if not publish(stage, dest):
        return RC_EXISTS
    for d in ("v1", "v2"):
        shutil.rmtree(work / d, ignore_errors=True)
    ev = {c: len(t1[c]) + len(t2[c]) for c in ("network", "dom", "storage", "api")}
    print(f"benign captured (v1+v2 events: {ev})")
    return RC_OK


def step_baseline(slug, v2, work: Path, headless: bool) -> int:
    from engine.features.schema import validate_trace
    from engine.sandbox.firefox_capture import capture_firefox
    from experiments.capture_weaponised_behavioural import SCENARIO

    out = work / "base.trace.json"
    if out.exists():
        try:
            validate_trace(json.loads(out.read_text(encoding="utf-8")))
            print("baseline already captured")
            return RC_OK
        except Exception:
            out.unlink()
    tmp = work / "base.partial.json"
    capture_firefox(v2, SCENARIO, out_path=tmp, work_dir=work / "base-work", headless=headless)
    os.replace(tmp, out)
    shutil.rmtree(work / "base-work", ignore_errors=True)
    print("baseline captured")
    return RC_OK


def step_mal(slug, v2, family, evasion, captured: Path, work: Path, headless: bool) -> int:
    from engine.features.schema import validate_trace
    from engine.sandbox.firefox_capture import capture_firefox
    from engine.weaponiser import weaponise
    from experiments.capture_weaponised_behavioural import SCENARIO

    tag = _tag(family, evasion)
    dest = captured / f"amo_{slug}_mal_{tag}"
    if _complete(dest):
        return RC_OK
    if dest.exists():
        print(f"refusing to touch {dest}: it exists and was not made by this run")
        return RC_EXISTS
    base_path = work / "base.trace.json"
    try:
        base_trace = validate_trace(json.loads(base_path.read_text(encoding="utf-8")))
    except Exception:
        print("no valid baseline trace")
        return RC_NO_BASE
    mal_src = work / f"mal_{tag}"            # parent folder name = slug (fallback ext_id)
    stage = _clean(work / f"stage_{tag}")
    try:
        weaponise(v2, mal_src, family=family, obfuscated=False, evasion=evasion)
        mal_trace = capture_firefox(mal_src, SCENARIO, out_path=stage / "v2.trace.json",
                                    work_dir=work / f"work_{tag}", headless=headless)
    finally:
        shutil.rmtree(mal_src, ignore_errors=True)
        shutil.rmtree(work / f"work_{tag}", ignore_errors=True)
    (stage / "v1.trace.json").write_text(json.dumps(base_trace, indent=2), encoding="utf-8")
    leaked = len(mal_trace["run"].get("collector_received", []))
    (stage / "label.json").write_text(json.dumps({
        "label": "malicious", "family": family, "obfuscated": False, "evasion": evasion,
        "source": "amo-firefox-weaponised", "collected_at": "",
        "collector_leak_events": leaked, "collection": COLLECTION}), encoding="utf-8")
    if not publish(stage, dest):
        return RC_EXISTS
    print(f"{tag} captured (collector leak events: {leaked})")
    return RC_OK


# --------------------------------------------------------------------------------------------
# Chain + fitted capture steps (50k scale-up). Each capture is still its own killable
# subprocess with its own timeout (the "a hang can't stall the run" guarantee). Each version
# is captured ONCE into work/traces/v<i>.trace.json; benign pairs and malicious baselines both
# reuse that cache, so there is no duplicate baseline capture.
# --------------------------------------------------------------------------------------------

def _trace_cache(work: Path, idx: int) -> Path:
    return work / "traces" / f"v{idx}.trace.json"


def _capture_fn(browser: str):
    """Return the capture callable for *browser*. Both share the args used here
    (unpacked_dir, scenario, out_path=, work_dir=, headless=)."""
    if browser == "chromium":
        from engine.sandbox.capture import capture
        return capture
    from engine.sandbox.firefox_capture import capture_firefox
    return capture_firefox


def step_prepare_chain(slug: str, state_dir: Path, chain: int, mal_per_ext: int,
                       fitted: bool) -> int:
    """Download the *chain* newest versions, unpack each, and persist a capture plan.

    pair.json gains ``version_dirs`` (newest-first) and ``plan`` (see build_plan), while
    keeping ``v1/v2/v1_dir/v2_dir`` = the newest pair so nothing else needs to change.
    """
    from engine.collector.amo import amo_versions, download_version
    from engine.unpack.crx import unpack_extension

    base = state_dir / "downloads" / slug
    pj = base / "pair.json"
    if pj.exists():
        try:
            pair = json.loads(pj.read_text(encoding="utf-8"))
            if _pair_ok(pair) and pair.get("plan") and pair.get("version_dirs"):
                print(f"chain already downloaded: {len(pair['version_dirs'])} versions")
                return RC_OK
        except Exception:
            pass
    try:
        versions = _amo_retry(lambda: amo_versions(slug, page_size=max(5, chain + 1)))
    except urllib.error.HTTPError as exc:
        print(f"version list HTTP {exc.code}")
        return RC_INELIGIBLE if exc.code in (401, 403, 404, 410, 451) else RC_TRANSIENT
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        print(f"network error: {exc}")
        return RC_TRANSIENT
    if len(versions) < 2:
        print("ineligible: fewer than two downloadable versions on AMO")
        return RC_INELIGIBLE

    use = versions[:chain]                     # newest-first
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    version_dirs, version_strs, manifest = [], [], {}
    for i, v in enumerate(use):
        try:
            xpi = _amo_retry(lambda v=v: download_version(v["url"], base / f"v{i}.xpi"))
            info = unpack_extension(xpi, base / f"v{i}")
        except urllib.error.HTTPError as exc:
            print(f"download HTTP {exc.code}")
            return RC_INELIGIBLE if exc.code in (401, 403, 404, 410, 451) else RC_TRANSIENT
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            print(f"network error: {exc}")
            return RC_TRANSIENT
        except Exception as exc:  # noqa: BLE001 - a malformed package: usable prefix only
            print(f"stopping chain at v{i}: could not unpack ({type(exc).__name__})")
            break
        if not (base / f"v{i}" / "manifest.json").exists():
            print(f"stopping chain at v{i}: no manifest.json")
            break
        version_dirs.append(str(base / f"v{i}"))
        version_strs.append(v["version"])
        if i == 0:
            manifest = info["manifest"]
    if len(version_dirs) < 2:
        print("ineligible: fewer than two usable versions after unpack")
        return RC_INELIGIBLE

    plan = build_plan(slug, manifest, version_strs, chain=len(version_dirs),
                      mal_per_ext=mal_per_ext, fitted=fitted)
    pair = {"slug": slug, "source": "amo",
            "v1": version_strs[1], "v2": version_strs[0],
            "v1_dir": version_dirs[1], "v2_dir": version_dirs[0],
            "version_dirs": version_dirs, "versions": version_strs,
            "mv": manifest.get("manifest_version"), "name": manifest.get("name"),
            "plan": plan}
    _atomic_write_json(pj, pair)
    print(f"downloaded {len(version_dirs)} versions (MV{pair['mv']}); "
          f"plan: {len(plan['benign'])} benign + {len(plan['mal'])} malicious")
    return RC_OK


def step_capver(slug: str, idx: int, version_dir: str, work: Path, headless: bool,
                browser: str = "firefox") -> int:
    """Capture one chain version once into the per-extension trace cache."""
    from engine.features.schema import validate_trace
    from experiments.capture_amo_behavioural import SCENARIO

    out = _trace_cache(work, idx)
    if out.exists():
        try:
            validate_trace(json.loads(out.read_text(encoding="utf-8")))
            print(f"v{idx} already cached")
            return RC_OK
        except Exception:
            out.unlink()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".partial.json")
    _capture_fn(browser)(version_dir, SCENARIO, out_path=tmp, work_dir=work / f"cap{idx}",
                         headless=headless)
    os.replace(tmp, out)
    shutil.rmtree(work / f"cap{idx}", ignore_errors=True)
    print(f"v{idx} captured")
    return RC_OK


def step_assemble(slug: str, captured: Path, work: Path, state_dir: Path,
                  browser: str = "firefox") -> int:
    """Publish every benign pair of the chain from cached traces (no capture)."""
    pair = json.loads((state_dir / "downloads" / slug / "pair.json").read_text(encoding="utf-8"))
    plan, versions = pair["plan"], pair["versions"]
    made = 0
    for i, folder in enumerate(plan["benign"]):
        dest = captured / folder
        if _complete(dest):
            continue
        if dest.exists():
            print(f"refusing to touch {dest}: exists, not ours")
            return RC_EXISTS
        older = _trace_cache(work, i + 1)      # pair i = (older=v[i+1], newer=v[i])
        newer = _trace_cache(work, i)
        if not (older.exists() and newer.exists()):
            print(f"missing cached trace for pair {i}")
            return RC_NO_BASE
        stage = _clean(work / f"stage_benign{i}")
        shutil.copy2(newer, stage / "v2.trace.json")
        shutil.copy2(older, stage / "v1.trace.json")
        (stage / "label.json").write_text(json.dumps({
            "label": "benign", "family": "", "obfuscated": False, "evasion": False,
            "source": f"amo-{browser}", "browser": browser, "collected_at": "",
            "variant": "", "v1": versions[i + 1], "v2": versions[i],
            "collection": COLLECTION}), encoding="utf-8")
        if not publish(stage, dest):
            return RC_EXISTS
        made += 1
    print(f"assembled {made} benign pair(s)")
    return RC_OK


def step_malv(slug: str, mal_idx: int, captured: Path, work: Path, state_dir: Path,
              headless: bool, browser: str = "firefox") -> int:
    """Weaponise one planned variant and publish it, reusing the cached benign baseline."""
    from engine.features.schema import validate_trace
    from engine.weaponiser import weaponise
    from experiments.capture_weaponised_behavioural import SCENARIO

    pair = json.loads((state_dir / "downloads" / slug / "pair.json").read_text(encoding="utf-8"))
    spec = pair["plan"]["mal"][mal_idx]
    dest = captured / spec["folder"]
    if _complete(dest):
        return RC_OK
    if dest.exists():
        print(f"refusing to touch {dest}: exists, not ours")
        return RC_EXISTS
    vidx = spec["version_idx"]
    base_trace_path = _trace_cache(work, vidx)
    try:
        base_trace = validate_trace(json.loads(base_trace_path.read_text(encoding="utf-8")))
    except Exception:
        print(f"no valid cached baseline trace for v{vidx}")
        return RC_NO_BASE
    version_dir = pair["version_dirs"][vidx]
    mal_src = work / f"mal_{mal_idx}"
    stage = _clean(work / f"stage_mal{mal_idx}")
    try:
        weaponise(version_dir, mal_src, family=spec["family"], obfuscated=spec["obfuscated"],
                  evasion=spec["evasion"], collector=spec.get("collector"),
                  send_mode=spec.get("send_mode"))
        mal_trace = _capture_fn(browser)(mal_src, SCENARIO, out_path=stage / "v2.trace.json",
                                         work_dir=work / f"work_mal{mal_idx}", headless=headless)
    finally:
        shutil.rmtree(mal_src, ignore_errors=True)
        shutil.rmtree(work / f"work_mal{mal_idx}", ignore_errors=True)
    (stage / "v1.trace.json").write_text(json.dumps(base_trace, indent=2), encoding="utf-8")
    leaked = len(mal_trace["run"].get("collector_received", []))
    send_mode = spec.get("send_mode") or "post_json"
    variant = (_tag(spec["family"], spec["evasion"]) + ("_obf" if spec["obfuscated"] else "")
               + "_" + send_mode)
    (stage / "label.json").write_text(json.dumps({
        "label": "malicious", "family": spec["family"], "obfuscated": spec["obfuscated"],
        "evasion": spec["evasion"], "source": f"amo-{browser}-weaponised", "browser": browser,
        "collected_at": "", "collector_leak_events": leaked, "variant": variant,
        "collector_host": spec.get("collector"), "send_mode": send_mode,
        "collection": COLLECTION}), encoding="utf-8")
    if not publish(stage, dest):
        return RC_EXISTS
    print(f"{spec['folder']} captured (collector leak events: {leaked})")
    return RC_OK


def step_main(argv) -> int:
    ap = argparse.ArgumentParser(prog="scale_amo_capture _step")
    ap.add_argument("kind", choices=["prepare", "benign", "baseline", "mal",
                                     "prepare_chain", "capver", "assemble", "malv"])
    ap.add_argument("--slug", required=True)
    ap.add_argument("--state-dir")
    ap.add_argument("--captured")
    ap.add_argument("--work")
    ap.add_argument("--v1")
    ap.add_argument("--v2")
    ap.add_argument("--family")
    ap.add_argument("--evasion", action="store_true")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--chain", type=int, default=2)
    ap.add_argument("--mal-per-ext", type=int, default=len(PLAIN_FAMILIES) + len(EVASION_FAMILIES))
    ap.add_argument("--fitted", action="store_true")
    ap.add_argument("--idx", type=int)
    ap.add_argument("--version-dir")
    ap.add_argument("--mal-idx", type=int)
    ap.add_argument("--browser", default="firefox", choices=["firefox", "chromium"])
    a = ap.parse_args(argv)
    headless = not a.show
    try:
        if a.kind == "prepare":
            return step_prepare(a.slug, Path(a.state_dir))
        if a.kind == "prepare_chain":
            return step_prepare_chain(a.slug, Path(a.state_dir), a.chain, a.mal_per_ext, a.fitted)
        work = Path(a.work)
        work.mkdir(parents=True, exist_ok=True)
        if a.kind == "benign":
            return step_benign(a.slug, a.v1, a.v2, Path(a.captured), work, headless)
        if a.kind == "baseline":
            return step_baseline(a.slug, a.v2, work, headless)
        if a.kind == "mal":
            return step_mal(a.slug, a.v2, a.family, a.evasion, Path(a.captured), work, headless)
        if a.kind == "capver":
            return step_capver(a.slug, a.idx, a.version_dir, work, headless, a.browser)
        if a.kind == "assemble":
            return step_assemble(a.slug, Path(a.captured), work, Path(a.state_dir), a.browser)
        return step_malv(a.slug, a.mal_idx, Path(a.captured), work, Path(a.state_dir),
                         headless, a.browser)
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        print(f"FAILED: {type(exc).__name__}: {exc}")
        return RC_CAPTURE_FAILED


# --------------------------------------------------------------------------------------------
# status / CLI
# --------------------------------------------------------------------------------------------

def status(ctx: Ctx) -> int:
    if not ctx.state_path.exists():
        print("No scale run yet (nothing in", ctx.state_path, ").")
        return 0
    state = load_state(ctx)
    reconcile(ctx, state)
    c = counts(state)
    u = usable(state)
    folders = sum(e.get("complete", 0) for e in state["ext"].values()
                  if e["status"] not in ("skipped_existing",))
    print(f"extdrift scale run  (started {state.get('created')}, last update {state.get('updated')})")
    print(f"  target                 : {ctx.target} new extensions")
    print(f"  usable so far          : {u}  (done {c.get('done', 0)} = all 8 folders, "
          f"partial {c.get('partial', 0)})")
    print(f"  new capture folders    : {folders}")
    print(f"  failed / ineligible    : {c.get('failed', 0)} / {c.get('ineligible', 0)}  "
          f"(replaced by the next candidate; ineligible = <2 versions or unusable package)")
    print(f"  queued (crawled)       : {c.get('pending', 0)}   ·   skipped (already captured "
          f"before): {c.get('skipped_existing', 0)}")
    print(f"  excluded pre-existing  : {len(state['preexisting_slugs'])} extensions")
    print(f"  AMO pages crawled      : {state['candidates']['next_page'] - 1}")
    if state.get("checkpoints"):
        ck = state["checkpoints"][-1]
        print(f"  last checkpoint        : {ck['at']}  deltas.csv = {ck['rows']} rows")
    secs = [e["secs_total"] for e in state["ext"].values()
            if e.get("secs_total") and e["status"] in USABLE_STATES]
    if secs:
        avg = sum(secs) / len(secs)
        rem = max(0, ctx.target - u)
        print(f"  avg per extension      : {_fmt_h(avg)}  ->  remaining ~{_fmt_h(avg * rem)} with "
              f"1 worker (~{_fmt_h(avg * rem / 3)} with 3)")
    return 0


def _common(ap):
    ap.add_argument("--target", type=int, default=2000,
                    help="total NEW extensions to capture across all sessions (default 2000)")
    ap.add_argument("--captured", default=str(CAPTURED))
    ap.add_argument("--state-dir", default=str(STATE_DIR))
    ap.add_argument("--dataset", default=str(DATASET))
    ap.add_argument("--plain-families", nargs="+", default=PLAIN_FAMILIES)
    ap.add_argument("--evasion-families", nargs="+", default=EVASION_FAMILIES)
    ap.add_argument("--extra-exclude-dir", action="append",
                    help="also treat every slug captured in this dir as pre-existing")
    ap.add_argument("--scratch-dir", default=str(SCRATCH),
                    help="git-ignored scratch root for work copies, logs and backups (default out)")
    # 50k scale-up (all optional; omitting them keeps the legacy 1-benign + 7-mal recipe).
    ap.add_argument("--chain", type=int, default=2,
                    help="capture the N newest versions as a chain -> N-1 real benign pairs "
                         "(default 2 = one pair, the legacy behaviour)")
    ap.add_argument("--mal-per-ext", type=int, default=None,
                    help="malicious variants per extension (default: the 7-family recipe)")
    ap.add_argument("--fitted", action="store_true",
                    help="fit the injected attacks to each extension (category + permissions) "
                         "with varied beacon hosts, instead of the fixed 7-family recipe")
    ap.add_argument("--browser", default="firefox", choices=["firefox", "chromium"],
                    help="capture engine (default firefox; chromium for MV3 AMO add-ons)")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    os.chdir(REPO)
    if argv and argv[0] == "_step":
        return step_main(argv[1:])

    ap = argparse.ArgumentParser(prog="extdrift-scale",
                                 description="Capture ~2,000 NEW real AMO extensions, resumably.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="capture until --target new extensions are done")
    _common(r)
    r.add_argument("--chunk", type=int, default=10, help="rebuild deltas.csv every N extensions")
    r.add_argument("--workers", type=int, default=1, help="extensions captured in parallel")
    r.add_argument("--step-timeout", type=float, default=600,
                   help="seconds before one capture is killed as hung (default 600)")
    r.add_argument("--show", action="store_true", help="visible browser windows")
    r.add_argument("--retry-failed", action="store_true",
                   help="give failed/partial extensions another try (finished folders are kept)")
    r.add_argument("--prune-sources", action="store_true",
                   help="delete each extension's downloaded .xpi/source once it is finished")
    r.add_argument("--no-rebuild", action="store_true", help="skip dataset checkpoints")
    s = sub.add_parser("status", help="show progress")
    _common(s)
    b = sub.add_parser("rebuild", help="rebuild data/dataset/deltas.csv now (safe, atomic)")
    _common(b)
    args = ap.parse_args(argv)

    if args.cmd == "rebuild":
        checkpoint(Path(args.captured), Path(args.dataset), scratch=Path(args.scratch_dir))
        return 0
    for k, v in (("chunk", 10), ("workers", 1), ("step_timeout", 600), ("show", False),
                 ("prune_sources", False), ("no_rebuild", False)):
        if not hasattr(args, k):
            setattr(args, k, v)
    ctx = Ctx(args)
    if args.cmd == "status":
        return status(ctx)
    return run(ctx, retry_failed=args.retry_failed)


if __name__ == "__main__":
    raise SystemExit(main())
