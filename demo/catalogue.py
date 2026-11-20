"""The demo's catalogue: every pair in the dataset, plus whatever else this machine can run.

One list, one row per pair, so the page can offer the whole dataset in one searchable table:

* every **captured pair** in ``data/dataset/captured/`` (real AMO updates, the same real
  extensions with an attack injected by us, and the built-in sample's recordings);
* every **synthetic pair** in ``data/dataset/deltas.csv`` (regenerated on demand from its
  seed by :mod:`engine.synth`, which reproduces the dataset rows exactly);
* **real update pairs on disk that are not in the dataset yet** (e.g. downloaded by a
  scale-up run that has not captured them), and the built-in sample's no-change pair.

What the page is told about a row is deliberately neutral: who wrote each version (a real
published release, a real release with code injected by us, generated, or the built-in
sample) and whether it can run live or be replayed - never its label. The dataset's label,
attack family and whether the model trained on the row stay on the server and are revealed
only after the analysis has produced its own verdict.

Two ways to analyse a row:

* **live** - both versions really run in the sandbox again, in the browser and under the
  scenario the row was recorded with. Needs the version's source on disk; an injected
  version is rebuilt per run by :func:`engine.weaponiser.weaponise` from the real release.
* **replay** - the dataset's recorded traces are read back and go through the same diff,
  rules and model. Instant, and available for every dataset row, including synthetic ones
  and those whose source has since been deleted.
"""

from __future__ import annotations

import csv
import json
import re
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAPTURED_DIR = ROOT / "data" / "dataset" / "captured"
DATASET_CSV = ROOT / "data" / "dataset" / "deltas.csv"
REAL_PAIRS_MANIFEST = ROOT / "data" / "real" / "amo" / "pairs.json"
SCALE_DIR = ROOT / "data" / "real" / "amo_scale"
SAMPLES_DIR = ROOT / "demo" / "extensions"

#: The synthetic corpus parameters every dataset rebuild uses (scripts/capture_all.sh,
#: scripts/reproduce.sh, experiments/scale_amo_capture.py). Regenerating with them
#: reproduces the synthetic rows of deltas.csv exactly; a pair id that does not come back
#: is reported as unavailable rather than replaced by something else.
SYNTH_PARAMS = {"n_extensions": 250, "updates_per_ext": 4, "seed": 1234}

#: The scenario/browser a real AMO pair is captured under when it has no recording yet.
DEFAULT_AMO_RUN = {"browser": "firefox", "scenario": "honeypage-harvest"}
SAMPLE_SLUG = "readerlite"
SAMPLE_RUN = {"browser": "chromium", "scenario": "bank-login-then-webmail"}

_FAMILIES = ("history_exfil", "ad_affiliate", "cookie_theft", "credential_theft", "sw_beacon")
_FOLDER = re.compile(r"^amo_(?P<slug>.+?)(?:_mal_(?:%s)(?:_evasion)?)?$" % "|".join(_FAMILIES))
_EXT_BLOCK = re.compile(r'"extension"\s*:\s*\{(.*?)\}', re.S)

KINDS = {
    "real": "Real update",
    "injected": "Real + injected by us",
    "synthetic": "Synthetic",
    "sample": "Built-in sample",
}

_lock = threading.Lock()
_cache: dict = {"sig": None, "cat": None}
_synth: dict = {"records": None}


# ------------------------------------------------------------------------------ helpers

def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def _signature() -> tuple:
    """Changes whenever anything the catalogue is built from changes (a published capture
    folder, a dataset rebuild, a new download), so a running scale-up shows up live."""
    return (_mtime(CAPTURED_DIR), _mtime(DATASET_CSV), _mtime(REAL_PAIRS_MANIFEST),
            _mtime(SCALE_DIR / "downloads"), _mtime(SCALE_DIR / "state.json"),
            _mtime(SAMPLES_DIR))


def _json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _field(block: str, key: str) -> str | None:
    m = re.search(r'"%s"\s*:\s*"((?:[^"\\]|\\.)*)"' % key, block)
    return json.loads('"%s"' % m.group(1)) if m else None


def trace_head(path: Path) -> dict | None:
    """``{id, name, version, browser, scenario}`` from the first bytes of a trace file.

    Traces are written with ``extension`` then ``run`` first, so the head holds all of it;
    reading 4 KB instead of parsing up to megabytes per file keeps the catalogue fast.
    Falls back to a full parse if the head is not in the expected shape."""
    try:
        with path.open("rb") as fh:
            head = fh.read(4096).decode("utf-8", "replace")
    except OSError:
        return None
    m = _EXT_BLOCK.search(head)
    if m and _field(m.group(1), "version") is not None:
        block = m.group(1)
        rest = head[m.end():]
        return {"id": _field(block, "id"), "name": _field(block, "name"),
                "version": _field(block, "version"),
                "browser": _field(rest, "browser"), "scenario": _field(rest, "scenario")}
    data = _json(path)
    if not isinstance(data, dict):
        return None
    ext, run = data.get("extension", {}), data.get("run", {})
    return {"id": ext.get("id"), "name": ext.get("name"), "version": ext.get("version"),
            "browser": run.get("browser"), "scenario": run.get("scenario")}


def resolve_msg_name(name: str, ext_dir: Path | None) -> str:
    """Resolve a ``__MSG_key__`` extension name against its ``_locales``."""
    if not name or not name.startswith("__MSG_") or ext_dir is None:
        return name
    key = name.strip("_")[4:]
    manifest = _json(ext_dir / "manifest.json") or {}
    for cand in (manifest.get("default_locale", "en"), "en", "en_US"):
        try:
            msgs = json.loads((ext_dir / "_locales" / cand / "messages.json")
                              .read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        hit = msgs.get(key) or msgs.get(key.lower())
        if isinstance(hit, dict) and hit.get("message"):
            return hit["message"]
    return name


def _tidy(slug: str) -> str:
    return slug.replace("_", " ").replace("-", " ").title()


# -------------------------------------------------------------------------- source index

def _source_pairs() -> list[dict]:
    """Every real update pair whose two unpacked versions are on this machine."""
    out = []
    entries = _json(REAL_PAIRS_MANIFEST) or []
    downloads = SCALE_DIR / "downloads"
    if downloads.is_dir():
        for pj in sorted(downloads.glob("*/pair.json")):
            entry = _json(pj)
            if isinstance(entry, dict) and entry.get("slug") == pj.parent.name:
                entries.append(entry)
    for e in entries:
        if not isinstance(e, dict) or not e.get("v1_dir") or not e.get("v2_dir"):
            continue
        d1, d2 = (ROOT / str(e["v1_dir"])).resolve(), (ROOT / str(e["v2_dir"])).resolve()
        m1, m2 = _json(d1 / "manifest.json"), _json(d2 / "manifest.json")
        if not (isinstance(m1, dict) and isinstance(m2, dict)):
            continue
        out.append({"slug": str(e.get("slug")), "name": str(e.get("name") or ""),
                    "v1": str(m1.get("version", e.get("v1", ""))),
                    "v2": str(m2.get("version", e.get("v2", ""))),
                    "v1_dir": d1, "v2_dir": d2, "mv": m2.get("manifest_version")})
    return out


def _sample_versions() -> dict[str, Path]:
    """The bundled sample's packages by version (signed CRX preferred)."""
    out: dict[str, Path] = {}
    if SAMPLES_DIR.is_dir():
        for path in sorted(SAMPLES_DIR.glob("reader-lite-*.zip")) + \
                    sorted(SAMPLES_DIR.glob("reader-lite-*.crx")):
            out[path.stem[len("reader-lite-"):]] = path     # .crx overwrites .zip
    return out


def _ledger_names() -> dict[str, str]:
    state = _json(SCALE_DIR / "state.json") or {}
    ext = state.get("ext") if isinstance(state, dict) else None
    return {slug: str(v.get("name")) for slug, v in (ext or {}).items()
            if isinstance(v, dict) and v.get("name")}


# ------------------------------------------------------------------------------- build

def _build() -> dict:
    sources = _source_pairs()
    by_version: dict[tuple, Path] = {}
    names: dict[str, str] = dict(_ledger_names())   # the store's display name first
    for s in sources:
        by_version.setdefault((s["slug"], s["v1"]), s["v1_dir"])
        by_version.setdefault((s["slug"], s["v2"]), s["v2_dir"])
        resolved = resolve_msg_name(s["name"], s["v2_dir"])
        if resolved and not resolved.startswith("__MSG_"):
            names.setdefault(s["slug"], resolved)
    samples = _sample_versions()
    for version, path in samples.items():
        by_version[(SAMPLE_SLUG, version)] = path

    items: list[dict] = []        # what the page gets
    private: dict[str, dict] = {}  # what only the server sees
    covered: set[tuple] = set()    # (slug, v1, v2) of real updates already in the dataset

    folders = sorted(p for p in CAPTURED_DIR.iterdir() if p.is_dir()) if CAPTURED_DIR.is_dir() else []
    for folder in folders:
        v1p, v2p, lab = folder / "v1.trace.json", folder / "v2.trace.json", folder / "label.json"
        if not (v1p.is_file() and v2p.is_file()):
            continue                     # an unfinished capture is not a dataset row
        h1, h2 = trace_head(v1p), trace_head(v2p)
        if not h1 or not h2:
            continue
        label = _json(lab) if lab.is_file() else None
        label = label if isinstance(label, dict) else {}
        source = label.get("source", "")
        m = _FOLDER.match(folder.name)
        slug = m.group("slug") if m else (h2.get("id") or folder.name)
        if slug == SAMPLE_SLUG or folder.name.startswith(SAMPLE_SLUG):
            slug, kind = SAMPLE_SLUG, "sample"
        elif source == "amo-firefox-weaponised" or label.get("family"):
            kind = "injected"
        else:
            kind = "real"

        trace_name = h2.get("name") or ""
        name = names.get(slug) or (trace_name if trace_name and not trace_name.startswith("__MSG_")
                                   else _tidy(slug))
        run = {"browser": h2.get("browser") or DEFAULT_AMO_RUN["browser"],
               "scenario": h2.get("scenario") or DEFAULT_AMO_RUN["scenario"]}
        live = None
        base = by_version.get((slug, h1["version"]))
        if kind == "injected":
            fam = label.get("family")
            if base is not None and fam in _FAMILIES:
                live = {"v1": base, "v2": None, "base": base, "family": fam,
                        "evasion": bool(label.get("evasion")), **run}
        else:
            other = by_version.get((slug, h2["version"]))
            if base is not None and other is not None:
                live = {"v1": base, "v2": other, **run}
            covered.add((slug, h1["version"], h2["version"]))

        item_id = "ds:" + folder.name
        items.append({"id": item_id, "name": name, "slug": slug, "v1": h1["version"],
                      "v2": h2["version"], "kind": kind, "in_dataset": bool(label),
                      "live": live is not None, "replay": True,
                      "browser": run["browser"]})
        private[item_id] = {"pair_id": folder.name, "folder": folder, "live": live,
                            "truth": ({"label": label.get("label", ""),
                                       "family": label.get("family", ""),
                                       "evasion": bool(label.get("evasion")),
                                       "source": source,
                                       "collector_leak_events": label.get("collector_leak_events")}
                                      if label else None)}

    # Synthetic rows: described from the CSV now, regenerated only when replayed.
    if DATASET_CSV.is_file():
        try:
            with DATASET_CSV.open(newline="", encoding="utf-8") as fh:
                rows = [r for r in csv.DictReader(fh) if r.get("source") == "synthetic"]
        except OSError:
            rows = []
        for r in rows:
            pid = r["pair_id"]
            vers = pid.rsplit(":", 1)[-1].split("->") if "->" in pid else ["?", "?"]
            item_id = "syn:" + pid
            items.append({"id": item_id, "name": r.get("name") or pid, "slug": r.get("ext_id", ""),
                          "v1": vers[0], "v2": vers[-1], "kind": "synthetic",
                          "in_dataset": True, "live": False, "replay": True, "browser": ""})
            private[item_id] = {"pair_id": pid, "synthetic": True, "live": None,
                                "truth": {"label": r.get("label", ""), "family": r.get("family", ""),
                                          "evasion": False, "source": "synthetic",
                                          "collector_leak_events": None}}

    # Real updates on disk that the dataset does not hold (yet).
    for s in sources:
        if (s["slug"], s["v1"], s["v2"]) in covered:
            continue
        covered.add((s["slug"], s["v1"], s["v2"]))
        item_id = "src:%s@%s__%s" % (s["slug"], s["v1"], s["v2"])
        name = names.get(s["slug"]) or _tidy(s["slug"])
        items.append({"id": item_id, "name": name, "slug": s["slug"], "v1": s["v1"], "v2": s["v2"],
                      "kind": "real", "in_dataset": False, "live": True, "replay": False,
                      "browser": DEFAULT_AMO_RUN["browser"]})
        private[item_id] = {"pair_id": None, "truth": None,
                            "live": {"v1": s["v1_dir"], "v2": s["v2_dir"], **DEFAULT_AMO_RUN}}

    # The built-in sample run against itself: the "nothing changed" case.
    base = samples.get("1.0.0")
    if base is not None:
        item_id = "sample:1.0.0__1.0.0"
        items.append({"id": item_id, "name": "Reader Lite", "slug": SAMPLE_SLUG, "v1": "1.0.0",
                      "v2": "1.0.0", "kind": "sample", "in_dataset": False, "live": True,
                      "replay": False, "browser": SAMPLE_RUN["browser"]})
        private[item_id] = {"pair_id": None, "truth": None,
                            "live": {"v1": base, "v2": base, **SAMPLE_RUN}}
    for item in items:   # a sample row's live run uses the bundled packages
        if item["kind"] == "sample" and item["id"].startswith("ds:"):
            p = private[item["id"]]
            v1, v2 = samples.get(item["v1"]), samples.get(item["v2"])
            if v1 and v2:
                p["live"] = {"v1": v1, "v2": v2, **SAMPLE_RUN}
                item["live"] = True
                item["browser"] = SAMPLE_RUN["browser"]

    order = {"sample": 0, "real": 1, "injected": 1, "synthetic": 2}
    items.sort(key=lambda i: (order[i["kind"]], i["name"].lower(), i["slug"],
                              i["kind"] == "injected", i["id"]))
    # Per-kind counts are of dataset rows only, so they add up to the dataset's size.
    counts = {k: sum(1 for i in items if i["kind"] == k and i["in_dataset"]) for k in KINDS}
    counts["in_dataset"] = sum(1 for i in items if i["in_dataset"])
    counts["total"] = len(items)
    counts["live"] = sum(1 for i in items if i["live"])
    return {"items": items, "private": private, "counts": counts}


def catalogue() -> dict:
    """The current catalogue, rebuilt only when its inputs changed."""
    with _lock:
        sig = _signature()
        if _cache["cat"] is None or _cache["sig"] != sig:
            _cache["cat"] = _build()
            _cache["sig"] = sig
        return _cache["cat"]


def lookup(item_id: str) -> tuple[dict, dict]:
    """``(public item, private facts)`` for an id the catalogue issued, else ValueError.
    This is the allowlist: the page can only name rows the server listed itself."""
    cat = catalogue()
    priv = cat["private"].get(item_id)
    if priv is None:
        raise ValueError("no such pair in the catalogue: %s" % item_id)
    item = next(i for i in cat["items"] if i["id"] == item_id)
    return item, priv


def synthetic_traces(pair_id: str) -> tuple[dict, dict]:
    """Regenerate a synthetic dataset pair's two traces from the corpus seed."""
    with _lock:
        if _synth["records"] is None:
            from engine.synth.generate import generate_corpus
            _synth["records"] = {r["pair_id"]: r for r in generate_corpus(**SYNTH_PARAMS)}
        rec = _synth["records"].get(pair_id)
    if rec is None:
        raise ValueError("synthetic pair %s does not regenerate from the corpus seed" % pair_id)
    return rec["trace_v1"], rec["trace_v2"]


def recorded_traces(folder: Path) -> tuple[dict, dict]:
    t1 = json.loads((folder / "v1.trace.json").read_text(encoding="utf-8"))
    t2 = json.loads((folder / "v2.trace.json").read_text(encoding="utf-8"))
    return t1, t2
