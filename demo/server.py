"""A local, dependency-free web front end for one extdrift analysis.

    python demo/server.py            # then open http://127.0.0.1:8765

Point of this file: make the pipeline *watchable*. You pick any pair from the dataset (or
drop in two packages of your own) and the page shows the stages as they run, the
behaviour each version produced, which behaviours are new in the update, and the verdict
with the evidence behind it - and only then the dataset's own label for that pair.

It is deliberately built on the standard library only (``http.server``), so there is no
web framework to install and nothing to go wrong on a machine five minutes before a
demonstration. The analysis itself is the real engine; see :mod:`demo.analysis`. The list
of pairs is :mod:`demo.catalogue`.

Uploaded packages are untrusted input. They are written to a per-upload directory under
``out/demo-ui/`` and unpacked by :func:`engine.unpack.crx.unpack_extension`, which
refuses path traversal and symlinks and caps size and file count. No uploaded code ever
runs on the host: it runs inside the sealed browser sandbox.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import threading
import traceback
import uuid
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from demo import catalogue as cat  # noqa: E402
from demo.analysis import (BROWSERS, DATASET_SCENARIO, SCENARIO, STAGES,  # noqa: E402
                           STAGES_REPLAY, analyse_pair, analyse_traces)

UI_DIR = ROOT / "demo" / "ui"
SAMPLES_DIR = ROOT / "demo" / "extensions"
RUNS_DIR = ROOT / "out" / "demo-ui"

#: Real published extension-update pairs, downloaded from AMO, if they are present on
#: this machine. This corpus is third-party code and is NOT committed (see .gitignore);
#: the demo discovers it at runtime and simply offers nothing here when it is absent.
REAL_PAIRS_MANIFEST = ROOT / "data" / "real" / "amo" / "pairs.json"

#: "Real extension + injected attack behaviour" pairs, built by
#: demo/build_weaponised_pairs.py. Derived from third-party code, git-ignored, discovered
#: at runtime; offered only in the hand-picked (advanced) section.
WEAPONISED_PAIRS_MANIFEST = ROOT / "data" / "real" / "weaponised" / "pairs.json"

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}

#: The bundled sample's versions, described neutrally: the page never says which version
#: is the malicious one before the analysis has said so itself.
SAMPLE_LABELS = {
    "reader-lite-1.0.0": ("Reader Lite 1.0.0", "The built-in sample extension, version 1.0.0."),
    "reader-lite-1.0.1": ("Reader Lite 1.0.1", "The built-in sample extension, version 1.0.1."),
    "reader-lite-1.1.0": ("Reader Lite 1.1.0", "The built-in sample extension, version 1.1.0."),
}

#: Packages we will read. .crx is what Chrome ships and what the samples are; .zip and
#: .xpi are accepted because that is what a developer or AMO hands you.
PACKAGE_SUFFIXES = (".crx", ".zip", ".xpi")

#: A run or upload id the client may send back. Anything else is refused, because the id
#: becomes a directory name under out/demo-ui/.
RUN_ID = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

_runs: dict[str, dict] = {}
_runs_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _new_id() -> str:
    return uuid.uuid4().hex[:8]


def environment() -> dict:
    """What this machine can actually do, reported honestly to the page header."""
    facts = {}
    try:
        import playwright  # noqa: F401
        facts["playwright"] = True
    except ImportError:
        facts["playwright"] = False
    try:
        from engine.ml.predict import model_info
        facts["model_info"] = model_info()
    except Exception:
        facts["model_info"] = None
    facts["model"] = facts["model_info"] is not None
    try:
        from engine.ml.anomaly import detector_info
        facts["anomaly_info"] = detector_info()
    except Exception:
        facts["anomaly_info"] = None
    facts["docker"] = shutil.which("docker") is not None
    facts["sandbox"] = "host-sealed Chromium" if facts["playwright"] else "unavailable"
    try:
        import selenium  # noqa: F401
        has_selenium = True
    except ImportError:
        has_selenium = False
    has_binary = bool(shutil.which("firefox")) or Path("/Applications/Firefox.app").is_dir()
    facts["firefox"] = has_selenium and has_binary
    return facts


def samples() -> list[dict]:
    """The bundled packages, signed CRX3 first because that is what a browser installs."""
    if not SAMPLES_DIR.is_dir():
        return []
    out = []
    for path in sorted(SAMPLES_DIR.glob("*.crx")) + sorted(SAMPLES_DIR.glob("*.zip")):
        label, blurb = SAMPLE_LABELS.get(path.stem, (path.stem, ""))
        out.append({"ref": "sample:" + path.name, "file": path.name, "label": label,
                    "blurb": blurb, "bytes": path.stat().st_size,
                    "kind": path.suffix.lstrip(".")})
    return out


# ------------------------------------------------- hand-picked versions (advanced section)

def _load_manifest(manifest: Path) -> list[dict]:
    """A pairs manifest's entries, or nothing if it is absent or unreadable."""
    if not manifest.is_file():
        return []
    try:
        entries = json.loads(manifest.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return []
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def _ref_slugs(entries: list[dict]) -> list[str]:
    """The ref key for each entry: its slug, or - when a manifest holds several update
    pairs of one extension - ``slug@v1__v2`` for every pair after the first. Without this
    the refs of those pairs collide and choosing an older pair silently runs the newest.
    Both the page's list and the resolver's allowlist are built with it, so they agree."""
    seen: set[str] = set()
    out = []
    for raw in entries:
        slug = str(raw.get("slug", "?"))
        key = slug if slug not in seen else "%s@%s__%s" % (slug, raw.get("v1", ""), raw.get("v2", ""))
        seen.add(slug)
        out.append(key)
    return out


def _discover_pairs(manifest: Path, prefix: str) -> list[dict]:
    """Load a pairs manifest into pair-grouped entries the advanced pickers can offer."""
    entries = _load_manifest(manifest)
    out = []
    for p, key in zip(entries, _ref_slugs(entries)):
        v1_dir = (ROOT / str(p.get("v1_dir", ""))).resolve()
        v2_dir = (ROOT / str(p.get("v2_dir", ""))).resolve()
        if not ((v1_dir / "manifest.json").is_file() and (v2_dir / "manifest.json").is_file()):
            continue
        slug = str(p.get("slug", "?"))
        name = cat.resolve_msg_name(str(p.get("name") or slug), v1_dir)
        if name.startswith("__MSG_") or not name.strip():
            name = slug.replace("_", " ").replace("-", " ").title()
        out.append({
            "slug": slug, "name": name, "mv": p.get("mv"),
            "v1": {"ref": "%s%s/v1" % (prefix, key), "version": str(p.get("v1", "")),
                   "label": "%s %s" % (name, p.get("v1", ""))},
            "v2": {"ref": "%s%s/v2" % (prefix, key), "version": str(p.get("v2", "")),
                   "label": "%s %s" % (name, p.get("v2", ""))},
        })
    return out


def real_pairs() -> list[dict]:
    """Genuine published update pairs present on this machine (as shipped)."""
    return _discover_pairs(REAL_PAIRS_MANIFEST, "real:")


def weaponised_pairs() -> list[dict]:
    """Real extensions with one documented attack behaviour injected (build script)."""
    return _discover_pairs(WEAPONISED_PAIRS_MANIFEST, "weap:")


def _pair_ref_index() -> dict[str, Path]:
    """Every valid ``real:``/``weap:`` ref mapped to its directory. The allowlist the
    resolver checks against, so a client can never reach an arbitrary path."""
    index = {}
    for entries, prefix in ((_load_manifest(REAL_PAIRS_MANIFEST), "real:"),
                            (_load_manifest(WEAPONISED_PAIRS_MANIFEST), "weap:")):
        for raw, key in zip(entries, _ref_slugs(entries)):
            for slot in ("v1", "v2"):
                if raw.get("%s_dir" % slot):
                    index["%s%s/%s" % (prefix, key, slot)] = \
                        (ROOT / str(raw["%s_dir" % slot])).resolve()
    return index


def resolve(ref: str, uploads_dir: Path) -> Path:
    """Turn a client-supplied package reference into a path, refusing anything else."""
    if ref.startswith("sample:"):
        name = Path(ref[len("sample:"):]).name
        path = SAMPLES_DIR / name
        if not path.is_file():
            raise ValueError("no such sample: " + name)
        return path
    if ref.startswith("upload:"):
        name = Path(ref[len("upload:"):]).name
        path = uploads_dir / name
        if not path.is_file():
            raise ValueError("no such upload: " + name)
        return path
    if ref.startswith(("real:", "weap:")):
        path = _pair_ref_index().get(ref)
        if path is None or not (path / "manifest.json").is_file():
            raise ValueError("no such pair: " + ref)
        return path
    raise ValueError("unrecognised package reference")


# ------------------------------------------------------------------ catalogue analyses

def build_injected(base: Path, family: str, evasion: bool, out: Path, browser: str,
                   emit=None) -> Path:
    """Rebuild a dataset row's injected version: copy the real release and inject the same
    attack family into the copy, as the dataset recipe does (``engine.weaponiser.weaponise``,
    not obfuscated). The original is never touched; the copy lives in this run's directory.

    In Chromium the copy is also granted the collector hosts, as
    ``demo/build_weaponised_pairs.py`` does, because Chromium blocks the beacon otherwise.
    Firefox needs no grant (the capture patch already allows ``*.test``)."""
    from engine.weaponiser.weaponise import weaponise
    summary = weaponise(base, out, family=family, obfuscated=False, evasion=evasion)
    granted = []
    if browser == "chromium":
        from demo.build_weaponised_pairs import grant_beacon_hosts
        granted = grant_beacon_hosts(out)
    if emit:
        # Deliberately silent about *which* attack: the verdict has to find that out.
        emit("log", text="rebuild : version N+1 is version N plus code injected by us; "
                         "rebuilt for this run (%d file(s) changed, now version %s)" % (
                             len(summary.get("injected_files") or []),
                             summary.get("version", "?")))
        if granted:
            emit("log", text="rebuild : Chromium only - granted the sandbox collector hosts "
                             "(%d pattern(s))" % len(granted))
    return out


def _ground_truth(item: dict, priv: dict) -> dict:
    """What the dataset says about this pair, and whether the model saw it in training."""
    try:
        from engine.ml.predict import training_status
        training = training_status(priv.get("pair_id"))
    except Exception:
        training = "no_model"
    try:
        from engine.ml.anomaly import training_status as anomaly_status
        anomaly_training = anomaly_status(priv.get("pair_id"))
    except Exception:
        anomaly_training = "no_detector"
    return {"kind": item["kind"], "in_dataset": item["in_dataset"],
            "truth": priv.get("truth"), "pair_id": priv.get("pair_id"),
            "model_training": training, "anomaly_training": anomaly_training}


def start_catalogue_run(run_id: str, item_id: str, mode: str) -> None:
    """Analyse one catalogue row on a worker thread: live in the sandbox, or by replaying
    its recorded traces. The dataset's label is emitted only after the verdict."""
    run = _runs[run_id]
    run_dir = RUNS_DIR / run_id

    def emit(kind: str, **fields) -> None:
        with _runs_lock:
            run["events"].append(dict(kind=kind, at=_now(), **fields))

    try:
        item, priv = cat.lookup(item_id)
        emit("log", text="analysis %s started: %s %s -> %s (%s)" % (
            run_id, item["name"], item["v1"], item["v2"],
            "live in the sandbox" if mode == "live" else "replaying the recorded capture"))
        if mode == "live":
            live = priv.get("live")
            if not live:
                raise ValueError("this pair's source code is not on this machine; replay it")
            browser = live["browser"]
            if browser == "firefox" and not environment()["firefox"]:
                raise RuntimeError("this pair runs in Firefox, which is not available here")
            v1 = Path(live["v1"])
            v2 = (build_injected(Path(live["base"]), live["family"], live["evasion"],
                                 run_dir / "injected" / item["slug"], browser, emit)
                  if live.get("family") else Path(live["v2"]))
            record = analyse_pair(v1, v2, run_dir / "analysis", emit,
                                  scenario=live.get("scenario") or
                                  (DATASET_SCENARIO if browser == "firefox" else SCENARIO),
                                  browser=browser)
        else:
            if priv.get("synthetic"):
                t1, t2 = cat.synthetic_traces(priv["pair_id"])
                source = "synthetic pair %s, regenerated from the corpus seed" % priv["pair_id"]
            elif priv.get("folder"):
                t1, t2 = cat.recorded_traces(priv["folder"])
                source = "data/dataset/captured/%s/" % priv["folder"].name
            else:
                raise ValueError("this pair has no recording; run it live")
            record = analyse_traces(t1, t2, emit, source=source, name=item["name"])
        truth = _ground_truth(item, priv)
        record["dataset"] = truth
        record["analysis_mode"] = mode
        emit("ground_truth", pair_kind=truth["kind"],
             **{k: v for k, v in truth.items() if k != "kind"})
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "report.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        emit("log", text="report written to out/demo-ui/%s/report.json" % run_id)
    except Exception as exc:  # a failed analysis must say so, never look like a clean result
        emit("error", text="%s: %s" % (type(exc).__name__, exc))
        emit("log", text="analysis FAILED - this is an inconclusive result, not a benign one")
        traceback.print_exc()
    finally:
        with _runs_lock:
            run["done"] = True


def start_run(run_id: str, ref_v1: str, ref_v2: str, browser: str = "chromium",
              uploads_id: str | None = None) -> None:
    """Analyse two hand-picked or uploaded packages on a worker thread."""
    run = _runs[run_id]
    run_dir = RUNS_DIR / run_id
    uploads_dir = RUNS_DIR / (uploads_id or run_id) / "uploads"

    def emit(kind: str, **fields) -> None:
        with _runs_lock:
            run["events"].append(dict(kind=kind, at=_now(), **fields))

    try:
        emit("log", text="analysis %s started (sandbox browser: %s)" % (run_id, browser))
        package_v1 = resolve(ref_v1, uploads_dir)
        package_v2 = resolve(ref_v2, uploads_dir)
        # Firefox runs are of real AMO add-ons; give them the scenario the dataset was
        # captured under, so a run here reproduces the recorded dataset row's recipe.
        scenario = DATASET_SCENARIO if browser == "firefox" else SCENARIO
        record = analyse_pair(package_v1, package_v2, run_dir / "analysis", emit,
                              scenario=scenario, browser=browser)
        record["analysis_mode"] = "live"
        (run_dir / "report.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        emit("log", text="report written to out/demo-ui/%s/report.json" % run_id)
    except Exception as exc:  # a failed analysis must say so, never look like a clean result
        emit("error", text="%s: %s" % (type(exc).__name__, exc))
        emit("log", text="analysis FAILED - this is an inconclusive result, not a benign one")
        traceback.print_exc()
    finally:
        with _runs_lock:
            run["done"] = True


def _policy() -> dict:
    """The numbers the three-layer verdict uses, so the page can show them."""
    from engine.scoring.rules import THRESHOLD_MALICIOUS, THRESHOLD_SUSPICIOUS
    from engine.scoring.verdict_policy import VETO_PROBABILITY
    return {"rules_malicious": THRESHOLD_MALICIOUS, "rules_suspicious": THRESHOLD_SUSPICIOUS,
            "veto_probability": VETO_PROBABILITY}


def _launch(target, *args) -> str:
    run_id = _new_id()
    with _runs_lock:
        _runs[run_id] = {"events": [], "done": False}
    threading.Thread(target=target, args=(run_id, *args), daemon=True).start()
    return run_id


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "extdrift-demo"

    def log_message(self, fmt, *args):  # quieter console; the page is the interface
        if "/api/events" not in (args[0] if args else ""):
            sys.stderr.write("  %s\n" % (fmt % args))

    # -- plumbing ---------------------------------------------------------------------

    def _send(self, code: int, content_type: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload: dict, code: int = 200) -> None:
        self._send(code, "application/json", json.dumps(payload).encode("utf-8"))

    def _static(self, name: str) -> None:
        path = (UI_DIR / name).resolve()
        if UI_DIR.resolve() not in path.parents or not path.is_file():
            self._send(404, "text/plain; charset=utf-8", b"not found")
            return
        self._send(200, CONTENT_TYPES.get(path.suffix, "application/octet-stream"),
                   path.read_bytes())

    # -- routes -----------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        route = urlsplit(self.path)
        query = parse_qs(route.query)

        if route.path in ("/", "/index.html"):
            self._static("index.html")
        elif route.path == "/api/boot":
            from engine.features.extract import FEATURE_DOCS
            catalogue = cat.catalogue()
            self._json({
                "catalogue": catalogue["items"],
                "counts": catalogue["counts"],
                "kinds": cat.KINDS,
                "samples": samples(),
                "real_pairs": real_pairs(),
                "weaponised_pairs": weaponised_pairs(),
                "stages": [{"id": sid, "label": label} for sid, label in STAGES],
                "stages_replay": [{"id": sid, "label": label} for sid, label in STAGES_REPLAY],
                "environment": environment(),
                "feature_docs": {name: doc[0] for name, doc in FEATURE_DOCS.items()},
                "policy": _policy(),
            })
        elif route.path == "/api/events":
            run_id = (query.get("run") or [""])[0]
            try:
                cursor = max(0, int((query.get("cursor") or ["0"])[0]))
            except ValueError:
                cursor = 0
            run = _runs.get(run_id)
            if run is None:
                self._json({"error": "no such run"}, 404)
                return
            with _runs_lock:
                events = run["events"][cursor:]
                done = run["done"]
            self._json({"cursor": cursor + len(events), "events": events, "done": done})
        elif route.path == "/api/report":
            run_id = (query.get("run") or [""])[0]
            report_path = RUNS_DIR / run_id / "report.json"
            if not RUN_ID.match(run_id) or not report_path.is_file():
                self._send(404, "text/plain; charset=utf-8", b"no report for this run yet")
                return
            if (query.get("format") or [""])[0] == "json":
                self._send(200, "application/json; charset=utf-8",
                           report_path.read_bytes())
                return
            from demo.report import render_report_html
            record = json.loads(report_path.read_text(encoding="utf-8"))
            html = render_report_html(record).encode("utf-8")
            disposition = "attachment" if (query.get("download") or [""])[0] else "inline"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition",
                             '%s; filename="extdrift-report-%s.html"' % (disposition, run_id))
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html)
        else:
            self._static(route.path.lstrip("/"))

    def do_POST(self):  # noqa: N802
        route = urlsplit(self.path)
        query = parse_qs(route.query)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_UPLOAD_BYTES:
            self._json({"error": "package too large or bad length"}, 413)
            return
        body = self.rfile.read(length) if length else b""

        if route.path == "/api/upload":
            upload_id = (query.get("run") or [""])[0] or _new_id()
            if not RUN_ID.match(upload_id):
                self._json({"error": "bad upload id"}, 400)
                return
            name = Path((query.get("name") or ["package.zip"])[0]).name
            if not name.lower().endswith(PACKAGE_SUFFIXES):
                self._json({"error": "expected a .crx, .zip or .xpi package"}, 400)
                return
            dest = RUNS_DIR / upload_id / "uploads"
            dest.mkdir(parents=True, exist_ok=True)
            (dest / name).write_bytes(body)
            self._json({"ref": "upload:" + name, "run": upload_id,
                        "file": name, "bytes": len(body)})
            return

        if route.path == "/api/analyse":
            try:
                payload = json.loads(body or b"{}")
            except json.JSONDecodeError:
                self._json({"error": "body is not JSON"}, 400)
                return
            if not isinstance(payload, dict):
                self._json({"error": "body must be a JSON object"}, 400)
                return

            item_id = payload.get("item")
            if item_id:                                   # a row of the dataset table
                mode = payload.get("mode") or "live"
                if mode not in ("live", "replay"):
                    self._json({"error": "mode must be live or replay"}, 400)
                    return
                try:
                    item, priv = cat.lookup(str(item_id))
                except ValueError as exc:
                    self._json({"error": str(exc)}, 400)
                    return
                if not item[mode]:
                    self._json({"error": "this pair cannot be analysed in %s mode here" % mode}, 400)
                    return
                self._json({"run": _launch(start_catalogue_run, str(item_id), mode)})
                return

            ref_v1, ref_v2 = payload.get("v1"), payload.get("v2")   # hand-picked / uploaded
            if not ref_v1 or not ref_v2:
                self._json({"error": "choose a package for both versions"}, 400)
                return
            browser = payload.get("browser") or "chromium"
            if browser not in BROWSERS:
                self._json({"error": "unknown sandbox browser"}, 400)
                return
            # Uploads were staged under an upload id; every analysis gets a fresh run id,
            # so re-analysing never reuses (and mixes into) a previous run's directory.
            uploads_id = payload.get("run") or None
            if uploads_id is not None and not RUN_ID.match(str(uploads_id)):
                self._json({"error": "bad upload id"}, 400)
                return
            self._json({"run": _launch(start_run, str(ref_v1), str(ref_v2), browser, uploads_id)})
            return

        self._send(404, "text/plain; charset=utf-8", b"not found")


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window on start")
    args = parser.parse_args()

    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    facts = environment()
    url = "http://%s:%d/" % (args.host, args.port)

    print("extdrift demo")
    print("  sandbox : %s" % facts["sandbox"])
    info = facts.get("model_info")
    print("  model   : %s" % ("%s, trained %s on %s pairs" % (
        info["name"], info.get("trained_at") or "(date not recorded)", info.get("rows") or "?")
        if info else "none on disk - rules only"))
    ainfo = facts.get("anomaly_info")
    print("  anomaly : %s" % ("%s, fitted on %s benign updates" % (ainfo["name"], ainfo["fit_rows"])
                              if ainfo else "no detector - run: python -m engine.ml.anomaly --save"))
    print("  firefox : %s" % ("available (real AMO extensions run in the dataset's engine)"
                              if facts["firefox"] else "not available - Chromium only"))
    print("  docker  : %s" % ("available" if facts["docker"]
                              else "not installed (the containerised path is in docs/SANDBOX.md)"))
    if not facts["playwright"]:
        print("\n  Playwright is missing, so no Chromium capture can run. Install it with:")
        print("    pip install -r requirements.txt && python -m playwright install chromium")
    counts = cat.catalogue()["counts"]          # build once now, not on the first page load
    print("  pairs   : %d in the dataset, %d listed, %d can run live" % (
        counts["in_dataset"], counts["total"], counts["live"]))
    print("\n  open %s   (Ctrl+C to stop)\n" % url)
    sys.stdout.flush()   # so the banner appears even when output is piped to a file

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
