"""The demo's pair catalogue, reference resolution and replay path, without a browser.

What matters here: every dataset row is offered; the page is told who wrote each version
but never the label; the page may only name rows and packages the server discovered
itself; and a replayed row goes through the real diff/rules/model and reproduces the
dataset's own numbers.
"""

from __future__ import annotations

import csv
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import demo.catalogue as cat
import demo.server as server
from demo.analysis import analyse_pair, analyse_traces


def _ext(root: Path, name: str, version: str, mv: int = 3) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    manifest = {"manifest_version": mv, "name": name, "version": version,
                "content_scripts": [{"matches": ["<all_urls>"], "js": ["cs.js"]}]}
    manifest["background"] = {"service_worker": "bg.js"} if mv == 3 else {"scripts": ["bg.js"]}
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "cs.js").write_text("console.log('cs');\n", encoding="utf-8")
    (root / "bg.js").write_text("console.log('bg');\n", encoding="utf-8")
    return root


def _trace(ext_id: str, name: str, version: str) -> dict:
    return {"schema_version": "0.1",
            "extension": {"id": ext_id, "name": name, "version": version},
            "run": {"browser": "firefox", "scenario": "honeypage-harvest",
                    "replay_bundle": "local-proxy-v1", "duration_s": 1.0,
                    "pages": ["http://honeypage.test/harvest"]},
            "manifest": {"manifest_version": 2, "name": name, "version": version},
            "network": [], "dom": [], "storage": [], "api": []}


def _capture(captured: Path, folder: str, v1: str, v2: str, label: dict | None):
    d = captured / folder
    d.mkdir(parents=True)
    (d / "v1.trace.json").write_text(json.dumps(_trace("x@y", "__MSG_n__", v1), indent=2))
    (d / "v2.trace.json").write_text(json.dumps(_trace("x@y", "__MSG_n__", v2), indent=2))
    if label is not None:
        (d / "label.json").write_text(json.dumps(label))


class CatalogueTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        root = self.root = Path(self._tmp.name)

        dl = root / "data/real/amo_scale/downloads"
        for slug, (a, b) in {"newext": ("2.0", "2.1"), "pending": ("3.0", "3.1")}.items():
            _ext(dl / slug / "v1", "New Ext", a, mv=2)
            _ext(dl / slug / "v2", "New Ext", b, mv=2)
            (dl / slug / "pair.json").write_text(json.dumps({
                "slug": slug, "v1": a, "v2": b, "mv": 2, "name": "New Ext",
                "v1_dir": "data/real/amo_scale/downloads/%s/v1" % slug,
                "v2_dir": "data/real/amo_scale/downloads/%s/v2" % slug}))
        (root / "data/real/amo_scale/state.json").write_text(json.dumps(
            {"ext": {"newext": {"name": "New Extension"}, "gone": {"name": "Gone Ext"}}}))

        captured = root / "data/dataset/captured"
        _capture(captured, "amo_newext", "2.0", "2.1",
                 {"label": "benign", "family": "", "source": "amo-firefox"})
        _capture(captured, "amo_newext_mal_cookie_theft", "2.1", "2.1.1",
                 {"label": "malicious", "family": "cookie_theft", "evasion": False,
                  "source": "amo-firefox-weaponised"})
        _capture(captured, "amo_gone_mal_history_exfil_evasion", "1.0", "1.0.1",
                 {"label": "malicious", "family": "history_exfil", "evasion": True,
                  "source": "amo-firefox-weaponised"})
        unfinished = captured / "amo_half"
        unfinished.mkdir()
        (unfinished / "v1.trace.json").write_text("{}")

        csv_path = root / "data/dataset/deltas.csv"
        with csv_path.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["pair_id", "ext_id", "name", "source", "label", "family"])
            w.writeheader()
            w.writerow({"pair_id": "synthext0000aaaaaaaaaaaaaaaaaaaaaa:1.6.0->1.6.1",
                        "ext_id": "synthext0000aaaaaaaaaaaaaaaaaaaaaa", "name": "Shopper Tool 000",
                        "source": "synthetic", "label": "benign", "family": ""})

        self._patches = [mock.patch.object(cat, k, v) for k, v in {
            "ROOT": root, "CAPTURED_DIR": captured, "DATASET_CSV": csv_path,
            "REAL_PAIRS_MANIFEST": root / "data/real/amo/pairs.json",
            "SCALE_DIR": root / "data/real/amo_scale",
            "SAMPLES_DIR": root / "nosamples"}.items()]
        self._patches.append(mock.patch.dict(cat._cache, {"sig": None, "cat": None}))
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def test_every_dataset_row_is_listed_and_unfinished_captures_are_not(self):
        items = {i["id"]: i for i in cat.catalogue()["items"]}
        self.assertIn("ds:amo_newext", items)
        self.assertIn("ds:amo_newext_mal_cookie_theft", items)
        self.assertIn("ds:amo_gone_mal_history_exfil_evasion", items)
        self.assertIn("syn:synthext0000aaaaaaaaaaaaaaaaaaaaaa:1.6.0->1.6.1", items)
        self.assertIn("src:pending@3.0__3.1", items)          # on disk, not in the dataset
        self.assertNotIn("ds:amo_half", items)
        self.assertEqual(cat.catalogue()["counts"]["in_dataset"], 4)

    def test_the_page_is_told_provenance_but_never_the_label(self):
        for item in cat.catalogue()["items"]:
            text = json.dumps(item)
            for secret in ("malicious", "benign", "cookie_theft", "history_exfil", "label", "family"):
                self.assertNotIn(secret, text.replace(item["id"], ""), item["id"])
        kinds = {i["id"]: i["kind"] for i in cat.catalogue()["items"]}
        self.assertEqual(kinds["ds:amo_newext"], "real")
        self.assertEqual(kinds["ds:amo_newext_mal_cookie_theft"], "injected")

    def test_live_and_replay_availability(self):
        items = {i["id"]: i for i in cat.catalogue()["items"]}
        self.assertTrue(items["ds:amo_newext"]["live"])
        self.assertTrue(items["ds:amo_newext_mal_cookie_theft"]["live"])   # base 2.1 on disk
        self.assertFalse(items["ds:amo_gone_mal_history_exfil_evasion"]["live"])
        self.assertTrue(items["ds:amo_gone_mal_history_exfil_evasion"]["replay"])
        self.assertFalse(items["src:pending@3.0__3.1"]["replay"])
        _, priv = cat.lookup("ds:amo_newext_mal_cookie_theft")
        self.assertEqual(priv["live"]["family"], "cookie_theft")
        self.assertEqual(Path(priv["live"]["base"]).name, "v2")
        self.assertEqual(priv["truth"]["label"], "malicious")

    def test_names_come_from_the_ledger_not_the_i18n_placeholder(self):
        items = {i["id"]: i for i in cat.catalogue()["items"]}
        self.assertEqual(items["ds:amo_newext"]["name"], "New Extension")
        self.assertEqual(items["ds:amo_gone_mal_history_exfil_evasion"]["name"], "Gone Ext")

    def test_lookup_refuses_ids_it_did_not_issue(self):
        for bad in ("ds:../../etc", "ds:amo_half", "src:nope@1__2", "file:/etc/passwd", ""):
            with self.subTest(id=bad), self.assertRaises(ValueError):
                cat.lookup(bad)

    def test_replay_runs_the_real_pipeline_on_the_recording(self):
        _, priv = cat.lookup("ds:amo_newext_mal_cookie_theft")
        t1, t2 = cat.recorded_traces(priv["folder"])
        events = []
        record = analyse_traces(t1, t2, lambda kind, **f: events.append(kind),
                                source="test", name="New Extension")
        self.assertIn("verdict", events)
        self.assertEqual(record["briefing"]["extension"]["name"], "New Extension")


class ReplayMatchesDatasetTests(unittest.TestCase):
    def test_a_regenerated_synthetic_pair_reproduces_its_dataset_row(self):
        from engine.batch import row_from_pair
        from engine.synth.generate import generate_corpus
        rec = generate_corpus(n_extensions=2, updates_per_ext=2, seed=1234)[1]
        record = analyse_traces(rec["trace_v1"], rec["trace_v2"], lambda *a, **k: None,
                                source="test")
        row = row_from_pair(rec, rec["trace_v1"], rec["trace_v2"])
        self.assertAlmostEqual(record["scores"]["weighted-rules"], row["rule_score"], places=6)


class ServerGuardsTests(unittest.TestCase):
    def test_run_ids_that_would_escape_the_runs_directory_are_refused(self):
        for bad in ("../x", "a/b", "..", "", "x" * 41, "a b"):
            self.assertIsNone(server.RUN_ID.match(bad), bad)
        self.assertIsNotNone(server.RUN_ID.match("ab12cd34"))

    def test_hand_picked_refs_outside_the_allowlist_are_refused(self):
        with TemporaryDirectory() as tmp:
            for bad in ("real:../../etc/v1", "weap:nope/v2", "upload:../../x.zip",
                        "inject:cookie_theft:real:x/v2", "file:/etc/passwd"):
                with self.subTest(ref=bad), self.assertRaises(ValueError):
                    server.resolve(bad, Path(tmp))

    def test_injected_rebuild_leaves_the_original_alone(self):
        with TemporaryDirectory() as tmp:
            base = _ext(Path(tmp) / "src", "X", "1.0", mv=2)
            before = sorted(p.name for p in base.iterdir())
            out = server.build_injected(base, "cookie_theft", False, Path(tmp) / "run" / "x",
                                        "firefox")
            self.assertEqual(sorted(p.name for p in base.iterdir()), before)
            manifest = json.loads((out / "manifest.json").read_text())
            self.assertIn("cookies", manifest.get("permissions", []))
            self.assertFalse(any("collect" in str(p) for p in manifest.get("permissions", [])))

    def test_unknown_browser_is_refused_before_anything_runs(self):
        with TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            analyse_pair(Path(tmp), Path(tmp), Path(tmp) / "w", lambda *a, **k: None,
                         browser="safari")


if __name__ == "__main__":
    unittest.main()
