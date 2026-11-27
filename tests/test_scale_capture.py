"""Safety tests for experiments/scale_amo_capture.py (the +2,000-extension scale-up driver).

They pin the guarantees the Mac run relies on — never touch pre-existing captures, never
half-write a folder, never shrink the dataset, recover ownership from disk if the ledger is
lost — without a browser or the network, so they run in CI.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import unittest
from pathlib import Path

from experiments import scale_amo_capture as sc


def _write_pair(folder: Path, label: dict | None, trace: dict | None = None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if trace is not None:
        for f in ("v1.trace.json", "v2.trace.json"):
            (folder / f).write_text(json.dumps(trace), encoding="utf-8")
    if label is not None:
        (folder / "label.json").write_text(json.dumps(label), encoding="utf-8")


def _ctx(tmp: Path, captured: Path) -> sc.Ctx:
    args = argparse.Namespace(
        captured=str(captured), state_dir=str(tmp / "state"), dataset=str(tmp / "deltas.csv"),
        target=5, chunk=2, workers=1, step_timeout=60, plain_families=sc.PLAIN_FAMILIES,
        evasion_families=sc.EVASION_FAMILIES, show=False, prune_sources=False,
        no_rebuild=True, extra_exclude_dir=None, scratch_dir=str(tmp / "scratch"))
    return sc.Ctx(args)


class TestNaming(unittest.TestCase):
    def test_slug_of_folder(self):
        self.assertEqual(sc.slug_of_folder("amo_darkreader"), "darkreader")
        self.assertEqual(sc.slug_of_folder("amo_search_by_image_mal_cookie_theft"), "search_by_image")
        self.assertEqual(sc.slug_of_folder("amo_x_mal_history_exfil_evasion"), "x")
        self.assertIsNone(sc.slug_of_folder("readerlite_benign"))

    def test_expected_folders_match_capture_all_recipe(self):
        names = sc.expected_folders("foo")
        self.assertEqual(len(names), 8)                       # 1 benign + 4 plain + 3 evasion
        self.assertIn("amo_foo", names)
        self.assertIn("amo_foo_mal_credential_theft", names)
        self.assertIn("amo_foo_mal_cookie_theft_evasion", names)
        self.assertNotIn("amo_foo_mal_credential_theft_evasion", names)


class TestOwnership(unittest.TestCase):
    def test_marker_decides_ownership_and_any_foreign_folder_excludes(self):
        with tempfile.TemporaryDirectory() as t:
            cap = Path(t)
            mine = {"label": "benign", "collection": sc.COLLECTION}
            _write_pair(cap / "amo_old", {"label": "benign"})                 # capture_all.sh
            _write_pair(cap / "amo_new", mine)
            _write_pair(cap / "amo_new_mal_cookie_theft", {**mine, "label": "malicious"})
            _write_pair(cap / "amo_mixed", mine)
            _write_pair(cap / "amo_mixed_mal_cookie_theft", None)             # half-written, no label
            foreign, ours = sc.scan_captured(cap)
            self.assertEqual(ours, {"new"})
            self.assertEqual(foreign, {"old", "mixed"})

    def test_ledger_loss_is_recovered_from_disk(self):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            cap = tmp / "captured"
            for name in sc.expected_folders("adopted"):
                _write_pair(cap / name, {"label": "x", "collection": sc.COLLECTION}, trace={})
            ctx = _ctx(tmp, cap)
            state = sc.load_state(ctx)                       # no state.json on disk
            sc.reconcile(ctx, state)
            self.assertIn("adopted", state["ext"])
            self.assertNotIn("adopted", state["preexisting_slugs"])
            self.assertEqual(state["ext"]["adopted"]["complete"], 8)
            self.assertEqual(state["ext"]["adopted"]["status"], "done")    # no re-download


class TestChainPlan(unittest.TestCase):
    def test_default_plan_equals_legacy_recipe(self):
        plan = sc.build_plan("foo", {"name": "foo", "permissions": []}, ["2.0", "1.9"],
                             chain=2, mal_per_ext=7, fitted=False)
        self.assertEqual(sc.plan_folders(plan), sc.expected_folders("foo"))

    def test_chain_makes_n_minus_one_benign_pairs(self):
        versions = ["3.0", "2.9", "2.8", "2.7", "2.6", "2.5"]
        plan = sc.build_plan("bar", {"name": "bar", "permissions": []}, versions,
                             chain=6, mal_per_ext=4, fitted=True)
        self.assertEqual(plan["benign"],
                         ["amo_bar", "amo_bar__c1", "amo_bar__c2", "amo_bar__c3", "amo_bar__c4"])
        self.assertEqual(len(plan["mal"]), 4)

    def test_plan_is_deterministic(self):
        m = {"name": "Dark Reader", "permissions": ["tabs", "cookies"]}
        v = ["3.0", "2.9", "2.8", "2.7", "2.6", "2.5"]
        a = sc.build_plan("dr", m, v, chain=6, mal_per_ext=4, fitted=True)
        b = sc.build_plan("dr", m, v, chain=6, mal_per_ext=4, fitted=True)
        self.assertEqual(a, b)

    def test_slug_recovered_from_chain_folder_names(self):
        self.assertEqual(sc.slug_of_folder("amo_dark_reader__c3"), "dark_reader")
        self.assertEqual(sc.slug_of_folder("amo_dark_reader_mal_cookie_theft__c2"), "dark_reader")

    def test_reconcile_uses_stored_plan(self):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            cap = tmp / "captured"
            versions = ["3.0", "2.9", "2.8"]
            plan = sc.build_plan("ext1", {"name": "ext1", "permissions": ["tabs"]}, versions,
                                 chain=3, mal_per_ext=2, fitted=True)
            for name in sc.plan_folders(plan):                 # write every planned folder
                _write_pair(cap / name, {"label": "x", "collection": sc.COLLECTION}, trace={})
            ctx = _ctx(tmp, cap)
            state = sc.load_state(ctx)
            state["ext"]["ext1"] = {"status": "pending", "attempts": 0, "net_errors": 0,
                                    "pair": {"plan": plan}}
            sc.reconcile(ctx, state)
            want = len(sc.plan_folders(plan))                  # 2 benign + 2 malicious = 4
            self.assertEqual(state["ext"]["ext1"]["complete"], want)
            self.assertEqual(state["ext"]["ext1"]["status"], "done")


class TestNeverOverwrite(unittest.TestCase):
    def test_publish_refuses_existing_destination(self):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            dest = tmp / "amo_x"
            _write_pair(dest, {"label": "benign"}, trace={"original": True})
            stage = tmp / "stage"
            _write_pair(stage, {"label": "benign"}, trace={"new": True})
            self.assertFalse(sc.publish(stage, dest))
            self.assertEqual(json.loads((dest / "v1.trace.json").read_text()), {"original": True})

    def test_publish_moves_complete_folder(self):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            stage = tmp / "stage"
            _write_pair(stage, {"label": "benign"}, trace={})
            self.assertTrue(sc.publish(stage, tmp / "amo_y"))
            self.assertTrue(sc._complete(tmp / "amo_y"))
            self.assertFalse(stage.exists())

    def test_publish_creates_missing_captured_root(self):
        # A fresh --captured dir does not exist yet; publish must create it (regression:
        # os.rename raised ENOENT and failed every capture in the first 50k pilot).
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            stage = tmp / "stage"
            _write_pair(stage, {"label": "benign"}, trace={})
            dest = tmp / "does" / "not" / "exist" / "amo_z"
            self.assertTrue(sc.publish(stage, dest))
            self.assertTrue(sc._complete(dest))

    def test_capture_steps_refuse_foreign_incomplete_folders(self):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            cap = tmp / "captured"
            (cap / "amo_z").mkdir(parents=True)              # exists, incomplete, not ours
            (cap / "amo_z_mal_cookie_theft").mkdir(parents=True)
            rc = sc.step_benign("z", "v1", "v2", cap, tmp / "work", headless=True)
            self.assertEqual(rc, sc.RC_EXISTS)
            rc = sc.step_mal("z", "v2", "cookie_theft", False, cap, tmp / "work", headless=True)
            self.assertEqual(rc, sc.RC_EXISTS)
            self.assertEqual(list((cap / "amo_z").iterdir()), [])


class TestCheckpoint(unittest.TestCase):
    def test_rebuild_is_atomic_and_never_shrinks(self):
        try:
            from engine.synth.generate import generate_corpus
        except Exception:  # pragma: no cover
            self.skipTest("synth generator unavailable")
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            cap = tmp / "captured"
            rec = generate_corpus(n_extensions=1, updates_per_ext=1, seed=7)[0]
            d = cap / "amo_demo"
            d.mkdir(parents=True)
            (d / "v1.trace.json").write_text(json.dumps(rec["trace_v1"]))
            (d / "v2.trace.json").write_text(json.dumps(rec["trace_v2"]))
            (d / "label.json").write_text(json.dumps({"label": "benign", "source": "amo-firefox"}))
            out = tmp / "deltas.csv"
            s = sc.checkpoint(cap, out, quiet=True, scratch=tmp / "scratch")
            self.assertTrue(s["written"])
            rows = sc._csv_rows(out)
            self.assertEqual(rows, s["rows"])
            # Remove the captured pair: a rebuild would now have fewer rows -> refused.
            for f in d.iterdir():
                f.unlink()
            d.rmdir()
            s2 = sc.checkpoint(cap, out, quiet=True, scratch=tmp / "scratch")
            self.assertFalse(s2["written"])
            self.assertEqual(sc._csv_rows(out), rows)


if __name__ == "__main__":
    unittest.main()
