"""Tests for the fitted, varied attack injection added for the 50k dataset scale-up.

Covers the destination-host pool, deterministic variant selection fitted to an
extension's permissions/category, the per-family floor, and that a pooled, obfuscated
variant still produces a working, marker-stamped extension whose host literal is hidden.
"""

from __future__ import annotations

import collections
import json
import tempfile
import unittest
from pathlib import Path

from engine.features.extract import domain_low_reputation
from engine.weaponiser import weaponise
from engine.weaponiser.payloads import (
    COLLECTOR_POOL,
    COLLECTOR_POOL_LOWREP,
    COLLECTOR_POOL_PLAUSIBLE,
    PAYLOAD_MARKER,
    SEND_MODES,
    pick_collector,
    pick_send_mode,
    send_helper,
)
from engine.weaponiser.selection import FAMILIES, choose_variants, stable_seed

BENIGN = "data/corpus/readerlite/1.0.0"


class TestCollectorPool(unittest.TestCase):
    def test_pool_is_all_test_tld(self):
        for host in COLLECTOR_POOL:
            self.assertTrue(host.endswith(".test"), host)

    def test_pool_registered_as_collector_hosts(self):
        from engine.sandbox.testsite import COLLECTOR_HOSTS
        self.assertTrue(set(COLLECTOR_POOL) <= COLLECTOR_HOSTS)

    def test_buckets_classify_as_labelled(self):
        # The plausible bucket must NOT trip the low-reputation heuristic; the throwaway
        # bucket must. This is what gives the dataset a realistic spread of destinations.
        self.assertEqual([h for h in COLLECTOR_POOL_PLAUSIBLE if domain_low_reputation(h)], [])
        self.assertEqual([h for h in COLLECTOR_POOL_LOWREP if not domain_low_reputation(h)], [])

    def test_pick_collector_is_stable(self):
        self.assertEqual(pick_collector(5), pick_collector(5))
        self.assertTrue(pick_collector(5).startswith("http://"))


class TestVariantSelection(unittest.TestCase):
    def test_deterministic(self):
        m = {"name": "Tab Manager", "permissions": ["tabs"]}
        s = stable_seed("ext-a", "1.0.0")
        self.assertEqual(choose_variants(m, 4, s), choose_variants(m, 4, s))

    def test_k_distinct_when_possible(self):
        m = {"name": "whatever", "permissions": []}
        fams = [v["family"] for v in choose_variants(m, 4, stable_seed("e", "1"))]
        self.assertEqual(sorted(fams), sorted(FAMILIES))  # all four, no repeat at k=4

    def test_fits_shopping_and_held_permissions(self):
        # A coupon extension that already holds cookies: ad_affiliate and cookie_theft
        # should both be favoured. Over several seeds, ad_affiliate should lead.
        m = {"name": "Coupon Deal Finder", "permissions": ["cookies"]}
        first = collections.Counter(
            choose_variants(m, 1, stable_seed("shop", i))[0]["family"] for i in range(200))
        self.assertEqual(first.most_common(1)[0][0], "ad_affiliate")

    def test_held_tabs_permission_favours_history_exfil(self):
        m = {"name": "plain tool", "permissions": ["tabs", "webNavigation"]}
        first = collections.Counter(
            choose_variants(m, 1, stable_seed("tabs", i))[0]["family"] for i in range(200))
        self.assertEqual(first.most_common(1)[0][0], "history_exfil")

    def test_every_family_keeps_a_floor(self):
        # Across many plain extensions, no family is ever squeezed below ~15%.
        c = collections.Counter()
        for i in range(600):
            m = {"name": f"tool {i}", "permissions": []}
            c[choose_variants(m, 1, stable_seed(f"e{i}", "1"))[0]["family"]] += 1
        total = sum(c.values())
        for fam in FAMILIES:
            self.assertGreaterEqual(c[fam] / total, 0.15, f"{fam} below floor: {c}")

    def test_evasion_only_on_eligible_families(self):
        for i in range(100):
            m = {"name": "x", "permissions": []}
            for v in choose_variants(m, 4, stable_seed("ev", i)):
                if v["family"] == "credential_theft":
                    self.assertFalse(v["evasion"])


class TestSendMethodVariation(unittest.TestCase):
    def test_pick_send_mode_stable_and_in_set(self):
        self.assertIn(pick_send_mode(3), SEND_MODES)
        self.assertEqual(pick_send_mode(3), pick_send_mode(3))

    def test_helpers_differ_by_transport(self):
        self.assertIn("POST", send_helper("post_json"))
        self.assertIn("?d=", send_helper("get_query"))
        self.assertIn("Image", send_helper("beacon_img"))
        # beacon_img must fall back to fetch where Image is absent (an MV3 service worker),
        # so it still fires.
        self.assertIn("fetch", send_helper("beacon_img"))

    def test_unknown_mode_defaults_to_post(self):
        self.assertEqual(send_helper(None), send_helper("post_json"))

    def test_choose_variants_assigns_a_valid_send_mode(self):
        m = {"name": "x", "permissions": []}
        for v in choose_variants(m, 4, stable_seed("sm", 1)):
            self.assertIn(v["send_mode"], SEND_MODES)

    def test_weaponise_injects_the_chosen_send_helper(self):
        for mode, needle in [("post_json", "POST"), ("get_query", "?d="), ("beacon_img", "Image")]:
            out = Path(tempfile.mkdtemp()) / "mal"
            r = weaponise(BENIGN, out, family="cookie_theft", send_mode=mode)
            js = "\n".join(p.read_text(encoding="utf-8") for p in out.rglob("*.js"))
            self.assertIn("__extdrift_send", js)
            self.assertIn(needle, js)
            self.assertEqual(r["send_mode"], mode)


class TestVariedWeaponiseEndToEnd(unittest.TestCase):
    def test_pooled_host_clean_vs_obfuscated(self):
        coll = pick_collector(7)
        host = coll.split("//")[1].split("/")[0]
        for obf in (False, True):
            out = Path(tempfile.mkdtemp()) / "mal"
            weaponise(BENIGN, out, family="cookie_theft", obfuscated=obf, collector=coll)
            js = "\n".join(p.read_text(encoding="utf-8") for p in out.rglob("*.js"))
            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertIn(PAYLOAD_MARKER, js)                 # payload injected
            self.assertEqual(manifest["_extdrift_synthetic"]["collector"], coll)
            if obf:
                self.assertNotIn(host, js)                    # host literal hidden
            else:
                self.assertIn(host, js)                       # host literal present


if __name__ == "__main__":
    unittest.main()
