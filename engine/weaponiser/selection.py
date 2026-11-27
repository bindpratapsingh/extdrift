"""Choose which attack variants to inject into a given real extension.

Until now every weaponised extension received *all* variants from the same few templates,
so the learned model could be keyed to our template rather than to malice. This module
instead fits the attack to the extension: a shopping extension is more likely to receive
``ad_affiliate``; an extension that already holds ``tabs``/``cookies`` is more likely to
receive the family that uses that permission (so no new permission is requested — the
stealthier, more realistic case). Selection is affinity-*weighted*, never zero for any
family, so across the whole corpus every family still appears (the statistical floor).

Everything is deterministic in ``seed`` (a stable hash of ext id + version), so a re-run
on any machine reproduces the exact same choices — the same property the held-out split
relies on. Nothing here generates or changes payload behaviour; it only selects among the
existing families in :data:`engine.weaponiser.payloads.PAYLOADS` and picks a beacon host
from the existing pool.
"""

from __future__ import annotations

import hashlib
import random

from engine.weaponiser.payloads import COLLECTOR_POOL, pick_collector, pick_send_mode

#: The weaponiser families eligible for real-extension injection (evasion is a layer on
#: top, not a family). sw_beacon is excluded here as it overlaps history_exfil's worker
#: beacon and was never part of the real-extension set.
FAMILIES = ("history_exfil", "cookie_theft", "credential_theft", "ad_affiliate")

#: Families whose behaviour the evasion layer composes cleanly with (matches the scale
#: run's EVASION_FAMILIES). credential_theft is page-only and is left without evasion.
EVASION_ELIGIBLE = {"history_exfil", "cookie_theft", "ad_affiliate"}

#: A floor weight every family always keeps, so no family can be driven to zero on any
#: extension. Affinity adds to this.
_FLOOR = 1.0

#: Store-category / name keywords that raise a family's weight.
_SHOPPING_WORDS = ("shop", "coupon", "deal", "price", "cashback", "cart", "buy",
                   "amazon", "ebay", "store", "aliexpress", "honey")


def stable_seed(*parts: object) -> int:
    """A stable 32-bit seed from the given parts (same on every machine/run)."""
    h = hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()
    return int(h[:8], 16)


def _permissions(manifest: dict) -> set[str]:
    perms = set(manifest.get("permissions", []) or [])
    perms |= set(manifest.get("optional_permissions", []) or [])
    return {p for p in perms if "://" not in p and p != "<all_urls>"}


def _has_all_sites_content_script(manifest: dict) -> bool:
    for cs in manifest.get("content_scripts", []) or []:
        for m in cs.get("matches", []) or []:
            if m in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*"):
                return True
    return False


def _weights(manifest: dict, category: str | None) -> dict[str, float]:
    """Affinity weight per family from the extension's permissions, category and name."""
    perms = _permissions(manifest)
    name = str((manifest.get("name") or "")).lower()
    cat = (category or "").lower()
    text = f"{name} {cat}"
    w = {fam: _FLOOR for fam in FAMILIES}

    # Already-held permissions make the matching family stealthier (no new permission),
    # so it is the more realistic choice — weight it up.
    if {"tabs", "webNavigation", "history"} & perms:
        w["history_exfil"] += 2.5
    if "cookies" in perms:
        w["cookie_theft"] += 2.5
    if _has_all_sites_content_script(manifest):
        w["credential_theft"] += 1.5
        w["ad_affiliate"] += 1.0

    # Category / name affinity.
    if any(k in text for k in _SHOPPING_WORDS):
        w["ad_affiliate"] += 3.0
    if any(k in text for k in ("password", "wallet", "login", "auth", "vault")):
        w["credential_theft"] += 2.5
    if any(k in text for k in ("tab", "history", "session", "productivity", "search")):
        w["history_exfil"] += 1.5
    if any(k in text for k in ("privacy", "cookie", "consent")):
        w["cookie_theft"] += 1.5
    return w


def _weighted_sample(rng: random.Random, weights: dict[str, float], k: int) -> list[str]:
    """Pick *k* families, preferring distinct ones, then allowing repeats if k > len."""
    fams = list(weights)
    chosen: list[str] = []
    pool = dict(weights)
    while len(chosen) < k and pool:
        items = list(pool.items())
        total = sum(v for _, v in items)
        r = rng.uniform(0, total)
        acc = 0.0
        for fam, v in items:
            acc += v
            if r <= acc:
                chosen.append(fam)
                del pool[fam]
                break
    # If k exceeds the number of families, fill the rest by independent weighted draws.
    while len(chosen) < k:
        items = list(weights.items())
        total = sum(v for _, v in items)
        r = rng.uniform(0, total)
        acc = 0.0
        for fam, v in items:
            acc += v
            if r <= acc:
                chosen.append(fam)
                break
    return chosen


def choose_variants(manifest: dict, k: int, seed: int,
                    category: str | None = None,
                    obfuscate_ratio: float = 0.30,
                    evasion_ratio: float = 0.40) -> list[dict]:
    """Return *k* variant specs fitted to *manifest*, deterministic in *seed*.

    Each spec is ``{family, evasion, obfuscated, collector, send_mode}`` ready to pass to
    :func:`engine.weaponiser.weaponise.weaponise`. ``collector`` is a pooled ``.test``
    host; ``send_mode`` is one of :data:`engine.weaponiser.payloads.SEND_MODES`; ``evasion``
    only ever True for :data:`EVASION_ELIGIBLE` families.
    """
    rng = random.Random(seed)
    weights = _weights(manifest, category)
    families = _weighted_sample(rng, weights, k)
    specs = []
    for i, fam in enumerate(families):
        vseed = stable_seed(seed, fam, i)
        specs.append({
            "family": fam,
            "evasion": (fam in EVASION_ELIGIBLE) and (rng.random() < evasion_ratio),
            "obfuscated": rng.random() < obfuscate_ratio,
            "collector": pick_collector(vseed % len(COLLECTOR_POOL)),
            "send_mode": pick_send_mode(vseed),
        })
    return specs
