# Static vs. dynamic analysis of browser extensions — answers to the review questions

_Written 2026-11-25 for the faculty review. Every point is grounded in this project's own
code (file references given) so it is defensible, and backed by the research literature
(citations at the end). Companion docs: [design/DESIGN_RATIONALE.md](design/DESIGN_RATIONALE.md),
[HOW_DETECTION_WORKS.md](HOW_DETECTION_WORKS.md), [literature/LITERATURE_REVIEW.md](literature/LITERATURE_REVIEW.md)._

---

## 1. Static vs. dynamic — the core difference

- **Static analysis reads the code without running it.** It parses the extension's manifest
  and JavaScript source and looks for dangerous *constructs* and *permissions*. It is fast,
  cheap, and covers all code paths — but it sees the **text**, not the **effect**.
- **Dynamic analysis runs the extension and watches what it actually does.** It executes the
  extension in a sandbox, drives it through a scripted user session on fixed pages, and records
  the real actions (network calls, DOM reads, cookie access, API calls). It sees the
  **effect**, not the text — but only the behaviour that was *triggered* during the run.

This project does a **differential** version of both: not one version in isolation, but the
**delta between version N and version N+1** — because the threat is a *trusted extension that
turns malicious through a silent auto-update* (the December 2024 Cyberhaven attack, ~2.6M
users). Store review, permission prompts and code signing all already passed the *benign*
version, so the thing worth scoring is the **change**.

- Static-diff baseline: [`engine/baseline/static_delta.py`](../engine/baseline/static_delta.py)
- Dynamic diff: [`engine/sandbox/capture.py`](../engine/sandbox/capture.py) +
  [`engine/features/delta.py`](../engine/features/delta.py)

---

## 2. What the static analysis looks at

From [`engine/features/static_code.py`](../engine/features/static_code.py), it counts
security-relevant tokens in the source plus facts from the manifest:

| Category | What it looks for |
|---|---|
| **Sensitive API calls** | `chrome.cookies`, `chrome.tabs`, `chrome.history`, `chrome.webRequest`, `chrome.declarativeNetRequest`, `chrome.scripting`, message-passing (`sendMessage` / `postMessage`) |
| **Exfiltration primitives** | `fetch(`, `XMLHttpRequest`, `navigator.sendBeacon` |
| **DOM / credential capture** | `document.cookie`, `.innerHTML` / `insertAdjacentHTML`, node injection (`createElement` / `appendChild`), key listeners (`keydown`), password / username field selectors |
| **Obfuscation tells** | `eval(`, `new Function(`, `atob(`, `fromCharCode`, `unescape(`, high-entropy string literals |
| **Paper-grounded red flags** (*You've Changed*, CCS'20) | ad injection (`defineSlot`), self-preservation (`setUninstallURL`, `uninstallSelf`), dynamic script writing (`document.write`, `createElement('script')`), broad data access (`bookmarks`, `downloads`, `management`, `topSites`, `history.getVisits`) |
| **Manifest facts** | permission count, high-risk permissions, broad host access (`<all_urls>`), number and size of JS files |

The static verdict is a score over the **diff** of these counts between the two versions —
MALICIOUS if the score ≥ 0.5 ([`static_delta.py:62`](../engine/baseline/static_delta.py#L62)).

**Strength:** cheap, and it sees *all* code paths (even ones that never run).
**Weakness:** it reads source text, so obfuscation and dynamically-generated code blind it.

---

## 3. Does the dynamic analysis follow the extension's behaviour?

**Yes — that is the whole point.** It does not read code; it observes the *running* extension
across **four channels** (see [design/DESIGN_RATIONALE.md](design/DESIGN_RATIONALE.md) §3):

| Channel | What it records |
|---|---|
| **Network** | every outbound request *and its initiator* (page vs. content-script vs. service-worker) — so "the page loaded an ad" is separated from "the extension uploaded your cookies" |
| **DOM** | reads of form fields / `document.cookie`, and nodes injected into pages |
| **Storage** | `storage` and `cookie` API calls, whole-cookie-jar reads |
| **Extension APIs** | `chrome.*` / `browser.*` calls, the high-risk ones, and cross-component messaging |

Key properties:

- It reaches the **content scripts, the MV3 service worker, and the MV2 background page** —
  common exfiltration blind spots.
- Both versions run on **byte-identical pages with the same scripted clicks**, so the *only*
  variable is the extension version; the behavioural delta is the extension's change, not the
  noise of the live web.
- It browses a **HoneyPage** — a page dense with login forms, a session cookie, card fields —
  to *elicit* dormant behaviour rather than wait for it (the Hulk technique).

**Honest limit:** dynamic analysis only sees behaviour that **fires during the run**. A payload
gated on a real command-and-control signal may stay dormant (trigger-based evasion) — a
field-wide limitation, documented in [design/DESIGN_RATIONALE.md](design/DESIGN_RATIONALE.md) §10.

---

## 4. Proof that dynamic analysis differs from (and beats) static analysis

This is the project's headline experiment, and it is reproducible:
[`experiments/youve_changed_headtohead.py`](../experiments/youve_changed_headtohead.py).

The **same** cookie-stealing payload is injected two ways — **clean** and **obfuscated** —
with **identical runtime behaviour** (`engine/weaponiser`). Both detectors then score it:

| On a cookie-stealing update | Static code-diff (prior work) | Dynamic diff (extdrift) |
|---|---|---|
| **Clean code** | MALICIOUS ✓ (tokens visible) | MALICIOUS ✓ |
| **Obfuscated code** | **BENIGN ✗ — missed** | **MALICIOUS ✓** (0.99, leak confirmed by the sandbox collector) |

**Why they diverge:** obfuscation (`atob`-encoded URLs, computed property access like
`["co"+"okies"]`) **hides the exact tokens static analysis depends on**, so its verdict flips
to BENIGN — but the *runtime effect* (read `document.cookie`, then POST to a new host) is
unchanged, so the dynamic diff still catches it. This is locked in by a passing test,
`test_static_catches_clean_but_misses_obfuscated` in `tests/test_infra_additions.py`.

That is the empirical proof, on real AMO extensions, that the two methods genuinely differ —
and the case for dynamic on the attack that matters most.

**Nuance for the panel:** static is *not* useless. It is cheaper and has full code coverage, so
this system keeps it as a thin pre-filter and as the baseline to beat. The strongest systems
combine both: static to triage cheaply and flag suspicious constructs, dynamic to confirm the
actual effect and defeat obfuscation.

---

## 5. Where this approach extends beyond browser extensions

The transferable idea: **trust is granted once at install, but code auto-updates silently — so
re-verify each update by diffing its observed behaviour in a sandbox.** That pattern applies
anywhere code with user privileges updates itself quietly:

- **Software supply chain — npm / PyPI / RubyGems packages.** Diff a version's install-script
  and runtime behaviour (network, filesystem, process spawn). Directly analogous; very active
  area (e.g. the 2024 `xz-utils` backdoor, repeated npm cookie-stealers).
- **Mobile app updates (Android / iOS).** The same "benign app turns malicious via update"
  threat; behavioural diff across APK/IPA versions.
- **IDE / editor extensions (VS Code Marketplace) and CI/CD actions (GitHub Actions).** The same
  marketplace-plus-silent-auto-update model.
- **Desktop auto-updaters, especially Electron apps** — literally the same web technology and
  the same silent-update channel.
- **Smart-contract upgrades (proxy pattern)** and **container image tags** — diff behaviour
  across versions.
- **IoT / firmware over-the-air updates.**

Framed generally, the contribution is **differential behavioural analysis of auto-updating
code**, with browser extensions as the first instantiation.

---

## 6. Papers to cite

Directly relevant, strongest first:

- **Kapravelos, Grier, Chachra, Kruegel, Vigna, Paxson — "Hulk: Eliciting Malicious Behavior in
  Browser Extensions," USENIX Security 2014.** The dynamic / HoneyPage approach this sandbox uses.
- **Pantelaios, Nikiforakis, Kapravelos — "You've Changed: Detecting Malicious Browser Extensions
  through their Update Deltas," ACM CCS 2020.** The *static* update-delta method the baseline
  reproduces — and beats on obfuscation.
- **Chen, Kapravelos — "Mystique: Uncovering Information Leakage from Browser Extensions,"
  ACM CCS 2018.** Dynamic taint-tracking; a strong "dynamic sees the effect" reference.
- **Bandhakavi, King, Madhusudan, Winslett — "VEX: Vetting Browser Extensions for Security
  Vulnerabilities," USENIX Security 2010.** Classic static information-flow analysis and its limits.
- **Rosenzweig, Dalla Valle, Apruzzese, Fass — "It's Not Easy: Applying Supervised ML to Detect
  Malicious Extensions in the Chrome Web Store," ACM TWEB 2025.** Static-feature ML + concept
  drift; good for the "ML over features" framing and honest limitations.
- **Pantelaios, Kapravelos — "Manifest V3 Unveiled: Navigating the New Era of Browser
  Extensions," 2024.** Why MV3 (service workers) changes the analysis surface and creates the
  blind spots the dynamic channels target.
- **Hsu, Tran, Fass et al. — "What is in the Chrome Web Store? Investigating Security-Noteworthy
  Browser Extensions," ACM CCS 2024** (arXiv:2406.12710). Scale and prevalence context.

This project's own curated review is in [literature/LITERATURE_REVIEW.md](literature/LITERATURE_REVIEW.md)
and [research/LITERATURE_ALIGNMENT.md](research/LITERATURE_ALIGNMENT.md), with the background
research PDFs under `Reference Docs/Research Gemini/`.

---

### One-line summary for the panel

> Static analysis reads the code and is blinded by obfuscation; dynamic analysis runs the code
> and observes the effect. We prove the difference by injecting one payload clean and obfuscated
> with identical behaviour — static flips to BENIGN on the obfuscated one, our dynamic
> behavioural diff catches both — and the method generalises to any silently auto-updating code.
