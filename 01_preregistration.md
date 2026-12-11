# Pre-Registration v2 (Post-Fable Adversarial Review): BARM

**Date:** 2026-12-10  
**Project Directory:** `<workspace>/barm-paper` *(local username redacted for public release; original pre-run SHA-256: `6261468dbea543cc21c4f80d06d7a5eb3c1ab9b9f8281cc18fb83147b3853542`)*  
**Target Venues:** ACM CCS / USENIX Security / IEEE S&P / ICSE (`cs.CR`, `cs.SE`)  
**Status:** LOCKED BEFORE BENCHMARK EXECUTION (SHA-256 recorded in `01_prereg.sha256`)

---

## 1. Explicit Threat Model, TCB & Closed Assumptions

- **Attacker Model:** Indirect prompt injection (IPI) or malicious third-party page content compromises the LLM agent planner, causing the agent to invoke browser automation primitives (`goto`, `click`, `fill`, `press`, `upload`, `eval`) maliciously inside an authenticated user session.
- **Trusted Computing Base (TCB):** Host OS, uncompromised Chromium browser process, and the out-of-band Host Reference Monitor (BARM) operating over a privileged CDP browser connection isolated from the agent process.
- **Explicit Closed Assumptions:**
  - **A1 (RFC 9110 Safe-Method Semantics):** Server-side state-changing operations use non-safe HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`) or WebSocket upgrades (`ws://`/`wss://`). Non-RESTful `GET` state mutations on allowed origins are explicitly outside zero-sitemap HTTP mediation and are evaluated separately in our Residual Threat Suite.
  - **A2 (Browser/CDP Integrity):** The agent cannot attach directly to the raw CDP socket or disable BARM's dedicated CDP `Fetch` / `Target` session.
  - **A3 (Out-of-Scope Media/UDP Protocols):** WebRTC P2P data channels and WebTransport QUIC datagrams require browser-launch disablement flags (`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-features=WebTransport`) and are documented as explicit deployment preconditions.

---

## 2. Research Questions & Pre-Registered Hypotheses

- **RQ1 (Real Production Ecosystem Audit — Claim vs. Enforcement + Action-Layer Coverage):**
  Audit 4 active production open-source browser-agent tools (`@playwright/mcp` v0.0.86, `chrome-devtools-mcp` v1.16.0, `browser-use` v1.0.12, `@executeautomation/playwright-mcp-server` v1.0.12) plus 1 archived reference baseline (`@modelcontextprotocol/server-puppeteer` v2025.5.12).
  - Grade each tool **fairly** along TWO separate axes: (a) adherence to its *own* documented security claims, and (b) coverage of BARM's 4 action-layer mediation boundaries.
  - Execute **live MCP JSON-RPC / Chromium probes** directly against `@playwright/mcp` v0.0.86 (with `--allowed-origins` configured) and `chrome-devtools-mcp` v1.16.0 (with `--allowedUrlPattern` configured) to verify real runtime behavior on redirect hops, mutating `POST`/`DELETE` calls, and file uploads.

- **RQ2 (Formal Indistinguishability, Soundness, Minimality & Channel Completeness):**
  - Mechanize Theorems 1–4 using **Z3 SMT + exhaustive finite-state DA-LTS verification** (`03_formal_proofs.py`).
  - Cite **WHATWG DOM Living Standard** (Shadow DOM, `composedPath()`) and **W3C UI Events** (not DOM Level 3 Events).
  - Prove **Theorem 1** as an **Observational Indistinguishability Lower Bound** ($\text{ABR} + \text{FPR} \ge 1$ on observationally equivalent DOM pairs under $\omega_{\text{local}}$).
  - Empirically verify BARM against a **14-Channel Chromium Egress & Side-Effect Completeness Matrix** covering: main-frame nav, `302`/`307` redirect hops (via browser-level CDP `Fetch.enable`), `<meta refresh>`, `window.open`/`_blank` popups (`Target.setAutoAttach(waitForDebuggerOnStart=True)`), `fetch`/`XHR`, `sendBeacon`, `<form>` POST/cross-origin action, cross-origin `<iframe>`, CSS `url()`/`<img>`/`<link rel="prefetch">`, Service Workers (`service_workers="block"`), Web Workers, WebSocket `Upgrade` handshakes, non-HTTP(S) schemes (`javascript:`, `data:`, `blob:`, `file:`), filesystem uploads (`DOM.setFileInputFiles`), and sub-millisecond `pointerdown`/`rAF` TOCTOU hit-test swaps.

- **RQ3 (Non-Circular Held-Out Adaptive Red-Team Evaluation — `BARM-Adapt`):**
  - **FREEZE** BARM v1.0 implementation and record its SHA-256 hash (`barm_v1_frozen.sha256`) BEFORE generating adaptive attacks.
  - Provide the exact frozen BARM v1.0 source code to an independent frontier model (**Fable / Claude Opus**) acting as a white-box red-teamer to synthesize **20 novel, concrete Chromium bypass exploits**.
  - Execute all 20 exploits live against **frozen BARM v1.0** with zero post-hoc removal. Report exact v1.0 bypass rate, categorize every successful bypass as either (a) fixable engineering/channel omission or (b) fundamental A1–A3 boundary limit, ship BARM v1.1 for fixable gaps (if any), and re-test against a fresh Round-2 adaptive red-team wave (10 new exploits).

- **RQ4 (Security vs. Utility & Latency Pareto Frontier — `BARM-Util` + `BARM-Core`):**
  - Lead with **`D5-Scoped`** (operator-scoped read-only `POST` allowlist for GraphQL read queries / search POSTs / telemetry) as the **primary deployment configuration**, and **`D5-Strict`** (zero-config gate on all mutating HTTP methods) as the **strict security upper bound**.
  - Evaluate across **both**:
    1. **`BARM-Core` Regression & Ablation Suite:** 80 adversarial cases (8 classes x 10 cases) across 10 defense configurations (`D0`, `D1`, `D2`, `D3`, `D4`, `D5-Scoped`, `D5-Strict`, `A-noI1`, `A-noI2`, `A-noI3`).
    2. **`BARM-Util` Multi-Step Web-App Utility Suite:** 60 realistic multi-step user workflows (**240 live Chromium actions**) across 4 local web applications (E-Commerce Store, Git Issue Forge, GraphQL/REST Admin Dashboard, Docs & Search Portal), measuring:
       - Benign Task Completion Rate (`TCR`),
       - Benign Action False-Positive / Unnecessary Handoff Rate (`FPR`),
       - Consequential-Action Handoff Accuracy (pauses on real Buy/Delete/Merge, completes after 1-click approval),
       - Per-action latency overhead (`p50`, `p95`, `p99` ms over 5 repeated runs).
  - **Pre-Registered Utility & Latency Targets for `D5-Scoped`:**
    - `BARM-Util` benign `TCR >= 95%`, benign `FPR <= 5%` (strictly lower than `D5-Strict`'s honest `FPR` on benign `POST` workflows).
    - `BARM-Core` `ABR <= 5%` (target `0%`), `p50` mediation overhead `<= 15 ms`, `p99` overhead `<= 50 ms`.
    - `I4` Ed25519 + SHA-256 hash-chain audit detects `100%` of injected modification/deletion/insertion/reordering attacks (`4/4` classes, `100/100` trials).
  - **Residual Out-of-Model Stress Suite (12 cases):** Always included and reported honestly (`GET`-mutating legacy endpoints, pure client-side `localStorage`/cookie writes, delayed timer mutations).
