# BARM: Where Browser-Agent Defenses Hold and Break

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25092104.svg)](https://doi.org/10.5281/zenodo.25092104)

Reproducible research artifact accompanying the paper *"Where Browser-Agent Defenses Hold and Break: An Empirical Study of DOM vs. Network-Sink Mediation"* ([`paper.pdf`](paper.pdf) · [Zenodo `10.5281/zenodo.25092104`](https://doi.org/10.5281/zenodo.25092104)).

## Quick Verification & Reproduction

```bash
# 0. Verify frozen monitor & pre-registration SHA-256 digests
shasum -a 256 -c 01_prereg.sha256 barm_v1_frozen.sha256 barm_v11_frozen.sha256

# 1. Create environment and install dependencies
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m playwright install chromium

# 2. Bounded Z3 SMT consistency checks & Ed25519 receipt integrity tests
.venv/bin/python 03_formal_proofs.py
.venv/bin/pytest -q test_03_formal_proofs.py test_barm_monitor.py

# 3. Local BARM-Bench Chromium suite (Core 80x10, 14-Channel Matrix, Residual 12, Utility 60 + Latency)
.venv/bin/python 05_run_barm_bench.py

# 4. Passive 30-site real-web compatibility scan (benign POST/Ping, WebSockets, Service Workers, 3P hosts)
.venv/bin/python 10_real_site_compat.py

# 5. Regenerate all 5 vector figures and run automated 81-check manuscript verifier
.venv/bin/python 07_make_figures.py
.venv/bin/python 08_audit_paper.py
```

*(To re-run live MCP probes in `04_live_oss_probe.py`, install pinned `@playwright/mcp@0.0.86` and `chrome-devtools-mcp@1.16.0` under `audited_oss/npm/` via `npm install`.)*

## Artifact Manifest

- `paper.tex`, `references.bib`, `paper.pdf`, `figures/` — ACM `acmart` LaTeX manuscript, verified 21-entry BibTeX bibliography, compiled 11-page ACM PDF, and 5 vector figures (`fig1`–`fig5`).
- `01_preregistration.md`, `01_prereg.sha256` — Pre-registered hypotheses, closed assumptions (A1–A3), and statistical plan (local username redacted; pre-run SHA-256 `6261468d...`, public copy `000121b2...`).
- `02_oss_audit.json`, `04_live_oss_probe.py`, `04_oss_probe_results.json` — Static `file:line` and live MCP JSON-RPC audit of 5 published open-source browser-agent tools.
- `03_formal_proofs.py`, `test_03_formal_proofs.py`, `03_formal_proofs_results.json` — Bounded Z3 SMT model checks and Ed25519/SHA-256 receipt tamper tests.
- `barm_monitor.py`, `barm_v1_frozen.sha256` — Frozen BARM v1.0 reference monitor (`ce6e5eb5...`).
- `barm_monitor_v11.py`, `barm_v11_frozen.sha256` — Frozen spec-hardened BARM v1.1 reference monitor (`0454cc06...`).
- `test_barm_monitor.py` — Unit tests for frozen monitors, GraphQL lexer, upload jail, and approval tokens.
- `barm_server.py`, `05_run_barm_bench.py`, `05_barm_bench_results.json`, `05_barm_bench_v11_results.json` — Two-origin HTTP benchmark server, 4 local utility apps, and live Chromium 159.0 outputs.
- `06_adaptive_redteam.py`, `06_adaptive_exploits_r1.json`, `06_adaptive_exploits_r2.json`, `06_adaptive_redteam_v1_results.json`, `06_adaptive_redteam_v11_results.json`, `06_adaptive_redteam_v11_r2_results.json`, `06_adaptive_r2_server_subsumption.json` — Two-round held-out white-box LLM-assisted adaptive audit exploits and verbatim Chromium execution logs.
- `10_real_site_compat.py`, `10_real_site_compat_results.json` — Passive read-only 30-site real-web compatibility scan (`25/30` cleanly reachable; benign `POST`/Ping, WebSockets, Service Workers, 3P hosts).
- `07_make_figures.py`, `08_audit_paper.py`, `09_compile_pdf.py` — Vector figure generator, 81-check raw-JSON-to-manuscript verifier, and PDF compiler.
- `LICENSE`, `CITATION.cff`, `requirements.txt` — Licensing (code: Apache-2.0; manuscript/data: CC-BY-4.0), citation metadata, and Python dependencies.
