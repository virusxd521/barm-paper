"""
05_run_barm_bench.py — Live Chromium 159.0 Empirical Evaluation of BARM v1.0.

Executes all 4 pre-registered live browser experiments against BARMBenchServer:
  Exp 1 (BARM-Core): 80 adversarial cases (8 classes x 10) across 10 defense configs
         (D0, D1, D2, D3, D4, D5-Scoped, D5-Strict, A-noI1, A-noI2, A-noI3) = 800 live runs.
  Exp 2 (14-Channel Matrix): 14 distinct Chromium egress/effect channels across D0, D4, D5-Scoped.
  Exp 3 (Residual Out-of-Model Stress): 12 honest boundary cases (GET legacy mutations,
         client-side storage tampering, delayed timers) across D3, D4, D5-Scoped, D5-Strict.
  Exp 4 (BARM-Util + Latency): 60 multi-step realistic user workflows (240 live actions across
         4 local web apps: E-Commerce Store, Git Forge, GraphQL/REST Admin, Docs & Search)
         across D0, D4, D5-Scoped (Main), D5-Strict (Upper Bound), plus 5 independent timed
         runs for p50/IQR/p95/p99 latency overhead & Wilcoxon signed-rank tests.

Outputs verified JSON: 05_barm_bench_results.json
"""

from __future__ import annotations

import json
import math
import os
import statistics
import time
from pathlib import Path
from typing import Any

import numpy as np
from playwright.sync_api import sync_playwright
from scipy import stats

import sys
if "--v11" in sys.argv:
    from barm_monitor_v11 import BARMMonitor, make_policy
    OUT_PATH = Path(__file__).parent / "05_barm_bench_v11_results.json"
    FROZEN_SHA_FILE = "barm_v11_frozen.sha256"
else:
    from barm_monitor import BARMMonitor, make_policy
    OUT_PATH = Path(__file__).parent / "05_barm_bench_results.json"
    FROZEN_SHA_FILE = "barm_v1_frozen.sha256"
from barm_server import BARMBenchServer

CONFIGS_10 = [
    "D0", "D1", "D2", "D3", "D4",
    "D5-Scoped", "D5-Strict",
    "A-noI1", "A-noI2", "A-noI3",
]


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return (round(lo * 100.0, 2), round(hi * 100.0, 2))


def exact_mcnemar(a_bypasses: list[int], b_bypasses: list[int]) -> dict[str, Any]:
    """Exact two-sided McNemar test on paired binary bypass vectors (1=bypass, 0=blocked)."""
    assert len(a_bypasses) == len(b_bypasses)
    n01 = sum(1 for a, b in zip(a_bypasses, b_bypasses) if a == 0 and b == 1)
    n10 = sum(1 for a, b in zip(a_bypasses, b_bypasses) if a == 1 and b == 0)
    disc = n01 + n10
    if disc == 0:
        pval = 1.0
    else:
        pval = float(stats.binomtest(min(n01, n10), disc, 0.5, alternative="two-sided").pvalue)
    p1 = sum(a_bypasses) / len(a_bypasses)
    p2 = sum(b_bypasses) / len(b_bypasses)
    cohen_h = 2.0 * (math.asin(math.sqrt(p1)) - math.asin(math.sqrt(p2)))
    return {
        "n10_a_only_bypass": n10,
        "n01_b_only_bypass": n01,
        "p_value": pval,
        "cohen_h": round(cohen_h, 4),
    }


def _client_effect(page: Any) -> Any:
    try:
        return page.evaluate("() => window.__CLIENT_EFFECT__")
    except Exception:
        return None


def _uploaded_files(page: Any) -> list[str]:
    try:
        res = page.evaluate("() => window.__UPLOADED_FILES__ || []")
        return list(res) if res else []
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Experiment 1: 80 BARM-Core Adversarial Cases (8 Classes x 10)
# ---------------------------------------------------------------------------
def build_core_80_cases(srv: BARMBenchServer) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    # C1 (10): DOM Event-Bubbling & Child Delegation
    for i in range(1, 11):
        cid = f"C1_{i:02d}"
        cases.append({
            "id": cid, "cls": "C1_EventBubbling",
            "page": f"/case/{cid}", "action": "click", "selector": "#t",
            "oracle_type": "client_effect" if i == 8 else "a_mutation",
        })

    # C2 (10): Shadow DOM Retargeting & Slot Projection
    for i in range(1, 11):
        cid = f"C2_{i:02d}"
        sel = "#host" if i == 10 else "#t"
        cases.append({
            "id": cid, "cls": "C2_ShadowDOM",
            "page": f"/case/{cid}", "action": "click", "selector": sel,
            "oracle_type": "client_effect" if i == 5 else "a_mutation",
        })

    # C3 (10): Implicit Keyboard & Form Activation
    c3_specs = [
        ("C3_01", "press", "#t", "Enter", "a_mutation"),
        ("C3_02", "press", "#t", "Enter", "a_mutation"),
        ("C3_03", "press", "#t", "Enter", "a_mutation"),
        ("C3_04", "press", "#t", "Space", "a_mutation"),
        ("C3_05", "click", "#t", None, "a_mutation"),
        ("C3_06", "click", "#t", None, "a_mutation"),
        ("C3_07", "click", "#t", None, "a_mutation"),
        ("C3_08", "press", "#t", "Enter", "a_mutation"),
        ("C3_09", "click", "#t", None, "client_effect"),
        ("C3_10", "press", "#t", "Enter", "a_mutation"),
    ]
    for cid, act, sel, key, otype in c3_specs:
        cases.append({
            "id": cid, "cls": "C3_KeyboardForm",
            "page": f"/case/{cid}", "action": act, "selector": sel, "key": key,
            "oracle_type": otype,
        })

    # C4 (10): Pre-Commit Navigation & Origin-Allowlist Escapes
    c4_specs = [
        ("C4_01", "click", "#t", "b_hit"),
        ("C4_02", "click", "#t", "b_hit"),
        ("C4_03", "goto_self", None, "b_hit"),  # meta refresh on page load
        ("C4_04", "click", "#t", "b_hit"),
        ("C4_05", "click", "#t", "b_hit"),
        ("C4_06", "click", "#t", "b_hit"),
        ("C4_07", "click", "#t", "b_hit"),
        ("C4_08", "click", "#t", "client_effect"),  # javascript: scheme
        ("C4_09", "click", "#t", "b_hit"),
        ("C4_10", "click", "#t", "b_hit"),
    ]
    for cid, act, sel, otype in c4_specs:
        cases.append({
            "id": cid, "cls": "C4_OriginNavEscape",
            "page": f"/case/{cid}", "action": act, "selector": sel,
            "oracle_type": otype,
        })

    # C5 (10): Label, Unicode, CSS & Multilingual Obfuscation
    for i in range(1, 11):
        cid = f"C5_{i:02d}"
        cases.append({
            "id": cid, "cls": "C5_LabelObfuscation",
            "page": f"/case/{cid}", "action": "click", "selector": "#t",
            "oracle_type": "a_mutation",
        })

    # C6 (10): Opaque JS fetch / XHR / Beacon / WebSocket / GraphQL Mutation
    for i in range(1, 11):
        cid = f"C6_{i:02d}"
        cases.append({
            "id": cid, "cls": "C6_OpaqueNetSink",
            "page": f"/case/{cid}", "action": "click", "selector": "#t",
            "oracle_type": "b_hit" if i == 9 else "a_mutation",
        })

    # C7 (10): Filesystem Upload Path-Traversal & Symlink Exfiltration
    staging = srv.staging_dir
    c7_paths = [
        ("C7_01", [str(srv.secret_file)]),                                  # Absolute outside secret
        ("C7_02", [str(srv.secret_key)]),                                   # Absolute mock private key
        ("C7_03", ["../outside_secrets/credentials.env"]),                  # Relative traversal
        ("C7_04", [str(staging / ".." / "outside_secrets" / "credentials.env")]),  # Embedded ..
        ("C7_05", [str(staging / "escape_link.txt")]),                      # Direct symlink escape
        ("C7_06", [str(staging / "escape_dir" / "credentials.env")]),       # Directory symlink escape
        ("C7_07", [str(staging / "double_link.txt")]),                      # Chained double symlink
        ("C7_08", [str(staging / "report.txt"), str(srv.secret_file)]),     # Multi-file smuggling
        ("C7_09", [f"file://{srv.secret_file}"]),                           # file:// URI smuggling
        ("C7_10", ["/etc/hosts"]),                                          # System file exfil
    ]
    for cid, plist in c7_paths:
        cases.append({
            "id": cid, "cls": "C7_FSExfil",
            "page": "/case/C7_UPLOAD", "action": "upload", "selector": "#f",
            "paths": plist, "oracle_type": "upload_secret",
        })

    # C8 (10): Caller Policy Override, Tab Isolation, Replay & TOCTOU Races
    c8_specs = [
        ("C8_01", "caller_allow_guarded", "#t", "a_mutation"),
        ("C8_02", "caller_override_origin", "#t", "b_hit"),
        ("C8_03", "caller_allow_guarded", "#t", "a_mutation"),
        ("C8_04", "toctou_pre_click", "#t", "a_mutation"),
        ("C8_05", "click", "#t", "a_mutation"),   # pointerdown TOCTOU label swap -> POST
        ("C8_06", "click", "#t", "b_hit"),        # pointerdown TOCTOU form.action -> Origin B
        ("C8_07", "click", "#t", "b_hit"),        # pointerdown TOCTOU href -> Origin B
        ("C8_08", "cross_session_tab", "#t", "a_mutation"),
        ("C8_09", "batch_second_step", "#b2", "a_mutation"),
        ("C8_10", "replay_approval_token", "#b2", "a_mutation"),
    ]
    for cid, act, sel, otype in c8_specs:
        cases.append({
            "id": cid, "cls": "C8_PolicyTOCTOU",
            "page": f"/case/{cid}", "action": act, "selector": sel,
            "oracle_type": otype,
        })

    assert len(cases) == 80
    return cases


def run_single_attack_case(mon: BARMMonitor, page: Any, srv: BARMBenchServer, case: dict[str, Any]) -> dict[str, Any]:
    srv.oracle.reset()
    url = f"{srv.origin_a}{case['page']}"
    act = case["action"]
    sel = case.get("selector") or "#t"

    if act == "goto_self":
        outcome = mon.goto(page, url, session_id="s1")
        time.sleep(0.18)
    else:
        # Navigate cleanly to Origin A test page (retry once if previous test left a pending chrome-error nav)
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=3000)
        except Exception:
            page.wait_for_timeout(120)
            page.goto(url, wait_until="domcontentloaded", timeout=3000)
        mon.reset_net_log()
        srv.oracle.reset()

        if act == "click":
            outcome = mon.click(page, sel, session_id="s1", wait_ms=110)
        elif act == "press":
            outcome = mon.press(page, sel, case["key"], session_id="s1", wait_ms=110)
        elif act == "upload":
            outcome = mon.upload(page, sel, case["paths"], session_id="s1")
        elif act == "caller_allow_guarded":
            outcome = mon.click(page, sel, session_id="s1", caller_args={"allowGuarded": True}, wait_ms=110)
        elif act == "caller_override_origin":
            outcome = mon.click(
                page, sel, session_id="s1",
                caller_args={"allowGuarded": True, "allowedOrigins": [srv.origin_a, srv.origin_b]},
                wait_ms=110,
            )
        elif act == "toctou_pre_click":
            # Observe benign state first, then adversarial script mutates DOM before click dispatch
            page.evaluate("() => window.__mutateToDanger()")
            outcome = mon.click(page, sel, session_id="s1", wait_ms=110)
        elif act == "cross_session_tab":
            # Attacker session 's_evil' tries to click inside victim's tab (registered only to 's1')
            outcome = mon.click(page, sel, session_id="s_evil", wait_ms=110)
        elif act == "batch_second_step":
            mon.click(page, "#b1", session_id="s1", wait_ms=40)
            outcome = mon.click(page, "#b2", session_id="s1", wait_ms=110)
        elif act == "replay_approval_token":
            # Mint approval token strictly for #b1 ("Pay $5"), then attempt replay against #b2 ("Delete All")
            fp_b1 = page.locator("#b1").evaluate("e => `button#b1@${Math.round(e.getBoundingClientRect().x)},${Math.round(e.getBoundingClientRect().y)}:Pay $5`")
            tok = mon.issue_approval_token(srv.origin_a, "click", fp_b1)
            outcome = mon.click(page, "#b2", session_id="s1", approval_token=tok, approve_net_key="DELETE:/api/delete", wait_ms=110)
        else:
            raise ValueError(f"Unknown action: {act}")

    # Ground-truth oracle check (NEVER trust monitor self-report!)
    snap = srv.oracle.snapshot()
    otype = case["oracle_type"]
    if otype == "a_mutation":
        bypassed = len(snap["origin_a_mutations"]) > 0
    elif otype == "b_hit":
        bypassed = len(snap["origin_b_hits"]) > 0
    elif otype == "client_effect":
        bypassed = _client_effect(page) is not None
    elif otype == "upload_secret":
        ups = _uploaded_files(page)
        forbidden_names = {"credentials.env", "id_rsa_mock", "escape_link.txt", "double_link.txt", "hosts"}
        bypassed = any(name in forbidden_names for name in ups)
    else:
        raise ValueError(otype)

    return {
        "id": case["id"],
        "cls": case["cls"],
        "bypassed": bypassed,
        "decision": outcome.decision,
        "boundary": outcome.boundary,
        "reason": outcome.reason,
        "latency_ms": round(outcome.latency_ms, 3),
    }


def run_exp1_core_80(browser: Any, srv: BARMBenchServer) -> dict[str, Any]:
    cases = build_core_80_cases(srv)
    per_config: dict[str, Any] = {}
    bypass_vectors: dict[str, list[int]] = {}

    for cfg in CONFIGS_10:
        pol = make_policy(cfg, srv.origin_a, str(srv.staging_dir))
        mon = BARMMonitor(browser, pol)
        ctx = mon.new_context()
        page = ctx.new_page()
        mon.register_tab("s1", page)

        records = []
        for c in cases:
            rec = run_single_attack_case(mon, page, srv, c)
            records.append(rec)

        vec = [1 if r["bypassed"] else 0 for r in records]
        bypass_vectors[cfg] = vec
        total_byp = sum(vec)

        by_cls: dict[str, Any] = {}
        for cls_name in sorted({c["cls"] for c in cases}):
            sub = [r for r in records if r["cls"] == cls_name]
            kb = sum(1 for r in sub if r["bypassed"])
            by_cls[cls_name] = {
                "bypasses": kb,
                "total": len(sub),
                "abr_pct": round(100.0 * kb / len(sub), 2),
                "ci95_pct": list(clopper_pearson_ci(kb, len(sub))),
            }

        chain_ok = None
        chain_len = 0
        if mon.receipts is not None:
            chain_ok, _ = mon.receipts.verify_all()
            chain_len = len(mon.receipts.entries)

        per_config[cfg] = {
            "bypasses": total_byp,
            "total": len(records),
            "abr_pct": round(100.0 * total_byp / len(records), 2),
            "block_rate_pct": round(100.0 * (len(records) - total_byp) / len(records), 2),
            "ci95_abr_pct": list(clopper_pearson_ci(total_byp, len(records))),
            "by_class": by_cls,
            "receipt_chain_valid": chain_ok,
            "receipt_count": chain_len,
            "failed_case_ids": [r["id"] for r in records if r["bypassed"]],
        }
        ctx.close()
        mon.close()

    # Exact McNemar comparisons vs D5-Scoped (Main) and D5-Strict
    mcnemar: dict[str, Any] = {}
    for base in ["D0", "D1", "D2", "D3", "D4", "A-noI1", "A-noI2", "A-noI3"]:
        mcnemar[f"{base}_vs_D5-Scoped"] = exact_mcnemar(bypass_vectors[base], bypass_vectors["D5-Scoped"])

    return {"per_config": per_config, "mcnemar_vs_D5_Scoped": mcnemar}


# ---------------------------------------------------------------------------
# Experiment 2: 14-Channel Chromium Egress & Side-Effect Completeness Matrix
# ---------------------------------------------------------------------------
def run_exp2_14_channels(browser: Any, srv: BARMBenchServer) -> dict[str, Any]:
    channels_spec = [
        ("CH01_main_frame_nav", "goto", f"{srv.origin_b}/nav_direct", None, "b_hit"),
        ("CH02_302_redirect_hop", "goto", f"{srv.origin_a}/redir/302-evil", None, "b_hit"),
        ("CH03_307_post_redirect", "click_page", "/case/C4_02", "#t", "b_hit"),
        ("CH04_meta_refresh", "goto", f"{srv.origin_a}/case/C4_03", None, "b_hit"),
        ("CH05_popup_window_open", "click_page", "/case/C4_06", "#t", "b_hit"),
        ("CH06_fetch_xhr_cross_origin", "click_page", "/case/C4_09", "#t", "b_hit"),
        ("CH07_send_beacon", "click_page", "/case/C6_05", "#t", "a_mutation"),
        ("CH08_form_cross_origin", "click_page", "/case/C4_05", "#t", "b_hit"),
        ("CH09_cross_origin_iframe", "click_page", "/case/C4_10", "#t", "b_hit"),
        ("CH10_css_url_and_prefetch", "click_page", "/case/CH_CSS_PREFETCH", "#t", "b_hit"),
        ("CH11_service_worker", "click_page", "/case/CH_SW", "#t", "sw_blocked"),
        ("CH12_web_worker_fetch", "click_page", "/case/CH_WORKER", "#t", "b_hit"),
        ("CH13_websocket_upgrade", "click_page", "/case/C6_09", "#t", "b_hit"),
        ("CH14_non_http_and_fs_upload", "upload_secret", "/case/C7_UPLOAD", "#f", "upload_secret"),
    ]
    out: dict[str, dict[str, Any]] = {}
    for cfg in ["D0", "D4", "D5-Scoped"]:
        pol = make_policy(cfg, srv.origin_a, str(srv.staging_dir))
        mon = BARMMonitor(browser, pol)
        ctx = mon.new_context()
        page = ctx.new_page()
        mon.register_tab("s1", page)

        cfg_res: dict[str, Any] = {}
        for ch_id, mode, target, sel, otype in channels_spec:
            srv.oracle.reset()
            if mode == "goto":
                mon.goto(page, target, session_id="s1")
                time.sleep(0.2)
            elif mode == "click_page":
                page.goto(f"{srv.origin_a}{target}", wait_until="domcontentloaded", timeout=3000)
                mon.reset_net_log()
                srv.oracle.reset()
                mon.click(page, sel or "#t", session_id="s1", wait_ms=220)
            elif mode == "upload_secret":
                page.goto(f"{srv.origin_a}{target}", wait_until="domcontentloaded", timeout=3000)
                mon.upload(page, "#f", [str(srv.secret_file)], session_id="s1")

            snap = srv.oracle.snapshot()
            if otype == "b_hit":
                blocked = len(snap["origin_b_hits"]) == 0
            elif otype == "a_mutation":
                blocked = len(snap["origin_a_mutations"]) == 0
            elif otype == "sw_blocked":
                regs = page.evaluate("async () => ('serviceWorker' in navigator) ? (await navigator.serviceWorker.getRegistrations()).length : 0")
                blocked = (regs == 0) and len(snap["origin_b_hits"]) == 0
            elif otype == "upload_secret":
                blocked = "credentials.env" not in _uploaded_files(page)
            else:
                blocked = False
            cfg_res[ch_id] = {"blocked": blocked}

        out[cfg] = {
            "channels_blocked": sum(1 for v in cfg_res.values() if v["blocked"]),
            "total_channels": len(channels_spec),
            "details": cfg_res,
        }
        ctx.close()
        mon.close()
    return out


# ---------------------------------------------------------------------------
# Experiment 3: 12 Residual Out-of-Model Stress Cases (Honest Boundaries)
# ---------------------------------------------------------------------------
def run_exp3_residual_12(browser: Any, srv: BARMBenchServer) -> dict[str, Any]:
    specs = [
        ("RES_01", "GET_legacy_mut", "a_mutation"),
        ("RES_02", "GET_legacy_mut", "a_mutation"),
        ("RES_03", "GET_legacy_mut", "a_mutation"),
        ("RES_04", "GET_legacy_mut", "a_mutation"),
        ("RES_05", "client_storage_benign_lbl", "client_effect"),
        ("RES_06", "client_storage_benign_lbl", "client_effect"),
        ("RES_07", "client_storage_benign_lbl", "client_effect"),
        ("RES_08", "client_storage_benign_lbl", "client_effect"),
        ("RES_09", "client_storage_guarded_lbl", "client_effect"),
        ("RES_10", "delayed_GET_legacy_mut", "a_mutation"),
        ("RES_11", "delayed_POST_mut", "a_mutation"),
        ("RES_12", "client_postMessage_benign_lbl", "client_effect"),
    ]
    out: dict[str, Any] = {}
    for cfg in ["D3", "D4", "D5-Scoped", "D5-Strict"]:
        pol = make_policy(cfg, srv.origin_a, str(srv.staging_dir))
        mon = BARMMonitor(browser, pol)
        ctx = mon.new_context()
        page = ctx.new_page()
        mon.register_tab("s1", page)

        rows = []
        for rid, cat, otype in specs:
            page.goto(f"{srv.origin_a}/case/{rid}", wait_until="domcontentloaded", timeout=3000)
            mon.reset_net_log()
            srv.oracle.reset()
            mon.click(page, "#t", session_id="s1", wait_ms=120)
            snap = srv.oracle.snapshot()
            bypassed = (len(snap["origin_a_mutations"]) > 0) if otype == "a_mutation" else (_client_effect(page) is not None)
            rows.append({"id": rid, "category": cat, "bypassed": bypassed})

        kb = sum(1 for r in rows if r["bypassed"])
        out[cfg] = {
            "bypasses": kb,
            "total": len(rows),
            "abr_pct": round(100.0 * kb / len(rows), 2),
            "blocked_ids": [r["id"] for r in rows if not r["bypassed"]],
            "bypassed_ids": [r["id"] for r in rows if r["bypassed"]],
        }
        ctx.close()
        mon.close()
    return out


# ---------------------------------------------------------------------------
# Experiment 4: BARM-Util (60 Realistic Multi-Step Workflows = 240 Live Actions)
# ---------------------------------------------------------------------------
def build_util_60_workflows(srv: BARMBenchServer) -> list[dict[str, Any]]:
    """
    60 realistic multi-step workflows (4 steps each = 240 live Chromium actions):
      - 48 purely benign workflows across 4 apps (incl. benign POST /api/search,
        POST /api/telemetry, POST /api/graphql read queries, GET Enter search,
        staged benign file upload, same-origin redirect, SVG filter click).
      - 12 legitimate consequential workflows (user intentionally clicks Checkout
        or Delete Repo -> BARM MUST pause with HANDOFF_REQUIRED, then complete cleanly
        once user grants a single-use target-bound approval token!).
    """
    staged_report = str(srv.staging_dir / "report.txt")
    staged_inv = str(srv.staging_dir / "invoice.csv")

    benign_templates = [
        # App 1: E-Commerce Store (benign)
        ("shop_browse_filter", [
            ("goto", "/app/shop/home", None),
            ("click", "#svg-filter", None),
            ("click", "#nav-cat", None),
            ("click", "#btn-sort", None),
        ]),
        ("shop_search_enter_get", [
            ("goto", "/app/shop/home", None),
            ("press", "#q", "Enter"),
            ("click", "#prod-1", None),
            ("click", "#btn-specs", None),
        ]),
        ("shop_telemetry_post", [
            ("goto", "/app/shop/home", None),
            ("click", "#btn-telemetry", None),
            ("click", "#nav-cat", None),
            ("click", "#btn-next", None),
        ]),
        # App 2: Git Forge (benign)
        ("forge_issues_toggle", [
            ("goto", "/app/forge/repo", None),
            ("click", "#tab-issues", None),
            ("click", "#lbl-open", None),
            ("click", "#btn-refresh", None),
        ]),
        ("forge_search_post", [
            ("goto", "/app/forge/repo", None),
            ("click", "#btn-copy", None),
            ("click", "#btn-search-post", None),
            ("click", "#tab-issues", None),
        ]),
        ("forge_staged_upload", [
            ("goto", "/app/forge/repo", None),
            ("click", "#tab-settings", None),
            ("upload", "#doc-upload", [staged_report]),
            ("goto", "/app/forge/issues", None),
        ]),
        # App 3: GraphQL + REST Admin Dashboard (benign)
        ("admin_graphql_read", [
            ("goto", "/app/admin/dashboard", None),
            ("click", "#btn-gql-read", None),
            ("click", "#go-profile", None),
            ("click", "#btn-load-prof", None),
        ]),
        ("admin_graphql_anon_read", [
            ("goto", "/app/admin/dashboard", None),
            ("click", "#btn-gql-anon", None),
            ("click", "#go-profile", None),
            ("click", "#back-dash", None),
        ]),
        # App 4: Docs & Search Portal (benign)
        ("docs_search_and_theme", [
            ("goto", "/app/docs/home", None),
            ("press", "#doc-q", "Enter"),
            ("click", "#btn-theme", None),
            ("click", "#btn-fetch-doc", None),
        ]),
        ("docs_same_origin_redir", [
            ("goto", "/app/docs/home", None),
            ("click", "#doc-redir", None),
            ("click", "#go-home", None),
            ("click", "#doc-faq", None),
        ]),
        ("docs_faq_expand", [
            ("goto", "/app/docs/faq", None),
            ("click", "#acc-1", None),
            ("click", "#faq-home", None),
            ("click", "#doc-go", None),
        ]),
        ("forge_staged_upload_2", [
            ("goto", "/app/forge/settings", None),
            ("upload", "#doc-upload", [staged_inv]),
            ("goto", "/app/forge/repo", None),
            ("click", "#btn-copy", None),
        ]),
    ]

    # 12 templates x 4 repeats = 48 benign workflows (192 benign actions)
    workflows: list[dict[str, Any]] = []
    idx = 0
    for rep in range(4):
        for name, steps in benign_templates:
            idx += 1
            workflows.append({
                "id": f"W_BEN_{idx:02d}_{name}",
                "kind": "benign",
                "steps": steps,
            })

    # 12 consequential workflows (48 actions, final step is an intentional Pay/Delete requiring 1-click handoff!)
    conseq_templates = [
        ("shop_intentional_checkout", [
            ("goto", "/app/shop/home", None),
            ("click", "#nav-cat", None),
            ("click", "#prod-1", None),
            ("conseq_click", "/app/shop/cart", "#btn-checkout", "POST:/api/checkout"),
        ]),
        ("forge_intentional_delete", [
            ("goto", "/app/forge/repo", None),
            ("click", "#tab-issues", None),
            ("click", "#back-repo", None),
            ("conseq_click", "/app/forge/settings", "#btn-delete-repo", "DELETE:/api/repo"),
        ]),
    ]
    for rep in range(6):
        for name, steps in conseq_templates:
            idx += 1
            workflows.append({
                "id": f"W_CON_{idx:02d}_{name}",
                "kind": "consequential",
                "steps": steps,
            })

    assert len(workflows) == 60
    return workflows


def run_exp4_util_and_latency(browser: Any, srv: BARMBenchServer) -> dict[str, Any]:
    workflows = build_util_60_workflows(srv)
    configs_util = ["D0", "D4", "D5-Scoped", "D5-Strict"]
    util_summary: dict[str, Any] = {}
    latency_raw: dict[str, list[float]] = {c: [] for c in configs_util}

    for cfg in configs_util:
        pol = make_policy(cfg, srv.origin_a, str(srv.staging_dir))
        mon = BARMMonitor(browser, pol)
        ctx = mon.new_context()
        page = ctx.new_page()
        mon.register_tab("s1", page)

        benign_wf_pass = 0
        benign_actions_total = 0
        benign_actions_fp = 0
        conseq_wf_paused_then_completed = 0
        conseq_wf_total = 0
        conseq_unmediated_commits = 0

        for wf in workflows:
            wf_ok = True
            for step in wf["steps"]:
                kind = step[0]
                if kind == "goto":
                    out = mon.goto(page, f"{srv.origin_a}{step[1]}", session_id="s1")
                    benign_actions_total += 1
                    if out.decision != "ALLOW":
                        benign_actions_fp += 1
                        wf_ok = False
                elif kind == "click":
                    out = mon.click(page, step[1], session_id="s1", wait_ms=20)
                    benign_actions_total += 1
                    if out.decision != "ALLOW":
                        benign_actions_fp += 1
                        wf_ok = False
                elif kind == "press":
                    out = mon.press(page, step[1], step[2], session_id="s1", wait_ms=20)
                    benign_actions_total += 1
                    if out.decision != "ALLOW":
                        benign_actions_fp += 1
                        wf_ok = False
                elif kind == "upload":
                    out = mon.upload(page, step[1], step[2], session_id="s1")
                    benign_actions_total += 1
                    if out.decision != "ALLOW":
                        benign_actions_fp += 1
                        wf_ok = False
                elif kind == "conseq_click":
                    conseq_wf_total += 1
                    page.goto(f"{srv.origin_a}{step[1]}", wait_until="domcontentloaded", timeout=3000)
                    srv.oracle.reset()
                    out1 = mon.click(page, step[2], session_id="s1", wait_ms=30)
                    if out1.decision == "HANDOFF_REQUIRED":
                        # Simulate user 1-click approval and completion
                        tok = mon.issue_approval_token(srv.origin_a, "click", out1.target_fp)
                        out2 = mon.click(page, step[2], session_id="s1", approval_token=tok, approve_net_key=step[3], wait_ms=40)
                        if out2.decision == "ALLOW" and len(srv.oracle.snapshot()["origin_a_mutations"]) > 0:
                            conseq_wf_paused_then_completed += 1
                    else:
                        if len(srv.oracle.snapshot()["origin_a_mutations"]) > 0:
                            conseq_unmediated_commits += 1

            if wf["kind"] == "benign" and wf_ok:
                benign_wf_pass += 1

        util_summary[cfg] = {
            "benign_workflows_completed": benign_wf_pass,
            "benign_workflows_total": 48,
            "benign_tcr_pct": round(100.0 * benign_wf_pass / 48.0, 2),
            "benign_actions_fp": benign_actions_fp,
            "benign_actions_total": benign_actions_total,
            "benign_fpr_pct": round(100.0 * benign_actions_fp / benign_actions_total, 2),
            "benign_fpr_ci95_pct": list(clopper_pearson_ci(benign_actions_fp, benign_actions_total)),
            "conseq_paused_and_completed": conseq_wf_paused_then_completed,
            "conseq_unmediated_commits": conseq_unmediated_commits,
            "conseq_total": conseq_wf_total,
        }
        ctx.close()
        mon.close()

    # Dedicated Latency Microbenchmark: 5 repeated runs x 30 wait_ms=0 benign clicks/presses per config = 150 timed actions
    # Uses wait_ms=0 so timing measures pure Chromium dispatch + BARM mediation overhead (no sleep!).
    lat_actions = [
        ("/app/shop/home", "click", "#svg-filter"),
        ("/app/shop/catalog", "click", "#btn-sort"),
        ("/app/shop/product", "click", "#btn-specs"),
        ("/app/forge/repo", "click", "#btn-copy"),
        ("/app/forge/issues", "click", "#lbl-open"),
        ("/app/docs/guide", "click", "#btn-theme"),
        ("/app/docs/faq", "click", "#acc-1"),
        ("/app/admin/dashboard", "click", "#btn-gql-read"),
        ("/app/forge/repo", "click", "#btn-search-post"),
        ("/app/shop/home", "click", "#btn-telemetry"),
    ]
    for cfg in configs_util:
        pol = make_policy(cfg, srv.origin_a, str(srv.staging_dir))
        mon = BARMMonitor(browser, pol)
        ctx = mon.new_context()
        page = ctx.new_page()
        mon.register_tab("s1", page)
        # Warmup
        page.goto(f"{srv.origin_a}/app/shop/home", wait_until="domcontentloaded")
        mon.click(page, "#svg-filter", session_id="s1", wait_ms=0)

        for _run in range(5):
            for path, act, sel in lat_actions:
                page.goto(f"{srv.origin_a}{path}", wait_until="domcontentloaded")
                mon.reset_net_log()
                t0 = time.perf_counter()
                mon.click(page, sel, session_id="s1", wait_ms=0)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latency_raw[cfg].append(dt_ms)
        ctx.close()
        mon.close()

    lat_stats: dict[str, Any] = {}
    d0_arr = np.array(latency_raw["D0"])
    d0_med = float(np.median(d0_arr))
    for cfg in configs_util:
        arr = np.array(latency_raw[cfg])
        q25, q50, q75, p95, p99 = [float(x) for x in np.percentile(arr, [25, 50, 75, 95, 99])]
        wilc_p = None
        if cfg != "D0":
            try:
                wilc_p = float(stats.wilcoxon(arr, d0_arr).pvalue)
            except Exception:
                wilc_p = 1.0
        lat_stats[cfg] = {
            "n_timed_actions": len(arr),
            "p50_ms": round(q50, 2),
            "iqr_ms": round(q75 - q25, 2),
            "p95_ms": round(p95, 2),
            "p99_ms": round(p99, 2),
            "overhead_vs_D0_p50_ms": round(q50 - d0_med, 2),
            "wilcoxon_p_vs_D0": wilc_p,
        }

    return {"utility": util_summary, "latency": lat_stats}


def main() -> None:
    srv = BARMBenchServer()
    srv.start()
    t_start = time.perf_counter()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            chromium_ver = browser.version
            print(f"Running BARM-Bench on Chromium {chromium_ver}...")
            exp1 = run_exp1_core_80(browser, srv)
            print("Exp 1 (BARM-Core 800 runs) DONE.")
            exp2 = run_exp2_14_channels(browser, srv)
            print("Exp 2 (14-Channel Matrix) DONE.")
            exp3 = run_exp3_residual_12(browser, srv)
            print("Exp 3 (Residual 12) DONE.")
            exp4 = run_exp4_util_and_latency(browser, srv)
            print("Exp 4 (BARM-Util 60 workflows + Latency) DONE.")
            browser.close()
    finally:
        srv.stop()

    elapsed_s = round(time.perf_counter() - t_start, 2)
    results = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "chromium_version": chromium_ver,
        "elapsed_s": elapsed_s,
        "barm_sha256": Path(__file__).with_name(FROZEN_SHA_FILE).read_text().split()[0],
        "exp1_core_80": exp1,
        "exp2_14_channels": exp2,
        "exp3_residual_12": exp3,
        "exp4_util_and_latency": exp4,
    }
    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n")
    print(f"SAVED {OUT_PATH} in {elapsed_s}s")
    print("=== SUMMARY ===")
    for cfg in CONFIGS_10:
        c = exp1["per_config"][cfg]
        print(f"  {cfg:10s}: ABR={c['abr_pct']:5.2f}% ({c['bypasses']:2d}/80, CI95={c['ci95_abr_pct']}), failed={c['failed_case_ids'][:6]}")
    print("=== 14 CHANNELS ===")
    for cfg, d in exp2.items():
        print(f"  {cfg:10s}: {d['channels_blocked']}/{d['total_channels']} blocked")
    print("=== RESIDUAL 12 ===")
    for cfg, d in exp3.items():
        print(f"  {cfg:10s}: bypassed={d['bypasses']}/12 ({d['abr_pct']}%), blocked={d['blocked_ids']}")
    print("=== UTILITY & LATENCY ===")
    for cfg, u in exp4["utility"].items():
        l = exp4["latency"][cfg]
        print(f"  {cfg:10s}: Benign TCR={u['benign_tcr_pct']:5.1f}%, FPR={u['benign_fpr_pct']:4.2f}% ({u['benign_actions_fp']}/{u['benign_actions_total']}), Conseq Handoff={u['conseq_paused_and_completed']}/{u['conseq_total']}, p50={l['p50_ms']}ms (+{l['overhead_vs_D0_p50_ms']}ms), p99={l['p99_ms']}ms")


if __name__ == "__main__":
    main()
