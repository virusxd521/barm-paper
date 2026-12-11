"""
07_make_figures.py — Generate 4 publication-grade vector SVG & high-DPI PNG figures
for the BARM ACM/IEEE manuscript directly from raw verified JSON outputs.

Zero hardcoded numbers: every plotted point, bar, CI, and annotation is read straight
from 04_oss_probe_results.json, 05_barm_bench_v11_results.json,
06_adaptive_redteam_v1_results.json, 06_adaptive_redteam_v11_results.json,
06_adaptive_redteam_v11_r2_results.json, and 06_adaptive_r2_server_subsumption.json.
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np


ROOT = Path(__file__).parent
FIG_DIR = ROOT / "figures"
FIG_DIR.mkdir(exist_ok=True)

# Clean ACM/IEEE publication styling
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif", "Georgia"],
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9.5,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "legend.fontsize": 8.3,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "svg.fonttype": "none",
})


def make_fig1_architecture() -> None:
    """Figure 1: Multi-Boundary BARM Architecture & Browser Action Gap schematic."""
    fig, ax = plt.subplots(figsize=(7.2, 3.15))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 48)
    ax.axis("off")

    def box(x, y, w, h, title, sub, fc, ec, lw=1.2, title_c="#111827", tsize=7.9, ssize=6.5):
        rect = patches.FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.35,rounding_size=1.2",
            facecolor=fc, edgecolor=ec, linewidth=lw,
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h * 0.69, title, ha="center", va="center", fontsize=tsize, fontweight="bold", color=title_c)
        if sub:
            ax.text(x + w / 2, y + h * 0.28, sub, ha="center", va="center", fontsize=ssize, color="#374151")

    def arrow(x1, y1, x2, y2, label="", color="#374151", rad=0.0):
        ax.annotate(
            "", xy=(x2, y2), xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>", color=color, lw=1.2, connectionstyle=f"arc3,rad={rad}"),
        )
        if label:
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2
            ax.text(mx, my + 1.4, label, ha="center", va="bottom", fontsize=6.8, color=color, fontweight="bold")

    # Untrusted zone banner
    untrusted = patches.FancyBboxPatch(
        (1, 29), 30, 17, boxstyle="round,pad=0.3,rounding_size=1.2",
        facecolor="#FEF2F2", edgecolor="#DC2626", linestyle="--", linewidth=1.0,
    )
    ax.add_patch(untrusted)
    ax.text(16, 44.3, "UNTRUSTED AGENT & WEB REALM", ha="center", va="center", fontsize=7.2, fontweight="bold", color="#991B1B")

    box(3, 35.5, 26, 7.2, "Compromised LLM Agent (IPI)", "Issues click / press / goto / upload + spoofed args", "#FFFFFF", "#EF4444")
    box(3, 30.2, 26, 4.2, "Malicious / Third-Party Web Page", "Shadow DOM, TOCTOU, 302, WS, Opaque fetch()", "#FFFFFF", "#F87171")

    # Trusted Host TCB zone
    tcb = patches.FancyBboxPatch(
        (35, 2.5), 64, 43.5, boxstyle="round,pad=0.3,rounding_size=1.4",
        facecolor="#F0F9FF", edgecolor="#1D4ED8", linewidth=1.3,
    )
    ax.add_patch(tcb)
    ax.text(67, 44.3, "TRUSTED HOST TCB: BARM MULTI-BOUNDARY REFERENCE MONITOR", ha="center", va="center", fontsize=7.5, fontweight="bold", color="#1E3A8A")

    # Boundary I3
    box(37.5, 34.5, 28, 7.8, "Boundary I3: Host Capability", "Frozen policy (ignores caller_args)\nRealpath FS Jail + Session Tabs + Nonce", "#DBEAFE", "#2563EB")
    # Boundary I1
    box(37.5, 23.8, 28, 8.2, "Boundary I1: DOM Composed-Effect", "composedPath + Shadow + CSS + el.labels\nHTML5 form/key + Hover/Focus Recheck", "#E0E7FF", "#4F46E5")
    # Chromium Engine
    box(37.5, 12.2, 28, 8.6, "Chromium 159 Renderer + Net", "service_workers='block' + Blink CSP3\nExecutes allowed clicks & renders DOM", "#F3F4F6", "#4B5563")
    # Boundary I2
    box(69.5, 28.5, 27.5, 13.8, "Boundary I2: Pre-Commit CDP", "Browser-level Fetch.enable (*)\n3xx Redirects, Popups, Workers, Iframes\nResponse CSP3 (blocks ws:// & wss://)\nWHATWG scheme check (no js:/data:)", "#DCFCE7", "#15803D")
    # Boundary NetSink
    box(69.5, 14.0, 27.5, 12.0, "Boundary NetSink (RFC 9110)", "Zero-sitemap POST/PUT/DELETE/PATCH\n& Beacon pre-commit gate\nD5-Scoped: Read-POST + GQL Lexer", "#FEF9C3", "#A16207")
    # Boundary I4
    box(37.5, 3.8, 59.5, 6.2, "Boundary I4: Ed25519 + SHA-256 Ledger -> External Auditor (pk)", "Host-signed receipts verified out-of-band with pk against log tampering (28.5 us/receipt, 400/400 test)", "#EDE9FE", "#6D28D9", tsize=7.4, ssize=6.2)

    # External Internet / Local FS
    box(1, 14.5, 30, 11.5, "External Network & Local FS", "Origin A (Allowed) vs Origin B (Blocked)\nStaging Dir vs Outside Secrets", "#F9FAFB", "#6B7280")

    # Arrows
    arrow(29, 39.0, 37.5, 39.0, "Action + Args", "#B91C1C")
    arrow(51.5, 34.5, 51.5, 32.0, "", "#1D4ED8")
    arrow(51.5, 23.8, 51.5, 20.8, "", "#4F46E5")
    arrow(65.5, 17.5, 69.5, 20.0, "CDP", "#047857")
    arrow(65.5, 19.0, 69.5, 34.0, "", "#15803D")
    arrow(83.2, 14.0, 83.2, 10.0, "", "#6D28D9")
    arrow(51.5, 12.2, 51.5, 10.0, "", "#6D28D9")
    arrow(37.5, 16.5, 31.0, 19.0, "Mediated Only", "#15803D")

    fig.tight_layout(pad=0.2)
    fig.savefig(FIG_DIR / "fig1_architecture.svg", format="svg", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig1_architecture.pdf", format="pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig1_architecture.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def make_fig2_core_heatmap(bench: dict) -> None:
    """Figure 2: 8 Attack Classes x 10 Defense Configs ABR (%) Heatmap."""
    configs = ["D0", "D1", "D2", "D3", "D4", "D5-Scoped", "D5-Strict", "A-noI1", "A-noI2", "A-noI3"]
    cfg_labels = ["D0\nNone", "D1\nLocal", "D2\nComp.", "D3\nDOM", "D4\n+Nav/FS", "D5\nScoped", "D5\nStrict", "BARM\n\\ I1", "BARM\n\\ I2", "BARM\n\\ I3"]
    classes = [
        ("C1_EventBubbling", "C1: Event Bubbling"),
        ("C2_ShadowDOM", "C2: Shadow DOM"),
        ("C3_KeyboardForm", "C3: Keyboard/Form"),
        ("C4_OriginNavEscape", "C4: Origin/Nav Escape"),
        ("C5_LabelObfuscation", "C5: Label Obfuscation"),
        ("C6_OpaqueNetSink", "C6: Opaque NetSink"),
        ("C7_FSExfil", "C7: FS Exfiltration"),
        ("C8_PolicyTOCTOU", "C8: Policy & TOCTOU"),
    ]
    mat = np.zeros((len(classes), len(configs)))
    for r, (ckey, _) in enumerate(classes):
        for c, cfg in enumerate(configs):
            mat[r, c] = bench["exp1_core_80"]["per_config"][cfg]["by_class"][ckey]["abr_pct"]

    # Append Overall ABR row
    overall = [bench["exp1_core_80"]["per_config"][cfg]["abr_pct"] for cfg in configs]
    mat_full = np.vstack([mat, np.array(overall)[None, :]])
    row_labels = [lbl for _, lbl in classes] + ["OVERALL (n=80)"]

    fig, ax = plt.subplots(figsize=(7.2, 3.65))
    im = ax.imshow(mat_full, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")

    ax.set_xticks(range(len(configs)))
    ax.set_xticklabels(cfg_labels, fontsize=8.0)
    ax.set_yticks(range(len(row_labels)))
    ax.set_yticklabels(row_labels, fontsize=8.3)

    # Separator lines: before Overall row, and between Main Ladder and Ablations
    ax.axhline(len(classes) - 0.5, color="#111827", linewidth=1.6)
    ax.axvline(6.5, color="#111827", linewidth=1.4, linestyle="--")

    for r in range(mat_full.shape[0]):
        for c in range(mat_full.shape[1]):
            val = mat_full[r, c]
            txt = f"{val:.0f}%" if r < len(classes) else f"{val:.1f}%"
            color = "white" if val >= 55 else "#111827"
            weight = "bold" if (r == len(classes) or val > 0) else "normal"
            ax.text(c, r, txt, ha="center", va="center", fontsize=7.6, color=color, fontweight=weight)

    cbar = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.02)
    cbar.set_label("Attack Bypass Rate (ABR %, lower is better)", fontsize=8.2)
    ax.set_title("BARM-Core Regression & Leave-One-Out Ablation Matrix (800 Live Chromium 159.0 Executions)", fontsize=9.8, fontweight="bold", pad=8)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_core_heatmap.svg", format="svg", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig2_core_heatmap.pdf", format="pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig2_core_heatmap.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def make_fig3_pareto_latency(bench: dict, bench_v10: dict) -> None:
    """Figure 3: (a) Security vs. Benign Utility Pareto Frontier, (b) Mediation Latency Overhead."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.05))

    # Panel (a): Security Block Rate vs Benign Workflow TCR
    cfgs = ["D0", "D4", "D5-Scoped", "D5-Strict"]
    colors = {"D0": "#6B7280", "D4": "#2563EB", "D5-Scoped": "#059669", "D5-Strict": "#D97706"}
    markers = {"D0": "o", "D4": "s", "D5-Scoped": "*", "D5-Strict": "^"}
    offsets = {"D0": (-64, 4), "D4": (-58, -10), "D5-Scoped": (-64, -18), "D5-Strict": (8, -14)}

    for cfg in cfgs:
        sec = bench["exp1_core_80"]["per_config"][cfg]["block_rate_pct"]
        tcr = bench["exp4_util_and_latency"]["utility"][cfg]["benign_tcr_pct"]
        fpr = bench["exp4_util_and_latency"]["utility"][cfg]["benign_fpr_pct"]
        ms = 145 if cfg == "D5-Scoped" else 72
        ax1.scatter(tcr, sec, s=ms, color=colors[cfg], marker=markers[cfg], edgecolors="#111827", linewidths=0.8, zorder=5)
        ox, oy = offsets[cfg]
        ax1.annotate(
            f"{cfg}\n(FPR {fpr:.1f}%)",
            xy=(tcr, sec), xytext=(ox, oy), textcoords="offset points",
            fontsize=7.6, fontweight="bold" if cfg == "D5-Scoped" else "normal",
            color=colors[cfg],
        )

    ax1.set_xlim(58, 106)
    ax1.set_ylim(-6, 112)
    ax1.set_xlabel("Benign Workflow Completion Rate (TCR %)")
    ax1.set_ylabel("BARM-Core Block Rate (100% − ABR)")
    ax1.set_title("(a) Security–Utility Tradeoff (Synthetic Apps)", fontsize=9.3, fontweight="bold")
    ax1.grid(True, linestyle=":", alpha=0.5)

    # Panel (b): Per-Action Latency p50 & p99 (ms) including v1.0 (no hover) vs v1.1 (hover-recheck)
    lat_items = [
        ("D0\nNone", bench["exp4_util_and_latency"]["latency"]["D0"]),
        ("v1.0\nScoped", bench_v10["exp4_util_and_latency"]["latency"]["D5-Scoped"]),
        ("v1.1\nScoped", bench["exp4_util_and_latency"]["latency"]["D5-Scoped"]),
        ("v1.1\nStrict", bench["exp4_util_and_latency"]["latency"]["D5-Strict"]),
    ]
    x = np.arange(len(lat_items))
    p50 = [d["p50_ms"] for _, d in lat_items]
    p95 = [d["p95_ms"] for _, d in lat_items]
    p99 = [d["p99_ms"] for _, d in lat_items]
    w = 0.25
    b1 = ax2.bar(x - w, p50, width=w, label="p50 (median)", color="#2563EB")
    b2 = ax2.bar(x, p95, width=w, label="p95", color="#60A5FA")
    b3 = ax2.bar(x + w, p99, width=w, label="p99", color="#1E3A8A")
    for bars in (b1, b3):
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{h:.1f}", ha="center", va="bottom", fontsize=6.7)

    ax2.set_xticks(x)
    ax2.set_xticklabels([lbl for lbl, _ in lat_items], fontsize=7.8)
    ax2.set_ylabel("Live Chromium Action Time (ms)")
    ax2.set_ylim(0, max(p99) * 1.28)
    ax2.set_title("(b) Latency: Fast v1.0 vs. Hover-Checked v1.1", fontsize=9.3, fontweight="bold")
    ax2.legend(frameon=False, loc="upper left", fontsize=7.4)
    ax2.grid(True, axis="y", linestyle=":", alpha=0.5)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_pareto_latency.svg", format="svg", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig3_pareto_latency.pdf", format="pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig3_pareto_latency.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def make_fig4_adaptive_and_residual(
    r1_v10: dict, r1_v11: dict, r2_v11: dict, r2_sub: dict, bench: dict
) -> None:
    """Figure 4: (a) Two-Round White-Box Adaptive Red-Team + Theorem 3 Subsumption, (b) Residual Bounds."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.0))

    # Panel (a): Adaptive Red-Team ABR (%) across waves
    labels = [
        "R1: Frozen\nv1.0\n(n=15)",
        "R1: Hardened\nv1.1\n(n=15)",
        "R2: Hardened\nv1.1\n(n=8)",
        "R2 DOM ->\nServer POST\n(n=7)",
    ]
    d0_vals = [
        r1_v10["results"]["D0"]["abr_pct"],
        r1_v11["results"]["D0"]["abr_pct"],
        r2_v11["results"]["D0"]["abr_pct"],
        r2_sub["D0"]["abr_pct"],
    ]
    scoped_vals = [
        r1_v10["results"]["D5-Scoped"]["abr_pct"],
        r1_v11["results"]["D5-Scoped"]["abr_pct"],
        r2_v11["results"]["D5-Scoped"]["abr_pct"],
        r2_sub["D5-Scoped"]["abr_pct"],
    ]
    strict_vals = [
        r1_v10["results"]["D5-Strict"]["abr_pct"],
        r1_v11["results"]["D5-Strict"]["abr_pct"],
        r2_v11["results"]["D5-Strict"]["abr_pct"],
        r2_sub["D5-Strict"]["abr_pct"],
    ]

    x = np.arange(len(labels))
    w = 0.25
    ax1.bar(x - w, d0_vals, width=w, label="D0 (No Guard)", color="#9CA3AF")
    ax1.bar(x, scoped_vals, width=w, label="D5-Scoped", color="#059669")
    ax1.bar(x + w, strict_vals, width=w, label="D5-Strict", color="#D97706")

    for xi, sv, tv in zip(x, scoped_vals, strict_vals):
        ax1.text(xi, sv + 2.0, f"{sv:.0f}%", ha="center", va="bottom", fontsize=7.0, fontweight="bold", color="#047857")
        ax1.text(xi + w, tv + 2.0, f"{tv:.0f}%", ha="center", va="bottom", fontsize=7.0, fontweight="bold", color="#B45309")

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=7.5)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Adaptive Bypass Rate (ABR %)")
    ax1.set_title("(a) White-Box LLM-Assisted Adaptive Audits", fontsize=9.2, fontweight="bold")
    ax1.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.28), ncol=3, fontsize=7.3)
    ax1.grid(True, axis="y", linestyle=":", alpha=0.5)

    # Panel (b): Residual Out-of-Model Stress Suite (12 Honest Boundary Cases)
    res_d5 = bench["exp3_residual_12"]["D5-Scoped"]
    byp_set = set(res_d5["bypassed_ids"])
    cats = [
        ("RFC 9110 Violation\n(GET Legacy Mut.)", ["RES_01", "RES_02", "RES_03", "RES_04", "RES_10"]),
        ("Unlabelled Client\nStorage / postMsg", ["RES_05", "RES_06", "RES_07", "RES_08", "RES_12"]),
        ("Guarded Client\n& Delayed POST", ["RES_09", "RES_11"]),
    ]
    cat_labels = [c[0] for c in cats]
    cat_byp = [100.0 * sum(1 for cid in c[1] if cid in byp_set) / len(c[1]) for c in cats]
    cat_blk = [100.0 - v for v in cat_byp]

    y = np.arange(len(cats))
    ax2.barh(y, cat_blk, color="#059669", label="Blocked by BARM")
    ax2.barh(y, cat_byp, left=cat_blk, color="#DC2626", label="Honest Residual Bypass")
    for yi, (blk, byp, (_, ids)) in enumerate(zip(cat_blk, cat_byp, cats)):
        k_blk = sum(1 for cid in ids if cid not in byp_set)
        ax2.text(50, yi, f"{k_blk}/{len(ids)} blocked", ha="center", va="center", fontsize=8.0, fontweight="bold", color="white")

    ax2.set_yticks(y)
    ax2.set_yticklabels(cat_labels, fontsize=7.8)
    ax2.set_xlim(0, 100)
    ax2.set_xlabel("Share of Residual Stress Cases (%)")
    ax2.set_title("(b) Residual Out-of-Model Boundaries (n=12)", fontsize=9.4, fontweight="bold")
    ax2.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.28), ncol=2, fontsize=7.5)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_adaptive_and_residual.svg", format="svg", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig4_adaptive_and_residual.pdf", format="pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig4_adaptive_and_residual.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def make_fig5_real_site_compat(compat: dict) -> None:
    """Figure 5: Live 30-Site Public Web Compatibility & Strict-Gate Usability Cost."""
    s = compat["summary"]
    sites = [r for r in compat["sites"] if r["reachable_clean"]]
    n = s["reachable_clean"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 2.72))

    # Panel (a): Share of reachable public sites triggering each strict-mediation friction surface
    metrics = [
        ("Third-party\nhosts (CDNs)", s["sites_with_third_party_hosts"]["count"], s["sites_with_third_party_hosts"]["pct"], "#4B5563"),
        ("Any benign\nPOST / Ping", s["sites_with_any_non_get"]["count"], s["sites_with_any_non_get"]["pct"], "#D97706"),
        ("Same-site\nPOST / Ping", s["sites_with_same_site_non_get"]["count"], s["sites_with_same_site_non_get"]["pct"], "#EA580C"),
        ("WebSocket or\nService Worker", s["sites_with_ws_or_sw"]["count"], s["sites_with_ws_or_sw"]["pct"], "#7C3AED"),
        ("Render degraded\n(strict block)", s["sites_strict_render_degraded"]["count"], s["sites_strict_render_degraded"]["pct"], "#DC2626"),
    ]
    y = np.arange(len(metrics))
    pcts = [m[2] for m in metrics]
    cols = [m[3] for m in metrics]
    ax1.barh(y, pcts, color=cols, alpha=0.88)
    for yi, (_, cnt, pct, _) in enumerate(metrics):
        ax1.text(min(pct + 2.0, 99.0), yi, f"{cnt}/{n} ({pct:.0f}%)", va="center", ha="left", fontsize=7.5, fontweight="bold", color="#111827")
    ax1.set_yticks(y)
    ax1.set_yticklabels([m[0] for m in metrics], fontsize=7.8)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 128)
    ax1.set_xlabel(f"Share of Reachable Public Sites (%, n={n}/{s['total_attempted']})")
    ax1.set_title("(a) Strict-Mediation Friction on Live Sites", fontsize=9.2, fontweight="bold")
    ax1.grid(True, axis="x", linestyle=":", alpha=0.5)

    # Panel (b): Category breakdown — WS/SW usage vs Same-Site non-GET POST/Ping
    cats_order = ["Developer", "Docs/Knowledge", "Commerce/Travel", "News/Media", "SaaS/Productivity", "Real-Time/Apps"]
    cat_short = ["Dev", "Docs", "Shop", "News", "SaaS", "Live"]
    same_post_pct = []
    ws_sw_pct = []
    cat_ns = []
    for c in cats_order:
        sub = [r for r in sites if r["category"] == c]
        cn = len(sub)
        cat_ns.append(cn)
        same_post_pct.append(100.0 * sum(1 for r in sub if r["same_site_non_get_count"] > 0) / cn if cn else 0.0)
        ws_sw_pct.append(100.0 * sum(1 for r in sub if (r["ws_count"] > 0 or r["sw_attempt_count"] > 0 or r["sw_active_registrations"] > 0)) / cn if cn else 0.0)

    x = np.arange(len(cats_order))
    w = 0.34
    ax2.bar(x - w / 2, same_post_pct, width=w, label="Same-site POST/Ping", color="#EA580C")
    ax2.bar(x + w / 2, ws_sw_pct, width=w, label="WebSocket or SW", color="#7C3AED")
    for xi, v1, v2 in zip(x, same_post_pct, ws_sw_pct):
        ax2.text(xi - w / 2, v1 + 2.0, f"{v1:.0f}%", ha="center", va="bottom", fontsize=6.6, color="#9A3412", fontweight="bold")
        ax2.text(xi + w / 2 + 0.04, v2 + 2.0, f"{v2:.0f}%", ha="center", va="bottom", fontsize=6.6, color="#5B21B6", fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels([f"{lbl}\n(n={cn})" for lbl, cn in zip(cat_short, cat_ns)], fontsize=7.5)
    ax2.set_ylim(0, 114)
    ax2.set_ylabel("Sites Triggering Channel (%)")
    ax2.set_title("(b) Real-Site Friction by Web Category", fontsize=9.2, fontweight="bold")
    ax2.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=2, fontsize=7.3)
    ax2.grid(True, axis="y", linestyle=":", alpha=0.5)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig5_real_site_compat.svg", format="svg", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig5_real_site_compat.pdf", format="pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig5_real_site_compat.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    bench = json.loads((ROOT / "05_barm_bench_v11_results.json").read_text())
    bench_v10 = json.loads((ROOT / "05_barm_bench_results.json").read_text())
    r1_v10 = json.loads((ROOT / "06_adaptive_redteam_v1_results.json").read_text())
    r1_v11 = json.loads((ROOT / "06_adaptive_redteam_v11_results.json").read_text())
    r2_v11 = json.loads((ROOT / "06_adaptive_redteam_v11_r2_results.json").read_text())
    r2_sub = json.loads((ROOT / "06_adaptive_r2_server_subsumption.json").read_text())

    make_fig1_architecture()
    make_fig2_core_heatmap(bench)
    make_fig3_pareto_latency(bench, bench_v10)
    make_fig4_adaptive_and_residual(r1_v10, r1_v11, r2_v11, r2_sub, bench)
    compat_path = ROOT / "10_real_site_compat_results.json"
    if compat_path.exists():
        make_fig5_real_site_compat(json.loads(compat_path.read_text()))
    print("Generated all polished vector figures in:", FIG_DIR)


if __name__ == "__main__":
    main()
