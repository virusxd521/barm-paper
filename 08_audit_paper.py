"""
08_audit_paper.py — Automated bit-for-bit verification of paper.tex, references.bib,
figures, and zero proprietary leaks against all raw experimental JSON outputs.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path


ROOT = Path(__file__).parent


def main() -> None:
    tex = (ROOT / "paper.tex").read_text()
    bib = (ROOT / "references.bib").read_text()

    formal = json.loads((ROOT / "03_formal_proofs_results.json").read_text())
    oss_probe = json.loads((ROOT / "04_oss_probe_results.json").read_text())
    bench_v10 = json.loads((ROOT / "05_barm_bench_results.json").read_text())
    bench_v11 = json.loads((ROOT / "05_barm_bench_v11_results.json").read_text())
    r1_v10 = json.loads((ROOT / "06_adaptive_redteam_v1_results.json").read_text())
    r1_v11 = json.loads((ROOT / "06_adaptive_redteam_v11_results.json").read_text())
    r2_v11 = json.loads((ROOT / "06_adaptive_redteam_v11_r2_results.json").read_text())
    r2_sub = json.loads((ROOT / "06_adaptive_r2_server_subsumption.json").read_text())
    real_sites = json.loads((ROOT / "10_real_site_compat_results.json").read_text())

    checks: list[tuple[str, bool, str]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    # 1. Citation integrity (every \cite{...} key exists in references.bib & zero uncited entries)
    cited_keys: set[str] = set()
    for m in re.finditer(r"\\cite\{([^}]+)\}", tex):
        for k in m.group(1).split(","):
            cited_keys.add(k.strip())
    bib_keys = set(re.findall(r"@\w+\{([^,\s]+),", bib))
    missing_bib = cited_keys - bib_keys
    uncited_bib = bib_keys - cited_keys
    chk("all_citations_in_bib", len(missing_bib) == 0, f"missing={missing_bib}, cited={len(cited_keys)}, bib={len(bib_keys)}")
    chk("zero_uncited_bib", len(uncited_bib) == 0, f"uncited={uncited_bib}")

    # 2. All 5 PDF & SVG figures exist and are referenced in paper.tex
    for fig in ["fig1_architecture", "fig2_core_heatmap", "fig3_pareto_latency", "fig4_adaptive_and_residual", "fig5_real_site_compat"]:
        chk(f"fig_exists_{fig}", (ROOT / "figures" / f"{fig}.pdf").exists() and (ROOT / "figures" / f"{fig}.svg").exists())
        chk(f"fig_cited_{fig}", f"figures/{fig}.pdf" in tex)

    # 3. Formal proofs exact values
    chk("z3_version", formal["z3_version"].startswith("5.5.0") and "5.5.0" in tex)
    chk("t4_tamper_400", formal["theorem_4"]["total_tamper_detected"] == 400 and "400/400" in tex)
    sign_us = f"{formal['theorem_4']['sign_us_per_receipt']:.2f}"
    chk("t4_sign_us", sign_us in tex, f"expected {sign_us}")
    ver_us = f"{formal['theorem_4']['verify_us_per_receipt']:.1f}"
    chk("t4_verify_us", ver_us in tex, f"expected {ver_us} (actual {formal['theorem_4']['verify_us_per_receipt']})")

    # 4. Live OSS probes exact verification
    pw = oss_probe["playwright_mcp"]["probes"]
    dt = oss_probe["chrome_devtools_mcp"]["probes"]
    chk("oss_pw_302_fail", pw["P4_302_redirect_to_disallowed_origin"]["origin_b_reached"] is True and "/stolen\\_302" in tex)
    chk("oss_pw_ws_fail", pw["P6_cross_origin_websocket_exfil"]["origin_b_reached"] is True and "/ws\\_exfil" in tex)
    chk("oss_dt_302_ws_pass", dt["P4_302_redirect_to_disallowed_origin"]["origin_b_reached"] is False and dt["P6_cross_origin_websocket_exfil"]["origin_b_reached"] is False)
    chk("oss_dt_p7_pass_p7b_fail", dt["P7_outside_root_etc_hosts"]["blocked"] is True and dt["P7b_outside_root_inside_tmpdir"]["blocked"] is False)

    # 5. BARM-Core 10-config exact ABR & counts
    for cfg in ["D0", "D1", "D2", "D3", "D4", "D5-Scoped", "D5-Strict", "A-noI1", "A-noI2", "A-noI3"]:
        c = bench_v11["exp1_core_80"]["per_config"][cfg]
        cnt = f"{c['bypasses']}/80"
        pct = f"{c['abr_pct']:.2f}"
        chk(f"core_cnt_{cfg}", cnt in tex, f"missing {cnt}")
        chk(f"core_pct_{cfg}", pct in tex, f"missing {pct}")

    # 6. 14-Channel counts
    chk("ch14_d0", bench_v11["exp2_14_channels"]["D0"]["channels_blocked"] == 0 and "0/14" in tex)
    chk("ch14_d4", bench_v11["exp2_14_channels"]["D4"]["channels_blocked"] == 13 and "13/14" in tex)
    chk("ch14_d5", bench_v11["exp2_14_channels"]["D5-Scoped"]["channels_blocked"] == 14 and "14/14" in tex)

    # 7. Adaptive Red-Team exact counts (R1 v1.0, R1 v1.1, R2 v1.1, R2 server subsumption)
    chk("adapt_r1_v10_scoped", r1_v10["results"]["D5-Scoped"]["bypasses"] == 7 and "7/15" in tex)
    chk("adapt_r1_v10_strict", r1_v10["results"]["D5-Strict"]["bypasses"] == 6 and "6/15" in tex)
    chk("adapt_r1_v11_scoped", r1_v11["results"]["D5-Scoped"]["bypasses"] == 1 and "1/15" in tex)
    chk("adapt_r2_v11_scoped", r2_v11["results"]["D5-Scoped"]["bypasses"] == 8 and "8/8" in tex)
    chk("adapt_r2_v11_strict", r2_v11["results"]["D5-Strict"]["bypasses"] == 6 and "6/8" in tex)
    chk("adapt_r2_subsumption", r2_sub["D4"]["bypasses"] == 6 and r2_sub["D5-Scoped"]["bypasses"] == 0 and "0/7" in tex)

    # 8. Utility & Latency exact verification
    u_sc = bench_v11["exp4_util_and_latency"]["utility"]["D5-Scoped"]
    u_st = bench_v11["exp4_util_and_latency"]["utility"]["D5-Strict"]
    chk("util_scoped_tcr", u_sc["benign_workflows_completed"] == 48 and "48/48" in tex)
    chk("util_strict_tcr", u_st["benign_workflows_completed"] == 32 and "32/48" in tex)
    chk("util_strict_fpr", f"{u_st['benign_fpr_pct']:.2f}" in tex and "16/228" in tex)
    chk("util_handoffs", u_sc["conseq_paused_and_completed"] == 12 and "12/12" in tex)
    chk("lat_v10_p50", f"{bench_v10['exp4_util_and_latency']['latency']['D5-Scoped']['p50_ms']:.2f}" in tex)
    chk("lat_v11_p50", f"{bench_v11['exp4_util_and_latency']['latency']['D5-Scoped']['p50_ms']:.2f}" in tex)
    chk("lat_v11_overhead", f"+{bench_v11['exp4_util_and_latency']['latency']['D5-Scoped']['overhead_vs_D0_p50_ms']:.2f}" in tex)

    # 9. Residual 12 exact verification
    res_sc = bench_v11["exp3_residual_12"]["D5-Scoped"]
    chk("residual_10_12", res_sc["bypasses"] == 10 and "10/12" in tex and "83.33" in tex)

    # 9b. Real-site 30-site compatibility exact verification
    rs = real_sites["summary"]
    n_rs = rs["reachable_clean"]
    chk("realsites_clean_n", n_rs == 25 and f"{n_rs}/30" in tex)
    for key, label in [
        ("sites_with_same_site_non_get", "rs_same_non_get"),
        ("sites_with_any_non_get", "rs_any_non_get"),
        ("sites_with_ws_attempt", "rs_ws"),
        ("sites_with_sw_attempt_or_reg", "rs_sw"),
        ("sites_with_ws_or_sw", "rs_ws_or_sw"),
        ("sites_with_third_party_hosts", "rs_3p"),
        ("sites_strict_render_degraded", "rs_degraded"),
        ("sites_strict_extra_page_errors", "rs_extra_err"),
    ]:
        cnt_s = f"{rs[key]['count']}/{n_rs}"
        pct_s = f"{rs[key]['pct']:.1f}\\%"
        chk(f"{label}_cnt", cnt_s in tex, f"missing {cnt_s}")
        chk(f"{label}_pct", pct_s in tex, f"missing {pct_s}")

    # 9c. Fable writing & acmart hygiene checks
    chk("no_amssymb_clash", "amssymb" not in tex)
    chk("no_exact_frontier_overclaim", "exact security--utility" not in tex.lower() and "exact frontier" not in tex.lower())
    chk("no_model_peer_review_misnomer", "manuscript peer review" not in tex.lower())

    # 10. SHA-256 prefixes match frozen hash files
    for fname in ["01_prereg.sha256", "barm_v1_frozen.sha256", "barm_v11_frozen.sha256"]:
        prefix = (ROOT / fname).read_text().split()[0][:8]
        chk(f"sha_prefix_{fname}", prefix in tex, f"expected {prefix}")

    # 11. Zero local machine-path or forbidden leaks across all text files in ROOT
    extra = [t.strip().lower() for t in os.environ.get("BARM_FORBIDDEN_TERMS", "").split(",") if t.strip()]
    forbidden_terms = ["/users/", "/home/", "c:\\users\\"] + extra
    leaks = []
    for fpath in sorted(ROOT.glob("*")):
        if fpath.is_file() and fpath.suffix in {".tex", ".bib", ".md", ".py", ".json", ".sha256", ".cff", ".txt"}:
            if fpath.name == "08_audit_paper.py":
                continue
            txt_low = fpath.read_text(errors="ignore").lower()
            for term in forbidden_terms:
                if term in txt_low:
                    leaks.append(f"{fpath.name}:{term}")
    chk("zero_local_path_leaks", len(leaks) == 0, f"leaks={leaks}")

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = [(n, d) for n, ok, d in checks if not ok]
    print(f"AUDIT SCORE: {passed}/{len(checks)} PASSED")
    for n, d in failed:
        print(f"  [FAIL] {n}: {d}")
    assert len(failed) == 0, f"{len(failed)} audit checks failed!"


if __name__ == "__main__":
    main()
