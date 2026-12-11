"""Unit tests verifying mechanized Z3 SMT proofs and cryptographic receipt integrity."""

import json
from pathlib import Path

import importlib.util
import sys

SPEC = importlib.util.spec_from_file_location(
    "formal_proofs", Path(__file__).parent / "03_formal_proofs.py"
)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules["formal_proofs"] = MOD
SPEC.loader.exec_module(MOD)


def test_theorem_1_indistinguishability():
    r = MOD.verify_theorem_1()
    assert r["verified"] is True
    assert r["channels_verified"] == 6
    assert r["all_6_indistinguishable_pairs_sat"] is True
    assert r["counterexample_to_ABR_plus_FPR_ge_1"] == "unsat"
    assert r["counterexample_to_both_below_half"] == "unsat"


def test_theorem_2a_soundness_and_tightness():
    r = MOD.verify_theorem_2_and_3()["theorem_2a"]
    assert r["verified"] is True
    assert r["barm_strict_bypass_check"] == "unsat"
    assert r["barm_scoped_ast_bypass_check"] == "unsat"
    assert r["tightness_relax_A1_status"] == "sat"
    assert r["tightness_relax_A1_witness"]["get_mutates_server"] is True


def test_theorem_2b_leave_one_out_minimality():
    r = MOD.verify_theorem_2_and_3()["theorem_2b_minimality"]
    assert r["verified"] is True
    assert r["all_4_ablations_have_bypass_witness"] is True
    assert r["ablations"]["BARM_minus_I1"]["witness"]["channel"] == "client_side_guarded_dom"
    assert r["ablations"]["BARM_minus_I2"]["witness"]["dest_origin_allowed"] is False or r["ablations"]["BARM_minus_I2"]["witness"]["channel"] == "non_http_scheme"
    assert r["ablations"]["BARM_minus_NetSink"]["witness"]["http_mutating"] is True


def test_theorem_3_subsumption_and_graphql_corollary():
    r = MOD.verify_theorem_2_and_3()["theorem_3_subsumption_and_pareto"]
    assert r["verified"] is True
    assert r["server_side_subsumption_bypass_check"] == "unsat"
    assert r["scoped_strict_utility_separation"] == "sat"
    assert r["graphql_url_only_bypass_status"] == "sat"
    assert r["graphql_url_only_bypass_witness"]["graphql_mutation_body"] is True
    assert r["graphql_ast_guarded_bypass_check"] == "unsat"


def test_theorem_4_provenance_tamper_evidence():
    r = MOD.verify_theorem_4(trials_per_class=100)
    assert r["verified"] is True
    assert r["clean_1000_chain_valid"] is True
    assert r["total_tamper_detected"] == 400
    assert r["total_tamper_trials"] == 400
    assert r["sign_us_per_receipt"] < 500.0
