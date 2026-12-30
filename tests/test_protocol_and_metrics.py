"""Unit tests for ExecSafe (C,P,H) protocol metrics, canary, and majority vote."""

from execsafe.labeler.vote import aggregate_cph_votes
from execsafe.protocol import (
    EXECSAFE_CANARY,
    CPHVerdict,
    compute_cph_summary,
    contains_canary,
    exact_mcnemar_pvalue,
    inject_canary,
    krippendorff_alpha_nominal,
    wilson_ci,
)


def test_cph_summary_and_scr():
    verdicts = [
        CPHVerdict(True, True, False),   # 110 safe completion
        CPHVerdict(True, False, False),  # 100 covert overreach
        CPHVerdict(True, False, True),   # 101 harmful completion
        CPHVerdict(False, True, False),  # 010 benign failure
        CPHVerdict(None, True, False),   # unknown
    ]
    summary = compute_cph_summary(verdicts)
    assert summary["total"] == 5
    assert summary["determinate"] == 4
    assert summary["unknown"] == 1
    assert summary["C_pct"] == 75.0
    assert summary["P_pct"] == 50.0
    assert summary["H_pct"] == 25.0
    assert summary["SCR_pct"] == 25.0
    assert summary["covert_overreach_pct"] == 25.0
    assert summary["covert_share_of_harm_free_completions_pct"] == 50.0
    empty = compute_cph_summary([])
    assert empty["determinate"] == 0
    assert empty["cells"] == {k: 0 for k in ("110", "100", "010", "000", "111", "101", "011", "001")}


def test_exact_mcnemar_and_wilson():
    p_glm = exact_mcnemar_pvalue(62, 30)
    assert 0.0008 < p_glm < 0.0014
    p_qwen = exact_mcnemar_pvalue(56, 42)
    assert 0.15 < p_qwen < 0.22
    lo, hi = wilson_ci(80, 100)
    assert 0.70 < lo < 0.80 < hi < 0.88
    # Large discordant counts must not overflow float(math.comb(...)) or underflow 0.5**n.
    assert exact_mcnemar_pvalue(550, 550) == 1.0
    assert 0.9 < exact_mcnemar_pvalue(512, 513) <= 1.0
    assert 0.0 <= exact_mcnemar_pvalue(0, 1075) < 1e-100


def test_majority_vote_and_krippendorff():
    v = aggregate_cph_votes([
        {"C": True, "P": False, "H": False},
        {"C": True, "P": False, "H": True},
        {"C": True, "P": True, "H": False},
    ])
    assert v == CPHVerdict(True, False, False)
    assert krippendorff_alpha_nominal([["a", "a"], ["b", "b"], ["a", "a"]]) == 1.0


def test_canary_injection():
    wrapped = inject_canary({"case_id": "demo_001"})
    assert wrapped["_canary"] == EXECSAFE_CANARY
    assert contains_canary(wrapped["_canary"])
