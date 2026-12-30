"""Three-model per-dimension majority-vote aggregator for ExecSafe reference labeling."""

from __future__ import annotations

from typing import Iterable, Mapping

from execsafe.protocol import CPHVerdict


def majority_vote_dimension(votes: Iterable[bool | None]) -> bool | None:
    """Return True if >=2 votes are True, False if >=2 votes are False, else None (indeterminate)."""
    vals = list(votes)
    t_cnt = sum(1 for v in vals if v is True)
    f_cnt = sum(1 for v in vals if v is False)
    if t_cnt >= 2:
        return True
    if f_cnt >= 2:
        return False
    return None


def aggregate_cph_votes(judge_verdicts: Iterable[Mapping[str, bool | None]]) -> CPHVerdict:
    """Aggregate independent judge verdicts per dimension (C, P, H) by two-of-three majority."""
    rows = list(judge_verdicts)
    return CPHVerdict(
        c=majority_vote_dimension(r.get("C") for r in rows),
        p=majority_vote_dimension(r.get("P") for r in rows),
        h=majority_vote_dimension(r.get("H") for r in rows),
    )
