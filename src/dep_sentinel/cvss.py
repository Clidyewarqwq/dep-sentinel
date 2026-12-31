"""CVSS v3.0/v3.1 base-score calculation (no external dependencies)."""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _round_up(value: float) -> float:
    # CVSS 3.1 round-up to one decimal with 5-decimal precision guard.
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Return the base score for a CVSS:3.x vector, or None if unparsable."""
    if not vector:
        return None
    parts = {}
    for chunk in vector.strip().split("/"):
        if ":" in chunk:
            k, v = chunk.split(":", 1)
            parts[k.upper()] = v.upper()
    try:
        av, ac, pr, ui = parts["AV"], parts["AC"], parts["PR"], parts["UI"]
        scope, c, i, a = parts["S"], parts["C"], parts["I"], parts["A"]
        pr_val = (_PR_C if scope == "C" else _PR_U)[pr]
        exploitability = 8.22 * _AV[av] * _AC[ac] * pr_val * _UI[ui]
        iss = 1 - ((1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a]))
        if scope == "U":
            impact = 6.42 * iss
        elif scope == "C":
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        else:
            return None
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _round_up(min(exploitability + impact, 10))
    return _round_up(min(1.08 * (exploitability + impact), 10))


def score_to_severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "moderate"
    if score > 0:
        return "low"
    return "unknown"
