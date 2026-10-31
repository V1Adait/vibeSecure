"""`bench stability`: how much two runs on the same repos agree.

Per entry: the share of claim locations (`path::function`) in both runs (Jaccard), and the
claim counts. Locations, not claim text: the reader words the same concern differently each time.
"""

from bench.claims import Claim


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if a | b else 1.0


def compare(first: dict[str, list[Claim]], second: dict[str, list[Claim]]) -> dict[str, dict[str, float | int]]:
    out: dict[str, dict[str, float | int]] = {}
    for entry in sorted(set(first) & set(second)):
        a = {c.location for c in first[entry]}
        b = {c.location for c in second[entry]}
        out[entry] = {"claims_first": len(first[entry]), "claims_second": len(second[entry]), "locations_jaccard": round(jaccard(a, b), 3)}
    return out
