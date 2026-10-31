"""`bench sample` and `bench label`: blind precision samples.

`sample` draws claims from one or more runs, shuffles them with a fixed seed and writes a CSV for
the person: the repo, the location, the claim's words and its quotes. The scan mode, the run, the
verdict, the severity and the model's confidence are left out, so the labeller cannot tell which
system wrote a claim. The mapping back is kept in a separate key file the labeller does not need.

`label` reads the CSV once the `label` column is filled (real, false or unsure) and reports
precision per run: real / (real + false).
"""

import csv
import json
import random
from collections import defaultdict
from pathlib import Path

from bench.claims import Claim

COLUMNS = ["sample_id", "repo", "file", "function", "claim", "quote", "source_quote", "label", "note"]
LABELS = {"real", "false", "unsure"}


def draw(pool: list[tuple[str, str, Claim]], n: int, seed: int) -> list[tuple[str, str, Claim]]:
    """pool: (run id, entry id, claim). Returns n of them, shuffled."""
    rng = random.Random(seed)
    picked = rng.sample(pool, min(n, len(pool)))
    rng.shuffle(picked)
    return picked


def write_sample(picked: list[tuple[str, str, Claim]], csv_path: Path, key_path: Path) -> None:
    key: dict[str, dict[str, str]] = {}
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for n, (run_id, entry_id, c) in enumerate(picked, 1):
            sid = f"S{n:03d}"
            w.writerow({"sample_id": sid, "repo": entry_id, "file": c.file, "function": c.function, "claim": c.text,
                        "quote": c.quote, "source_quote": c.source_quote, "label": "", "note": ""})
            key[sid] = {"run": run_id, "entry": entry_id, "claim": c.key, "mode": c.mode}
    key_path.write_text(json.dumps(key, indent=1), encoding="utf-8")


def precision(csv_path: Path, key_path: Path) -> dict[str, dict[str, float | int]]:
    key = json.loads(key_path.read_text(encoding="utf-8"))
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"real": 0, "false": 0, "unsure": 0, "unlabelled": 0})
    with csv_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            run = key[row["sample_id"]]["run"]
            label = row["label"].strip().casefold()
            counts[run][label if label in LABELS else "unlabelled"] += 1
    out: dict[str, dict[str, float | int]] = {}
    for run, c in counts.items():
        judged = c["real"] + c["false"]
        out[run] = {**c, "precision": round(c["real"] / judged, 3) if judged else 0.0}
    return out
