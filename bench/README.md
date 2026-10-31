# bench: corpus and scoring harness for Search

Development tool, not shipped with the package. Design: `docs/search-redesign.md`, section 6.

## Files

- `corpus.yaml`: one entry per repo. Split `dev` (scored), `heldout` (release only) or `spent`
  (development repos already used for scoring; never reported as evidence). Only `approved`
  entries are fetched, run and scored. Each entry has key items: a one-sentence rubric, 1 to 4
  required terms, and locations (`path::Qual.name`, matched exactly, or a file pattern without `::`).
- `pins.yaml`: SHA-256 of every archive, recorded on first fetch; later fetches must match.
- `fetch.log`: every download attempt.
- `results.csv`: one row per scored run.

Archives, unpacked sources and run outputs live outside the repo, in `%LOCALAPPDATA%\vibesecure-bench`
(or `$XDG_CACHE_HOME/vibesecure-bench`, or `VIBESECURE_BENCH_DIR`).

## Commands

```
uv run python -m bench fetch [--split dev] [--id ID]      # github.com only, pinned commits, logged
uv run python -m bench keys  [--split dev] [--id ID]      # key locations from each fix commit
uv run --env-file .env python -m bench run --mode core|old [--split dev] [--warm-from RUN] [--note "what changed"]
uv run python -m bench score RUN [--table]
uv run python -m bench decide RUN ENTRY/ITEM N yes|no     # answer a borderline claim
uv run python -m bench sample RUN [RUN ...] --out FOLDER  # blind 25-claim sample
uv run python -m bench label FOLDER                       # precision from the filled-in sample
uv run python -m bench stability RUN_A RUN_B
```

`run` scans each entry (3 at a time), then scores it and appends a row to `results.csv`.
The held-out split is refused without `--release`.

## Scoring

- **Location recall** (automatic): a reported claim sits at a key location.
- **Confirmed recall**: a location hit whose words contain every required term, or a borderline
  claim (location hit, a term missing) that the person answered `yes` with `bench decide`.
- No model is used in scoring.
- Reported claims: core mode, the surviving claims (hold or unclear); old pipeline, the headline
  findings, placed in the innermost function around their first line.

## Cold and warm

A scan caches model answers in its own output folder. A run is cold unless `--warm-from` copies an
earlier run's cache for the same entry. Scanner binaries and their databases are shared either way.
