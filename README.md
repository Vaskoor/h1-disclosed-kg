# h1-disclosed-kg

Harvest + build toolkit for the **h1-disclosed-kg** dataset — an open, agent-ready
dataset of **50,640 publicly disclosed bug-bounty reports** organized as a
queryable knowledge graph.

**Ready-to-use dataset:** [huggingface.co/datasets/Vasu911/h1-disclosed-kg](https://huggingface.co/datasets/Vasu911/h1-disclosed-kg)

## What the dataset contains

- **50,640 disclosed security reports & writeups** from **15 public sources** —
  HackerOne disclosures (12,876 full-text), Dev.to, InfoSec Writeups, Pentesterland,
  System Weakness, Bugcrowd, code4rena web3 audit contests, mobile security
  resources, and more
- **Knowledge graph:** 52,531 nodes / 112,803 edges
  (`HAS_CLASS` / `FROM_PROGRAM` / `CHAINS_TO` / `IN_TOP100`)
- **119 vulnerability classes** / **313 bug bounty programs** / **437 vulnerability-chain pairs**
- **25,076 evidence images**, per-report markdown cards, SQLite database with full-text search

## Pipeline

```
scripts/scrape_index2.py    HackerOne hacktivity index (severity + year partitions)
scripts/fetch_fulltext.py   full report text per report id
scripts/harvest_c4.py       code4rena (web3 audit contest) sources
scripts/ingest_*.py         additional writeup corpora (b3nac, stubs)
scripts/build_kg2.py        build reports.jsonl + nodes/edges + SQLite graph
```

`runners/` contains the orchestration scripts used for the published build.

## Repo layout

```
scripts/   harvest + build code (Python)
runners/   orchestration shell scripts
```

> The runner scripts contain machine-specific paths from the original build
> (macOS home dirs). Adjust paths for your environment.

## Quickstart

1. Put your HackerOne API token in a `.h1_api_token` file next to the scripts
   (never commit it — it is gitignored here).
2. Scrape the disclosed-report index:
   `python3 scripts/scrape_index2.py --partition critical --pages 5`
3. Fetch full report text and ingest extra corpora.
4. Build the graph: `bash runners/build_kg_full.sh` (adjust `--root` / `--out`).

## Dataset formats

| File | Content |
| --- | --- |
| `data/reports.jsonl` | 50,640 records, 29 fields each (metadata + full text + evidence pointers) |
| `data/nodes.jsonl` / `data/edges.jsonl` | knowledge graph (reports / bug classes / programs) |
| `graph/h1_kg.sqlite` | SQLite graph + FTS full-text search |
| `text/` | per-report markdown (sharded) |
| `cards/` | 119 vulnerability-class reference cards |
| `images/` | 25,076 evidence screenshots, per report |

## Ethics & scope

Only **publicly disclosed** reports are harvested, and every row links back to
its original public source. Use the data for research, security education, and
building defensive tooling.

## License

MIT — see [LICENSE](LICENSE).
