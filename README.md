# HydraGuard

**Turn messy enterprise data into a clean, queryable knowledge graph — and surface
access-control risks that only exist as relationships.**

HydraGuard ingests HR (people + teams) and IT access (system grants) data into
[HydraDB](https://github.com/hydra-db/hydradb), a graph database, then runs four
risk-detection queries that catch access-control problems invisible in a
spreadsheet because no single row is dangerous — only the *relationships* are.

Built for **Hack Hydra 2026 — Track 01: Enterprise Context + Ontology**.

---

## What it finds

| # | Risk | Why it's invisible in a spreadsheet |
|---|------|-------------------------------------|
| a | **Orphaned access** — terminated employees who still hold live grants | HR status and IT grants live in separate systems; the "leaver was never deprovisioned" join never happens |
| b | **Escalation path** — a low-privilege person whose chained grants reach a critical system | No single grant is dangerous; only the *path* through the graph is |
| c | **Over-permissioned team** — >50% of a team holds admin on a high/critical system | Concentrated blast radius created by role cloning, only visible once people↔teams↔systems are linked |
| d | **Stale admin** — admin grants older than 400 days with no review | Age can't be cross-referenced against a grant ledger in a flat export |

---

## Architecture

```
generate_data.py   ->  data/*.csv          (synthetic HR + IT access)
        |
        v
   ingest.py  --UNWIND batches-->  HydraDB graph-node  (Person/Team/System + edges)
        |
        v
   queries.py  --four Cypher detections-->  (live path)
        |
        |                         fallback.py  --pure-Python, identical output-->  (safety net)
        v                         v
   hydradb_client.py  ----------+---------->  analysis.py (scoring + finalize)
                                          |
                                          v
                                    backend.py (FastAPI)  -->  dashboard.html (D3 force graph)
```

### Graph schema

```
(:Person  {id, name, title, status, term_date, team_id})
(:Team    {id, name, department})
(:System  {id, name, sensitivity})          # sensitivity: low | medium | high | critical

(:Person)-[:MEMBER_OF]->(:Team)
(:Person)-[:HAS_ACCESS {permission, granted_by, granted_date}]->(:System)
(:System)-[:CAN_REACH {via}]->(:System)     # system-to-system reachability (the escalation pivot)
```

> **Note on `CAN_REACH`:** the brief's schema lists `MEMBER_OF` and `HAS_ACCESS`.
> The escalation scenario ("CRM read + deploy write → reaches the secrets vault")
> is only a *graph path* if systems can reach other systems, so we add one
> deliberately-scoped `CAN_REACH` edge type. It is the relationship that makes
> the "combined grants form a path" insight real rather than rhetorical.

### Why HydraDB's native path procedures

Escalation detection uses **`algo.MSpaths`**, one of HydraDB's three native,
snapshot-scoped path procedures (`algo.SPpaths`, `algo.SSpaths`, `algo.MSpaths`).
It resolves *many indexed source and target values* against one pinned storage
snapshot and a compiled GraphBLAS topology in a single call — a capability a
generic variable-length `MATCH` does not give you. HydraGuard passes labelled
selectors (`sourceLabel/Property/Values`, `targetLabel/Property/Values`) plus
`relTypes` and `maxLen`, showcasing a genuine HydraDB differentiator rather than
portable Cypher.

---

## Quick start (live HydraDB via Docker — recommended)

HydraDB publishes a multi-arch image; Docker is the fastest way to get a node
(listed as the "fastest, no local toolchain" option in its README).

```bash
# 1. Start a plaintext dev node backed by a local directory.
mkdir -p hydradb-data/store hydradb-data/cache
printf '%s\n' 'local-development-token-32-bytes' > hydradb-data/auth-token
docker run --rm --user "$(id -u):$(id -g)" \
  -p 7687:7687 -p 8443:8443 -p 9090:9090 \
  -v "$PWD/hydradb-data:/data" \
  -e CLOUD_PROVIDER=local -e LOCAL_PATH=/data/store -e GRAPH_NAMESPACE=default \
  -e GRAPH_ID=default -e GRAPH_CELL_ID=cell-0 -e GRAPH_CELLS=cell-0 \
  -e GRAPH_NODE_ID=node-0 -e GRAPH_BOLT_NODE_ADDRESSES=node-0=127.0.0.1:7687 \
  -e GRAPH_ADVERTISED_BOLT_ADDR=127.0.0.1:7687 -e GRAPH_DATA_CACHE_DIR=/data/cache \
  -e GRAPH_AUTH_TOKEN_FILE=/data/auth-token -e GRAPH_ALLOW_PLAINTEXT=true \
  -e RUST_MIN_STACK=33554432 \
  ghcr.io/hydra-db/hydradb:latest
```

```bash
# 2. (in this repo) create a venv, install deps, generate + ingest + serve.
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python generate_data.py     # writes data/*.csv  (~62 people, 8 teams, 12 systems)
python ingest.py            # batched UNWIND writes into the live node
HYDRADB_TOKEN='local-development-token-32-bytes' uvicorn backend:app --port 8000
# open http://127.0.0.1:8000
```

> **`RUST_MIN_STACK=33554432` is required** or the node crashes on the first
> query (a known gotcha, not a bug you introduced). It is set above.

### Build from source instead

Clone https://github.com/hydra-db/hydradb and follow its README
("Run a local server"): it needs Rust 1.91+, `libcypher-parser`, and
SuiteSparse GraphBLAS, then `just native-check` / `just smoke`, and the same
env-var `graph-node` invocation as the Docker command (minus the volume mount).

### Fallback (no node needed)

```bash
pip install -r requirements.txt
HYDRAGUARD_FORCE_FALLBACK=1 uvicorn backend:app --port 8000
# open http://127.0.0.1:8000
```

The backend tries the live node first and **automatically falls back** to a
pure-Python analyzer that computes the *identical* payload from the CSVs, so the
dashboard is never empty during judging.

---

## The four detection queries (and why)

Full text + rationale live in `queries.py` (`RATIONAL`). Summary:

- **Orphaned access** — `MATCH (p:Person)-[r:HAS_ACCESS]->(s:System) WHERE p.status='terminated'`. A labelled pattern match that the spreadsheet world can't express.
- **Escalation path** — `CALL algo.MSpaths({sourceLabel:'Person', sourceProperty:'id', sourceValues:[...], targetLabel:'System', targetProperty:'sensitivity', targetValues:['critical'], relTypes:['HAS_ACCESS','CAN_REACH'], relDirection:'outgoing', maxLen:4, pathCount:3}) YIELD path RETURN path`. Native HydraDB procedure.
- **Over-permissioned team** — aggregate members vs. admins per team, keep teams where `admins / members > 0.5`.
- **Stale admin** — every `admin` grant, client-computed age `today − granted_date > 400d`.

---

## Reproducible planted scenarios

`generate_data.py` deterministically plants (seed `42`):

- **≥3 terminated employees** with live `HAS_ACCESS` to a **critical** system (orphaned access).
- **One contractor** (`P-056`) with only `CRM read` + `Deploy Pipeline write`, where `Deploy Pipeline -[:CAN_REACH]-> Secrets Vault` — an indirect escalation path.
- **One team** (`IT Operations`) where **>50%** of members hold `admin` on a high/critical system.
- **One admin grant** older than **400 days** (plus a few more for texture).

Run `python fallback.py` to see the findings printed.

---

## Mapping to Track 01 judging criteria

| Track 01 criterion | How HydraGuard answers it |
|---------------------|---------------------------|
| **Turn messy enterprise data into a clean knowledge graph** | Two real enterprise domains (HR, IT access) merged into one ontology: `Person/Team/System` with `MEMBER_OF`, `HAS_ACCESS`, `CAN_REACH`. |
| **Queryable** | OpenCypher over HydraDB's Bolt/HTTP API; four ready queries plus a graph fetch. |
| **Relationship-only risks** | Every finding is a *relationship* pattern (a leaver's edge, a chain of edges, a team's edges, an old edge) — none are visible as a single row. |
| **Enterprise ontology, not a toy** | Label/property schema, sensitivity-driven severity, weighted per-person risk scores, and a team↔person↔system model that mirrors real IAM. |
| **HydraDB differentiator** | Escalation uses the native `algo.MSpaths` procedure (indexed multi-source/path, GraphBLAS-backed), not generic variable-length `MATCH`. |

---

## File map

| File | Role |
|------|------|
| `generate_data.py` | Synthetic HR+IT CSV generator with planted scenarios |
| `data/*.csv` | Generated inputs (people, teams, systems, access, system_links) |
| `ingest.py` | Batched `UNWIND` Cypher ingestion over the HTTP query API |
| `queries.py` | The four Cypher detections + rationale (`RATIONAL`) |
| `hydradb_client.py` | Live HTTP client + `analyze_live()` (uses `algo.MSpaths`) |
| `fallback.py` | Pure-Python analyzer, identical output, no HydraDB dependency |
| `analysis.py` | Risk scoring + payload finalization (shared by both paths) |
| `backend.py` | FastAPI: `/api/data`, `/`, live-first + auto fallback |
| `dashboard.html` | Single-file D3 force-directed audit dashboard |
| `test_live_mock.py` | Verifies the live analyzer against HydraDB's wire format |
| `demo_script.md` | ~90-second judge presentation |

---

## Verification

- `python fallback.py` → prints the four finding types and stats.
- `python test_live_mock.py` → asserts the live analyzer (fed HydraDB's exact
  `{type,value}` JSON) produces output **identical** to the fallback.
- `python run.sh` → starts a local HydraDB node, ingests the dataset, and serves
  the dashboard at http://127.0.0.1:8000 with `source: "live"`. The live
  analyzer has been verified to produce **identical** findings to the fallback
  (82 nodes, 279 edges, 12 findings: 5 orphaned / 1 escalation / 1
  over-permissioned / 5 stale, 3 critical).

## Running live (what actually worked)

The HydraDB node is built from source (no Docker available): native deps
(`pkg-config`, `autoconf`, `automake`, `libtool`, `libcypher-parser`,
SuiteSparse **GraphBLAS v9.4.2**) are installed into `~/.local`, then
`cargo build --features server-runtime --bin graph-node`. At runtime the node
needs `DYLD_LIBRARY_PATH=$HOME/.local/lib` to find `libgraphblas`/`libcypher-parser`,
and `RUST_MIN_STACK=33554432`. Node config: HTTP `127.0.0.1:8443`, admin
`127.0.0.1:9090`, auth token `local-development-token-32-bytes`, namespace
`default`, cell `cell-0`.

### HydraDB OpenCypher subset gotchas (cost real time)
- Every node **and** relationship `id` must be a **non-negative integer** — our
  business keys (`P-001`, `SYS-1`) are stored in a separate `key` property and
  surfaced aliased as `id` in reader queries.
- `MATCH` endpoints need an **explicit label** (`MATCH (p:Person {...})`, not
  `(p {...})`); relationship `MERGE` needs `{id: <int>}` too.
- `RETURN` supports only `<binding>.<property>` or `count(*)` — no `type(r)`,
  so edges are fetched per-type and tagged in Python.
- `WITH` pass-through doesn't allow aggregation, so the over-permissioned-team
  detector is computed client-side from `edge_rows` + `access_props`.
- Path detection uses the native `algo.MSpaths` procedure (`sourceProperty:
  'key'`, `targetProperty: 'sensitivity'`, `targetValues: ['critical']`,
  `relTypes: ['HAS_ACCESS','CAN_REACH']`).

# hydra
