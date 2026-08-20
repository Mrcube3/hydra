# HydraGuard — Video Script (spoken teleprompter)

Read at a calm pace, ~120–140 wpm. On-screen cues are in `[brackets]`.
Runtime ~1:45. A 60-second trim is noted at the bottom.

---

**[0:00 — show two side-by-side CSVs: people.csv / access.csv]**

"HR knows who left the company. IT knows who still has access. But nothing ever
connects those two lists — so when someone is terminated, their system keys
often just… stay. That gap is where access risk hides."

**[0:15 — show schema card: Person → HAS_ACCESS → System, Person → MEMBER_OF → Team, System → CAN_REACH → System]**

"Row-by-row audits can't see *chains* of access. No single grant looks
dangerous — but a low-privilege person who reaches a critical system through
three hops is completely invisible to a spreadsheet. You need a graph."

**[0:32 — show terminal: `python run.sh`, then a snippet of `algo.MSpaths(...)` from queries.py]**

"That's why we built HydraGuard on HydraDB — a graph database powered by
GraphBLAS. The killer feature is native path procedures. Our escalation
detector calls `algo.MSpaths` once, and resolves every low-privilege person to
every critical system against a compiled topology — not a slow, variable-length
crawl."

**[0:52 — show the four finding cards lighting up: 5 orphaned / 1 escalation / 1 over-permissioned / 5 stale, 3 critical]**

"Four risks surface automatically. Orphaned access — terminated, but still
granted. Escalation paths — chained reach into critical systems.
Over-permissioned teams — majority admins by accident. And stale admin — grants
older than four hundred days with no review."

**[1:12 — show `/api/health` returning `{"source":"live"}`, then the force-directed graph with one escalation path highlighted]**

"And this isn't a mock. The dashboard is querying a real HydraDB node — source
live, eighty-two nodes, two-hundred-seventy-nine edges. The live analyzer
returns findings *identical* to our offline fallback. Graph-native, verifiable,
and fast."

**[1:35 — show HydraGuard logo / title card]**

"HydraGuard turns the HR-slash-IT join problem into a single query. Hack Hydra
2026 — Track Zero One."

**[1:45 — end]**

---

## 60-second trim

Drop the schema card (0:15) and merge its point into the hook, and shorten the
live-proof line:

- 0:00–0:12 — hook + "spreadsheets can't see chains of access; you need a graph."
- 0:12–0:30 — HydraDB + `algo.MSpaths` (keep the terminal cue).
- 0:30–0:45 — the four findings (keep the cards cue).
- 0:45–0:55 — "not a mock: real HydraDB node, source live, 82 nodes / 279 edges,
  identical to fallback."
- 0:55–1:00 — close on title card.

## Talking points if asked

- **Why not Neo4j?** "HydraDB's GraphBLAS backend plus native `algo.MSpaths`
  gives indexed, many-source/path resolution in a single call."
- **Test set:** 5 terminated leavers, 1 escalation chain, 1 over-permissioned
  team (~73% admins), 5 stale admins (oldest 520 days) — all planted and caught.
- **Resilience:** backend tries the live node first, falls back to an identical
  pure-Python analyzer only if the node is unreachable, so the screen is never
  empty.
