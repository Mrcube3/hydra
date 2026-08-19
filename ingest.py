#!/usr/bin/env python3
"""Ingest HydraGuard CSVs into a live HydraDB graph-node.

HydraDB requires every node's `id` property to be a non-negative integer (it is
the internal vertex key), so we assign a stable integer id per business key and
keep the original string key (P1, SYS1, ...) in a `key` property. All reader
queries in queries.py surface that business key aliased back to `id`, so the
analyzer is unchanged. Writes use batched Cypher UNWIND (150 rows/request) and
MERGE, so re-running is safe.
"""

import csv
import os
import sys

from hydradb_client import HydraClient

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
BATCH = 150


def _load(name):
    with open(os.path.join(DATA_DIR, name), newline="") as f:
        return list(csv.DictReader(f))


def _chunks(rows, size):
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def _build_id_map():
    idmap = {}
    n = 0
    for fname in ["people.csv", "teams.csv", "systems.csv"]:
        for r in _load(fname):
            k = r["id"]
            if k not in idmap:
                n += 1
                idmap[k] = n
    return idmap


NODE_QUERIES = {
    "Person": ("people.csv", ["id", "name", "title", "status", "team_id", "term_date"],
               "SET n:Person, n.key = row.biz, n.name = row.name, n.title = row.title, "
               "n.status = row.status, n.team_id = row.team_id, n.term_date = row.term_date"),
    "Team": ("teams.csv", ["id", "name", "department"],
             "SET n:Team, n.key = row.biz, n.name = row.name, n.department = row.department"),
    "System": ("systems.csv", ["id", "name", "sensitivity"],
               "SET n:System, n.key = row.biz, n.name = row.name, n.sensitivity = row.sensitivity"),
}


def _ingest_nodes(client, idmap):
    for label, (fname, cols, set_clause) in NODE_QUERIES.items():
        rows = _load(fname)
        q = (f"UNWIND $rows AS row MERGE (n {{id: row.iid}}) {set_clause}")
        done = 0
        for chunk in _chunks(rows, BATCH):
            params = {"rows": [{"iid": idmap[r["id"]], "biz": r["id"], **{c: r[c] for c in cols[1:]}}
                               for r in chunk]}
            client.query(q, params)
            done += len(chunk)
        print(f"  nodes {label:8}: {done} merged")
        sys.stdout.flush()


def _ingest_edges(client, idmap):
    eid = 0

    def nid():
        nonlocal eid
        eid += 1
        return eid

    member_rows = [{"pid": idmap[r["id"]], "tid": idmap[r["team_id"]], "eid": nid()}
                   for r in _load("people.csv")]
    access_rows = [{"pid": idmap[r["person_id"]], "sid": idmap[r["system_id"]],
                    "eid": nid(),
                    "permission": r["permission"], "granted_by": r["granted_by"],
                    "granted_date": r["granted_date"]}
                   for r in _load("access.csv")]
    link_rows = [{"src": idmap[r["source_id"]], "dst": idmap[r["target_id"]],
                  "eid": nid(), "via": r["via"]}
                 for r in _load("system_links.csv")]

    member_q = ("UNWIND $rows AS row MATCH (p:Person {id: row.pid}), (t:Team {id: row.tid}) "
                "MERGE (p)-[r:MEMBER_OF {id: row.eid}]->(t)")
    access_q = ("UNWIND $rows AS row MATCH (p:Person {id: row.pid}), (s:System {id: row.sid}) "
                "MERGE (p)-[r:HAS_ACCESS {id: row.eid}]->(s) "
                "SET r.permission = row.permission, r.granted_by = row.granted_by, "
                "r.granted_date = row.granted_date")
    link_q = ("UNWIND $rows AS row MATCH (a:System {id: row.src}), (b:System {id: row.dst}) "
              "MERGE (a)-[r:CAN_REACH {id: row.eid}]->(b) SET r.via = row.via")

    for name, q, rows in [("MEMBER_OF", member_q, member_rows),
                          ("HAS_ACCESS", access_q, access_rows),
                          ("CAN_REACH", link_q, link_rows)]:
        done = 0
        for chunk in _chunks(rows, BATCH):
            client.query(q, {"rows": chunk})
            done += len(chunk)
        print(f"  edges {name:10}: {done} merged")
        sys.stdout.flush()


def main():
    print(f"Ingesting into {HydraClient().url}")
    client = HydraClient()
    idmap = _build_id_map()
    _ingest_nodes(client, idmap)
    _ingest_edges(client, idmap)
    print("Ingestion complete.")


if __name__ == "__main__":
    main()
