#!/usr/bin/env python3
"""Live HydraDB analyzer for HydraGuard.

Connects to a running HydraDB graph-node over its HTTPS/JSON query API
(POST /v1/graphs/{graph_id}/query, body {cell_id, query, parameters,
consistency}), runs the four Cypher detections in queries.py, and returns the
same raw payload shape the pure-Python fallback produces. The backend tries
this first and only falls back when the node is unreachable.
"""

import os
import requests
from datetime import date, datetime

from queries import (
    RATIONAL, ORPHANED_ACCESS, ESCALATION_PATH, OVERPERMISSIONED_TEAM,
    STALE_ADMIN, GRAPH_QUERIES,
)

TODAY = date(2026, 8, 19)
STALE_DAYS = 400

DEFAULT_URL = os.environ.get("HYDRADB_URL", "http://127.0.0.1:8443")
DEFAULT_TOKEN = os.environ.get("HYDRADB_TOKEN", "local-development-token-32-bytes")
NAMESPACE = os.environ.get("HYDRADB_NAMESPACE", "default")
CELL = os.environ.get("HYDRADB_CELL", "cell-0")
GRAPH_ID = os.environ.get("HYDRADB_GRAPH", "default")


def _unwrap(v):
    if isinstance(v, dict) and "type" in v and "value" in v:
        val = v["value"]
        if v["type"] == "list" and isinstance(val, list):
            return [_unwrap(x) for x in val]
        return val
    return v


def _parse_rows(payload):
    columns = payload.get("columns", [])
    rows = []
    for raw_row in payload.get("rows", []):
        row = {}
        for col, cell in zip(columns, raw_row):
            row[col] = _unwrap(cell)
        rows.append(row)
    return rows


class HydraClient:
    def __init__(self, url=DEFAULT_URL, token=DEFAULT_TOKEN):
        self.url = url.rstrip("/") + f"/v1/graphs/{GRAPH_ID}/query"
        self.token = token
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "X-Graph-Namespace": NAMESPACE,
            "Content-Type": "application/json",
        })

    def query(self, cypher, parameters=None, consistency="causal"):
        body = {"cell_id": CELL, "query": cypher, "consistency": consistency}
        if parameters:
            body["parameters"] = parameters
        rows = []
        cursor = None
        while True:
            if cursor is not None:
                body["cursor"] = cursor
            resp = self.session.post(self.url, json=body, timeout=30)
            if resp.status_code != 200:
                raise RuntimeError(f"HydraDB query failed {resp.status_code}: {resp.text[:300]}")
            data = resp.json()
            rows.extend(_parse_rows(data))
            cursor = data.get("next_cursor")
            if cursor is None:
                break
        return rows


def _extract_path(pathval):
    nodes = pathval.get("nodes", [])
    node_ids = []
    for n in nodes:
        props = n.get("properties", {}) or {}
        bid = props.get("key")
        if bid is None:
            bid = props.get("id")
        if isinstance(bid, dict):
            bid = bid.get("value")
        node_ids.append(bid)
    edges = []
    for r in pathval.get("relationships", []):
        src = r.get("src")
        dst = r.get("dst")
        if isinstance(src, dict):
            src = src.get("value")
        if isinstance(dst, dict):
            dst = dst.get("value")
        edges.append({"source": src, "target": dst, "type": r.get("edge_type")})
    return node_ids, edges


def analyze_live(client=None):
    client = client or HydraClient()

    # ---- Graph fetch (nodes + edges for the dashboard).
    people_rows = client.query(GRAPH_QUERIES["people"])
    teams_rows = client.query(GRAPH_QUERIES["teams"])
    systems_rows = client.query(GRAPH_QUERIES["systems"])
    edge_rows = []
    for rel, eq in GRAPH_QUERIES["edges"]:
        for row in client.query(eq):
            row["rel"] = rel
            edge_rows.append(row)
    access_props = client.query(GRAPH_QUERIES["access_props"])

    people = {p["id"]: p for p in people_rows}
    systems = {s["id"]: s for s in systems_rows}
    critical = {s["id"] for s in systems_rows if s["sensitivity"] == "critical"}
    high = {s["id"] for s in systems_rows if s["sensitivity"] == "high"}

    access_by_person = {}
    for a in access_props:
        access_by_person.setdefault(a["src"], []).append(a)
    admin_set = {a["src"] for a in access_props if a["permission"] == "admin"}
    direct_critical = {}
    for a in access_props:
        if a["dst"] in critical:
            direct_critical.setdefault(a["src"], set()).add(a["dst"])

    graph_nodes = []
    for p in people_rows:
        graph_nodes.append({"id": p["id"], "kind": "person", "label": p["name"],
                            "properties": {"title": p["title"], "status": p["status"],
                                           "team": p["team_id"]}})
    for t in teams_rows:
        graph_nodes.append({"id": t["id"], "kind": "team", "label": t["name"],
                            "properties": {"department": t["department"]}})
    for s in systems_rows:
        graph_nodes.append({"id": s["id"], "kind": "system", "label": s["name"],
                            "properties": {"sensitivity": s["sensitivity"]}})

    graph_edges = []
    for e in edge_rows:
        perm = None
        if e["rel"] == "HAS_ACCESS":
            for a in access_props:
                if a["src"] == e["src"] and a["dst"] == e["dst"]:
                    perm = a["permission"]
                    break
        graph_edges.append({"source": e["src"], "target": e["dst"], "type": e["rel"],
                            "properties": ({"permission": perm} if perm else {})})

    findings = []
    fid = [0]

    def nid():
        fid[0] += 1
        return f"F-{fid[0]:03d}"

    # ---- 1) Orphaned access.
    for row in client.query(ORPHANED_ACCESS):
        sev = "critical" if row["sensitivity"] == "critical" else ("high" if row["sensitivity"] == "high" else "medium")
        score = {"critical": 40, "high": 25, "medium": 12, "low": 5}[sev]
        findings.append({
            "id": nid(), "type": "orphaned_access", "severity": sev, "score": score,
            "title": f"Orphaned access: {row['person_name']} ({row['person_id']}) still reaches {row['system_name']}",
            "detail": (f"{row['person_name']} is terminated (term date {row['term_date']}) yet retains "
                       f"{row['permission'].upper()} on {row['system_name']} ({row['sensitivity']} sensitivity), "
                       f"granted by {row['granted_by']}. Account should have been revoked."),
            "persons": [row["person_id"]], "systems": [row["system_id"]],
            "nodes": [row["person_id"], row["system_id"]],
            "edges": [{"source": row["person_id"], "target": row["system_id"], "type": "HAS_ACCESS"}],
        })

    # ---- 2) Escalation path via native algo.MSpaths.
    source_values = [p["id"] for p in people_rows
                     if p["status"] == "active" and p["id"] not in admin_set]
    escalation_findings = _escalation_via_mspaths(client, source_values, people, systems, critical, direct_critical, nid)
    if not escalation_findings:
        escalation_findings = _escalation_via_bfs(people_rows, access_by_person, edge_rows, systems, critical, direct_critical, nid)
    findings.extend(escalation_findings)

    # ---- 3) Over-permissioned team (client-side: HydraDB's OpenCypher subset
    #          does not support aggregation inside WITH).
    membership = {}
    for e in edge_rows:
        if e["rel"] == "MEMBER_OF":
            membership.setdefault(e["dst"], set()).add(e["src"])
    for t in teams_rows:
        team_id = t["id"]
        members = membership.get(team_id, set())
        if not members:
            continue
        admins = set()
        admin_systems = set()
        for a in access_props:
            if a["src"] in members and a["permission"] == "admin":
                sens = systems.get(a["dst"], {}).get("sensitivity")
                if sens in ("high", "critical"):
                    admins.add(a["src"])
                    admin_systems.add(a["dst"])
        frac = len(admins) / len(members)
        if frac > 0.5:
            sev = "critical" if frac >= 0.75 else "high"
            score = 30 if sev == "critical" else 22
            findings.append({
                "id": nid(), "type": "overpermissioned_team", "severity": sev, "score": score,
                "title": f"Over-permissioned team: {t['name']} ({frac*100:.0f}% admins on sensitive systems)",
                "detail": (f"{len(admins)} of {len(members)} members of {t['name']} hold ADMIN "
                           f"on a high/critical system. Blast radius is concentrated and likely accidental."),
                "persons": list(admins), "systems": list(admin_systems),
                "nodes": [team_id] + list(admins),
                "edges": [{"source": a, "target": team_id, "type": "MEMBER_OF"} for a in admins],
            })

    # ---- 4) Stale admin.
    for row in client.query(STALE_ADMIN):
        gdate = row["granted_date"]
        if not gdate:
            continue
        age = (TODAY - datetime.strptime(gdate, "%Y-%m-%d").date()).days
        if age > STALE_DAYS:
            sev = "high" if systems.get(row["system_id"], {}).get("sensitivity") in ("critical", "high") else "medium"
            findings.append({
                "id": nid(), "type": "stale_admin", "severity": sev,
                "score": 18 if sev == "high" else 12,
                "title": f"Stale admin grant: {row['person_name']} ({row['person_id']}) admin on {row['system_name']} ({age}d old)",
                "detail": (f"Admin grant on {row['system_name']} is {age} days old (>{STALE_DAYS}), "
                           f"granted by {row['granted_by']}. No recent access review recorded."),
                "persons": [row["person_id"]], "systems": [row["system_id"]],
                "nodes": [row["person_id"], row["system_id"]],
                "edges": [{"source": row["person_id"], "target": row["system_id"], "type": "HAS_ACCESS"}],
            })

    return {
        "people": people_rows, "teams": teams_rows, "systems": systems_rows,
        "access_count": len(access_props), "findings": findings,
        "graph_nodes": graph_nodes, "graph_edges": graph_edges,
    }


def _escalation_via_mspaths(client, source_values, people, systems, critical, direct_critical, nid):
    findings = []
    if not source_values:
        return findings
    cypher = ESCALATION_PATH.replace("{source_values}", "[" + ",".join(f"'{v}'" for v in source_values) + "]")
    try:
        rows = client.query(cypher)
    except RuntimeError:
        return findings
    for row in rows:
        pathval = row.get("path")
        if not pathval or "nodes" not in pathval:
            continue
        node_ids, edges = _extract_path(pathval)
        if len(edges) < 2:
            continue
        target = node_ids[-1]
        person = node_ids[0]
        if target in (direct_critical.get(person, set())):
            continue
        p = people.get(person, {})
        findings.append({
            "id": nid(), "type": "escalation_path", "severity": "high", "score": 35,
            "title": f"Escalation path: {p.get('name', person)} ({person}) reaches {systems.get(target, {}).get('name', target)} via chained grants",
            "detail": (f"{p.get('name', person)} holds only low-tier grants, but they chain into "
                       f"{systems.get(target, {}).get('name', target)} "
                       f"({systems.get(target, {}).get('sensitivity')}). Path length {len(edges)} hop(s)."),
            "persons": [person], "systems": [target],
            "nodes": node_ids,
            "path": [{"id": n, "kind": ("person" if n == person else "system")} for n in node_ids],
            "edges": edges,
        })
    return findings


def _escalation_via_bfs(people_rows, access_by_person, edge_rows, systems, critical, direct_critical, nid):
    from collections import defaultdict, deque
    can_reach = defaultdict(list)
    for e in edge_rows:
        if e["rel"] == "CAN_REACH":
            can_reach[e["src"]].append(e["dst"])
    findings = []
    for p in people_rows:
        if p["status"] != "active":
            continue
        if any(a["permission"] == "admin" for a in access_by_person.get(p["id"], [])):
            continue
        best = None
        q = deque()
        for a in access_by_person.get(p["id"], []):
            q.append((a["dst"], [p["id"], a["dst"]], [(p["id"], a["dst"], "HAS_ACCESS")]))
        seen = set()
        while q:
            cur, path, edges = q.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            if cur in critical and len(edges) >= 2:
                if best is None or len(edges) < len(best[2]):
                    best = (cur, path, edges)
                continue
            for nxt in can_reach.get(cur, []):
                if nxt not in path:
                    q.append((nxt, path + [nxt], edges + [(cur, nxt, "CAN_REACH")]))
        if not best:
            continue
        target, path, edges = best
        if target in direct_critical.get(p["id"], set()):
            continue
        findings.append({
            "id": nid(), "type": "escalation_path", "severity": "high", "score": 35,
            "title": f"Escalation path: {p['name']} ({p['id']}) reaches {systems.get(target, {}).get('name', target)} via chained grants",
            "detail": (f"{p['name']} holds only low-tier grants, but they chain into "
                       f"{systems.get(target, {}).get('name', target)} "
                       f"({systems.get(target, {}).get('sensitivity')}). Path length {len(edges)} hop(s)."),
            "persons": [p["id"]], "systems": [target],
            "nodes": path,
            "path": [{"id": n, "kind": ("person" if n == p["id"] else "system")} for n in path],
            "edges": [{"source": a, "target": b, "type": t} for a, b, t in edges],
        })
    return findings
