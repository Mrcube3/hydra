#!/usr/bin/env python3
"""Pure-Python fallback analyzer for HydraGuard.

Reads the generated CSVs and computes the identical {stats, findings, graph}
payload the live HydraDB backend produces. This is the demo-reliability safety
net: when the live node is unreachable, the backend serves this instead, with
no change to the dashboard contract.
"""

import csv
import os
from collections import defaultdict
from datetime import date, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")

TODAY = date(2026, 8, 19)
STALE_DAYS = 400


def _load(name):
    with open(os.path.join(DATA_DIR, name), newline="") as f:
        return list(csv.DictReader(f))


def _parse_date(s):
    if not s:
        return None
    return datetime.strptime(s, "%Y-%m-%d").date()


def analyze():
    people_rows = _load("people.csv")
    teams_rows = _load("teams.csv")
    systems_rows = _load("systems.csv")
    access_rows = _load("access.csv")
    links_rows = _load("system_links.csv")

    people = {p["id"]: p for p in people_rows}
    systems = {s["id"]: s for s in systems_rows}
    teams = {t["id"]: t for t in teams_rows}
    critical = {s["id"] for s in systems_rows if s["sensitivity"] == "critical"}
    high = {s["id"] for s in systems_rows if s["sensitivity"] == "high"}

    has_access = defaultdict(list)   # person -> [(system, permission, granted_by, granted_date)]
    access_count = 0
    for a in access_rows:
        has_access[a["person_id"]].append(
            (a["system_id"], a["permission"], a["granted_by"], _parse_date(a["granted_date"]))
        )
        access_count += 1

    member_of = {p["id"]: p["team_id"] for p in people_rows}
    team_members = defaultdict(list)
    for p in people_rows:
        team_members[p["team_id"]].append(p["id"])

    can_reach = defaultdict(list)    # system -> [(system, via)]
    for l in links_rows:
        can_reach[l["source_id"]].append((l["target_id"], l["via"]))

    findings = []
    fid = 0

    def nid():
        nonlocal fid
        fid += 1
        return f"F-{fid:03d}"

    # ---- 1) Orphaned access: terminated person with a live HAS_ACCESS edge.
    for pid, grants in has_access.items():
        p = people.get(pid)
        if not p or p["status"] != "terminated":
            continue
        for sid, perm, gby, gdate in grants:
            sens = systems.get(sid, {}).get("sensitivity", "low")
            sev = "critical" if sens == "critical" else ("high" if sens == "high" else "medium")
            score = {"critical": 40, "high": 25, "medium": 12, "low": 5}[sev]
            findings.append({
                "id": nid(),
                "type": "orphaned_access",
                "severity": sev,
                "score": score,
                "title": f"Orphaned access: {p['name']} ({pid}) still reaches {systems.get(sid, {}).get('name', sid)}",
                "detail": (f"{p['name']} is terminated (term date {p['term_date']}) yet retains "
                           f"{perm.upper()} on {systems.get(sid, {}).get('name', sid)} "
                           f"({sens} sensitivity), granted by {gby}. Account should have been revoked."),
                "persons": [pid],
                "systems": [sid],
                "nodes": [pid, sid],
                "edges": [{"source": pid, "target": sid, "type": "HAS_ACCESS"}],
            })

    # ---- 2) Escalation path: low-priv person reaches a critical system indirectly.
    def find_escalation(pid):
        start = pid
        best = None
        # BFS: first hop HAS_ACCESS (person->system), later hops CAN_REACH (system->system).
        from collections import deque
        q = deque()
        for sid, perm, gby, gdate in has_access.get(pid, []):
            q.append((sid, [pid, sid], [(pid, sid, "HAS_ACCESS")]))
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
            for nxt, via in can_reach.get(cur, []):
                if nxt not in path:
                    q.append((nxt, path + [nxt], edges + [(cur, nxt, "CAN_REACH")]))
        return best

    for pid in people:
        if people[pid]["status"] != "active":
            continue
        if any(perm == "admin" for _, perm, _, _ in has_access.get(pid, [])):
            continue  # admins are surfaced by over-permissioned team / stale-admin instead
        direct_critical = {s for s, _, _, _ in has_access.get(pid, []) if s in critical}
        res = find_escalation(pid)
        if not res:
            continue
        target, path, edges = res
        if target in direct_critical:
            continue  # direct grant is caught elsewhere; escalation is about the chain
        p = people[pid]
        findings.append({
            "id": nid(),
            "type": "escalation_path",
            "severity": "high",
            "score": 35,
            "title": f"Escalation path: {p['name']} ({pid}) reaches {systems[target]['name']} via chained grants",
            "detail": (f"{p['name']} holds only low-tier grants, but they chain into "
                       f"{systems[target]['name']} ({systems[target]['sensitivity']}). "
                       f"Path length {len(edges)} hop(s) through systems the account can already touch."),
            "persons": [pid],
            "systems": [target],
            "nodes": path,
            "path": [{"id": n, "kind": ("person" if n == pid else "system")} for n in path],
            "edges": [{"source": a, "target": b, "type": t} for a, b, t in edges],
        })

    # ---- 3) Over-permissioned team: >50% of members hold admin on a high/critical system.
    for tid, members in team_members.items():
        if not members:
            continue
        admins = []
        for pid in members:
            for sid, perm, gby, gdate in has_access.get(pid, []):
                if perm == "admin" and (sid in high or sid in critical):
                    admins.append((pid, sid))
                    break
        frac = len(admins) / len(members)
        if frac > 0.5:
            sev = "critical" if frac >= 0.75 else "high"
            score = 30 if sev == "critical" else 22
            findings.append({
                "id": nid(),
                "type": "overpermissioned_team",
                "severity": sev,
                "score": score,
                "title": f"Over-permissioned team: {teams[tid]['name']} ({frac*100:.0f}% admins on sensitive systems)",
                "detail": (f"{len(admins)} of {len(members)} members of {teams[tid]['name']} hold ADMIN "
                           f"on a high/critical system. Blast radius is concentrated and likely accidental."),
                "persons": [a[0] for a in admins],
                "systems": sorted({a[1] for a in admins}),
                "nodes": [tid] + [a[0] for a in admins],
                "edges": [{"source": a[0], "target": tid, "type": "MEMBER_OF"} for a in admins],
            })

    # ---- 4) Stale admin grants: admin grant older than STALE_DAYS.
    for pid, grants in has_access.items():
        p = people.get(pid)
        for sid, perm, gby, gdate in grants:
            if perm != "admin" or not gdate:
                continue
            age = (TODAY - gdate).days
            if age > STALE_DAYS:
                sev = "high" if systems.get(sid, {}).get("sensitivity") in ("critical", "high") else "medium"
                findings.append({
                    "id": nid(),
                    "type": "stale_admin",
                    "severity": sev,
                    "score": 18 if sev == "high" else 12,
                    "title": f"Stale admin grant: {p['name']} ({pid}) admin on {systems.get(sid, {}).get('name', sid)} ({age}d old)",
                    "detail": (f"Admin grant on {systems.get(sid, {}).get('name', sid)} is {age} days old "
                               f"(>{STALE_DAYS}), granted by {gby}. No recent access review recorded."),
                    "persons": [pid],
                    "systems": [sid],
                    "nodes": [pid, sid],
                    "edges": [{"source": pid, "target": sid, "type": "HAS_ACCESS"}],
                })

    # ---- Graph payload.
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
    for pid, tid in member_of.items():
        graph_edges.append({"source": pid, "target": tid, "type": "MEMBER_OF"})
    for a in access_rows:
        graph_edges.append({"source": a["person_id"], "target": a["system_id"], "type": "HAS_ACCESS",
                            "properties": {"permission": a["permission"]}})
    for l in links_rows:
        graph_edges.append({"source": l["source_id"], "target": l["target_id"], "type": "CAN_REACH",
                            "properties": {"via": l["via"]}})

    return {
        "people": people_rows,
        "teams": teams_rows,
        "systems": systems_rows,
        "access_count": access_count,
        "findings": findings,
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
    }


if __name__ == "__main__":
    raw = analyze()
    from analysis import finalize
    out = finalize(raw, "fallback")
    print("source:", out["source"])
    print("stats:", out["stats"])
    print("findings by type:", out["stats"]["findings_by_type"])
    for f in out["findings"]:
        print(f"  [{f['severity']:8}] {f['type']:20} {f['title']}")
