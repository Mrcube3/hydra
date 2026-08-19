#!/usr/bin/env python3
"""Mock-based verification of the live HydraDB analyzer.

Builds canned HTTP responses in HydraDB's exact {columns, rows:[[{type,value}]]}
wire format from the generated CSVs, feeds them through analyze_live(), and
asserts the resulting payload matches the pure-Python fallback. This exercises
value unwrapping, algo.MSpaths path parsing, and list parsing without a node.
"""

import csv
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from analysis import finalize
import fallback
import hydradb_client as hc
from hydradb_client import HydraClient

DATA = os.path.join(HERE, "data")


def w(v, t=None):
    if isinstance(v, list):
        return {"type": "list", "value": [w(x) for x in v]}
    if t is None:
        t = "string" if isinstance(v, str) else ("integer" if isinstance(v, int) else "boolean")
    return {"type": t, "value": v}


def row(*pairs):
    return {c: w(val) for c, val in pairs}


def load(name):
    with open(os.path.join(DATA, name), newline="") as f:
        return list(csv.DictReader(f))


class FakeClient(HydraClient):
    def __init__(self):
        super().__init__()
        self._build()

    def _build(self):
        people = load("people.csv")
        teams = load("teams.csv")
        systems = load("systems.csv")
        access = load("access.csv")
        links = load("system_links.csv")

        self.people_rows = [
            row(("id", p["id"]), ("name", p["name"]), ("title", p["title"]),
                ("status", p["status"]), ("team_id", p["team_id"]), ("term_date", p["term_date"]))
            for p in people]
        self.teams_rows = [row(("id", t["id"]), ("name", t["name"]), ("department", t["department"])) for t in teams]
        self.systems_rows = [row(("id", s["id"]), ("name", s["name"]), ("sensitivity", s["sensitivity"])) for s in systems]

        edges = []
        for p in people:
            edges.append(row(("src", p["id"]), ("rel", "MEMBER_OF"), ("dst", p["team_id"])))
        for a in access:
            edges.append(row(("src", a["person_id"]), ("rel", "HAS_ACCESS"), ("dst", a["system_id"])))
        for l in links:
            edges.append(row(("src", l["source_id"]), ("rel", "CAN_REACH"), ("dst", l["target_id"])))
        self.edges_rows = edges

        self.access_props = [
            row(("src", a["person_id"]), ("dst", a["system_id"]), ("permission", a["permission"]))
            for a in access]

        pmap = {p["id"]: p for p in people}
        smap = {s["id"]: s for s in systems}
        self.orphan_rows = []
        self.stale_rows = []
        for a in access:
            p = pmap[a["person_id"]]
            s = smap[a["system_id"]]
            if p["status"] == "terminated":
                self.orphan_rows.append(row(
                    ("person_id", a["person_id"]), ("person_name", p["name"]),
                    ("term_date", p["term_date"]), ("system_id", a["system_id"]),
                    ("system_name", s["name"]), ("sensitivity", s["sensitivity"]),
                    ("permission", a["permission"]), ("granted_by", a["granted_by"])))
            if a["permission"] == "admin":
                self.stale_rows.append(row(
                    ("person_id", a["person_id"]), ("person_name", p["name"]),
                    ("system_id", a["system_id"]), ("system_name", s["name"]),
                    ("sensitivity", s["sensitivity"]), ("granted_date", a["granted_date"]),
                    ("granted_by", a["granted_by"])))

        self.overperm_rows = []
        for t in teams:
            members = [p["id"] for p in people if p["team_id"] == t["id"]]
            admins = []
            sysids = set()
            for a in access:
                if a["person_id"] in members and a["permission"] == "admin":
                    s = smap[a["system_id"]]
                    if s["sensitivity"] in ("high", "critical"):
                        admins.append(a["person_id"])
                        sysids.add(a["system_id"])
            if admins:
                self.overperm_rows.append(row(
                    ("team_id", t["id"]), ("team_name", t["name"]),
                    ("member_ids", members),
                    ("admin_ids", admins),
                    ("system_ids", list(sysids))))

        # MSpaths escalation path for the contractor (P-056 -> S-DEPLOY -> S-SECRETS).
        path_val = {
            "nodes": [
                {"id": 1, "labels": ["Person"], "properties": {"id": "P-056", "name": "Ravi Reyes"}},
                {"id": 2, "labels": ["System"], "properties": {"id": "S-DEPLOY", "name": "Deploy Pipeline"}},
                {"id": 3, "labels": ["System"], "properties": {"id": "S-SECRETS", "name": "Secrets Vault"}},
            ],
            "relationships": [
                {"id": None, "edge_type": "HAS_ACCESS", "src": 1, "dst": 2, "properties": {}},
                {"id": None, "edge_type": "CAN_REACH", "src": 2, "dst": 3, "properties": {}},
            ],
        }
        self.escalation_rows = [{"path": w(path_val, "path")}]

    def query(self, cypher, parameters=None, consistency="causal"):
        rows_wrapped = self._pick(cypher)
        if not rows_wrapped:
            return []
        columns = list(rows_wrapped[0].keys())
        payload = {"columns": columns,
                   "rows": [[r[c] for c in columns] for r in rows_wrapped]}
        return hc._parse_rows(payload)

    def _pick(self, cypher):
        if "algo.MSpaths" in cypher:
            return list(self.escalation_rows)
        if "p.status = 'terminated'" in cypher:
            return list(self.orphan_rows)
        if "r.permission = 'admin'" in cypher and "granted_date" in cypher:
            return list(self.stale_rows)
        if "MEMBER_OF" in cypher and "admin" in cypher:
            return list(self.overperm_rows)
        if "MATCH (p:Person)" in cypher:
            return list(self.people_rows)
        if "MATCH (t:Team)" in cypher:
            return list(self.teams_rows)
        if "MATCH (s:System)" in cypher:
            return list(self.systems_rows)
        if "type(r)" in cypher:
            return list(self.edges_rows)
        if "r.permission" in cypher and "HAS_ACCESS" in cypher:
            return list(self.access_props)
        return []


def main():
    raw_live = hc.analyze_live(FakeClient())
    live = finalize(raw_live, "live")
    raw_fb = fallback.analyze()
    fb = finalize(raw_fb, "fallback")

    print("LIVE  source:", live["source"], "findings:", live["stats"]["findings_by_type"], "critical:", live["stats"]["critical_findings"])
    print("FB    source:", fb["source"], "findings:", fb["stats"]["findings_by_type"], "critical:", fb["stats"]["critical_findings"])

    ok = (live["stats"]["findings_by_type"] == fb["stats"]["findings_by_type"]
          and live["stats"]["critical_findings"] == fb["stats"]["critical_findings"]
          and len(live["graph"]["nodes"]) == len(fb["graph"]["nodes"])
          and len(live["graph"]["edges"]) == len(fb["graph"]["edges"]))
    print("MATCH:", ok)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
