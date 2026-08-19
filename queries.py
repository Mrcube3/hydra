#!/usr/bin/env python3
"""HydraDB OpenCypher risk-detection queries for HydraGuard.

Each query maps 1:1 to a detector in fallback.py so the live and fallback
payloads stay identical. HydraDB implements a deliberate OpenCypher subset
(see cypher-compat.md): one relationship type per pattern, no IN / CONTAINS,
aggregates via collect/count, and the three native path procedures
algo.SPpaths / algo.SSpaths / algo.MSpaths.
"""

RATIONAL = {
    "orphaned_access": (
        "Orphaned access: a Person whose status is 'terminated' still carries a "
        "live HAS_ACCESS edge. Spreadsheets track HR status and IT grants in "
        "separate systems, so the join that reveals 'this leaver was never "
        "deprovisioned' never happens. In a graph it is a single labelled "
        "pattern match."),
    "escalation_path": (
        "Escalation path: a low-privilege Person reaches a critical-sensitivity "
        "System only through a bounded chain of grants (HAS_ACCESS into a system "
        "that CAN_REACH another). This is invisible to row-based audits because "
        "no single grant is dangerous. We use HydraDB's native algo.MSpaths "
        "procedure, which resolves many indexed source/target values against one "
        "pinned snapshot and a compiled GraphBLAS topology in a single call -- a "
        "capability a generic variable-length MATCH does not give you."),
    "overpermissioned_team": (
        "Over-permissioned team: a Team where more than half of its members hold "
        "ADMIN on a high/critical System. The risk is concentrated blast radius "
        "created accidentally by role-based cloning, only visible once people, "
        "teams and systems are connected."),
    "stale_admin": (
        "Stale admin: an ADMIN grant older than 400 days with no recorded access "
        "review. Age is computed in the client from granted_date; the query "
        "returns every admin grant and the backend flags the expired ones."),
}

ORPHANED_ACCESS = """
MATCH (p:Person)-[r:HAS_ACCESS]->(s:System)
WHERE p.status = 'terminated'
RETURN p.key AS person_id, p.name AS person_name, p.term_date AS term_date,
       s.key AS system_id, s.name AS system_name, s.sensitivity AS sensitivity,
       r.permission AS permission, r.granted_by AS granted_by
"""

ESCALATION_PATH = """
CALL algo.MSpaths({sourceLabel: 'Person', sourceProperty: 'key',
  sourceValues: {source_values}, targetLabel: 'System',
  targetProperty: 'sensitivity', targetValues: ['critical'],
  relTypes: ['HAS_ACCESS', 'CAN_REACH'], relDirection: 'outgoing',
  maxLen: 4, pathCount: 3})
YIELD path
RETURN path
"""

OVERPERMISSIONED_TEAM = """
MATCH (t:Team)<-[:MEMBER_OF]-(p:Person)
WITH t, collect(DISTINCT p.key) AS member_ids
MATCH (t)<-[:MEMBER_OF]-(p2:Person)-[r:HAS_ACCESS]->(s:System)
WHERE r.permission = 'admin' AND (s.sensitivity = 'high' OR s.sensitivity = 'critical')
RETURN t.key AS team_id, t.name AS team_name, member_ids AS member_ids,
       collect(DISTINCT p2.key) AS admin_ids, collect(DISTINCT s.key) AS system_ids
"""

STALE_ADMIN = """
MATCH (p:Person)-[r:HAS_ACCESS]->(s:System)
WHERE r.permission = 'admin'
RETURN p.key AS person_id, p.name AS person_name, s.key AS system_id,
       s.name AS system_name, s.sensitivity AS sensitivity,
       r.granted_date AS granted_date, r.granted_by AS granted_by
"""

GRAPH_QUERIES = {
    "people": "MATCH (p:Person) RETURN p.key AS id, p.name AS name, p.title AS title, p.status AS status, p.team_id AS team_id, p.term_date AS term_date",
    "teams": "MATCH (t:Team) RETURN t.key AS id, t.name AS name, t.department AS department",
    "systems": "MATCH (s:System) RETURN s.key AS id, s.name AS name, s.sensitivity AS sensitivity",
    "edges": [
        ("MEMBER_OF", "MATCH (a:Person)-[r:MEMBER_OF]->(b:Team) RETURN a.key AS src, b.key AS dst"),
        ("HAS_ACCESS", "MATCH (a:Person)-[r:HAS_ACCESS]->(b:System) RETURN a.key AS src, b.key AS dst"),
        ("CAN_REACH", "MATCH (a:System)-[r:CAN_REACH]->(b:System) RETURN a.key AS src, b.key AS dst"),
    ],
    "access_props": "MATCH (a)-[r:HAS_ACCESS]->(b) RETURN a.key AS src, b.key AS dst, r.permission AS permission",
}
