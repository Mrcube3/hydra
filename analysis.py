#!/usr/bin/env python3
"""Shared risk scoring and payload finalization for HydraGuard.

Both the live HydraDB analyzer and the pure-Python fallback emit a `raw`
payload with the same shape; this module turns that raw payload into the
final JSON served by the API, so live and fallback output stay identical.
"""

from datetime import date

TODAY = date(2026, 8, 19)

SEVERITY_ORDER = {"info": -1, "low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_COLORS = {
    "critical": "#ff3b30",
    "high": "#ff9f0a",
    "medium": "#ffd60a",
    "low": "#30d158",
    "info": "#0a84ff",
}

SENS_RISK = {"critical": 40, "high": 25, "medium": 12, "low": 5}


def severity_from_score(score):
    if score >= 50:
        return "critical"
    if score >= 30:
        return "high"
    if score >= 15:
        return "medium"
    return "low"


def finalize(raw, source):
    people = raw["people"]
    systems = {s["id"]: s for s in raw["systems"]}
    findings = raw["findings"]
    graph_nodes = raw["graph_nodes"]
    graph_edges = raw["graph_edges"]

    # Per-person risk aggregation.
    risk_scores = {}
    person_sev = {}
    person_findings = {}
    for f in findings:
        for pid in f.get("persons", []):
            risk_scores[pid] = risk_scores.get(pid, 0) + f.get("score", 0)
            person_findings.setdefault(pid, []).append(f["id"])
            cur = person_sev.get(pid)
            if cur is None or SEVERITY_ORDER[f["severity"]] > SEVERITY_ORDER[cur]:
                person_sev[pid] = f["severity"]

    # Per-node severity for graph colouring.
    node_sev = {}
    node_score = {}
    for n in graph_nodes:
        node_sev[n["id"]] = "info"
        node_score[n["id"]] = 0
    for f in findings:
        for nid in f.get("nodes", []):
            if nid in node_sev:
                if SEVERITY_ORDER[f["severity"]] > SEVERITY_ORDER[node_sev[nid]]:
                    node_sev[nid] = f["severity"]
                node_score[nid] = max(node_score.get(nid, 0), f.get("score", 0))

    for n in graph_nodes:
        n["severity"] = node_sev.get(n["id"], "info")
        n["risk"] = node_score.get(n["id"], 0)
        if n["kind"] == "system" and systems.get(n["id"], {}).get("sensitivity") == "critical":
            if node_sev.get(n["id"]) in ("info", "low"):
                n["severity"] = "high"
        if n["id"] in person_sev:
            n["person_severity"] = person_sev[n["id"]]
            n["risk"] = max(n["risk"], risk_scores.get(n["id"], 0))

    stats = {
        "people_total": len(people),
        "people_active": sum(1 for p in people if p["status"] == "active"),
        "people_terminated": sum(1 for p in people if p["status"] == "terminated"),
        "access_grants": raw.get("access_count", len(graph_edges)),
        "systems_total": len(raw["systems"]),
        "teams_total": len(raw["teams"]),
        "findings_total": len(findings),
        "critical_findings": sum(1 for f in findings if f["severity"] == "critical"),
    }

    finding_types = {}
    for f in findings:
        finding_types[f["type"]] = finding_types.get(f["type"], 0) + 1
    stats["findings_by_type"] = finding_types

    return {
        "source": source,
        "stats": stats,
        "findings": findings,
        "risk_scores": risk_scores,
        "graph": {"nodes": graph_nodes, "edges": graph_edges},
        "generated_at": TODAY.isoformat(),
    }
