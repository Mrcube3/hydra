#!/usr/bin/env python3
"""Synthetic HR + IT access data generator for HydraGuard.

Produces five CSVs in ./data:
  people.csv        Person  : id,name,title,status,term_date,team_id
  teams.csv         Team    : id,name,department
  systems.csv       System  : id,name,sensitivity
  access.csv        HAS_ACCESS edges: person_id,system_id,permission,granted_by,granted_date
  system_links.csv  CAN_REACH edges: source_id,target_id,via

The generator deliberately plants four guaranteed scenarios so the demo is
reproducible (see README "Planted scenarios").
"""

import csv
import os
import random
from datetime import date, timedelta

SEED = 42
TODAY = date(2026, 8, 19)

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")

FIRST = ["Ava", "Liam", "Mia", "Noah", "Zoe", "Ethan", "Aria", "Lucas", "Nora", "Leo",
         "Ivy", "Owen", "Maya", "Kai", "Lucy", "Theo", "Ruby", "Finn", "Iris", "Eli",
         "Sara", "Jonas", "Priya", "Marco", "Lena", "Omar", "Yuki", "Diego", "Nina", "Sam",
         "Tara", "Hugo", "Elsa", "Ravi", "Cleo", "Ben", "Ada", "Cole", "Mira", "Pablo",
         "Ines", "Roy", "Vera", "Kyle", "Dana", "Otis", "Lara", "Nico", "Faye", "Gus"]
LAST = ["Reed", "Cole", "Vance", "Hale", "Quinn", "Stone", "Frost", "Wells", "Knox", "Pike",
        "Rhodes", "Sloan", "Brooks", "Crane", "Dane", "Frost", "Lowe", "Marsh", "Page", "Reyes"]

TEAMS = [
    ("T-ENG", "Engineering", "Technology"),
    ("T-IT", "IT Operations", "Technology"),
    ("T-SEC", "Security", "Technology"),
    ("T-FIN", "Finance", "Corporate"),
    ("T-HR", "People", "Corporate"),
    ("T-SAL", "Sales", "Revenue"),
    ("T-MKT", "Marketing", "Revenue"),
    ("T-OPS", "Operations", "Corporate"),
]

SYSTEMS = [
    ("S-SECRETS", "Secrets Vault", "critical"),
    ("S-PAYROLL", "Payroll DB", "critical"),
    ("S-PROD", "Production AWS", "critical"),
    ("S-CRM", "CRM", "high"),
    ("S-HRIS", "HRIS", "high"),
    ("S-REPO", "Code Repo", "high"),
    ("S-VPN", "VPN Gateway", "high"),
    ("S-DEPLOY", "Deploy Pipeline", "high"),
    ("S-EMAIL", "Corporate Email", "medium"),
    ("S-WIKI", "Internal Wiki", "medium"),
    ("S-TIME", "Time Tracking", "low"),
    ("S-WIFI", "Guest WiFi", "low"),
]
CRITICAL = {s[0] for s in SYSTEMS if s[2] == "critical"}
HIGH = {s[0] for s in SYSTEMS if s[2] == "high"}

ROLES = {
    "T-ENG": ["Software Engineer", "Staff Engineer", "Engineering Manager", "QA Engineer"],
    "T-IT": ["Systems Administrator", "IT Support", "Platform Engineer", "IT Manager"],
    "T-SEC": ["Security Engineer", "SOC Analyst", "CISO", "Compliance Lead"],
    "T-FIN": ["Accountant", "Financial Analyst", "Controller", "FP&A Lead"],
    "T-HR": ["Recruiter", "HR Business Partner", "People Ops", "HR Manager"],
    "T-SAL": ["Account Executive", "Sales Engineer", "SDR", "Sales Manager"],
    "T-MKT": ["Content Marketer", "Brand Designer", "Growth Lead", "Marketing Manager"],
    "T-OPS": ["Operations Analyst", "Procurement", "Facilities", "Ops Manager"],
}


def iso(d):
    return d.isoformat()


def days_ago(n):
    return TODAY - timedelta(days=n)


def main():
    random.seed(SEED)
    os.makedirs(DATA_DIR, exist_ok=True)

    people = []
    pid = 1

    team_members = {t[0]: [] for t in TEAMS}

    def add_person(team_id, title, status, term_date=None, contractor=False):
        nonlocal pid
        name = f"{random.choice(FIRST)} {random.choice(LAST)}"
        p_id = f"P-{pid:03d}"
        pid += 1
        people.append({
            "id": p_id,
            "name": name,
            "title": ("Contractor - " + title) if contractor else title,
            "status": status,
            "term_date": iso(term_date) if term_date else "",
            "team_id": team_id,
        })
        team_members[team_id].append(p_id)
        return p_id

    # Baseline population: ~50 active people across teams.
    target_per_team = {t[0]: 6 for t in TEAMS}
    target_per_team["T-ENG"] = 9
    target_per_team["T-IT"] = 8
    target_per_team["T-SEC"] = 5

    for t_id, _, _ in TEAMS:
        roles = ROLES[t_id]
        for _ in range(target_per_team[t_id]):
            add_person(t_id, random.choice(roles), "active")

    # A handful of ordinary terminated employees (no critical access) for realism.
    for _ in range(3):
        t_id = random.choice(["T-SAL", "T-MKT", "T-OPS", "T-FIN"])
        add_person(t_id, random.choice(ROLES[t_id]), "terminated", days_ago(random.randint(30, 200)))

    # A couple of contractors (low-privilege by default).
    contractor_ids = []
    for _ in range(3):
        t_id = random.choice(["T-ENG", "T-MKT", "T-OPS"])
        contractor_ids.append(add_person(t_id, random.choice(ROLES[t_id]), "active", contractor=True))

    # ---- Scenario 1: >=3 terminated employees with live access to a critical system.
    terminated_with_critical = []
    while len(terminated_with_critical) < 3:
        p = add_person("T-IT", "IT Support", "terminated", days_ago(random.randint(20, 180)))
        terminated_with_critical.append(p)
    # (the loop above adds extra people; that is fine, we just need >=3)

    # ---- Scenario 3: over-permissioned team (>50% members admin on a high/critical system).
    overperm_team = "T-IT"
    it_members = list(team_members[overperm_team])
    admin_count = int(len(it_members) * 0.6) + 1  # >50%
    overperm_admins = it_members[:admin_count]

    # ---- Scenario 2: one contractor whose grants path into a critical system.
    escalator = contractor_ids[0]

    # ---- Scenario 4: one admin grant older than 400 days.
    stale_admin = add_person("T-SEC", "Security Engineer", "active")

    # ---- Build access grants.
    access = []

    def grant(person_id, system_id, permission, granted_by, granted_date):
        access.append({
            "person_id": person_id,
            "system_id": system_id,
            "permission": permission,
            "granted_by": granted_by,
            "granted_date": iso(granted_date),
        })

    # Realistic baseline grants: everyone gets a few low/medium grants from a
    # benign pool. The sensitive systems are reserved for the planted scenarios
    # so the four demo findings stay deterministic and unambiguous.
    BASELINE_POOL = ["S-CRM", "S-VPN", "S-EMAIL", "S-WIKI", "S-TIME", "S-WIFI"]
    by_id = {p["id"]: p for p in people}
    for p in people:
        n = random.randint(2, 5)
        picks = random.sample(BASELINE_POOL, n)
        for s_id in picks:
            sens = dict((s[0], s[2]) for s in SYSTEMS)[s_id]
            if p["status"] == "terminated":
                continue  # terminated people normally lose access; planted ones added below
            perm = "read"
            if sens in ("low", "medium"):
                perm = random.choice(["read", "write"])
            elif sens == "high":
                perm = random.choice(["read", "read", "write"])
            grant(p["id"], s_id, perm, "auto-onboard", days_ago(random.randint(10, 700)))

    # Scenario 1 grants: each terminated person keeps an ACTIVE critical grant.
    crit_targets = ["S-SECRETS", "S-PAYROLL", "S-PROD"]
    for i, p in enumerate(terminated_with_critical):
        s = crit_targets[i % len(crit_targets)]
        grant(p, s, random.choice(["admin", "write"]), "legacy-admin", days_ago(random.randint(400, 800)))

    # Scenario 3 grants: over-permissioned IT members get admin on a high system (Code Repo).
    for p in overperm_admins:
        grant(p, "S-REPO", "admin", "it-manager", days_ago(random.randint(60, 500)))

    # Scenario 2 grants: the contractor gets a low CRM read and a deploy write.
    grant(escalator, "S-CRM", "read", "proj-lead", days_ago(120))
    grant(escalator, "S-DEPLOY", "write", "release-eng", days_ago(90))

    # Scenario 4 grant: stale admin grant > 400 days old.
    grant(stale_admin, "S-VPN", "admin", "security-lead", days_ago(520))

    # A few extra stale read grants for texture (kept off terminated people so
    # the orphaned-access findings stay exactly the planted set).
    actives = [p for p in people if p["status"] == "active"]
    for _ in range(2):
        p = random.choice(actives)
        grant(p["id"], random.choice(["S-EMAIL", "S-WIKI", "S-TIME"]), "read", "auto", days_ago(random.randint(420, 600)))

    # ---- System reachability (CAN_REACH) edges, including the escalation pivot.
    system_links = [
        ("S-DEPLOY", "S-SECRETS", "pipeline can rotate deployment secrets"),
        ("S-REPO", "S-PROD", "CI can deploy to production"),
        ("S-HRIS", "S-PAYROLL", "HRIS feeds payroll"),
    ]

    # ---- Write CSVs.
    def write_csv(name, rows, fieldnames):
        with open(os.path.join(DATA_DIR, name), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)

    write_csv("people.csv", people, ["id", "name", "title", "status", "term_date", "team_id"])
    write_csv("teams.csv", [{"id": t[0], "name": t[1], "department": t[2]} for t in TEAMS],
              ["id", "name", "department"])
    write_csv("systems.csv", [{"id": s[0], "name": s[1], "sensitivity": s[2]} for s in SYSTEMS],
              ["id", "name", "sensitivity"])
    write_csv("access.csv", access, ["person_id", "system_id", "permission", "granted_by", "granted_date"])
    write_csv("system_links.csv", [{"source_id": a, "target_id": b, "via": v} for a, b, v in system_links],
              ["source_id", "target_id", "via"])

    print(f"people={len(people)} teams={len(TEAMS)} systems={len(SYSTEMS)} access={len(access)} links={len(system_links)}")
    print(f"planted: terminated+critical={terminated_with_critical} escalator={escalator} "
          f"overperm_team={overperm_team}({len(overperm_admins)}/{len(it_members)} admins) stale={stale_admin}")


if __name__ == "__main__":
    main()
