# HydraGuard — Live Demo Script (~90 seconds)

**Stage: open the dashboard at `http://127.0.0.1:8000`.** Dark "threat-constellation"
view: scan stats up top, findings list left, force graph right.

### 0:00–0:10 — The hook (orphaned admin access)
> "Spreadsheets track HR status and IT grants in two different systems. Nobody
> joins them. So nobody notices that **three terminated employees still have
> admin on our most critical systems.**"

- Click the **Orphaned Access** filter. Point at the three `critical` cards
  (Secrets Vault / Payroll DB / Production AWS).
- Click the first card → the graph dims everything except that leaver and the
  critical system they still touch. "This person left months ago. The grant is
  still live."

### 0:10–0:35 — The 'wait, how?' moment (escalation path)
> "Here's the one that keeps me up. This contractor holds only **low-tier**
> grants — CRM read, deploy-pipeline write. Nothing scary. But watch."

- Click **Escalation Path** filter → single `high` card.
- Click it. The animated dashed path lights up:
  `P-056 → Deploy Pipeline → Secrets Vault`.
- "Their deploy write can *rotate deployment secrets*. A contractor with no
  critical grant reaches the vault through a **chain** no row-based audit ever
  sees. We found it with HydraDB's native `algo.MSpaths` procedure — a single
  bounded path query over the whole graph, not a hand-rolled traversal."

### 0:35–0:55 — Two more, fast
- **Over-Permissioned Team**: "IT Operations — **73%** of members are admins on
  a high/critical system. That's not one careless grant, it's a whole team one
  clone away from total compromise."
- **Stale Admin**: "And this admin grant is **520 days** old with no recorded
  review. It should have been re-certified a year ago."

### 0:55–1:30 — Why this is real, not a toy
> "This isn't a CSV with clever formulas. It's a **knowledge graph**: Person,
> Team, System as nodes; membership, access, and *system-to-system reachability*
> as edges. HydraDB stores it on object storage and answers OpenCypher. The
> four risks are just Cypher patterns — orphaned edges, native path search,
> team aggregation, grant age. We tried the **live node first** and fall back to
> an identical pure-Python analyzer only if it's unreachable, so judging never
> sees an empty screen."

- Gesture at the graph: "One ontology. Four relationship-only risks. That's
  enterprise context, queryable."

**Total: ~90s.** Closes on architecture + the HydraDB differentiator.
