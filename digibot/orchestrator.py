"""Deterministic multi-agent workflow coordinator."""
import json
from datetime import datetime, timedelta, timezone

from .db import event, now_iso

OUTCOMES = {"Interested", "Callback interested", "Agreed", "Next time", "Not interested", "Unreachable"}


def choose_assets(db, tenant_id, lead):
    rows = db.execute("SELECT * FROM assets WHERE tenant_id=? AND active=1 ORDER BY id DESC", (tenant_id,)).fetchall()
    ranked = []
    for asset in rows:
        score = 0
        for field in ("service_type", "location"):
            wanted = str(lead.get(field, "")).strip().lower()
            actual = str(asset[field] or "").strip().lower()
            if wanted and actual and (wanted == actual or wanted in actual or actual in wanted):
                score += 2
        ranked.append((score, asset["id"], dict(asset)))
    ranked.sort(key=lambda item: (-item[0], -item[1]))
    return [item[2] for item in ranked[:10]]


def next_action(db, tenant, lead):
    """Route a lead to an agent based on its current state and tenant sequence."""
    if lead["call_opt_out"] and lead["whatsapp_opt_out"]:
        return {"agent": "compliance", "action": "suppress", "reason": "all channels opted out"}
    if lead["human_handoff"]:
        return {"agent": "human_handoff", "action": "wait_for_staff"}
    if lead["outcome"] == "Agreed":
        return {"agent": "meeting", "action": "human_confirm_then_calendar"}
    if lead["outcome"] == "Callback interested":
        return {"agent": "followup", "action": "schedule_callback"}
    if lead["status"] in ("new", "interested", "next_time", "unreachable"):
        return {"agent": "qualification", "action": "followup_or_call"}
    return {"agent": "router", "action": "review"}


def mark_outcome(db, lead, actor_id, outcome, note=""):
    if outcome not in OUTCOMES:
        raise ValueError("Unsupported lead outcome")
    status_map = {"Interested": "interested", "Callback interested": "callback", "Agreed": "agreed",
                  "Next time": "next_time", "Not interested": "closed", "Unreachable": "unreachable"}
    next_at = ""
    if outcome in ("Callback interested", "Next time", "Unreachable"):
        next_at = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(timespec="seconds")
    db.execute("UPDATE leads SET outcome=?,status=?,next_followup_at=?,updated_at=? WHERE id=?",
               (outcome, status_map[outcome], next_at, now_iso(), lead["id"]))
    event(db, lead["tenant_id"], lead["id"], actor_id, "outcome", {"outcome": outcome, "note": note})


def sequence_from_tenant(tenant):
    try:
        seq = json.loads(tenant.get("sequence") or "[]")
    except (ValueError, TypeError):
        seq = []
    return sorted(seq, key=lambda x: int(x.get("after_minutes", 0)))
