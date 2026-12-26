"""Deterministic agents for sales qualification, asset matching, and human handoff.

This module is transport agnostic. A telephony/TTS adapter can call it with each
transcribed customer turn and speak the returned response. It never records audio.
"""
from .orchestrator import choose_assets


def call_opening(tenant, lead, assets):
    name = lead.get("name") or "there"
    service = lead.get("service_interest") or tenant.get("service_type", "our service").replace("_", " ")
    benefits = [a.get("description") for a in assets if a.get("description")][:2]
    inventory = [a.get("name") for a in assets[:3]]
    lines = ["Hello " + name + ". I’m calling from " + tenant.get("name", "the service team") + " about your enquiry for " + service + "."]
    if benefits:
        lines.append("A couple of details that may help: " + ". ".join(benefits) + ".")
    elif inventory:
        lines.append("We have information about " + ", ".join(inventory) + ".")
    lines.append("Would you like me to share the relevant details on WhatsApp, or would you prefer to speak with a person?")
    return " ".join(lines)


def classify_turn(text):
    t = (text or "").strip().lower()
    if any(word in t for word in ("human", "person", "someone", "agent", "representative", "manual")):
        return "human_handoff"
    if any(word in t for word in ("stop", "don't call", "do not call", "unsubscribe", "opt out", "remove my number")):
        return "opt_out"
    if any(word in t for word in ("callback", "call back", "call me later", "tomorrow", "later", "next time")):
        return "callback"
    if any(word in t for word in ("not interested", "no thanks", "not looking", "don't want")):
        return "not_interested"
    if any(word in t for word in ("yes", "interested", "tell me", "send details", "share details")):
        return "interested"
    if any(word in t for word in ("meeting", "appointment", "visit", "come and see")):
        return "meeting_request"
    return "unclear"


def handle_turn(db, tenant, lead, utterance):
    """Return a structured next action; the caller is responsible for speaking it."""
    agent = "qualification"
    intent = classify_turn(utterance)
    if intent == "human_handoff":
        agent = "human_handoff"
        speech = "I’ll connect you with a member of the team now. I’ll share a short summary so you don’t have to repeat your enquiry."
        action = "transfer_to_human"
    elif intent == "opt_out":
        agent = "compliance"
        speech = "I’ve recorded that you don’t want further calls or WhatsApp messages from this business. Goodbye."
        action = "suppress_all_channels"
    elif intent == "callback":
        agent = "followup"
        speech = "Of course. What day and time would work best for a callback?"
        action = "collect_callback_time"
    elif intent == "not_interested":
        agent = "qualification"
        speech = "Understood. I’ll update your enquiry so the team doesn’t continue this follow-up. Thank you for your time."
        action = "mark_not_interested"
    elif intent == "interested":
        agent = "asset_match"
        assets = choose_assets(db, tenant["id"], lead)
        items = ", ".join(a["name"] for a in assets[:3])
        speech = "Thanks. I’ll send the relevant information on WhatsApp" + (" about " + items if items else "") + ". Would you like a team member to discuss it with you?"
        action = "send_relevant_whatsapp_assets"
    elif intent == "meeting_request":
        agent = "meeting"
        speech = "I can help arrange that. A team member will confirm the available time with you before we send a calendar invitation."
        action = "human_confirm_meeting"
    else:
        assets = choose_assets(db, tenant["id"], lead)
        speech = "I can share information about " + (lead.get("service_interest") or tenant.get("service_type", "our service").replace("_", " ")) + ". Would you like the details on WhatsApp, or should I connect you with a person?"
        if assets:
            speech += " I’ve found " + ", ".join(a["name"] for a in assets[:2]) + " that may be relevant."
        action = "clarify_interest"
    return {"agent": agent, "intent": intent, "action": action, "spoken_text": speech,
            "human_summary": {"name": lead.get("name", ""), "phone": lead.get("phone", ""),
                              "service_interest": lead.get("service_interest", ""), "location": lead.get("location", ""),
                              "budget": lead.get("budget", ""), "last_customer_turn": utterance}}
