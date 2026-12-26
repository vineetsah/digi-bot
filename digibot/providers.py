"""External provider adapters. Missing credentials fall back to visible sandbox events."""
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from .config import APP_BASE_URL
from .security import seal, unseal


class ProviderError(RuntimeError):
    pass


def _request(url, method="GET", data=None, headers=None, timeout=20):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read()
            return json.loads(raw.decode()) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")[:1200]
        raise ProviderError("Provider request failed (" + str(exc.code) + "): " + body)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ProviderError("Provider connection failed: " + str(exc))


def _secret(value):
    return unseal(value) if value else ""


def initiate_call(db, tenant, lead, actor_id, mode="automated"):
    if lead.get("call_opt_out"):
        raise ProviderError("This lead opted out of calls")
    sid = tenant.get("exotel_sid") or os.environ.get("EXOTEL_SID", "")
    key = _secret(tenant.get("exotel_key")) or os.environ.get("EXOTEL_API_KEY", "")
    token = _secret(tenant.get("exotel_token")) or os.environ.get("EXOTEL_API_TOKEN", "")
    caller_id = tenant.get("exotel_caller_id") or os.environ.get("EXOTEL_CALLER_ID", "")
    subdomain = tenant.get("exotel_subdomain") or os.environ.get("EXOTEL_SUBDOMAIN", "api.in.exotel.com")
    if not (sid and key and token and caller_id):
        return {"provider": "sandbox", "status": "queued", "message": "Call recorded in sandbox. Configure Exotel credentials to place a live call."}
    params = {"CallerId": caller_id}
    if mode == "human":
        # Exotel calls the staff member first and bridges the customer after answer.
        staff = json.loads(tenant.get("staff_phones") or "[]")
        agent = staff[0] if staff else tenant.get("fallback_phone")
        if not agent:
            raise ProviderError("No tenant staff or fallback phone is configured for live handoff")
        params.update({"From": agent, "To": lead["phone"]})
    else:
        # Voice AI streaming must be provided by an enabled tenant voice-bot endpoint.
        stream_url = tenant.get("voice_agent_stream_url") or os.environ.get("VOICE_AGENT_STREAM_URL", "")
        if not stream_url.startswith("wss://"):
            return {"provider": "exotel", "status": "blocked_configuration", "message": "Configure an enabled wss:// voice agent endpoint before automated AI calls."}
        params.update({"From": lead["phone"], "StreamUrl": stream_url, "StreamType": "bidirectional"})
    params = urllib.parse.urlencode(params)
    auth = base64.b64encode((key + ":" + token).encode()).decode()
    result = _request("https://" + subdomain + "/v1/Accounts/" + urllib.parse.quote(sid) + "/Calls/connect.json",
                      "POST", params.encode(), {"Authorization": "Basic " + auth, "Content-Type": "application/x-www-form-urlencoded"})
    return {"provider": "exotel", "status": "initiated", "reference": result.get("Call", {}).get("Sid", "")}


def send_whatsapp(db, tenant, lead, body, assets=None):
    if lead.get("whatsapp_opt_out"):
        raise ProviderError("This lead opted out of WhatsApp")
    phone_id = tenant.get("whatsapp_phone_id")
    token = _secret(tenant.get("whatsapp_access_token"))
    if not phone_id or not token:
        return {"provider": "sandbox", "status": "queued", "message": "Message recorded in sandbox. Connect WhatsApp Business Platform to deliver it."}
    api_version = os.environ.get("META_GRAPH_VERSION", "v23.0")
    base = "https://graph.facebook.com/" + api_version + "/" + urllib.parse.quote(phone_id) + "/messages"
    recipient = "".join(ch for ch in str(lead["phone"]) if ch.isdigit())
    sent = []
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    last_inbound = lead.get("last_inbound_at", "")
    try:
        active_window = last_inbound and datetime.fromisoformat(last_inbound.replace("Z", "+00:00")) > datetime.now(timezone.utc) - timedelta(hours=24)
    except ValueError:
        active_window = False
    if not active_window:
        template = tenant.get("whatsapp_template_name")
        if not template:
            raise ProviderError("An approved WhatsApp template is required to start a business-initiated conversation")
        components = [{"type": "body", "parameters": [{"type": "text", "text": body[:1024]}]}]
        first_asset = next((a for a in (assets or []) if a.get("file_data")), None)
        if first_asset:
            media_id = _upload_whatsapp_asset(phone_id, token, api_version, first_asset)
            kind = "document" if not str(first_asset.get("mime_type", "")).startswith(("image/", "video/")) else ("image" if str(first_asset.get("mime_type", "")).startswith("image/") else "video")
            header = {"type": "header", "parameters": [{"type": kind, kind: {"id": media_id}}]}
            if kind == "document": header["parameters"][0][kind]["filename"] = first_asset.get("file_name") or first_asset.get("name", "details.pdf")
            components.insert(0, header)
        payload = {"messaging_product": "whatsapp", "to": recipient, "type": "template", "template": {"name": template, "language": {"code": tenant.get("whatsapp_template_language") or "en"}, "components": components}}
        sent.append(_request(base, "POST", json.dumps(payload).encode(), headers))
        return {"provider": "whatsapp_cloud_api", "status": "sent", "mode": "approved_template", "responses": sent, "message": "Approved template sent. Additional assets can be sent after the customer replies."}
    # Free-form text and media are sent only inside the customer-initiated 24-hour service window.
    payload = {"messaging_product": "whatsapp", "to": recipient, "type": "text", "text": {"body": body[:4096]}}
    sent.append(_request(base, "POST", json.dumps(payload).encode(), headers))
    for asset in assets or []:
        if not asset.get("file_data"):
            continue
        filename = asset.get("file_name") or asset.get("name") or "document"
        mime = asset.get("mime_type") or "application/octet-stream"
        media_id = _upload_whatsapp_asset(phone_id, token, api_version, asset)
        if media_id:
            kind = "document" if mime not in ("image/jpeg", "image/png", "video/mp4") else ("image" if mime.startswith("image/") else "video")
            content_key = "document" if kind == "document" else kind
            item = {"id": media_id}
            if kind == "document":
                item["filename"] = filename
            sent.append(_request(base, "POST", json.dumps({"messaging_product": "whatsapp", "to": recipient, "type": kind, content_key: item}).encode(), headers))
    return {"provider": "whatsapp_cloud_api", "status": "sent", "responses": sent}


def _upload_whatsapp_asset(phone_id, token, api_version, asset):
    raw = base64.b64decode(asset["file_data"])
    boundary = "----digibot" + base64.urlsafe_b64encode(os.urandom(12)).decode().rstrip("=")
    filename = asset.get("file_name") or asset.get("name") or "document"
    mime = asset.get("mime_type") or "application/octet-stream"
    prefix = ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"messaging_product\"\r\n\r\nwhatsapp\r\n" + "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + filename.replace('"', '') + "\"\r\nContent-Type: " + mime + "\r\n\r\n").encode()
    suffix = ("\r\n--" + boundary + "--\r\n").encode()
    media = _request("https://graph.facebook.com/" + api_version + "/" + urllib.parse.quote(phone_id) + "/media", "POST", prefix + raw + suffix,
                     {"Authorization": "Bearer " + token, "Content-Type": "multipart/form-data; boundary=" + boundary})
    return media.get("id")


def fetch_meta_lead(leadgen_id, access_token):
    api_version = os.environ.get("META_GRAPH_VERSION", "v23.0")
    query = urllib.parse.urlencode({"fields": "id,created_time,field_data,ad_id,form_id", "access_token": access_token})
    return _request("https://graph.facebook.com/" + api_version + "/" + urllib.parse.quote(str(leadgen_id)) + "?" + query)


def google_calendar_event(db, tenant, lead, payload):
    token = _secret(tenant.get("google_access_token"))
    if not token:
        return {"provider": "sandbox", "status": "pending_connection", "message": "Connect the tenant Google Calendar account to create the event."}
    expiry = tenant.get("google_token_expiry")
    try:
        expired = expiry and datetime.fromisoformat(expiry.replace("Z", "+00:00")) <= datetime.now(timezone.utc) + timedelta(minutes=1)
    except ValueError:
        expired = False
    if expired and tenant.get("google_refresh_token"):
        refresh = _secret(tenant["google_refresh_token"])
        data = urllib.parse.urlencode({"client_id": os.environ.get("GOOGLE_CLIENT_ID", ""), "client_secret": os.environ.get("GOOGLE_CLIENT_SECRET", ""), "refresh_token": refresh, "grant_type": "refresh_token"}).encode()
        tokens = _request("https://oauth2.googleapis.com/token", "POST", data, {"Content-Type": "application/x-www-form-urlencoded"})
        token = tokens.get("access_token", token)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=int(tokens.get("expires_in", 3600)))
        db.execute("UPDATE tenants SET google_access_token=?,google_token_expiry=? WHERE id=?", (seal(token), expires_at.isoformat(), tenant["id"]))
    start = payload.get("start")
    end = payload.get("end")
    if not start or not end:
        raise ProviderError("Meeting start and end times are required")
    event = {"summary": payload.get("summary") or ("Meeting · " + (lead.get("name") or lead["phone"])),
             "description": payload.get("description") or ("Lead: " + (lead.get("name") or "") + "\nPhone: " + lead["phone"] + "\nInterest: " + lead.get("service_interest", "")),
             "location": payload.get("location") or tenant.get("address", ""),
             "start": {"dateTime": start, "timeZone": tenant.get("timezone", "Asia/Kolkata")},
             "end": {"dateTime": end, "timeZone": tenant.get("timezone", "Asia/Kolkata")},
             "attendees": ([{"email": lead["email"]}] if lead.get("email") else [])}
    query = urllib.parse.urlencode({"sendUpdates": "all"})
    result = _request("https://www.googleapis.com/calendar/v3/calendars/primary/events?" + query, "POST", json.dumps(event).encode(),
                      {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    return {"provider": "google_calendar", "status": "created", "id": result.get("id", ""), "htmlLink": result.get("htmlLink", "")}


def google_oauth_url(state):
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "")
    redirect = os.environ.get("GOOGLE_REDIRECT_URI", APP_BASE_URL + "/oauth/google/callback")
    if not client_id:
        raise ProviderError("GOOGLE_CLIENT_ID is not configured")
    params = {"client_id": client_id, "redirect_uri": redirect, "response_type": "code", "scope": "https://www.googleapis.com/auth/calendar.events", "access_type": "offline", "prompt": "consent", "state": state}
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)


def google_oauth_exchange(code):
    data = urllib.parse.urlencode({"code": code, "client_id": os.environ.get("GOOGLE_CLIENT_ID", ""),
        "client_secret": os.environ.get("GOOGLE_CLIENT_SECRET", ""), "redirect_uri": os.environ.get("GOOGLE_REDIRECT_URI", APP_BASE_URL + "/oauth/google/callback"), "grant_type": "authorization_code"}).encode()
    result = _request("https://oauth2.googleapis.com/token", "POST", data, {"Content-Type": "application/x-www-form-urlencoded"})
    result["expires_at"] = (datetime.now(timezone.utc) + timedelta(seconds=int(result.get("expires_in", 3600)))).isoformat()
    return result


def create_razorpay_link(amount_inr, reference_id, tenant_name):
    key = os.environ.get("RAZORPAY_KEY_ID", "")
    secret = os.environ.get("RAZORPAY_KEY_SECRET", "")
    if not key or not secret:
        return None
    auth = base64.b64encode((key + ":" + secret).encode()).decode()
    body = {"amount": int(amount_inr) * 100, "currency": "INR", "reference_id": reference_id,
            "description": "Digi Bot subscription · " + tenant_name, "upi_link": True, "accept_partial": False}
    return _request("https://api.razorpay.com/v1/payment_links", "POST", json.dumps(body).encode(),
                    {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
