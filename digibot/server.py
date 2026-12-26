import base64
import csv
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server
from urllib.parse import parse_qs, unquote, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import db as store
from .agents import call_opening, handle_turn
from .config import APP_BASE_URL, DATA_DIR, MAX_UPLOAD_BYTES, PRODUCTION, ROOT
from .orchestrator import choose_assets, mark_outcome, next_action, sequence_from_tenant
from .providers import (ProviderError, create_razorpay_link, google_calendar_event,
                        fetch_meta_lead, google_oauth_exchange, google_oauth_url, initiate_call, send_whatsapp)
from .security import otp_uri, password_hash, password_ok, read_session, seal, sign_session, totp_secret, unseal, verify_totp

_login_attempts = {}
_worker_started = False
_worker_lock = threading.Lock()


def _json_body(environ):
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except (TypeError, ValueError):
        raise ValueError("Invalid Content-Length")
    if length < 0:
        raise ValueError("Invalid Content-Length")
    # Base64 expands a 12 MiB upload by 4/3; leave room for JSON metadata.
    if length > (MAX_UPLOAD_BYTES * 2 + 1024 * 1024):
        raise OverflowError("Request body exceeds the upload limit")
    raw = environ["wsgi.input"].read(length) if length else b"{}"
    if len(raw) != length:
        raise ValueError("Request body is incomplete")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("Request body must be valid JSON")


def _response(start_response, status=200, body=None, headers=None):
    data = json.dumps(body if body is not None else {}, ensure_ascii=False).encode("utf-8")
    response_headers = [("Content-Type", "application/json; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store")]
    if headers:
        response_headers.extend(headers)
    start_response(str(status) + " " + ({200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 409: "Conflict", 413: "Payload Too Large", 429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway"}.get(status, "OK")), response_headers)
    return [data]


def _file_response(start_response, content, content_type, filename=None):
    headers = [("Content-Type", content_type), ("Content-Length", str(len(content))), ("Cache-Control", "no-store")]
    if filename:
        safe = filename.replace('"', "").replace("\r", "").replace("\n", "")
        headers.append(("Content-Disposition", 'attachment; filename="' + safe + '"'))
    start_response("200 OK", headers)
    return [content]


def _cookie_token(environ):
    cookie = SimpleCookie()
    try:
        cookie.load(environ.get("HTTP_COOKIE", ""))
        return cookie.get("digibot_session").value if cookie.get("digibot_session") else ""
    except Exception:
        return ""


def _session_cookie(value, max_age=36000):
    secure = "; Secure" if PRODUCTION else ""
    return ("Set-Cookie", "digibot_session=" + value + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + str(max_age) + secure)


def _user_public(row):
    if not row:
        return None
    user = dict(row)
    user.pop("password_hash", None)
    user.pop("totp_secret", None)
    return user


def _auth(environ, db):
    payload = read_session(_cookie_token(environ))
    if not payload:
        return None
    row = db.execute("SELECT * FROM users WHERE id=? AND active=1", (payload.get("uid"),)).fetchone()
    if not row or not row["mfa_enabled"]:
        return None
    if row["role"] != "platform_admin":
        tenant = db.execute("SELECT status FROM tenants WHERE id=?", (row["tenant_id"],)).fetchone()
        if not tenant or tenant["status"] == "expired":
            return None
    return dict(row)


def _require(user, roles=None):
    if not user:
        raise PermissionError("Sign in with MFA to continue")
    if roles and user["role"] not in roles:
        raise PermissionError("This account cannot perform that action")


def _tenant(db, user, tenant_id=None):
    if user["role"] == "platform_admin":
        if tenant_id is None:
            raise ValueError("tenant_id is required")
        row = db.execute("SELECT * FROM tenants WHERE id=?", (tenant_id,)).fetchone()
    else:
        row = db.execute("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],)).fetchone()
    if not row:
        raise LookupError("Tenant not found")
    return dict(row)


def _json_fields(tenant):
    result = dict(tenant)
    for field in ("languages", "business_hours", "sequence", "staff_phones"):
        try:
            result[field] = json.loads(result.get(field) or "[]")
        except (ValueError, TypeError):
            result[field] = [] if field in ("languages", "sequence", "staff_phones") else {}
    for field in ("meta_access_token", "meta_verify_token", "whatsapp_access_token", "exotel_key", "exotel_token", "google_access_token", "google_refresh_token", "google_webhook_key"):
        result[field + "_configured"] = bool(result.get(field))
        result.pop(field, None)
    return result


def _platform_admin_exists(db):
    return db.execute("SELECT 1 FROM users WHERE role='platform_admin' LIMIT 1").fetchone() is not None


def _parse_iso(value, fallback=None):
    if not value:
        return fallback
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return fallback


def _consent_from_fields(fields):
    def accepted(value):
        return str(value or "").strip().lower() in ("yes", "true", "1", "agree", "agreed", "i agree", "granted", "opted in")
    generic = next((fields[k] for k in fields if ("consent" in k or "permission" in k) and "call" not in k and "whatsapp" not in k and "message" not in k), "")
    call = next((fields[k] for k in fields if "call" in k and ("consent" in k or "permission" in k)), generic)
    whatsapp = next((fields[k] for k in fields if ("whatsapp" in k or "message" in k) and ("consent" in k or "permission" in k)), generic)
    call_status = "granted" if accepted(call) else "unknown"
    wa_status = "granted" if accepted(whatsapp) else "unknown"
    overall = "granted" if call_status == "granted" or wa_status == "granted" else "unknown"
    return overall, call_status, wa_status


def _active_tenant(tenant):
    if tenant.get("status") in ("active", "trial"):
        if _parse_iso(tenant.get("expires_at"), datetime.now(timezone.utc)) > datetime.now(timezone.utc):
            return True
    return False


def _hours_open(tenant):
    try:
        tz = ZoneInfo(tenant.get("timezone") or "Asia/Kolkata")
    except ZoneInfoNotFoundError:
        tz = ZoneInfo("Asia/Kolkata")
    now = datetime.now(tz)
    names = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
    hours = json.loads(tenant.get("business_hours") or "{}")
    entry = hours.get(names[now.weekday()])
    if not entry:
        return 9 <= now.hour < 18
    try:
        start_h, start_m = [int(x) for x in entry.get("start", "09:00").split(":")]
        end_h, end_m = [int(x) for x in entry.get("end", "18:00").split(":")]
        minute = now.hour * 60 + now.minute
        return start_h * 60 + start_m <= minute < end_h * 60 + end_m
    except (ValueError, AttributeError):
        return False


def _lead_dict(row):
    lead = dict(row)
    return lead


def _log_action(db, user, tenant_id, action, detail):
    store.audit(db, user["id"] if user else None, tenant_id, action, detail)


def _notify_admins(db, tenant_id, title, body, kind="info"):
    users = db.execute("SELECT id,phone FROM users WHERE tenant_id=? AND role='tenant_admin' AND active=1", (tenant_id,)).fetchall()
    for user in users:
        store.log_notification(db, tenant_id, user["id"], title, body, kind)
    return users


def _usage_allowed(db, tenant_id, kind):
    column = "whatsapp_limit" if kind == "whatsapp" else "lead_limit"
    sub = db.execute("SELECT s.starts_at,p." + column + " AS usage_limit FROM subscriptions s LEFT JOIN plans p ON s.plan_id=p.id WHERE s.tenant_id=? AND s.status='active' ORDER BY s.id DESC LIMIT 1", (tenant_id,)).fetchone()
    if not sub or not sub["usage_limit"]:
        return True
    if kind == "whatsapp":
        used = db.execute("SELECT COUNT(*) FROM events WHERE tenant_id=? AND event_type IN ('whatsapp_message','whatsapp_followup') AND created_at>=?", (tenant_id, sub["starts_at"])).fetchone()[0]
    else:
        used = db.execute("SELECT COUNT(*) FROM leads WHERE tenant_id=? AND created_at>=?", (tenant_id, sub["starts_at"])).fetchone()[0]
    return used < sub["usage_limit"]


def _create_lead(db, tenant_id, values, actor_id=None):
    raw_phone = str(values.get("phone") or "").strip()
    if not re.fullmatch(r"\+?[0-9() .-]+", raw_phone):
        raise ValueError("A valid phone number is required")
    phone = re.sub(r"[() .-]", "", raw_phone)
    if not re.fullmatch(r"\+?[1-9][0-9]{7,14}", phone):
        raise ValueError("A valid phone number is required")
    source = str(values.get("source", "manual"))[:80]
    source_ref = str(values.get("source_ref", ""))[:200]
    if source_ref:
        existing = db.execute("SELECT id FROM leads WHERE tenant_id=? AND source=? AND source_ref=?", (tenant_id, source, source_ref)).fetchone()
        if existing:
            return existing["id"]
    consent = str(values.get("consent_status") or ("granted" if values.get("consent") else "unknown")).lower()
    if consent not in ("granted", "unknown", "denied", "withdrawn"):
        consent = "unknown"
    call_consent = str(values.get("call_consent_status") or consent).lower()
    wa_consent = str(values.get("whatsapp_consent_status") or consent).lower()
    if call_consent not in ("granted", "unknown", "denied", "withdrawn"): call_consent = "unknown"
    if wa_consent not in ("granted", "unknown", "denied", "withdrawn"): wa_consent = "unknown"
    now = store.now_iso()
    auto_start = consent == "granted"
    subscription = db.execute("SELECT s.starts_at,p.lead_limit FROM subscriptions s LEFT JOIN plans p ON s.plan_id=p.id WHERE s.tenant_id=? AND s.status='active' ORDER BY s.id DESC LIMIT 1", (tenant_id,)).fetchone()
    if subscription and subscription["lead_limit"]:
        used = db.execute("SELECT COUNT(*) FROM leads WHERE tenant_id=? AND created_at>=?", (tenant_id, subscription["starts_at"])).fetchone()[0]
        if used >= subscription["lead_limit"]:
            raise ValueError("This tenant has reached its lead limit for the current subscription term")
    cur = db.execute("""INSERT INTO leads(tenant_id,name,phone,email,source_ref,service_interest,location,budget,source,campaign,preferred_language,consent_status,call_consent_status,whatsapp_consent_status,consent_at,consent_source,status,next_followup_at,created_at,updated_at)
       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (tenant_id, str(values.get("name", ""))[:160], phone, str(values.get("email", ""))[:200], source_ref,
       str(values.get("service_interest", ""))[:200], str(values.get("location", ""))[:200], str(values.get("budget", ""))[:100],
       source, str(values.get("campaign", ""))[:160], str(values.get("preferred_language", ""))[:60], consent,
       call_consent, wa_consent, now if consent == "granted" else "", str(values.get("consent_source", values.get("source", "manual")))[:100], "new", now if auto_start else "", now, now))
    lead_id = cur.lastrowid
    store.event(db, tenant_id, lead_id, actor_id, "lead_created", {"source": values.get("source", "manual"), "consent_status": consent})
    return lead_id


def _send_renewal_reminder(db, tenant, user, title, body):
    phone = user["phone"]
    if not phone:
        return
    lead = {"phone": phone, "whatsapp_opt_out": 0}
    try:
        send_whatsapp(db, tenant, lead, body)
        store.event(db, tenant["id"], None, None, "renewal_whatsapp_sent", {"admin_user_id": user["id"], "title": title})
    except ProviderError:
        store.event(db, tenant["id"], None, None, "renewal_whatsapp_failed", {"admin_user_id": user["id"], "title": title})


def _calendar_worker(db):
    """Process reminders, expiry lifecycle, and tenant-configured due lead actions."""
    now = datetime.now(timezone.utc)
    tenants = db.execute("SELECT * FROM tenants WHERE status IN ('active','trial','expired')").fetchall()
    for row in tenants:
        tenant = dict(row)
        expiry = _parse_iso(tenant.get("expires_at"))
        recovery = _parse_iso(tenant.get("recovery_until"))
        if expiry and tenant["status"] in ("active", "trial"):
            days = (expiry.date() - now.date()).days
            if days in (7, 3, 1):
                dedupe = "renewal:" + str(tenant["id"]) + ":" + str(expiry.date()) + ":" + str(days)
                exists = db.execute("SELECT 1 FROM events WHERE tenant_id=? AND event_type='renewal_reminder' AND detail LIKE ?", (tenant["id"], "%" + dedupe + "%")).fetchone()
                if not exists:
                    admins = _notify_admins(db, tenant["id"], "Subscription renewal in " + str(days) + " day(s)", "Renew the " + tenant["name"] + " subscription before " + expiry.strftime("%d %b %Y") + ".", "warning")
                    store.event(db, tenant["id"], None, None, "renewal_reminder", {"dedupe": dedupe, "days": days})
                    for admin in admins:
                        _send_renewal_reminder(db, tenant, admin, "Subscription renewal", "Reminder: renew " + tenant["name"] + " subscription before " + expiry.strftime("%d %b %Y") + ".")
            if expiry <= now:
                recovery_until = expiry + timedelta(days=30)
                db.execute("UPDATE tenants SET status='expired',expired_at=?,recovery_until=? WHERE id=?", (expiry.isoformat(), recovery_until.isoformat(), tenant["id"]))
                _notify_admins(db, tenant["id"], "Subscription expired", "Lead actions are paused. Renew within 30 days to restore access before data deletion.", "critical")
                store.event(db, tenant["id"], None, None, "tenant_expired", {"recovery_until": recovery_until.isoformat()})
        if tenant["status"] == "expired" and recovery and recovery <= now:
            db.execute("DELETE FROM tenants WHERE id=?", (tenant["id"],))
            store.audit(db, None, None, "tenant_deleted_after_recovery", {"tenant_id": tenant["id"], "tenant_name": tenant["name"]})
            continue
    due = db.execute("SELECT * FROM leads WHERE next_followup_at<>'' AND next_followup_at<=? AND status NOT IN ('closed','agreed','archived') ORDER BY next_followup_at LIMIT 50", (now.isoformat(),)).fetchall()
    for row in due:
        lead = dict(row)
        tenant_row = db.execute("SELECT * FROM tenants WHERE id=?", (lead["tenant_id"],)).fetchone()
        if not tenant_row:
            continue
        tenant = dict(tenant_row)
        if not _active_tenant(tenant) or not _hours_open(tenant):
            next_try = (now + timedelta(minutes=30)).isoformat(timespec="seconds")
            db.execute("UPDATE leads SET next_followup_at=? WHERE id=?", (next_try, lead["id"]))
            continue
        sequence = sequence_from_tenant(tenant)
        step = int(lead.get("workflow_step", 0))
        if not sequence or step >= len(sequence) or int(lead.get("followup_count", 0)) >= 3:
            db.execute("UPDATE leads SET next_followup_at='',status=CASE WHEN status='new' THEN 'queued' ELSE status END WHERE id=?", (lead["id"],))
            continue
        item = sequence[step]
        action = item.get("action", "followup")
        try:
            if action == "call":
                if lead.get("call_consent_status", lead.get("consent_status")) != "granted" or lead.get("call_opt_out"):
                    db.execute("UPDATE leads SET next_followup_at='',status=CASE WHEN status='new' THEN 'queued' ELSE status END WHERE id=?", (lead["id"],))
                    store.event(db, tenant["id"], lead["id"], None, "sequence_suppressed", {"action": action, "reason": "call consent missing or opted out"})
                    continue
                result = initiate_call(db, tenant, lead, None, "automated")
                event_type = "automated_call"
            else:
                last_inbound = _parse_iso(lead.get("last_inbound_at"))
                wa_allowed = lead.get("whatsapp_consent_status", lead.get("consent_status")) == "granted" or (last_inbound and last_inbound > now - timedelta(hours=24))
                if not wa_allowed or lead.get("whatsapp_opt_out") or not _usage_allowed(db, tenant["id"], "whatsapp"):
                    db.execute("UPDATE leads SET next_followup_at='',status=CASE WHEN status='new' THEN 'queued' ELSE status END WHERE id=?", (lead["id"],))
                    store.event(db, tenant["id"], lead["id"], None, "sequence_suppressed", {"action": action, "reason": "WhatsApp consent missing or opted out"})
                    continue
                assets = choose_assets(db, tenant["id"], lead)
                result = send_whatsapp(db, tenant, lead, "Hello " + (lead.get("name") or "there") + ", here is information related to " + (lead.get("service_interest") or tenant["service_type"]) + ". Reply YES if you would like to speak with our team, CALLBACK to choose a time, or STOP to opt out.", assets)
                event_type = "whatsapp_followup"
            store.event(db, tenant["id"], lead["id"], None, event_type, {"workflow_step": step, "provider": result.get("provider"), "status": result.get("status")})
            delay = int(sequence[step + 1].get("after_minutes", 1440)) if step + 1 < len(sequence) else 0
            next_at = (now + timedelta(minutes=max(0, delay))).isoformat(timespec="seconds") if step + 1 < len(sequence) else ""
            count = lead["followup_count"] + (1 if action != "send_docs" else 0)
            db.execute("UPDATE leads SET workflow_step=?,followup_count=?,next_followup_at=?,last_contact_at=?,updated_at=? WHERE id=?",
                       (step + 1, count, next_at, now.isoformat(timespec="seconds"), store.now_iso(), lead["id"]))
        except ProviderError as exc:
            store.event(db, tenant["id"], lead["id"], None, "provider_error", {"action": action, "message": str(exc)[:400]})
            db.execute("UPDATE leads SET next_followup_at=? WHERE id=?", ((now + timedelta(minutes=60)).isoformat(timespec="seconds"), lead["id"]))
    reminders = db.execute("SELECT * FROM meeting_reminders WHERE status='pending' AND reminder_at<=? ORDER BY reminder_at LIMIT 50", (now.isoformat(),)).fetchall()
    for reminder_row in reminders:
        reminder = dict(reminder_row)
        tenant_row = db.execute("SELECT * FROM tenants WHERE id=?", (reminder["tenant_id"],)).fetchone()
        lead_row = db.execute("SELECT * FROM leads WHERE id=?", (reminder["lead_id"],)).fetchone()
        if not tenant_row or not lead_row:
            db.execute("UPDATE meeting_reminders SET status='cancelled',completed_at=? WHERE id=?", (store.now_iso(), reminder["id"]))
            continue
        tenant, lead = dict(tenant_row), dict(lead_row)
        if not _active_tenant(tenant) or lead["call_opt_out"]:
            db.execute("UPDATE meeting_reminders SET status='suppressed',completed_at=? WHERE id=?", (store.now_iso(), reminder["id"]))
            store.event(db, tenant["id"], lead["id"], None, "meeting_reminder_suppressed", {"reason": "tenant inactive or lead opted out of calls"})
            continue
        try:
            result = initiate_call(db, tenant, lead, None, "automated")
            store.event(db, tenant["id"], lead["id"], None, "meeting_reminder_call", {"provider": result.get("provider"), "status": result.get("status"), "starts_at": reminder["starts_at"]})
            db.execute("UPDATE meeting_reminders SET status=?,attempts=attempts+1,completed_at=? WHERE id=?", ("sandbox_queued" if result.get("provider") == "sandbox" else "sent", store.now_iso(), reminder["id"]))
        except ProviderError as exc:
            attempts = reminder["attempts"] + 1
            status = "failed" if attempts >= 3 else "pending"
            next_at = (now + timedelta(minutes=5)).isoformat(timespec="seconds")
            db.execute("UPDATE meeting_reminders SET status=?,attempts=?,reminder_at=?,completed_at=? WHERE id=?", (status, attempts, next_at, store.now_iso() if status == "failed" else "", reminder["id"]))
            store.event(db, tenant["id"], lead["id"], None, "meeting_reminder_error", {"message": str(exc)[:300], "attempt": attempts})


def _worker_loop():
    while True:
        try:
            with store.session() as db:
                _calendar_worker(db)
        except Exception as exc:
            print("scheduler error:", type(exc).__name__, str(exc)[:300])
        time.sleep(20)


def _start_worker():
    global _worker_started
    with _worker_lock:
        if not _worker_started:
            thread = threading.Thread(target=_worker_loop, daemon=True, name="digibot-scheduler")
            thread.start()
            _worker_started = True


def _route_api(method, path, environ, start_response, db):
    user = _auth(environ, db)
    body = _json_body(environ) if method in ("POST", "PUT", "PATCH") and not path.startswith("/webhooks/") else {}

    if path == "/api/bootstrap" and method == "GET":
        return _response(start_response, body={"setup_required": not _platform_admin_exists(db), "app": "Digi Bot"})
    if path == "/api/setup" and method == "POST":
        if _platform_admin_exists(db):
            return _response(start_response, 409, {"error": "Initial setup is already complete"})
        email, name, password = str(body.get("email", "")).strip().lower(), str(body.get("name", "Platform Admin")).strip(), str(body.get("password", ""))
        if not email or len(password) < 12:
            return _response(start_response, 400, {"error": "Enter an email and a password of at least 12 characters"})
        secret = totp_secret()
        cur = db.execute("INSERT INTO users(email,name,password_hash,role,tenant_id,totp_secret,mfa_enabled,created_at) VALUES(?,?,?,'platform_admin',NULL,?,0,?)", (email, name, password_hash(password), secret, store.now_iso()))
        return _response(start_response, 201, {"user_id": cur.lastrowid, "secret": secret, "otpauth_uri": otp_uri(email, secret), "message": "Add the secret to an authenticator app, then verify a code."})
    if path == "/api/setup/complete" and method == "POST":
        row = db.execute("SELECT * FROM users WHERE id=? AND role='platform_admin'", (body.get("user_id"),)).fetchone()
        if not row or not verify_totp(row["totp_secret"], body.get("otp")):
            return _response(start_response, 400, {"error": "Authenticator code is invalid"})
        db.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (row["id"],))
        token = sign_session({"uid": row["id"], "exp": int(time.time()) + 36000})
        return _response(start_response, 200, {"user": _user_public(dict(row))}, [_session_cookie(token)])
    if path == "/api/login" and method == "POST":
        email = str(body.get("email", "")).strip().lower()
        ip = environ.get("REMOTE_ADDR", "unknown")
        attempts, since = _login_attempts.get(ip, (0, time.time()))
        if time.time() - since > 600:
            attempts, since = 0, time.time()
        if attempts >= 10:
            return _response(start_response, 429, {"error": "Too many sign-in attempts. Wait ten minutes and try again."})
        row = db.execute("SELECT * FROM users WHERE email=? AND active=1", (email,)).fetchone()
        if not row or not password_ok(str(body.get("password", "")), row["password_hash"]):
            _login_attempts[ip] = (attempts + 1, since)
            return _response(start_response, 401, {"error": "Email or password is incorrect"})
        if not verify_totp(row["totp_secret"], body.get("otp")):
            _login_attempts[ip] = (attempts + 1, since)
            return _response(start_response, 401, {"mfa_required": True, "error": "Enter the current code from your authenticator app"})
        if not row["mfa_enabled"]:
            db.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (row["id"],))
            row = db.execute("SELECT * FROM users WHERE id=?", (row["id"],)).fetchone()
        _login_attempts.pop(ip, None)
        token = sign_session({"uid": row["id"], "exp": int(time.time()) + 36000})
        _log_action(db, dict(row), row["tenant_id"], "login", {"ip": ip})
        return _response(start_response, 200, {"user": _user_public(dict(row))}, [_session_cookie(token)])
    if path == "/api/logout" and method == "POST":
        return _response(start_response, 200, {"ok": True}, [_session_cookie("", 0)])
    if path == "/api/me" and method == "GET":
        _require(user)
        return _response(start_response, body={"user": _user_public(user)})

    if path == "/webhooks/meta" and method == "GET":
        query = parse_qs(environ.get("QUERY_STRING", ""))
        mode = query.get("hub.mode", [""])[0]
        verify = query.get("hub.verify_token", [""])[0]
        challenge = query.get("hub.challenge", [""])[0]
        expected = os.environ.get("META_VERIFY_TOKEN", "")
        tokens = [expected] if expected else []
        tokens.extend(unseal(x[0]) for x in db.execute("SELECT meta_verify_token FROM tenants WHERE meta_verify_token<>''").fetchall())
        if mode == "subscribe" and any(candidate and secrets.compare_digest(verify, candidate) for candidate in tokens):
            data = challenge.encode()
            start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(data)))])
            return [data]
        return _response(start_response, 403, {"error": "Webhook verification failed"})
    if path == "/webhooks/meta" and method == "POST":
        length = min(int(environ.get("CONTENT_LENGTH") or 0), MAX_UPLOAD_BYTES + 1024 * 1024)
        raw = environ["wsgi.input"].read(length) if length else b"{}"
        app_secret = os.environ.get("META_APP_SECRET", "")
        signature = environ.get("HTTP_X_HUB_SIGNATURE_256", "")
        if app_secret:
            expected_signature = "sha256=" + hmac.new(app_secret.encode(), raw, hashlib.sha256).hexdigest()
            if not signature or not hmac.compare_digest(signature, expected_signature):
                return _response(start_response, 403, {"error": "Meta webhook signature verification failed"})
        elif PRODUCTION:
            return _response(start_response, 503, {"error": "META_APP_SECRET must be configured before accepting Meta webhooks"})
        try:
            payload = json.loads(raw.decode("utf-8"))
        except ValueError:
            return _response(start_response, 400, {"error": "Invalid webhook JSON"})
        accepted = 0
        for entry in payload.get("entry", []):
            for change in entry.get("changes", []):
                value = change.get("value", {})
                if change.get("field") == "messages" or value.get("messages"):
                    phone_id = str(value.get("metadata", {}).get("phone_number_id", ""))
                    tenant_row = db.execute("SELECT * FROM tenants WHERE whatsapp_phone_id=? AND status IN ('active','trial')", (phone_id,)).fetchone()
                    if tenant_row:
                        tenant = dict(tenant_row)
                        for message in value.get("messages", []):
                            sender = str(message.get("from", ""))
                            if not sender:
                                continue
                            phone = "+" + sender
                            lead_row = db.execute("SELECT * FROM leads WHERE tenant_id=? AND REPLACE(phone,'+','')=? ORDER BY id DESC LIMIT 1", (tenant["id"], sender)).fetchone()
                            if not lead_row:
                                contact = next((c for c in value.get("contacts", []) if c.get("wa_id") == sender), {})
                                profile = contact.get("profile", {})
                                try:
                                    new_id = _create_lead(db, tenant["id"], {"name": profile.get("name", ""), "phone": phone, "source": "whatsapp_click", "consent_status": "unknown", "whatsapp_consent_status": "unknown", "consent_source": "customer_initiated_whatsapp"})
                                    lead_row = db.execute("SELECT * FROM leads WHERE id=?", (new_id,)).fetchone()
                                except ValueError:
                                    continue
                            lead = dict(lead_row)
                            received_at = datetime.fromtimestamp(int(message.get("timestamp", time.time())), timezone.utc).isoformat(timespec="seconds")
                            db.execute("UPDATE leads SET last_inbound_at=?,updated_at=? WHERE id=?", (received_at, received_at, lead["id"]))
                            content = message.get("text", {}).get("body", "") or message.get("button", {}).get("text", "") or message.get("interactive", {}).get("button_reply", {}).get("title", "")
                            result = handle_turn(db, tenant, lead, content)
                            assets = choose_assets(db, tenant["id"], lead) if result["action"] == "send_relevant_whatsapp_assets" else []
                            try:
                                send_whatsapp(db, tenant, {**lead, "last_inbound_at": received_at, "whatsapp_opt_out": 0}, result["spoken_text"], assets)
                            except ProviderError as exc:
                                store.event(db, tenant["id"], lead["id"], None, "whatsapp_reply_failed", {"message": str(exc)[:300]})
                            intent = result["intent"]
                            if intent == "opt_out":
                                db.execute("UPDATE leads SET whatsapp_opt_out=1,status='opted_out',next_followup_at='',updated_at=? WHERE id=?", (store.now_iso(), lead["id"]))
                            elif intent == "human_handoff":
                                db.execute("UPDATE leads SET human_handoff=1,status='human_handoff',updated_at=? WHERE id=?", (store.now_iso(), lead["id"]))
                                _notify_admins(db, tenant["id"], "Lead asked for a person", (lead.get("name") or lead["phone"]) + " requested a human handoff on WhatsApp.", "warning")
                            elif intent == "meeting_request":
                                db.execute("UPDATE leads SET human_handoff=1,status='human_handoff',updated_at=? WHERE id=?", (store.now_iso(), lead["id"]))
                                _notify_admins(db, tenant["id"], "Meeting request needs confirmation", (lead.get("name") or lead["phone"]) + " asked to arrange an appointment.", "warning")
                            elif intent == "callback":
                                mark_outcome(db, lead, None, "Callback interested", content)
                                _notify_admins(db, tenant["id"], "Callback requested", (lead.get("name") or lead["phone"]) + " asked for a callback.", "info")
                            elif intent == "interested":
                                mark_outcome(db, lead, None, "Interested", content)
                            elif intent == "not_interested":
                                mark_outcome(db, lead, None, "Not interested", content)
                            store.event(db, tenant["id"], lead["id"], None, "whatsapp_inbound", {"intent": intent, "agent": result["agent"]})
                            accepted += 1
                leads = value.get("leads", [])
                leadgen_id = value.get("leadgen_id")
                if leadgen_id and not value.get("field_data"):
                    leads = [{"id": leadgen_id}]
                for lead_data in leads:
                    page_id = str(entry.get("id", value.get("page_id", "")))
                    tenant_row = db.execute("SELECT * FROM tenants WHERE meta_page_id=? AND status IN ('active','trial')", (page_id,)).fetchone()
                    if not tenant_row:
                        continue
                    lead_fields = lead_data.get("field_data") or value.get("field_data") or []
                    if not lead_fields and lead_data.get("id") and tenant_row["meta_access_token"]:
                        try:
                            response = fetch_meta_lead(lead_data["id"], unseal(tenant_row["meta_access_token"]))
                            lead_fields = response.get("field_data", [])
                        except ProviderError:
                            continue
                    fields = {str(f.get("name", "")).lower(): f.get("values", [""])[0] if f.get("values") else "" for f in lead_fields}
                    consent, call_consent, wa_consent = _consent_from_fields(fields)
                    if any("contact_ok" in k for k in fields) and call_consent == "unknown" and wa_consent == "unknown":
                        if str(fields.get("contact_ok", "")).strip().lower() in ("yes", "true", "1"):
                            consent = call_consent = wa_consent = "granted"
                    values = {"name": fields.get("full_name") or fields.get("name", ""), "phone": fields.get("phone_number") or fields.get("phone", ""), "email": fields.get("email", ""), "service_interest": fields.get("service") or fields.get("service_interest", ""), "location": fields.get("location", ""), "source": "meta_lead_form", "source_ref": lead_data.get("id", ""), "campaign": lead_data.get("ad_name", ""), "consent_status": consent, "call_consent_status": call_consent, "whatsapp_consent_status": wa_consent, "consent_source": "meta_lead_form"}
                    try:
                        _create_lead(db, tenant_row["id"], values)
                        accepted += 1
                    except ValueError:
                        pass
        return _response(start_response, 200, {"accepted": accepted})
    if path == "/webhooks/google-ads" and method == "POST":
        payload = _json_body(environ)
        query = parse_qs(environ.get("QUERY_STRING", ""))
        tenant_id = query.get("tenant_id", [payload.get("tenant_id") or payload.get("custom_data", {}).get("tenant_id")])[0]
        key = query.get("key", [environ.get("HTTP_X_GOOGLE_ADS_WEBHOOK_KEY", "")])[0]
        tenant_row = db.execute("SELECT * FROM tenants WHERE id=? AND status IN ('active','trial')", (tenant_id,)).fetchone() if tenant_id else None
        configured = tenant_row["google_webhook_key"] if tenant_row else os.environ.get("GOOGLE_ADS_WEBHOOK_KEY", "")
        if not configured or not key or not secrets.compare_digest(str(key), str(configured)):
            return _response(start_response, 403, {"error": "Webhook authentication failed"})
        if not tenant_row:
            return _response(start_response, 404, {"error": "Tenant webhook not found"})
        columns = payload.get("user_column_data") or payload.get("lead_data", {}).get("user_column_data", [])
        fields = {str(item.get("column_id") or item.get("column_name") or item.get("field_type", "")).lower(): item.get("string_value", "") for item in columns}
        values_fields = {str(k).lower(): v for k, v in fields.items()}
        consent, call_consent, wa_consent = _consent_from_fields(values_fields)
        values = {"name": values_fields.get("full_name") or values_fields.get("name", ""), "phone": values_fields.get("phone_number") or values_fields.get("phone", ""), "email": values_fields.get("email", ""), "service_interest": values_fields.get("service_interest", ""), "location": values_fields.get("location", ""), "source": "google_ads_youtube", "source_ref": payload.get("lead_id", payload.get("lead_data", {}).get("lead_id", "")), "campaign": payload.get("campaign_name", ""), "consent_status": consent, "call_consent_status": call_consent, "whatsapp_consent_status": wa_consent, "consent_source": "google_ads_lead_form"}
        try:
            lead_id = _create_lead(db, tenant_row["id"], values)
        except ValueError as exc:
            return _response(start_response, 400, {"error": str(exc)})
        return _response(start_response, 201, {"accepted": True, "lead_id": lead_id})

    _require(user)
    if path == "/api/dashboard" and method == "GET":
        if user["role"] == "platform_admin":
            total_tenants = db.execute("SELECT COUNT(*) FROM tenants").fetchone()[0]
            active_tenants = db.execute("SELECT COUNT(*) FROM tenants WHERE status IN ('active','trial')").fetchone()[0]
            total_leads = db.execute("SELECT COUNT(*) FROM leads").fetchone()[0]
            pending = db.execute("SELECT COUNT(*) FROM leads WHERE status IN ('new','queued','interested','callback','next_time','unreachable')").fetchone()[0]
            recent = [dict(x) for x in db.execute("SELECT id,name,service_type,status,expires_at,created_at FROM tenants ORDER BY id DESC LIMIT 8").fetchall()]
            return _response(start_response, body={"scope": "platform", "total_tenants": total_tenants, "active_tenants": active_tenants, "total_leads": total_leads, "pending_leads": pending, "recent_tenants": recent})
        tid = user["tenant_id"]
        stats = {"total_leads": db.execute("SELECT COUNT(*) FROM leads WHERE tenant_id=?", (tid,)).fetchone()[0],
                 "new_leads": db.execute("SELECT COUNT(*) FROM leads WHERE tenant_id=? AND status='new'", (tid,)).fetchone()[0],
                 "interested": db.execute("SELECT COUNT(*) FROM leads WHERE tenant_id=? AND status IN ('interested','callback','agreed')", (tid,)).fetchone()[0],
                 "meetings": db.execute("SELECT COUNT(*) FROM events WHERE tenant_id=? AND event_type='meeting_created'", (tid,)).fetchone()[0],
                 "notifications": db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read_at=''", (user["id"],)).fetchone()[0]}
        tenant = _tenant(db, user)
        stats.update({"scope": "tenant", "tenant": _json_fields(tenant), "recent_leads": [dict(x) for x in db.execute("SELECT * FROM leads WHERE tenant_id=? ORDER BY id DESC LIMIT 8", (tid,)).fetchall()]})
        return _response(start_response, body=stats)

    if path == "/api/tenants" and method == "GET":
        _require(user, ["platform_admin"])
        rows = [dict(x) for x in db.execute("SELECT t.*, (SELECT COUNT(*) FROM leads l WHERE l.tenant_id=t.id) AS lead_count FROM tenants t ORDER BY t.id DESC").fetchall()]
        return _response(start_response, body={"tenants": [_json_fields(x) for x in rows]})
    if path == "/api/tenants" and method == "POST":
        _require(user, ["platform_admin"])
        name = str(body.get("name", "")).strip()
        email = str(body.get("admin_email", "")).strip().lower()
        password = str(body.get("admin_password", ""))
        if not name or not email or len(password) < 12:
            return _response(start_response, 400, {"error": "Tenant name, admin email, and a 12-character admin password are required"})
        if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return _response(start_response, 409, {"error": "That admin email is already in use"})
        cycle = body.get("billing_cycle", "monthly")
        days = {"monthly": 30, "quarterly": 90, "annual": 365}.get(cycle, 30)
        now = datetime.now(timezone.utc)
        expiry = now + timedelta(days=days)
        cur = db.execute("""INSERT INTO tenants(name,service_type,contact_email,phone,whatsapp_number,gmail,address,timezone,languages,business_hours,sequence,status,expires_at,recovery_until,meta_page_id,meta_access_token,meta_verify_token,whatsapp_phone_id,whatsapp_access_token,exotel_sid,exotel_key,exotel_token,exotel_caller_id,exotel_subdomain,fallback_phone,staff_phones,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (name, body.get("service_type", "real_estate"), body.get("contact_email", email), body.get("phone", ""), body.get("whatsapp_number", ""), body.get("gmail", ""), body.get("address", ""), "Asia/Kolkata", json.dumps(body.get("languages", ["English", "Hindi", "Kannada"])), json.dumps(body.get("business_hours", {})), json.dumps(body.get("sequence", [{"after_minutes": 0, "action": "send_docs"}, {"after_minutes": 30, "action": "call"}, {"after_minutes": 1440, "action": "followup"}, {"after_minutes": 4320, "action": "followup"}])), "active", expiry.isoformat(), (expiry + timedelta(days=30)).isoformat(), body.get("meta_page_id", ""), seal(body.get("meta_access_token", "")), seal(body.get("meta_verify_token", "")), body.get("whatsapp_phone_id", ""), seal(body.get("whatsapp_access_token", "")), body.get("exotel_sid", ""), seal(body.get("exotel_key", "")), seal(body.get("exotel_token", "")), body.get("exotel_caller_id", ""), body.get("exotel_subdomain", "api.in.exotel.com"), body.get("fallback_phone", ""), json.dumps(body.get("staff_phones", [])), store.now_iso()))
        tenant_id = cur.lastrowid
        google_webhook_key = secrets.token_urlsafe(24)
        db.execute("UPDATE tenants SET google_webhook_key=?,whatsapp_template_name=?,whatsapp_template_language=? WHERE id=?", (google_webhook_key, body.get("whatsapp_template_name", ""), body.get("whatsapp_template_language", "en"), tenant_id))
        admin_secret = totp_secret()
        admin_cur = db.execute("INSERT INTO users(email,name,phone,password_hash,role,tenant_id,totp_secret,mfa_enabled,created_at) VALUES(?,?,?,?, 'tenant_admin', ?,?,0,?)", (email, body.get("admin_name", name + " Admin"), body.get("admin_phone", ""), password_hash(password), tenant_id, admin_secret, store.now_iso()))
        plan_id = body.get("plan_id") or None
        plan = db.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone() if plan_id else None
        amount = plan["price_inr"] if plan else int(body.get("price_inr", 0) or 0)
        db.execute("INSERT INTO subscriptions(tenant_id,plan_id,amount_inr,cycle,starts_at,expires_at,status,created_at) VALUES(?,?,?,?,?,?,?,?)", (tenant_id, plan_id, amount, cycle, now.isoformat(), expiry.isoformat(), "active", store.now_iso()))
        _log_action(db, user, tenant_id, "tenant_created", {"name": name, "billing_cycle": cycle})
        return _response(start_response, 201, {"tenant": _json_fields(_tenant(db, user, tenant_id)), "admin": {"id": admin_cur.lastrowid, "email": email, "mfa_secret": admin_secret, "otpauth_uri": otp_uri(email, admin_secret)}, "google_ads_webhook_url": APP_BASE_URL + "/webhooks/google-ads?tenant_id=" + str(tenant_id) + "&key=" + google_webhook_key, "message": "Share the MFA setup secret securely with the tenant admin. They must verify MFA on first sign-in."})
    match = re.fullmatch(r"/api/tenants/(\d+)", path)
    if match and method in ("GET", "PUT", "PATCH"):
        tenant_id = int(match.group(1))
        if user["role"] != "platform_admin" and user["tenant_id"] != tenant_id:
            return _response(start_response, 403, {"error": "Tenant access denied"})
        current = _tenant(db, user, tenant_id)
        if method == "GET":
            return _response(start_response, body={"tenant": _json_fields(current)})
        _require(user, ["platform_admin", "tenant_admin"])
        allowed = {"name", "service_type", "contact_email", "phone", "whatsapp_number", "gmail", "address", "timezone", "languages", "business_hours", "sequence", "meta_page_id", "meta_access_token", "meta_verify_token", "whatsapp_phone_id", "whatsapp_access_token", "whatsapp_template_name", "whatsapp_template_language", "exotel_sid", "exotel_key", "exotel_token", "exotel_caller_id", "exotel_subdomain", "voice_agent_stream_url", "fallback_phone", "staff_phones"}
        changes = {}
        for key, value in body.items():
            if key not in allowed:
                continue
            if user["role"] != "platform_admin" and key in ("status",):
                continue
            if key in ("languages", "business_hours", "sequence", "staff_phones"):
                value = json.dumps(value, ensure_ascii=False)
            if key == "timezone":
                try:
                    ZoneInfo(str(value))
                except (ZoneInfoNotFoundError, TypeError):
                    return _response(start_response, 400, {"error": "Timezone must be a valid IANA timezone"})
            if key in ("meta_access_token", "meta_verify_token", "whatsapp_access_token", "exotel_key", "exotel_token"):
                value = seal(value) if value else ""
            changes[key] = value
        if changes:
            clause = ",".join(key + "=?" for key in changes)
            db.execute("UPDATE tenants SET " + clause + " WHERE id=?", (*changes.values(), tenant_id))
            _log_action(db, user, tenant_id, "tenant_updated", {"fields": list(changes.keys())})
        return _response(start_response, body={"tenant": _json_fields(_tenant(db, user, tenant_id))})

    if path == "/api/users" and method == "GET":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = None if user["role"] == "platform_admin" else user["tenant_id"]
        if tid:
            rows = db.execute("SELECT id,email,name,phone,role,tenant_id,active,created_at FROM users WHERE tenant_id=? ORDER BY id", (tid,)).fetchall()
        else:
            rows = db.execute("SELECT id,email,name,phone,role,tenant_id,active,created_at FROM users ORDER BY id").fetchall()
        return _response(start_response, body={"users": [dict(x) for x in rows]})
    if path == "/api/users" and method == "POST":
        _require(user, ["tenant_admin"])
        email = str(body.get("email", "")).strip().lower()
        password = str(body.get("password", ""))
        if not email or len(password) < 12:
            return _response(start_response, 400, {"error": "Email and a 12-character password are required"})
        try:
            secret = totp_secret()
            cur = db.execute("INSERT INTO users(email,name,phone,password_hash,role,tenant_id,totp_secret,mfa_enabled,created_at) VALUES(?,?,?,?, 'staff',?,?,0,?)", (email, body.get("name", "Staff"), body.get("phone", ""), password_hash(password), user["tenant_id"], secret, store.now_iso()))
            _log_action(db, user, user["tenant_id"], "staff_created", {"email": email})
        except Exception as exc:
            return _response(start_response, 409, {"error": "Could not create user: " + str(exc)[:200]})
        return _response(start_response, 201, {"user": {"id": cur.lastrowid, "email": email, "mfa_secret": secret, "otpauth_uri": otp_uri(email, secret)}})

    if path == "/api/leads" and method == "GET":
        _require(user, ["platform_admin", "tenant_admin", "staff"])
        tid = int(parse_qs(environ.get("QUERY_STRING", "")).get("tenant_id", [user.get("tenant_id") or 0])[0] or 0)
        if user["role"] != "platform_admin":
            tid = user["tenant_id"]
        if not tid:
            return _response(start_response, 400, {"error": "tenant_id is required"})
        status = parse_qs(environ.get("QUERY_STRING", "")).get("status", [""])[0]
        q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
        sql, args = "SELECT * FROM leads WHERE tenant_id=?", [tid]
        if status:
            sql += " AND status=?"; args.append(status)
        if q:
            sql += " AND (name LIKE ? OR phone LIKE ? OR service_interest LIKE ? OR location LIKE ?)"; args += ["%" + q + "%"] * 4
        sql += " ORDER BY id DESC LIMIT 500"
        rows = [dict(x) for x in db.execute(sql, args).fetchall()]
        return _response(start_response, body={"leads": rows})
    if path == "/api/leads" and method == "POST":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = int(body.get("tenant_id") or user.get("tenant_id") or 0)
        if user["role"] != "platform_admin":
            tid = user["tenant_id"]
        tenant = _tenant(db, user, tid)
        try:
            lead_id = _create_lead(db, tid, body, user["id"])
        except ValueError as exc:
            return _response(start_response, 400, {"error": str(exc)})
        return _response(start_response, 201, {"lead": dict(db.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()), "next_action": next_action(db, tenant, dict(db.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()))})
    if path == "/api/leads/import" and method == "POST":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = int(body.get("tenant_id") or user.get("tenant_id") or 0)
        if user["role"] != "platform_admin":
            tid = user["tenant_id"]
        _tenant(db, user, tid)
        content = body.get("csv", "")
        if not content or len(content.encode()) > MAX_UPLOAD_BYTES:
            return _response(start_response, 413, {"error": "CSV is empty or exceeds the upload limit"})
        reader = csv.DictReader(io.StringIO(content))
        created, skipped = 0, 0
        for row in reader:
            values = {str(k or "").strip().lower().replace(" ", "_"): v for k, v in row.items()}
            try:
                _create_lead(db, tid, {"name": values.get("name", values.get("full_name", "")), "phone": values.get("phone", values.get("phone_number", "")), "email": values.get("email", ""), "service_interest": values.get("service_interest", values.get("service", "")), "location": values.get("location", ""), "budget": values.get("budget", ""), "preferred_language": values.get("preferred_language", ""), "consent_status": values.get("consent_status", "unknown"), "consent_source": values.get("consent_source", "csv_import"), "source": "csv_import"}, user["id"])
                created += 1
            except ValueError:
                skipped += 1
        _log_action(db, user, tid, "leads_imported", {"created": created, "skipped": skipped})
        return _response(start_response, 201, {"created": created, "skipped": skipped})

    if path == "/api/voice/script" and method == "GET":
        _require(user, ["platform_admin", "tenant_admin"])
        lead_id = int(parse_qs(environ.get("QUERY_STRING", "")).get("lead_id", [0])[0] or 0)
        lead_row = db.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()
        if not lead_row:
            return _response(start_response, 404, {"error": "Lead not found"})
        lead = dict(lead_row)
        if user["role"] != "platform_admin" and user["tenant_id"] != lead["tenant_id"]:
            return _response(start_response, 403, {"error": "Lead access denied"})
        tenant = _tenant(db, user, lead["tenant_id"])
        assets = choose_assets(db, tenant["id"], lead)
        return _response(start_response, body={"agent": "qualification", "spoken_text": call_opening(tenant, lead, assets), "assets": [{"id": a["id"], "name": a["name"]} for a in assets]})
    if path == "/api/voice/turn" and method == "POST":
        _require(user, ["platform_admin", "tenant_admin"])
        lead_row = db.execute("SELECT * FROM leads WHERE id=?", (body.get("lead_id"),)).fetchone()
        if not lead_row:
            return _response(start_response, 404, {"error": "Lead not found"})
        lead = dict(lead_row)
        if user["role"] != "platform_admin" and user["tenant_id"] != lead["tenant_id"]:
            return _response(start_response, 403, {"error": "Lead access denied"})
        tenant = _tenant(db, user, lead["tenant_id"])
        result = handle_turn(db, tenant, lead, str(body.get("utterance", "")))
        store.event(db, tenant["id"], lead["id"], user["id"], "voice_agent_turn", {"agent": result["agent"], "intent": result["intent"], "action": result["action"]})
        return _response(start_response, body=result)

    match = re.fullmatch(r"/api/leads/(\d+)/(call|message|handoff|outcome|consent|optout|schedule|recording-consent)", path)
    if match and method == "POST":
        lead_id, action = int(match.group(1)), match.group(2)
        lead_row = db.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()
        if not lead_row:
            return _response(start_response, 404, {"error": "Lead not found"})
        lead = dict(lead_row)
        if user["role"] != "platform_admin" and user["tenant_id"] != lead["tenant_id"]:
            return _response(start_response, 403, {"error": "Lead access denied"})
        _require(user, ["platform_admin", "tenant_admin"] if action != "schedule" else ["platform_admin", "tenant_admin"])
        tenant = _tenant(db, user, lead["tenant_id"])
        if action == "recording-consent":
            status = body.get("status")
            if status not in ("granted", "denied"):
                return _response(start_response, 400, {"error": "Recording consent must be granted or denied"})
            db.execute("UPDATE leads SET recording_consent=?,recording_consent_at=?,updated_at=? WHERE id=?", (1 if status == "granted" else 0, store.now_iso(), store.now_iso(), lead_id))
            store.event(db, tenant["id"], lead_id, user["id"], "recording_consent", {"status": status})
            return _response(start_response, 200, {"ok": True, "status": status, "recording_started": False, "message": "Consent was recorded. Call recording remains off until the tenant's provider call flow is configured to start it after consent."})
        if action in ("call", "handoff"):
            if lead.get("call_consent_status", lead["consent_status"]) != "granted" or lead["call_opt_out"]:
                return _response(start_response, 403, {"error": "Call requires recorded consent and no call opt-out"})
            if not _hours_open(tenant):
                return _response(start_response, 409, {"error": "Calls are outside this tenant's configured business hours"})
            if not _active_tenant(tenant):
                return _response(start_response, 402, {"error": "Tenant subscription is expired or inactive"})
            try:
                result = initiate_call(db, tenant, lead, user["id"], "human" if action == "handoff" else "automated")
            except ProviderError as exc:
                return _response(start_response, 502, {"error": str(exc)})
            if action == "handoff":
                db.execute("UPDATE leads SET human_handoff=1,status='human_handoff',updated_at=? WHERE id=?", (store.now_iso(), lead_id))
            db.execute("UPDATE leads SET last_contact_at=?,updated_at=? WHERE id=?", (store.now_iso(), store.now_iso(), lead_id))
            store.event(db, lead["tenant_id"], lead_id, user["id"], "human_handoff" if action == "handoff" else "call_initiated", {"provider": result.get("provider"), "status": result.get("status"), "reference": result.get("reference", ""), "lead_summary": {"name": lead["name"], "phone": lead["phone"], "service_interest": lead["service_interest"], "location": lead["location"], "budget": lead["budget"], "outcome": lead["outcome"]}})
            return _response(start_response, 200, {"result": result, "lead_summary": {"name": lead["name"], "phone": lead["phone"], "service_interest": lead["service_interest"], "location": lead["location"], "budget": lead["budget"], "outcome": lead["outcome"]}})
        if action == "message":
            last_inbound = _parse_iso(lead.get("last_inbound_at"))
            wa_allowed = lead.get("whatsapp_consent_status", lead["consent_status"]) == "granted" or (last_inbound and last_inbound > datetime.now(timezone.utc) - timedelta(hours=24))
            if not wa_allowed or lead["whatsapp_opt_out"]:
                return _response(start_response, 403, {"error": "WhatsApp requires recorded consent or a customer-initiated conversation within 24 hours, with no WhatsApp opt-out"})
            if not _active_tenant(tenant):
                return _response(start_response, 402, {"error": "Tenant subscription is expired or inactive"})
            if not _usage_allowed(db, tenant["id"], "whatsapp"):
                return _response(start_response, 402, {"error": "This tenant has reached its WhatsApp message limit for the current subscription term"})
            assets = choose_assets(db, tenant["id"], lead)
            asset_ids = body.get("asset_ids")
            if asset_ids is not None:
                assets = [a for a in assets if a["id"] in asset_ids]
            try:
                result = send_whatsapp(db, tenant, lead, body.get("message", "Here are the relevant details you requested."), assets)
            except ProviderError as exc:
                return _response(start_response, 502, {"error": str(exc)})
            store.event(db, tenant["id"], lead_id, user["id"], "whatsapp_message", {"provider": result.get("provider"), "status": result.get("status"), "asset_ids": [a["id"] for a in assets]})
            db.execute("UPDATE leads SET last_contact_at=?,updated_at=? WHERE id=?", (store.now_iso(), store.now_iso(), lead_id))
            return _response(start_response, 200, {"result": result, "assets": [{"id": a["id"], "name": a["name"]} for a in assets]})
        if action == "outcome":
            outcome = str(body.get("outcome", ""))
            try:
                mark_outcome(db, lead, user["id"], outcome, body.get("note", ""))
            except ValueError as exc:
                return _response(start_response, 400, {"error": str(exc)})
            return _response(start_response, 200, {"lead": dict(db.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()), "next_action": next_action(db, tenant, lead)})
        if action == "consent":
            status = body.get("status")
            if status not in ("granted", "denied", "withdrawn"):
                return _response(start_response, 400, {"error": "Consent status must be granted, denied, or withdrawn"})
            db.execute("UPDATE leads SET consent_status=?,call_consent_status=?,whatsapp_consent_status=?,consent_at=?,consent_source=?,next_followup_at=CASE WHEN ?='granted' THEN ? ELSE '' END,updated_at=? WHERE id=?", (status, status, status, store.now_iso(), body.get("source", "manual"), status, store.now_iso(), store.now_iso(), lead_id))
            store.event(db, tenant["id"], lead_id, user["id"], "consent_updated", {"status": status, "source": body.get("source", "manual")})
            return _response(start_response, 200, {"ok": True})
        if action == "optout":
            channel = body.get("channel")
            if channel not in ("call", "whatsapp", "all"):
                return _response(start_response, 400, {"error": "Channel must be call, whatsapp, or all"})
            db.execute("UPDATE leads SET call_opt_out=CASE WHEN ? IN ('call','all') THEN 1 ELSE call_opt_out END,whatsapp_opt_out=CASE WHEN ? IN ('whatsapp','all') THEN 1 ELSE whatsapp_opt_out END,next_followup_at='',status='opted_out',updated_at=? WHERE id=?", (channel, channel, store.now_iso(), lead_id))
            store.event(db, tenant["id"], lead_id, user["id"], "opt_out", {"channel": channel})
            return _response(start_response, 200, {"ok": True})
        if action == "schedule":
            if lead["outcome"] != "Agreed":
                return _response(start_response, 409, {"error": "A human must mark the lead Agreed before creating a meeting"})
            start_dt = _parse_iso(body.get("start"))
            end_dt = _parse_iso(body.get("end"))
            if not start_dt or not end_dt or start_dt <= datetime.now(timezone.utc) or end_dt <= start_dt:
                return _response(start_response, 400, {"error": "Meeting start must be in the future and end must be after start"})
            if end_dt - start_dt > timedelta(hours=8):
                return _response(start_response, 400, {"error": "Meeting duration cannot exceed 8 hours"})
            if start_dt > datetime.now(timezone.utc) + timedelta(days=730):
                return _response(start_response, 400, {"error": "Meeting must be scheduled within the next 2 years"})
            try:
                tenant_tz = ZoneInfo(tenant.get("timezone") or "Asia/Kolkata")
            except (ZoneInfoNotFoundError, TypeError):
                return _response(start_response, 400, {"error": "Tenant timezone is invalid; update it before scheduling"})
            if not _active_tenant(tenant):
                return _response(start_response, 402, {"error": "Tenant subscription is expired or inactive"})
            try:
                result = google_calendar_event(db, tenant, lead, body)
            except ProviderError as exc:
                return _response(start_response, 502, {"error": str(exc)})
            reminder_at = max(datetime.now(timezone.utc), start_dt - timedelta(minutes=30))
            db.execute("INSERT INTO meeting_reminders(tenant_id,lead_id,calendar_event_id,starts_at,reminder_at,created_at) VALUES(?,?,?,?,?,?)", (tenant["id"], lead_id, result.get("id", ""), start_dt.isoformat(), reminder_at.isoformat(), store.now_iso()))
            message = "Your in-person meeting with " + tenant["name"] + " is confirmed for " + start_dt.astimezone(tenant_tz).strftime("%d %b %Y at %I:%M %p") + ". Address: " + (body.get("location") or tenant.get("address", "")) + ". Contact: " + (tenant.get("phone") or tenant.get("whatsapp_number", "")) + "."
            if result.get("htmlLink"):
                message += " Calendar: " + result["htmlLink"]
            whatsapp_status = "suppressed"
            if not lead["whatsapp_opt_out"]:
                try:
                    wa_result = send_whatsapp(db, tenant, lead, message)
                    whatsapp_status = wa_result.get("status", "queued")
                except ProviderError as exc:
                    whatsapp_status = "failed"
                    store.event(db, tenant["id"], lead_id, user["id"], "meeting_whatsapp_error", {"message": str(exc)[:300]})
            store.event(db, tenant["id"], lead_id, user["id"], "meeting_created", {"provider": result.get("provider"), "start": start_dt.isoformat(), "end": end_dt.isoformat(), "location": body.get("location") or tenant.get("address", ""), "calendar_id": result.get("id", ""), "whatsapp_status": whatsapp_status})
            return _response(start_response, 201, {"result": result, "whatsapp_status": whatsapp_status, "reminder_call_at": reminder_at.isoformat(), "message": "Meeting saved. WhatsApp status: " + whatsapp_status + ". Reminder call is scheduled for 30 minutes before the meeting."})

    match = re.fullmatch(r"/api/assets/(\d+)/content", path)
    if match and method == "GET":
        _require(user)
        asset = db.execute("SELECT * FROM assets WHERE id=?", (int(match.group(1)),)).fetchone()
        if not asset:
            return _response(start_response, 404, {"error": "Asset not found"})
        if user["role"] != "platform_admin" and user["tenant_id"] != asset["tenant_id"]:
            return _response(start_response, 403, {"error": "Asset access denied"})
        try:
            content = base64.b64decode(asset["file_data"])
        except Exception:
            return _response(start_response, 404, {"error": "Asset content is unavailable"})
        return _file_response(start_response, content, asset["mime_type"] or "application/octet-stream")
    if path == "/api/assets" and method == "GET":
        _require(user)
        tid = int(parse_qs(environ.get("QUERY_STRING", "")).get("tenant_id", [user.get("tenant_id") or 0])[0] or 0)
        if user["role"] != "platform_admin":
            tid = user["tenant_id"]
        rows = db.execute("SELECT id,tenant_id,name,kind,service_type,location,description,file_name,mime_type,active,created_at,LENGTH(file_data) AS size FROM assets WHERE tenant_id=? ORDER BY id DESC", (tid,)).fetchall()
        return _response(start_response, body={"assets": [dict(x) for x in rows]})
    if path == "/api/assets" and method == "POST":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = int(body.get("tenant_id") or user.get("tenant_id") or 0)
        if user["role"] != "platform_admin": tid = user["tenant_id"]
        if not body.get("name"):
            return _response(start_response, 400, {"error": "Asset name is required"})
        file_data = body.get("file_data", "")
        try:
            if not isinstance(file_data, str):
                raise ValueError("not a string")
            decoded = base64.b64decode(file_data, validate=True)
            if len(decoded) > MAX_UPLOAD_BYTES:
                return _response(start_response, 413, {"error": "Asset is larger than the 12 MiB pilot limit"})
        except Exception:
            return _response(start_response, 400, {"error": "file_data must be base64 encoded"})
        cur = db.execute("INSERT INTO assets(tenant_id,name,kind,service_type,location,description,file_name,mime_type,file_data,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (tid, body["name"], body.get("kind", "document"), body.get("service_type", ""), body.get("location", ""), body.get("description", ""), body.get("file_name", ""), body.get("mime_type", "application/octet-stream"), file_data, store.now_iso()))
        _log_action(db, user, tid, "asset_uploaded", {"asset_id": cur.lastrowid, "name": body["name"]})
        return _response(start_response, 201, {"id": cur.lastrowid})

    if path == "/api/settings" and method == "GET":
        _require(user)
        if user["role"] == "platform_admin":
            return _response(start_response, body={"user": _user_public(user)})
        return _response(start_response, body={"tenant": _json_fields(_tenant(db, user))})
    if path == "/api/plans" and method == "GET":
        _require(user)
        rows = db.execute("SELECT * FROM plans WHERE active=1 ORDER BY id").fetchall()
        return _response(start_response, body={"plans": [dict(x) for x in rows]})
    if path == "/api/plans" and method == "POST":
        _require(user, ["platform_admin"])
        cycle = body.get("billing_cycle", "monthly")
        if cycle not in ("monthly", "quarterly", "annual"):
            return _response(start_response, 400, {"error": "Cycle must be monthly, quarterly, or annual"})
        cur = db.execute("INSERT INTO plans(name,service_type,billing_cycle,price_inr,lead_limit,call_minute_limit,whatsapp_limit,features,created_at) VALUES(?,?,?,?,?,?,?,?,?)", (body.get("name", "Custom plan"), body.get("service_type", "all"), cycle, int(body.get("price_inr", 0)), int(body.get("lead_limit", 0)), int(body.get("call_minute_limit", 0)), int(body.get("whatsapp_limit", 0)), json.dumps(body.get("features", [])), store.now_iso()))
        return _response(start_response, 201, {"id": cur.lastrowid})
    if path == "/api/subscriptions" and method == "GET":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = int(parse_qs(environ.get("QUERY_STRING", "")).get("tenant_id", [user.get("tenant_id") or 0])[0] or 0)
        if user["role"] != "platform_admin": tid = user["tenant_id"]
        rows = db.execute("SELECT s.*,p.name AS plan_name FROM subscriptions s LEFT JOIN plans p ON s.plan_id=p.id WHERE s.tenant_id=? ORDER BY s.id DESC", (tid,)).fetchall()
        return _response(start_response, body={"subscriptions": [dict(x) for x in rows]})
    if path == "/api/subscriptions/renew" and method == "POST":
        _require(user, ["platform_admin"])
        tid = int(body.get("tenant_id", 0))
        tenant = _tenant(db, user, tid)
        cycle = body.get("cycle", "monthly")
        days = {"monthly": 30, "quarterly": 90, "annual": 365}.get(cycle)
        if not days:
            return _response(start_response, 400, {"error": "Invalid billing cycle"})
        plan_id = body.get("plan_id")
        plan = db.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone() if plan_id else None
        amount = int(body.get("amount_inr", plan["price_inr"] if plan else 0))
        reference = body.get("payment_reference", "")
        start = max(datetime.now(timezone.utc), _parse_iso(tenant.get("expires_at"), datetime.now(timezone.utc)))
        expiry = start + timedelta(days=days)
        db.execute("INSERT INTO subscriptions(tenant_id,plan_id,amount_inr,cycle,starts_at,expires_at,status,payment_reference,created_at) VALUES(?,?,?,?,?,?,?,?,?)", (tid, plan_id, amount, cycle, start.isoformat(), expiry.isoformat(), "active", reference, store.now_iso()))
        db.execute("UPDATE tenants SET status='active',expires_at=?,recovery_until=?,expired_at='' WHERE id=?", (expiry.isoformat(), (expiry + timedelta(days=30)).isoformat(), tid))
        _log_action(db, user, tid, "subscription_renewed", {"cycle": cycle, "amount_inr": amount, "payment_reference": reference})
        return _response(start_response, 200, {"tenant": _json_fields(_tenant(db, user, tid)), "expires_at": expiry.isoformat()})
    if path == "/api/subscriptions/payment-link" and method == "POST":
        _require(user, ["platform_admin"])
        tenant = _tenant(db, user, int(body.get("tenant_id", 0)))
        try:
            result = create_razorpay_link(int(body.get("amount_inr", 0)), "tenant-" + str(tenant["id"]) + "-" + str(int(time.time())), tenant["name"])
        except ProviderError as exc:
            return _response(start_response, 502, {"error": str(exc)})
        if not result:
            return _response(start_response, 409, {"error": "Razorpay credentials are not configured. Record a manual UPI payment instead."})
        return _response(start_response, 201, {"payment_link": result.get("short_url"), "id": result.get("id")})

    if path == "/api/notifications" and method == "GET":
        _require(user)
        rows = db.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50", (user["id"],)).fetchall()
        return _response(start_response, body={"notifications": [dict(x) for x in rows]})
    if path == "/api/notifications/read" and method == "POST":
        _require(user)
        db.execute("UPDATE notifications SET read_at=? WHERE user_id=? AND id=?", (store.now_iso(), user["id"], int(body.get("id", 0))))
        return _response(start_response, body={"ok": True})

    if path == "/api/exports/leads.csv" and method == "GET":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = int(parse_qs(environ.get("QUERY_STRING", "")).get("tenant_id", [user.get("tenant_id") or 0])[0] or 0)
        if user["role"] != "platform_admin": tid = user["tenant_id"]
        rows = db.execute("SELECT id,name,phone,email,service_interest,location,budget,source,campaign,preferred_language,consent_status,consent_at,consent_source,call_opt_out,whatsapp_opt_out,status,outcome,followup_count,human_handoff,created_at,updated_at FROM leads WHERE tenant_id=? ORDER BY id", (tid,)).fetchall()
        output = io.StringIO(); writer = csv.writer(output); writer.writerow(rows[0].keys() if rows else ["id","name","phone"])
        for row in rows: writer.writerow(tuple(row))
        data = output.getvalue().encode("utf-8-sig")
        return _file_response(start_response, data, "text/csv; charset=utf-8", "digi-bot-leads.csv")
    if path == "/api/exports/tenant.zip" and method == "GET":
        _require(user, ["platform_admin", "tenant_admin"])
        tid = int(parse_qs(environ.get("QUERY_STRING", "")).get("tenant_id", [user.get("tenant_id") or 0])[0] or 0)
        if user["role"] != "platform_admin": tid = user["tenant_id"]
        tenant = _tenant(db, user, tid)
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zf:
            rows = db.execute("SELECT * FROM leads WHERE tenant_id=? ORDER BY id", (tid,)).fetchall()
            field_names = list(rows[0].keys()) if rows else ["id", "name", "phone"]
            csv_file = io.StringIO(); writer = csv.writer(csv_file); writer.writerow(field_names)
            for row in rows: writer.writerow(tuple(row))
            zf.writestr("leads.csv", csv_file.getvalue())
            events = [dict(x) for x in db.execute("SELECT id,lead_id,event_type,detail,created_at FROM events WHERE tenant_id=? ORDER BY id", (tid,)).fetchall()]
            zf.writestr("activity.json", json.dumps(events, ensure_ascii=False, indent=2))
            assets = db.execute("SELECT name,file_name,file_data FROM assets WHERE tenant_id=?", (tid,)).fetchall()
            for idx, asset in enumerate(assets, 1):
                if asset["file_data"]:
                    try: zf.writestr("assets/" + (asset["file_name"] or (str(idx) + "-" + asset["name"])), base64.b64decode(asset["file_data"]))
                    except Exception: pass
            public_tenant = _json_fields(tenant)
            for key in ("meta_page_id", "whatsapp_phone_id", "exotel_sid", "exotel_caller_id", "fallback_phone", "staff_phones"):
                pass
            zf.writestr("tenant-profile.json", json.dumps(public_tenant, ensure_ascii=False, indent=2))
        return _file_response(start_response, output.getvalue(), "application/zip", "digi-bot-tenant-export.zip")

    if path == "/oauth/google/start" and method == "GET":
        _require(user, ["tenant_admin"])
        state = sign_session({"uid": user["id"], "tenant_id": user["tenant_id"], "exp": int(time.time()) + 600})
        try:
            url = google_oauth_url(state)
        except ProviderError as exc:
            return _response(start_response, 409, {"error": str(exc)})
        start_response("302 Found", [("Location", url), ("Cache-Control", "no-store")]); return [b""]
    if path == "/oauth/google/callback" and method == "GET":
        query = parse_qs(environ.get("QUERY_STRING", "")); state = read_session(query.get("state", [""])[0])
        if not state or query.get("error"):
            start_response("302 Found", [("Location", "/?error=google_oauth"), ("Cache-Control", "no-store")]); return [b""]
        row = db.execute("SELECT * FROM users WHERE id=? AND role='tenant_admin'", (state.get("uid"),)).fetchone()
        if not row or row["tenant_id"] != state.get("tenant_id"):
            start_response("302 Found", [("Location", "/?error=google_oauth"), ("Cache-Control", "no-store")]); return [b""]
        try:
            tokens = google_oauth_exchange(query.get("code", [""])[0])
            db.execute("UPDATE tenants SET google_access_token=?,google_refresh_token=?,google_token_expiry=? WHERE id=?", (seal(tokens.get("access_token", "")), seal(tokens.get("refresh_token", "")), tokens.get("expires_at", ""), row["tenant_id"]))
            store.audit(db, row["id"], row["tenant_id"], "google_calendar_connected", {})
        except Exception as exc:
            print("Google OAuth callback failed:", str(exc)[:200])
        start_response("302 Found", [("Location", "/?connected=google"), ("Cache-Control", "no-store")]); return [b""]

    return _response(start_response, 404, {"error": "Route not found"})


def application(environ, start_response):
    path = unquote(urlparse(environ.get("PATH_INFO", "/")).path)
    method = environ.get("REQUEST_METHOD", "GET").upper()
    try:
        if path.startswith("/static/") or path == "/":
            target = ROOT / "static" / ("index.html" if path == "/" else path.removeprefix("/static/"))
            try:
                resolved = target.resolve()
                if ROOT / "static" not in resolved.parents and resolved != (ROOT / "static" / "index.html").resolve():
                    return _response(start_response, 403, {"error": "Forbidden"})
                data = resolved.read_bytes()
            except OSError:
                return _response(start_response, 404, {"error": "File not found"})
            mime = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            start_response("200 OK", [("Content-Type", mime + ("; charset=utf-8" if mime.startswith("text/") or mime == "application/javascript" else "")), ("Content-Length", str(len(data))), ("Cache-Control", "no-cache")])
            return [data]
        with store.session() as db:
            return _route_api(method, path, environ, start_response, db)
    except PermissionError as exc:
        return _response(start_response, 401 if "Sign in" in str(exc) else 403, {"error": str(exc)})
    except OverflowError as exc:
        return _response(start_response, 413, {"error": str(exc)})
    except LookupError as exc:
        return _response(start_response, 404, {"error": str(exc)})
    except ValueError as exc:
        return _response(start_response, 400, {"error": str(exc)})
    except Exception as exc:
        print("request error:", method, path, type(exc).__name__, str(exc)[:500])
        return _response(start_response, 500, {"error": "Unexpected server error"})


class RequestHandler(WSGIRequestHandler):
    def log_message(self, fmt, *args):
        if not PRODUCTION:
            # Do not print webhook query strings: Google Ads uses a secret key there.
            safe_path = urlparse(self.path).path
            WSGIRequestHandler.log_message(self, '%s %s', self.command, safe_path)


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    store.init_db()
    _start_worker()
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "127.0.0.1")
    class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
        daemon_threads = True
    server = make_server(host, port, application, server_class=ThreadingWSGIServer, handler_class=RequestHandler)
    if PRODUCTION and os.environ.get("DIGIBOT_SECRET") in (None, "", "local-development-key-change-before-deploy"):
        raise RuntimeError("Set a unique DIGIBOT_SECRET before production startup")
    print("Digi Bot ready at http://" + host + ":" + str(port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def run_tests():
    """Run the explicit local smoke checks used by the pilot validation step."""
    store.init_db()
    from .security import totp_code
    secret = totp_secret()
    assert verify_totp(secret, totp_code(secret))
    assert password_ok("long-password-example", password_hash("long-password-example"))
    with store.session() as db:
        count = db.execute("SELECT COUNT(*) FROM plans").fetchone()[0]
        assert count >= 3
    print("smoke checks passed")

