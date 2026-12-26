import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from .config import DB_PATH

_lock = threading.RLock()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    return db


@contextmanager
def session():
    db = connect()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    schema = """
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('platform_admin','tenant_admin','staff')),
      tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE, totp_secret TEXT NOT NULL,
      mfa_enabled INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tenants (
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, service_type TEXT NOT NULL DEFAULT 'real_estate',
      contact_email TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', whatsapp_number TEXT NOT NULL DEFAULT '',
      gmail TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '', timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',
      languages TEXT NOT NULL DEFAULT '["English","Hindi","Kannada"]', business_hours TEXT NOT NULL DEFAULT '{}',
      sequence TEXT NOT NULL DEFAULT '[{"after_minutes":0,"action":"send_docs"},{"after_minutes":30,"action":"call"},{"after_minutes":1440,"action":"followup"},{"after_minutes":4320,"action":"followup"}]',
      status TEXT NOT NULL DEFAULT 'trial', expires_at TEXT NOT NULL, recovery_until TEXT NOT NULL,
      meta_page_id TEXT NOT NULL DEFAULT '', meta_access_token TEXT NOT NULL DEFAULT '', meta_verify_token TEXT NOT NULL DEFAULT '',
      whatsapp_template_name TEXT NOT NULL DEFAULT '', whatsapp_template_language TEXT NOT NULL DEFAULT 'en',
      google_webhook_key TEXT NOT NULL DEFAULT '',
      whatsapp_phone_id TEXT NOT NULL DEFAULT '', whatsapp_access_token TEXT NOT NULL DEFAULT '',
      exotel_sid TEXT NOT NULL DEFAULT '', exotel_key TEXT NOT NULL DEFAULT '', exotel_token TEXT NOT NULL DEFAULT '', exotel_caller_id TEXT NOT NULL DEFAULT '', exotel_subdomain TEXT NOT NULL DEFAULT 'api.in.exotel.com',
      voice_agent_stream_url TEXT NOT NULL DEFAULT '',
      google_access_token TEXT NOT NULL DEFAULT '', google_refresh_token TEXT NOT NULL DEFAULT '', google_token_expiry TEXT NOT NULL DEFAULT '',
      fallback_phone TEXT NOT NULL DEFAULT '', staff_phones TEXT NOT NULL DEFAULT '[]',
      consent_notice TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, expired_at TEXT NOT NULL DEFAULT '',
      UNIQUE(name, contact_email)
    );
    CREATE TABLE IF NOT EXISTS plans (
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, service_type TEXT NOT NULL DEFAULT 'all',
      billing_cycle TEXT NOT NULL CHECK(billing_cycle IN ('monthly','quarterly','annual')),
      price_inr INTEGER NOT NULL DEFAULT 0, lead_limit INTEGER NOT NULL DEFAULT 0,
      call_minute_limit INTEGER NOT NULL DEFAULT 0, whatsapp_limit INTEGER NOT NULL DEFAULT 0,
      features TEXT NOT NULL DEFAULT '[]', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS subscriptions (
      id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      plan_id INTEGER REFERENCES plans(id) ON DELETE SET NULL, amount_inr INTEGER NOT NULL DEFAULT 0,
      cycle TEXT NOT NULL, starts_at TEXT NOT NULL, expires_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
      payment_reference TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS leads (
      id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '',
      service_interest TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', budget TEXT NOT NULL DEFAULT '',
      source TEXT NOT NULL DEFAULT 'manual', campaign TEXT NOT NULL DEFAULT '', preferred_language TEXT NOT NULL DEFAULT '',
      consent_status TEXT NOT NULL DEFAULT 'unknown', consent_at TEXT NOT NULL DEFAULT '', consent_source TEXT NOT NULL DEFAULT '',
      call_opt_out INTEGER NOT NULL DEFAULT 0, whatsapp_opt_out INTEGER NOT NULL DEFAULT 0,
      call_consent_status TEXT NOT NULL DEFAULT 'unknown', whatsapp_consent_status TEXT NOT NULL DEFAULT 'unknown', last_inbound_at TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'new', outcome TEXT NOT NULL DEFAULT '', followup_count INTEGER NOT NULL DEFAULT 0,
      workflow_step INTEGER NOT NULL DEFAULT 0,
      next_followup_at TEXT NOT NULL DEFAULT '', last_contact_at TEXT NOT NULL DEFAULT '', human_handoff INTEGER NOT NULL DEFAULT 0,
      recording_consent INTEGER NOT NULL DEFAULT 0, recording_consent_at TEXT NOT NULL DEFAULT '', recording_url TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS leads_tenant_created ON leads(tenant_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS leads_followup ON leads(next_followup_at, status);
    CREATE TABLE IF NOT EXISTS assets (
      id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'document', service_type TEXT NOT NULL DEFAULT '',
      location TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', file_name TEXT NOT NULL DEFAULT '',
      mime_type TEXT NOT NULL DEFAULT '', file_data TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      lead_id INTEGER REFERENCES leads(id) ON DELETE CASCADE, actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      event_type TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS events_tenant_created ON events(tenant_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, title TEXT NOT NULL, body TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'info', read_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS meeting_reminders (
      id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      lead_id INTEGER NOT NULL REFERENCES leads(id) ON DELETE CASCADE, calendar_event_id TEXT NOT NULL DEFAULT '',
      starts_at TEXT NOT NULL, reminder_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
      attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, completed_at TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY, actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE, action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
    );
    """
    with _lock, session() as db:
        db.executescript(schema)
        for table, column, definition in (("users", "phone", "TEXT NOT NULL DEFAULT ''"), ("leads", "workflow_step", "INTEGER NOT NULL DEFAULT 0"), ("leads", "source_ref", "TEXT NOT NULL DEFAULT ''"), ("tenants", "google_webhook_key", "TEXT NOT NULL DEFAULT ''"), ("leads", "call_consent_status", "TEXT NOT NULL DEFAULT 'unknown'"), ("leads", "whatsapp_consent_status", "TEXT NOT NULL DEFAULT 'unknown'"), ("leads", "last_inbound_at", "TEXT NOT NULL DEFAULT ''"), ("tenants", "whatsapp_template_name", "TEXT NOT NULL DEFAULT ''"), ("tenants", "whatsapp_template_language", "TEXT NOT NULL DEFAULT 'en'"), ("tenants", "voice_agent_stream_url", "TEXT NOT NULL DEFAULT ''")):
            existing = {row[1] for row in db.execute("PRAGMA table_info(" + table + ")").fetchall()}
            if column not in existing:
                db.execute("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition)
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS leads_source_ref_unique ON leads(tenant_id,source,source_ref) WHERE source_ref<>''")
        defaults = [
            ("Starter · Real estate", "real_estate", "monthly", 4999, 3000, 1200, 5000, '["Leads","WhatsApp","Calls"]'),
            ("Growth · Hostel", "hostel", "monthly", 7999, 6000, 2400, 10000, '["Leads","WhatsApp","Calls","Calendar"]'),
            ("Pilot · Annual", "all", "annual", 79900, 36000, 14400, 60000, '["All integrations","Priority support"]'),
        ]
        for row in defaults:
            db.execute("INSERT INTO plans(name,service_type,billing_cycle,price_inr,lead_limit,call_minute_limit,whatsapp_limit,features,created_at) SELECT ?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM plans WHERE name=?)", (*row, now_iso(), row[0]))


def row_dict(row):
    return dict(row) if row else None


def audit(db, actor_id, tenant_id, action, detail=None):
    db.execute("INSERT INTO audit_logs(actor_user_id,tenant_id,action,detail,created_at) VALUES(?,?,?,?,?)",
               (actor_id, tenant_id, action, json.dumps(detail or {}, ensure_ascii=False), now_iso()))


def event(db, tenant_id, lead_id, actor_id, event_type, detail=None):
    db.execute("INSERT INTO events(tenant_id,lead_id,actor_user_id,event_type,detail,created_at) VALUES(?,?,?,?,?,?)",
               (tenant_id, lead_id, actor_id, event_type, json.dumps(detail or {}, ensure_ascii=False), now_iso()))


def log_notification(db, tenant_id, user_id, title, body, kind="info"):
    db.execute("INSERT INTO notifications(tenant_id,user_id,title,body,kind,created_at) VALUES(?,?,?,?,?,?)",
               (tenant_id, user_id, title, body, kind, now_iso()))


def tenant_scope(user, tenant_id=None):
    if user["role"] == "platform_admin":
        return tenant_id
    return user.get("tenant_id")

