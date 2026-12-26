import base64
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from digibot import db, server
from digibot.agents import call_opening, handle_turn
from digibot.orchestrator import OUTCOMES, mark_outcome, next_action, sequence_from_tenant
from digibot.security import password_hash, password_ok, read_session, sign_session, totp_code, totp_secret, verify_totp


class CoreTests(unittest.TestCase):
    def test_password_and_totp_boundaries(self):
        saved = password_hash("a" * 12)
        self.assertTrue(password_ok("a" * 12, saved))
        self.assertFalse(password_ok("a" * 11, saved))
        self.assertFalse(password_ok("anything", "malformed"))
        secret = totp_secret()
        self.assertTrue(verify_totp(secret, totp_code(secret)))
        self.assertFalse(verify_totp(secret, ""))
        self.assertFalse(verify_totp(secret, "12345"))

    def test_signed_session_rejects_tamper_and_expiry(self):
        token = sign_session({"uid": 7, "exp": int(__import__("time").time()) + 60})
        self.assertEqual(read_session(token)["uid"], 7)
        self.assertIsNone(read_session(token + "x"))
        self.assertIsNone(read_session(sign_session({"uid": 7, "exp": 1})))

    def test_agent_outcomes_and_handoff(self):
        self.assertEqual(OUTCOMES, {"Interested", "Callback interested", "Agreed", "Next time", "Not interested", "Unreachable"})
        self.assertIn("Asha", call_opening({"name":"Pilot"}, {"name":"Asha", "service_interest":"hostel"}, []))
        self.assertEqual(handle_turn({}, {}, {"name": "Asha"}, "I want to speak to a person")["intent"], "human_handoff")
        base = {"call_opt_out": 0, "whatsapp_opt_out": 0, "human_handoff": 1, "outcome": "", "status": "new"}
        self.assertEqual(next_action(None, {}, base)["action"], "wait_for_staff")

    def test_sequence_sorting_and_invalid_json(self):
        self.assertEqual([x["after_minutes"] for x in sequence_from_tenant({"sequence": '[{"after_minutes":60},{"after_minutes":0}]'})], [0, 60])
        self.assertEqual(sequence_from_tenant({"sequence": "invalid"}), [])


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db.DB_PATH = os.path.join(self.tmp.name, "test.sqlite3")
        db.init_db()
        server._login_attempts.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, method, path, payload=None, cookie="", query="", remote="198.51.100.10"):
        raw = json.dumps(payload or {}).encode() if method in ("POST", "PUT", "PATCH") else b""
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
               "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw), "REMOTE_ADDR": remote,
               "HTTP_COOKIE": cookie, "SERVER_NAME": "localhost", "wsgi.url_scheme": "http"}
        result = {}
        def start(status, headers):
            result["status"] = int(status.split()[0]); result["headers"] = dict(headers)
        result["body"] = b"".join(server.application(env, start))
        result["json"] = json.loads(result["body"]) if result["headers"].get("Content-Type", "").startswith("application/json") else None
        return result

    def test_setup_tenant_mfa_scope_and_staff_read_only(self):
        setup = self.request("POST", "/api/setup", {"email":"root@example.test", "name":"Root", "password":"p"*16})
        self.assertEqual(setup["status"], 201)
        secret, uid = setup["json"]["secret"], setup["json"]["user_id"]
        self.assertEqual(self.request("POST", "/api/setup/complete", {"user_id":uid,"otp":"000000"})["status"], 400)
        complete = self.request("POST", "/api/setup/complete", {"user_id":uid,"otp":totp_code(secret)})
        admin = complete["headers"]["Set-Cookie"].split(";",1)[0]
        tenant = self.request("POST", "/api/tenants", {"name":"Pilot One","admin_email":"tenant@example.test","admin_password":"q"*16}, admin)
        self.assertEqual(tenant["status"], 201)
        tid = tenant["json"]["tenant"]["id"]
        self.assertTrue(tenant["json"]["google_ads_webhook_url"].startswith("http://"))
        self.assertNotIn("google_webhook_key", tenant["json"]["tenant"])
        self.assertEqual(self.request("POST", "/api/tenants", {"name":"x","admin_email":"bad","admin_password":"short"}, admin)["status"], 400)
        staff = self.request("POST", "/api/users", {"email":"staff@example.test","password":"r"*16}, admin)
        self.assertEqual(staff["status"], 403)  # platform admins do not create tenant staff
        self.assertEqual(self.request("GET", "/api/dashboard", cookie="")["status"], 401)
        self.assertEqual(self.request("GET", "/api/tenants/999", cookie=admin)["status"], 404)
        self.assertGreater(tid, 0)

    def test_phone_and_upload_boundaries(self):
        admin = self._admin_cookie()
        tid = self._create_tenant(admin)
        # Exercise internal helper in a transaction to isolate exact phone edge cases.
        with db.session() as conn:
            good = ["+919876543210", "+1 (202) 555-0100", "12345678", "123456789012345"]
            for phone in good:
                self.assertGreater(server._create_lead(conn, tid, {"phone": phone}), 0)
            bad = ["", "01234567", "1234567", "+1234567890123456", "++919876543210", "91abc12345", "++12345678"]
            for phone in bad:
                with self.assertRaises(ValueError, msg=phone):
                    server._create_lead(conn, tid, {"phone": phone})
        self.assertEqual(self.request("POST", "/api/assets", {"tenant_id":tid,"name":"bad","file_data":"%%%"}, admin)["status"], 400)
        self.assertEqual(self.request("POST", "/api/assets", {"tenant_id":tid,"name":"empty","file_data":""}, admin)["status"], 201)

    def _admin_cookie(self):
        setup = self.request("POST", "/api/setup", {"email":"root@example.test", "name":"Root", "password":"p"*16})
        secret, uid = setup["json"]["secret"], setup["json"]["user_id"]
        complete = self.request("POST", "/api/setup/complete", {"user_id":uid,"otp":totp_code(secret)})
        return complete["headers"]["Set-Cookie"].split(";",1)[0]

    def _create_tenant(self, admin):
        response = self.request("POST", "/api/tenants", {"name":"Pilot","admin_email":"tenant@example.test","admin_password":"q"*16}, admin)
        self.assertEqual(response["status"], 201)
        return response["json"]["tenant"]["id"]

    def test_google_webhook_auth_and_retry_idempotency(self):
        admin = self._admin_cookie()
        tid = self._create_tenant(admin)
        with db.session() as conn:
            tenant = conn.execute("SELECT id,google_webhook_key FROM tenants LIMIT 1").fetchone()
            conn.execute("UPDATE tenants SET google_webhook_key='test-key' WHERE id=?", (tenant["id"],))
            tid = tenant["id"]
        payload = {"lead_id":"g-1", "user_column_data":[{"column_id":"phone_number","string_value":"+919876543210"}]}
        query = urlencode({"tenant_id":tid,"key":"wrong"})
        self.assertEqual(self.request("POST", "/webhooks/google-ads", payload, query=query)["status"], 403)
        query = urlencode({"tenant_id":tid,"key":"test-key"})
        first = self.request("POST", "/webhooks/google-ads", payload, query=query)
        second = self.request("POST", "/webhooks/google-ads", payload, query=query)
        self.assertEqual(first["status"], 201)
        self.assertEqual(second["json"]["lead_id"], first["json"]["lead_id"])
        with db.session() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM leads WHERE tenant_id=?", (tid,)).fetchone()[0], 1)
        self.assertEqual(self.request("POST", "/webhooks/google-ads", {"lead_id":"g-2","user_column_data":[{"column_id":"phone_number","string_value":"+12345678"}]}, query=query)["status"], 201)

    def test_ten_tenant_demo_capacity_and_meeting_boundaries(self):
        admin = self._admin_cookie()
        tenant_ids = []
        for i in range(10):
            response = self.request("POST", "/api/tenants", {"name":f"Pilot {i}","admin_email":f"tenant{i}@example.test","admin_password":"q"*16}, admin)
            self.assertEqual(response["status"], 201)
            tenant_ids.append(response["json"]["tenant"]["id"])
        with db.session() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0], 10)
        self.assertEqual(self.request("PUT", f"/api/tenants/{tenant_ids[0]}", {"timezone":"Mars/Olympus"}, admin)["status"], 400)
        lead = self.request("POST", "/api/leads", {"tenant_id":tenant_ids[0],"phone":"+919876543210","name":"Boundary Lead"}, admin)
        lead_id = lead["json"]["lead"]["id"]
        self.assertEqual(self.request("POST", f"/api/leads/{lead_id}/outcome", {"outcome":"Agreed"}, admin)["status"], 200)
        start = datetime.now(timezone.utc) + timedelta(days=1)
        for end in (start, start-timedelta(minutes=1), start+timedelta(hours=9)):
            result = self.request("POST", f"/api/leads/{lead_id}/schedule", {"start":start.isoformat(),"end":end.isoformat()}, admin)
            self.assertEqual(result["status"], 400)
        distant = start + timedelta(days=731)
        result = self.request("POST", f"/api/leads/{lead_id}/schedule", {"start":distant.isoformat(),"end":(distant+timedelta(hours=1)).isoformat()}, admin)
        self.assertEqual(result["status"], 400)

    def test_body_size_and_bad_content_length(self):
        raw = b"{}"
        env = {"CONTENT_LENGTH": str(server.MAX_UPLOAD_BYTES*2 + 1024*1024 + 1), "wsgi.input": io.BytesIO(raw)}
        with self.assertRaises(OverflowError):
            server._json_body(env)
        with self.assertRaises(ValueError):
            server._json_body({"CONTENT_LENGTH":"x", "wsgi.input":io.BytesIO(b"")})


if __name__ == "__main__":
    unittest.main()
