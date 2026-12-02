import os
import sys
import json
import time
import secrets
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from deploy.gateway_production_server import (
    ProductionDatabase as Database,
    GatewayHandler,
    GatewayHTTPServer,
)
from deploy.gateway_service import GatewayService
from deploy.asgi_app import build_asgi_app


class TestIOSShortcut(unittest.TestCase):
    def setUp(self):
        self.db_path = f"tmp_test_shortcut_{secrets.token_hex(6)}.db"
        self.db = Database(self.db_path)
        self.admin_sec = "test_owner_secret_shortcut"
        self.service = GatewayService(self.db, lambda: self.admin_sec)

        self.token_locked = "tok_locked_" + secrets.token_hex(8)
        self.token_unlocked = "tok_unlocked_" + secrets.token_hex(8)
        self.token_revoked = "tok_revoked_" + secrets.token_hex(8)

        now = time.time()
        with self.db.get_conn() as conn:
            conn.execute(
                """INSERT INTO devices (device_id, computer_name, public_key_hex, device_secret_hash, status, created_at, last_seen_at, locked, pin_ready)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("dev_locked_01", "Office-PC", "pub_l", "hash_l", "ACTIVE", now - 3600, now - 5, 1, 1),
            )
            conn.execute(
                """INSERT INTO devices (device_id, computer_name, public_key_hex, device_secret_hash, status, created_at, last_seen_at, locked, pin_ready)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("dev_unlocked_02", "Home-PC", "pub_u", "hash_u", "ACTIVE", now - 3600, now - 5, 0, 1),
            )
            conn.execute(
                """INSERT INTO devices (device_id, computer_name, public_key_hex, device_secret_hash, status, created_at, last_seen_at, locked, pin_ready)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("dev_revoked_03", "Old-PC", "pub_r", "hash_r", "REVOKED", now - 7200, now - 7200, 1, 0),
            )

            conn.execute(
                "INSERT INTO mobile_sessions (session_token, device_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (self.token_locked, "dev_locked_01", now - 100, 0),
            )
            conn.execute(
                "INSERT INTO mobile_sessions (session_token, device_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (self.token_unlocked, "dev_unlocked_02", now - 100, 0),
            )
            conn.execute(
                "INSERT INTO mobile_sessions (session_token, device_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (self.token_revoked, "dev_revoked_03", now - 100, 0),
            )
            conn.commit()

    def tearDown(self):
        try:
            del self.db
        except Exception:
            pass
        for suffix in ("", "-wal", "-shm"):
            p = Path(self.db_path + suffix)
            if p.exists():
                try:
                    p.unlink()
                except Exception:
                    pass

    def test_shortcut_toggle_locked_to_unlock(self):
        status, data = self.service.trigger_shortcut(
            "dev_locked_01", "toggle", None, self.token_locked, {"action": "toggle"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["requested_action"], "toggle")
        self.assertEqual(data["resolved_action"], "unlock")
        self.assertTrue(data["previous_locked"])
        self.assertIn("Kilid açılır", data["message"])

        with self.db.get_conn() as conn:
            row = conn.execute(
                "SELECT action, status FROM commands WHERE command_id = ?",
                (data["command_id"],),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["action"], "unlock")
            self.assertEqual(row["status"], "pending")

    def test_shortcut_toggle_unlocked_to_lock(self):
        status, data = self.service.trigger_shortcut(
            "dev_unlocked_02", "toggle", None, self.token_unlocked, {"action": "toggle"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["requested_action"], "toggle")
        self.assertEqual(data["resolved_action"], "lock")
        self.assertFalse(data["previous_locked"])
        self.assertIn("kilidlənir", data["message"])

    def test_shortcut_explicit_lock_and_unlock(self):
        st_lock, d_lock = self.service.trigger_shortcut(
            "dev_locked_01", "lock", None, self.token_locked, {"action": "lock"}
        )
        self.assertEqual(st_lock, 200)
        self.assertEqual(d_lock["resolved_action"], "lock")

        st_unlock, d_unlock = self.service.trigger_shortcut(
            "dev_unlocked_02", "unlock", None, self.token_unlocked, {"action": "unlock"}
        )
        self.assertEqual(st_unlock, 200)
        self.assertEqual(d_unlock["resolved_action"], "unlock")

        st_def, d_def = self.service.trigger_shortcut(
            "dev_locked_01", None, None, self.token_locked, {}
        )
        self.assertEqual(st_def, 200)
        self.assertEqual(d_def["requested_action"], "toggle")
        self.assertEqual(d_def["resolved_action"], "unlock")

    def test_shortcut_invalid_action_rejected(self):
        status, data = self.service.trigger_shortcut(
            "dev_locked_01", "reboot", None, self.token_locked, {"action": "reboot"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(data["error"], "E_INVALID_ACTION")

    def test_shortcut_zero_pin_enforced(self):
        status, data = self.service.trigger_shortcut(
            "dev_locked_01", "unlock", None, self.token_locked, {"action": "unlock", "pin": "1234"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(data["error"], "E_CREDENTIAL_NOT_PERMITTED")

    def test_shortcut_auth_and_idor_enforced(self):
        st_no_tok, d_no_tok = self.service.trigger_shortcut(
            "dev_locked_01", "toggle", None, None, {"action": "toggle"}
        )
        self.assertEqual(st_no_tok, 403)
        self.assertEqual(d_no_tok["error"], "E_TENANT_IDOR_FORBIDDEN")

        st_idor, d_idor = self.service.trigger_shortcut(
            "dev_locked_01", "toggle", None, self.token_unlocked, {"action": "toggle"}
        )
        self.assertEqual(st_idor, 403)
        self.assertEqual(d_idor["error"], "E_TENANT_IDOR_FORBIDDEN")

    def test_shortcut_revoked_device_rejected(self):
        status, data = self.service.trigger_shortcut(
            "dev_revoked_03", "toggle", None, self.token_revoked, {"action": "toggle"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "E_DEVICE_NOT_ACTIVE")

    def test_shortcut_http_endpoints_and_mobile_ui(self):
        prev_db = GatewayHandler.db
        GatewayHandler.db = self.db
        server = GatewayHTTPServer(("127.0.0.1", 0), GatewayHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. POST /devices/{id}/shortcut (boş body -> default toggle)
            req1 = urllib.request.Request(
                f"http://127.0.0.1:{port}/devices/dev_locked_01/shortcut",
                data=b"",
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.token_locked}",
                    "Content-Length": "0",
                },
            )
            with urllib.request.urlopen(req1, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body1 = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body1["resolved_action"], "unlock")

            # 2. POST /shortcut/trigger
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{port}/shortcut/trigger",
                data=json.dumps({"device_id": "dev_unlocked_02", "action": "toggle"}).encode("utf-8"),
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.token_unlocked}",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req2, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body2 = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body2["resolved_action"], "lock")

            # 3. GET /mobile UI check
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/mobile", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("shortcutBtn", html)
                self.assertIn("shortcutModalOverlay", html)
                self.assertIn("openShortcutModal", html)
                self.assertIn("/shortcut", html)

                import re, shutil, subprocess, tempfile
                node_bin = shutil.which("node")
                if node_bin:
                    scripts = re.findall(r"<script(?:\s+[^>]*)?>(.*?)</script>", html, flags=re.S)
                    for sc in scripts:
                        if not sc.strip():
                            continue
                        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                            tf.write(sc)
                            tf_path = tf.name
                        try:
                            chk = subprocess.run([node_bin, "--check", tf_path], capture_output=True, text=True)
                            self.assertEqual(chk.returncode, 0, f"JS syntax error: {chk.stderr}")
                        finally:
                            os.unlink(tf_path)
        finally:
            server.shutdown()
            server.server_close()
            GatewayHandler.db = prev_db

    def test_shortcut_asgi_route(self):
        from starlette.testclient import TestClient

        app = build_asgi_app(self.service)
        with TestClient(app) as client:
            # Boş body -> toggle
            r1 = client.post(
                "/devices/dev_locked_01/shortcut",
                headers={"Authorization": f"Bearer {self.token_locked}"},
            )
            self.assertEqual(r1.status_code, 200)
            j1 = r1.json()
            self.assertEqual(j1["resolved_action"], "unlock")

            # /shortcut/trigger
            r2 = client.post(
                "/shortcut/trigger",
                json={"device_id": "dev_unlocked_02", "action": "toggle"},
                headers={"Authorization": f"Bearer {self.token_unlocked}"},
            )
            self.assertEqual(r2.status_code, 200)
            j2 = r2.json()
            self.assertEqual(j2["resolved_action"], "lock")

    def test_account_unified_shortcut_token_and_target_by_name(self):
        import hashlib
        from starlette.testclient import TestClient

        now = time.time()
        acct_sess = "acctsess_test_" + secrets.token_hex(8)
        acct_sess_hash = hashlib.sha256(acct_sess.encode("utf-8")).hexdigest()
        other_sess = "acctsess_other_" + secrets.token_hex(8)
        other_sess_hash = hashlib.sha256(other_sess.encode("utf-8")).hexdigest()

        with self.db.get_conn() as conn:
            conn.execute(
                "INSERT INTO user_accounts (account_id, email, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                ("acct_u1", "u1@example.com", "00" * 16, "11" * 32, now),
            )
            conn.execute(
                "INSERT INTO user_accounts (account_id, email, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                ("acct_u2", "u2@example.com", "00" * 16, "22" * 32, now),
            )
            conn.execute(
                "INSERT INTO account_sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)",
                (acct_sess_hash, "acct_u1", now + 86400),
            )
            conn.execute(
                "INSERT INTO account_sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)",
                (other_sess_hash, "acct_u2", now + 86400),
            )
            conn.execute(
                "INSERT INTO account_devices (device_id, account_id) VALUES (?, ?)",
                ("dev_locked_01", "acct_u1"),
            )
            conn.execute(
                "INSERT INTO account_devices (device_id, account_id) VALUES (?, ?)",
                ("dev_unlocked_02", "acct_u1"),
            )
            conn.execute(
                """INSERT INTO devices (device_id, computer_name, public_key_hex, device_secret_hash, status, created_at, last_seen_at, locked, pin_ready)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("dev_other_99", "Secret-PC", "pub_99", "hash_99", "ACTIVE", now - 100, now - 5, 1, 1),
            )
            conn.execute(
                "INSERT INTO account_devices (device_id, account_id) VALUES (?, ?)",
                ("dev_other_99", "acct_u2"),
            )
            conn.commit()

        app = build_asgi_app(self.service)
        with TestClient(app) as client:
            # 1. Vahid daimi hesab shortcut tokeni yaradılır
            rt1 = client.post(
                "/accounts/shortcut-token",
                json={},
                headers={"Authorization": f"Bearer {acct_sess}"},
            )
            self.assertEqual(rt1.status_code, 200)
            wksc_token = rt1.json()["shortcut_token"]
            self.assertTrue(wksc_token.startswith("wksc_"))

            # 2. Təkrar sorğuda mövcud token ləğv olunmur
            rt2 = client.post(
                "/accounts/shortcut-token",
                json={},
                headers={"Authorization": f"Bearer {acct_sess}"},
            )
            self.assertEqual(rt2.status_code, 200)
            self.assertTrue(rt2.json()["has_token"])
            self.assertNotIn("shortcut_token", rt2.json())

            # 3. Eyni BİR wksc_ tokeni ilə Office-PC (case-insensitive) və Home-PC idarə olunur
            r_pc1 = client.post(
                "/shortcut/trigger",
                json={"target": "office-pc", "action": "toggle"},
                headers={"Authorization": f"Bearer {wksc_token}"},
            )
            self.assertEqual(r_pc1.status_code, 200)
            j_pc1 = r_pc1.json()
            self.assertEqual(j_pc1["device_id"], "dev_locked_01")
            self.assertEqual(j_pc1["resolved_action"], "unlock")

            r_pc2 = client.post(
                "/shortcut/trigger",
                json={"target": "Home-PC", "action": "toggle"},
                headers={"Authorization": f"Bearer {wksc_token}"},
            )
            self.assertEqual(r_pc2.status_code, 200)
            j_pc2 = r_pc2.json()
            self.assertEqual(j_pc2["device_id"], "dev_unlocked_02")
            self.assertEqual(j_pc2["resolved_action"], "lock")

            # 4. Başqa hesabın PC adına icazə verilmir (404 / izolyasiya)
            r_other = client.post(
                "/shortcut/trigger",
                json={"target": "Secret-PC", "action": "toggle"},
                headers={"Authorization": f"Bearer {wksc_token}"},
            )
            self.assertEqual(r_other.status_code, 404)
            self.assertEqual(r_other.json()["error"], "E_DEVICE_NOT_FOUND")

            # 5. Token yeniləndikdə (rotate) köhnəsi rədd edilir, yenisi işləyir
            rt_rot = client.post(
                "/accounts/shortcut-token",
                json={"rotate": True},
                headers={"Authorization": f"Bearer {acct_sess}"},
            )
            self.assertEqual(rt_rot.status_code, 200)
            new_wksc = rt_rot.json()["shortcut_token"]
            self.assertNotEqual(new_wksc, wksc_token)

            r_old = client.post(
                "/shortcut/trigger",
                json={"target": "Office-PC", "action": "toggle"},
                headers={"Authorization": f"Bearer {wksc_token}"},
            )
            self.assertEqual(r_old.status_code, 403)

            r_new = client.post(
                "/shortcut/trigger",
                json={"target": "Office-PC", "action": "toggle"},
                headers={"Authorization": f"Bearer {new_wksc}"},
            )
            self.assertEqual(r_new.status_code, 200)


if __name__ == "__main__":
    unittest.main()
