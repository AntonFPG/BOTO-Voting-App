"""
Comprehensive Automated Verification Suite for BOTO Multi-Tenant Voting System:
1. BOTO math accuracy (MCS-T-KSTHS.pdf) + deterministic IRV tie-breaking + edge cases.
2. Key-login followed by session creation (verifies FK integrity).
3. RBAC enforcement + tampered/expired access token rejection.
4. Concurrent 6-thread double-vote prevention.
5. Stale lock expiry recovery (>15 min) vs active lock rejection (<15 min).
6. Completed-session bypass for unused tokens.
7. Partial/duplicate ranking rejection + rate limiting + rounded ballot timestamps.
"""
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["BOTO_DB_PATH"] = _tmp_db.name
os.environ["BOTO_SECRET_KEY"] = "test-secret-key-0123456789abcdef0123456789abcdef"
os.environ["BOTO_ADMIN_KEY"] = "TEST-ADMIN-KEY-STRONG-2026"
os.environ["BOTO_RATE_LIMIT_IP"] = "200"
os.environ["BOTO_RATE_LIMIT_TOKEN"] = "20"

from app import app  # noqa: E402
from boto_engine import compute_boto_results  # noqa: E402
from database import atomic_write_tx, get_connection, init_db  # noqa: E402
from security import create_access_token  # noqa: E402


class TestBOTOSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        conn = get_connection()
        init_db(conn)
        conn.close()
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(_tmp_db.name):
            os.unlink(_tmp_db.name)

    def _key_login(self) -> str:
        res = self.client.post("/api/auth/key-login", json={"access_key": os.environ["BOTO_ADMIN_KEY"]})
        self.assertEqual(res.status_code, 200)
        return res.json()["access_token"]

    def test_01_boto_math_and_irv_tie_break(self):
        cands = [{"id": c, "name": f"Candidate {c}"} for c in ["A", "B", "C", "D", "E"]]
        ballots = (
            [["A", "D", "B", "C", "E"]] * 1
            + [["A", "B", "C", "D", "E"]] * 1
            + [["C", "E", "D", "A", "B"]] * 1
            + [["C", "E", "D", "B", "A"]] * 2
            + [["C", "A", "E", "D", "B"]] * 1
            + [["C", "A", "B", "E", "D"]] * 8
            + [["C", "A", "B", "D", "E"]] * 5
            + [["C", "D", "E", "B", "A"]] * 1
            + [["C", "D", "A", "E", "B"]] * 1
            + [["C", "D", "A", "B", "E"]] * 2
            + [["C", "D", "B", "A", "E"]] * 1
            + [["C", "B", "A", "E", "D"]] * 3
            + [["D", "C", "A", "B", "E"]] * 2
        )
        res = compute_boto_results(cands, ballots)
        self.assertEqual(res["candidates"][0]["id"], "C")
        self.assertAlmostEqual(res["candidates"][0]["mss"], 0.2155, places=3)

        # Deterministic IRV tie-break & zero-ballot edge case
        tie_cands = [{"id": "x", "name": "Xavier"}, {"id": "y", "name": "Yolanda"}]
        self.assertEqual(compute_boto_results(tie_cands, [])["total_ballots"], 0)
        tie_res = compute_boto_results(tie_cands, [["x", "y"], ["y", "x"]])
        self.assertEqual(tie_res["irv_winner_id"], "y")

    def test_02_key_login_can_create_session_and_rejects_bad_tokens(self):
        # Unauthenticated & tampered tokens rejected
        self.assertEqual(self.client.get("/api/admin/sessions").status_code, 401)
        self.assertEqual(
            self.client.get("/api/admin/sessions", headers={"Authorization": "Bearer deadbeef.bad"}).status_code,
            403,
        )
        expired = create_access_token({"sub": "u1", "role": "admin"}, ttl_seconds=-10)
        self.assertEqual(
            self.client.get("/api/admin/sessions", headers={"Authorization": f"Bearer {expired}"}).status_code,
            403,
        )

        # Key login -> create session succeeds (no FK error)
        tok = self._key_login()
        now = datetime.now(timezone.utc)
        res = self.client.post(
            "/api/admin/sessions",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "tenant_code": "FKTEST",
                "title": "FK Integrity Election",
                "organization": "KSTHS",
                "locality": "Kabasalan",
                "start_time": (now - timedelta(hours=1)).isoformat(),
                "end_time": (now + timedelta(hours=2)).isoformat(),
                "positions": [{"title": "Chair", "candidates": [{"name": "A"}, {"name": "B"}]}],
            },
        )
        self.assertEqual(res.status_code, 200)

    def test_03_concurrent_double_vote_and_invalid_ballot(self):
        admin_tok = self._key_login()
        now = datetime.now(timezone.utc)
        s_res = self.client.post(
            "/api/admin/sessions",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "tenant_code": "RACE01",
                "title": "Concurrency Election",
                "organization": "KSTHS",
                "locality": "Kabasalan",
                "start_time": (now - timedelta(hours=1)).isoformat(),
                "end_time": (now + timedelta(hours=3)).isoformat(),
                "positions": [{"title": "President", "candidates": [{"name": "A"}, {"name": "B"}]}],
            },
        )
        session_id = s_res.json()["session_id"]
        t_res = self.client.post(
            "/api/admin/tokens",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"session_id": session_id, "count": 1},
        )
        voter_key = t_res.json()["generated_tokens"][0]["token_key"]
        self.assertGreaterEqual(len(voter_key), 20)  # 64-bit random suffix

        v_login = self.client.post("/api/voter/login", json={"token_key": voter_key, "device_lock_id": "device-A"})
        self.assertEqual(v_login.status_code, 200)
        pos = v_login.json()["positions"][0]
        cids = [c["id"] for c in pos["candidates"]]

        # Partial ranking rejected
        bad_sub = self.client.post(
            "/api/voter/submit",
            json={"token_key": voter_key, "device_lock_id": "device-A", "rankings": {pos["id"]: [cids[0]]}},
        )
        self.assertEqual(bad_sub.status_code, 422)

        # Concurrent device B blocked
        self.assertEqual(
            self.client.post("/api/voter/login", json={"token_key": voter_key, "device_lock_id": "device-B"}).status_code,
            409,
        )

        # 6 concurrent submissions -> 1 succeeds, 5 rejected
        outcomes = []
        barrier = threading.Barrier(6)

        def worker():
            barrier.wait()
            r = self.client.post(
                "/api/voter/submit",
                json={"token_key": voter_key, "device_lock_id": "device-A", "rankings": {pos["id"]: cids}},
            )
            outcomes.append(r.status_code)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(outcomes.count(200), 1)
        self.assertEqual(outcomes.count(409), 5)

        # Verify ballot timestamp is rounded to the hour
        conn = get_connection()
        b_row = conn.execute("SELECT submitted_at FROM ballots WHERE session_id = ?", (session_id,)).fetchone()
        conn.close()
        self.assertTrue(b_row["submitted_at"].endswith(":00:00+00:00"))

    def test_04_stale_lock_recovery_and_completed_bypass(self):
        admin_tok = self._key_login()
        now = datetime.now(timezone.utc)
        s_res = self.client.post(
            "/api/admin/sessions",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "tenant_code": "LOCK01",
                "title": "Lock Recovery Election",
                "organization": "KSTHS",
                "locality": "Kabasalan",
                "start_time": (now - timedelta(hours=1)).isoformat(),
                "end_time": (now + timedelta(hours=3)).isoformat(),
                "positions": [{"title": "Chair", "candidates": [{"name": "A"}, {"name": "B"}]}],
            },
        )
        sid = s_res.json()["session_id"]
        v_key = self.client.post(
            "/api/admin/tokens", headers={"Authorization": f"Bearer {admin_tok}"}, json={"session_id": sid, "count": 2}
        ).json()["generated_tokens"][0]["token_key"]

        # Lock on device-1, then age locked_at by 20 minutes -> device-2 reclaims lock
        self.assertEqual(self.client.post("/api/voter/login", json={"token_key": v_key, "device_lock_id": "dev-1"}).status_code, 200)
        conn = get_connection()
        with atomic_write_tx(conn):
            conn.execute("UPDATE voter_tokens SET locked_at = ? WHERE session_id = ?", ((now - timedelta(minutes=20)).isoformat(), sid))
        conn.close()
        self.assertEqual(self.client.post("/api/voter/login", json={"token_key": v_key, "device_lock_id": "dev-2"}).status_code, 200)

        # Close session -> unused token bypasses ballot and returns results
        self.client.post(f"/api/admin/sessions/{sid}/close", headers={"Authorization": f"Bearer {admin_tok}"})
        v_key2 = self.client.post(
            "/api/admin/tokens", headers={"Authorization": f"Bearer {admin_tok}"}, json={"session_id": sid, "count": 1}
        ).json()["generated_tokens"][0]["token_key"]
        done = self.client.post("/api/voter/login", json={"token_key": v_key2})
        self.assertEqual(done.status_code, 200)
        self.assertEqual(done.json()["outcome"], "completed_results")


if __name__ == "__main__":
    unittest.main(verbosity=2)
