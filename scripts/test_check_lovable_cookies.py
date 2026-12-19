#!/usr/bin/env python3
"""Unit tests for check_lovable_cookies.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_lovable_cookies as lcc  # noqa: E402
from proxy_pool import ProxyPool  # noqa: E402


class TestLovableCookieParsing(unittest.TestCase):
    def test_parse_json_list(self) -> None:
        raw = json.dumps(
            [
                {
                    "domain": ".lovable.dev",
                    "name": "__session",
                    "value": "eyJ.abc.def",
                    "expirationDate": 9999999999,
                },
                {
                    "domain": ".example.com",
                    "name": "other",
                    "value": "ignored",
                },
            ]
        )
        cookies, expired = lcc.load_cookies_from_text(raw)
        self.assertEqual(cookies, {"__session": "eyJ.abc.def"})
        self.assertFalse(expired)

    def test_parse_netscape(self) -> None:
        raw = (
            "# Netscape HTTP Cookie File\n"
            "#HttpOnly_.lovable.dev\tTRUE\t/\tTRUE\t1000\t__session\tval1\n"
            ".gptengineer.app\tTRUE\t/\tTRUE\t9999999999\tlovable_session\tval2\n"
            ".google.com\tTRUE\t/\tTRUE\t9999999999\tNID\tignored\n"
        )
        cookies, expired = lcc.load_cookies_from_text(raw)
        self.assertEqual(cookies, {"__session": "val1", "lovable_session": "val2"})
        self.assertTrue(expired)

    def test_parse_header_string(self) -> None:
        raw = "Cookie: __session=eyJ.a.b; cf_clearance=cf456"
        cookies, expired = lcc.load_cookies_from_text(raw)
        self.assertEqual(cookies, {"__session": "eyJ.a.b", "cf_clearance": "cf456"})
        self.assertFalse(expired)


class TestLovableSessionCheck(unittest.TestCase):
    def test_missing_session_token_not_loginable(self) -> None:
        res = lcc.check_cookie_session({"USER_COUNTRY": "US"}, "no_tok.txt")
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "missing_session_token")

    @patch("check_lovable_cookies._get_session")
    def test_valid_workspaces_and_plan(self, mock_get_session: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.json.return_value = {
            "workspaces": [
                {"id": "ws1", "name": "Personal", "plan": "free", "owner_email": "dev@lovable.dev"},
                {"id": "ws2", "name": "Agency", "plan": "pro"},
            ]
        }
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        mock_get_session.return_value = mock_session

        res = lcc.check_cookie_session({"__session": "eyJ.a.b"}, "pro.json")
        self.assertTrue(res.valid)
        self.assertEqual(res.status, "valid")
        self.assertEqual(res.plan, "lovable_pro")
        self.assertEqual(res.workspace_count, 2)
        self.assertEqual(res.email, "dev@lovable.dev")

    @patch("check_lovable_cookies._get_session")
    def test_unauthorized_401_marked_dead(self, mock_get_session: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 401
        mock_resp.headers = {}
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        mock_get_session.return_value = mock_session

        res = lcc.check_cookie_session({"__session": "expired"}, "dead.txt")
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "unauthorized")

    @patch("check_lovable_cookies._get_session")
    def test_streaming_results_dir_during_parallel_run(
        self, mock_get_session: MagicMock
    ) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.json.return_value = [{"id": "ws1", "plan": "teams", "credits": 250}]
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        mock_get_session.return_value = mock_session

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            f1 = tmp_path / "l1.json"
            f2 = tmp_path / "l2.json"
            f1.write_text(json.dumps({"__session": "tok1"}), encoding="utf-8")
            f2.write_text(json.dumps({"__session": "tok2"}), encoding="utf-8")
            results_dir = tmp_path / "results"

            results = lcc.check_files_parallel(
                [f1, f2],
                workers=2,
                results_dir=results_dir,
            )
            self.assertEqual(len(results), 2)
            self.assertTrue(all(r.valid for r in results))
            self.assertTrue((results_dir / "active" / "lovable_teams" / "l1.json").is_file())
            self.assertTrue((results_dir / "active" / "lovable_teams" / "l2.json").is_file())
            self.assertTrue((results_dir / "categorised" / "200-500" / "l1.json").is_file())
            self.assertTrue((results_dir / "categorised" / "200-500" / "l2.json").is_file())

    def test_categorise_points_buckets(self) -> None:
        self.assertEqual(lcc.categorise_points(0), "0-10")
        self.assertEqual(lcc.categorise_points(9.5), "0-10")
        self.assertEqual(lcc.categorise_points(10), "10-100")
        self.assertEqual(lcc.categorise_points(99), "10-100")
        self.assertEqual(lcc.categorise_points(100), "100-200")
        self.assertEqual(lcc.categorise_points(199), "100-200")
        self.assertEqual(lcc.categorise_points(200), "200-500")
        self.assertEqual(lcc.categorise_points(499), "200-500")
        self.assertEqual(lcc.categorise_points(500), "500+")
        self.assertEqual(lcc.categorise_points(1200), "500+")
        self.assertEqual(lcc.categorise_points(None), "unknown")

    @patch("check_lovable_cookies._get_session")
    def test_credit_balance_endpoint_populates_points(
        self, mock_get_session: MagicMock
    ) -> None:
        ws_resp = MagicMock()
        ws_resp.status_code = 200
        ws_resp.headers = {}
        ws_resp.json.return_value = {
            "workspaces": [{"id": "ws-123", "plan": "free", "name": "My WS"}]
        }
        cb_resp = MagicMock()
        cb_resp.status_code = 200
        cb_resp.json.return_value = {
            "workspace_plan": "free",
            "total_remaining": 150,
            "daily_remaining": 5,
        }
        mock_session = MagicMock()
        mock_session.get.side_effect = [ws_resp, cb_resp]
        mock_get_session.return_value = mock_session

        res = lcc.check_cookie_session({"__session": "eyJ.a.b"}, "ws.json")
        self.assertTrue(res.valid)
        self.assertEqual(res.plan, "lovable_free")
        self.assertEqual(res.points, 150.0)
        self.assertEqual(lcc.categorise_points(res.points), "100-200")

    def test_proxy_pool_rotation(self) -> None:
        pool = ProxyPool(["http://1.1.1.1:8080", "http://2.2.2.2:8080"])
        p1 = pool.get()
        p2 = pool.get()
        self.assertNotEqual(p1, p2)
        pool.report_bad(p1)
        self.assertEqual(pool.size(), 1)


if __name__ == "__main__":
    unittest.main()
