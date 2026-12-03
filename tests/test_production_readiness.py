import json
import unittest
from unittest.mock import MagicMock, patch

import backend.main as app_module
from fastapi import HTTPException
from starlette.responses import Response
from unittest.mock import AsyncMock


class ProductionReadinessTests(unittest.IsolatedAsyncioTestCase):
    async def test_signup_refuses_to_send_production_confirmation_to_staging(self):
        with (
            patch.dict(app_module.os.environ, {"PUBLIC_APP_URL": ""}),
            patch.object(app_module, "_supabase_auth_call", new=AsyncMock()) as auth_call,
        ):
            with self.assertRaises(HTTPException) as raised:
                await app_module.auth_signup(
                    {"email": "customer@example.com", "password": "secure-password-123"},
                    Response(),
                )

        self.assertEqual(raised.exception.status_code, 503)
        auth_call.assert_not_awaited()

    async def test_signup_requires_explicit_production_public_url(self):
        with (
            patch.dict(app_module.os.environ, {"PUBLIC_APP_URL": ""}),
            patch.object(app_module, "_supabase_auth_call", new=AsyncMock()) as auth_call,
        ):
            with self.assertRaises(HTTPException) as raised:
                await app_module.auth_signup(
                    {"email": "customer@example.com", "password": "secure-password-123"},
                    Response(),
                )

        self.assertEqual(raised.exception.status_code, 503)
        auth_call.assert_not_awaited()

    async def test_liveness_does_not_depend_on_database(self):
        with patch.object(app_module, "supabase", None):
            response = await app_module.liveness_check()

        self.assertEqual(response, {"status": "ok"})

    async def test_readiness_returns_503_when_database_is_not_configured(self):
        with patch.object(app_module, "supabase", None):
            response = await app_module.health_check()

        self.assertEqual(response.status_code, 503)
        payload = json.loads(response.body)
        self.assertEqual(payload["status"], "degraded")
        self.assertFalse(payload["database_configured"])
        self.assertFalse(payload["database_reachable"])

    async def test_readiness_returns_503_when_database_query_fails(self):
        fake_db = MagicMock()
        fake_db.table.return_value.select.return_value.limit.return_value.execute.side_effect = RuntimeError(
            "simulated database connection failure"
        )
        with patch.object(app_module, "supabase", fake_db):
            response = await app_module.health_check()

        self.assertEqual(response.status_code, 503)
        payload = json.loads(response.body)
        self.assertEqual(payload["status"], "degraded")
        self.assertTrue(payload["database_configured"])
        self.assertFalse(payload["database_reachable"])

    async def test_readiness_returns_200_when_database_query_succeeds(self):
        fake_db = MagicMock()
        fake_db.table.return_value.select.return_value.limit.return_value.execute.return_value.data = []
        with patch.object(app_module, "supabase", fake_db):
            response = await app_module.health_check()

        self.assertEqual(response.status_code, 200)
        payload = json.loads(response.body)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["database_configured"])
        self.assertTrue(payload["database_reachable"])


if __name__ == "__main__":
    unittest.main()
