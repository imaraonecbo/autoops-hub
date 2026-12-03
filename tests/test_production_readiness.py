import json
import unittest
from unittest.mock import MagicMock, patch

import backend.main as app_module


class ProductionReadinessTests(unittest.IsolatedAsyncioTestCase):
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
