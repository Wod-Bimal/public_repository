import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.database import engine
from app.main import app
from app.database import create_tables
import repo_scanner


class ScanApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        create_tables()
        cls.client = TestClient(app)

    def test_health_endpoint(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    @patch("app.main.repo_scanner.scan_dependencies")
    @patch("app.main.repo_scanner.scan_secrets")
    @patch("app.main.repo_scanner.resolve_gitleaks")
    def test_scan_is_persisted_and_can_be_retrieved(
        self, resolve_gitleaks, scan_secrets, scan_dependencies
    ):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            (repository / ".git").mkdir()
            resolve_gitleaks.return_value = "gitleaks"
            scan_secrets.return_value = [
                repo_scanner.Finding(
                    scanner="gitleaks",
                    severity="high",
                    title="Generic API Key",
                    details={"file": "config.py", "line": 12},
                )
            ]
            scan_dependencies.return_value = ([], [])

            response = self.client.post("/scan", json={"repo": str(repository)})

        self.assertEqual(response.status_code, 201)
        payload = response.json()
        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["findings"][0]["title"], "Generic API Key")

        retrieved = self.client.get(f"/scans/{payload['id']}")
        self.assertEqual(retrieved.status_code, 200)
        self.assertEqual(retrieved.json()["findings"][0]["scanner"], "gitleaks")

    def test_scan_rejects_non_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            response = self.client.post("/scan", json={"repo": directory})

        self.assertEqual(response.status_code, 422)
        self.assertIn("not a Git repository", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
