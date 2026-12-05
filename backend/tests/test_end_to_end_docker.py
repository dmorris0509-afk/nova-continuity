import os
import requests
import pytest

@pytest.mark.skipif(os.getenv("RUN_E2E") is None, reason="Run against the Compose stack with RUN_E2E=1")
def test_end_to_end_against_docker():
    base = os.getenv("NOVA_BASE_URL", "http://localhost:8000")
    token = os.getenv("NOVA_E2E_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    health = requests.get(base + "/health", timeout=10)
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    unauthorized = requests.get(base + "/events", timeout=10)
    assert unauthorized.status_code == 401
    authorized = requests.get(base + "/events", headers=headers, timeout=10)
    assert authorized.status_code == 200
