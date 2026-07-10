# backend/tests/test_end_to_end_docker.py
import os
import time
import requests
import pytest

@pytest.mark.skipif(os.getenv("RUN_E2E") is None, reason="Run locally with RUN_E2E=1 or in CI with env")
def test_end_to_end_against_docker():
    base = "http://localhost:8000"
    url = base + "/cse/transition"
    payload = {"entity_type":"widget","action":"create","payload":{"x":5,"y":"ok"},"metadata":{}}
    r = requests.post(url, json=payload, timeout=10)
    assert r.status_code == 200
    body = r.json()
    assert "event_seq" in body
