import pytest
from fastapi.testclient import TestClient
from main import app, API_SECRET_KEY, mask_sensitive_data, validate_safe_url

client = TestClient(app)
HEADERS = {"X-API-Key": API_SECRET_KEY}


def test_unauthorized_api_call_blocked():
    res = client.post("/scan", json={"text": "Email: test@example.com"})
    assert res.status_code == 401


def test_authorized_api_call_works():
    res = client.post("/scan", headers=HEADERS, json={"text": "Email: test@example.com"})
    assert res.status_code == 200
    assert "[EMAIL]" in res.json()["masked_text"]


def test_pii_redaction_and_zero_leakage():
    sample = (
        "Email: jahanvi@example.com, Phone: +91 9876543210, "
        "Aadhaar: 1234 5678 9012, PAN: ABCDE1234F, DOB: 14/02/2005"
    )
    masked = mask_sensitive_data(sample)
    assert "jahanvi@example.com" not in masked
    assert "9876543210" not in masked
    assert "1234 5678 9012" not in masked
    assert "ABCDE1234F" not in masked
    assert "14/02/2005" not in masked


def test_ssrf_blocks_private_urls():
    for bad_url in ["http://127.0.0.1:8000", "http://localhost:3000", "http://192.168.1.1", "file:///etc/passwd"]:
        with pytest.raises(ValueError):
            validate_safe_url(bad_url)