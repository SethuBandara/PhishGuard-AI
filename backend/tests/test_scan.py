
from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_health_check():
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_scan_valid_url():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "https://www.example.com/login",
            "language": "en"
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert "normalized_url" in data
    assert "features" in data
    assert data["features"]["has_https"] == 1
    assert data["features"]["suspicious_keyword_count"] >= 1


def test_scan_empty_url():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "",
            "language": "en"
        }
    )

    assert response.status_code == 422


def test_scan_invalid_scheme():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "ftp://example.com",
            "language": "en"
        }
    )

    assert response.status_code == 400


def test_scan_invalid_language():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "https://example.com",
            "language": "fr"
        }
    )

    assert response.status_code == 422
