
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.main import app
from app.core.exception_handlers import register_exception_handlers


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

def test_scan_rejects_extra_request_fields():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "https://example.com",
            "language": "en",
            "unexpected": "value",
        },
    )

    assert response.status_code == 422

    data = response.json()

    assert data["success"] is False
    assert data["error"]["code"] == "VALIDATION_ERROR"


def test_scan_rejects_missing_url():
    response = client.post(
        "/api/v1/scan",
        json={
            "language": "en",
        },
    )

    assert response.status_code == 422

    data = response.json()

    assert data["success"] is False
    assert data["error"]["code"] == "VALIDATION_ERROR"


def test_scan_invalid_url_has_standard_error_response():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "ftp://example.com",
            "language": "en",
        },
    )

    assert response.status_code == 400

    data = response.json()

    assert data["success"] is False
    assert data["error"]["code"] == "HTTP_400"
    assert "message" in data["error"]


def test_cors_allows_configured_frontend_origin():
    response = client.options(
        "/api/v1/scan",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"]
        == "http://localhost:5173"
    )


def test_cors_rejects_unconfigured_frontend_origin():
    response = client.options(
        "/api/v1/scan",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert (
        "access-control-allow-origin"
        not in response.headers
    )

def test_unknown_route_returns_standard_error():
    response = client.get("/api/v1/does-not-exist")

    assert response.status_code == 404

    data = response.json()

    assert data["success"] is False
    assert data["error"]["code"] == "HTTP_404"
    assert "message" in data["error"]


def test_unexpected_exception_returns_safe_error():
    test_app = FastAPI()

    register_exception_handlers(test_app)

    @test_app.get("/test-error")
    def trigger_error():
        raise RuntimeError("Sensitive internal error")

    test_client = TestClient(
        test_app,
        raise_server_exceptions=False,
    )

    response = test_client.get("/test-error")

    assert response.status_code == 500

    data = response.json()

    assert data["success"] is False
    assert (
        data["error"]["code"]
        == "INTERNAL_SERVER_ERROR"
    )

    assert (
        data["error"]["message"]
        == "An unexpected server error occurred."
    )

    assert "Sensitive internal error" not in response.text

def test_openapi_schema_is_available():
    response = client.get("/openapi.json")

    assert response.status_code == 200

    schema = response.json()

    assert schema["info"]["title"] == "PhishGuard AI"
    assert "/api/v1/scan" in schema["paths"]
    assert "/api/v1/health" in schema["paths"]


def test_scan_request_schema_is_documented():
    response = client.get("/openapi.json")

    assert response.status_code == 200

    schemas = response.json()["components"]["schemas"]
    request_schema = schemas["ScanRequest"]

    assert "url" in request_schema["properties"]
    assert "language" in request_schema["properties"]
    assert request_schema["additionalProperties"] is False
    assert request_schema["properties"]["language"]["enum"] == [
        "en",
        "si",
        "ta",
    ]


def test_scan_rejects_unsupported_http_method():
    response = client.get("/api/v1/scan")

    assert response.status_code == 405

    data = response.json()

    assert data["success"] is False
    assert data["error"]["code"] == "HTTP_405"

def test_scan_success_message_in_english():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "https://example.com",
            "language": "en",
        },
    )

    assert response.status_code == 200
    assert response.json()["message"] == (
        "URL analysis completed successfully."
    )


def test_scan_success_message_in_sinhala():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "https://example.com",
            "language": "si",
        },
    )

    assert response.status_code == 200
    assert response.json()["message"] == (
        "URL විශ්ලේෂණය සාර්ථකව සම්පූර්ණ කරන ලදී."
    )


def test_scan_success_message_in_tamil():
    response = client.post(
        "/api/v1/scan",
        json={
            "url": "https://example.com",
            "language": "ta",
        },
    )

    assert response.status_code == 200
    assert response.json()["message"] == (
        "URL பகுப்பாய்வு வெற்றிகரமாக முடிந்தது."
    )
