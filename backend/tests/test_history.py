from uuid import uuid4

from fastapi.testclient import TestClient

from app.core.database import get_connection, reset_database_connection
from app.main import app
from app.core.config import settings


client = TestClient(app)


def setup_function():
    settings.database_path = "test_history.db"
    reset_database_connection()
    connection = get_connection()
    connection.execute("DELETE FROM scans")
    connection.commit()


def teardown_function():
    reset_database_connection()
    settings.database_path = "phishguard.db"


def test_scan_history_crud_and_browser_isolation():
    browser_a = str(uuid4())
    browser_b = str(uuid4())

    first = client.post(
        "/api/v1/scan",
        headers={"X-Anonymous-ID": browser_a},
        json={"url": "https://example.com/login", "language": "en"},
    )
    assert first.status_code == 200
    scan_id = first.json()["scan_id"]
    assert scan_id

    second = client.post(
        "/api/v1/scan",
        headers={"X-Anonymous-ID": browser_b},
        json={"url": "https://example.org/account", "language": "en"},
    )
    assert second.status_code == 200

    history_a = client.get(
        "/api/v1/history",
        headers={"X-Anonymous-ID": browser_a},
    )
    assert history_a.status_code == 200
    assert history_a.json()["count"] == 1
    assert history_a.json()["items"][0]["scan_id"] == scan_id

    foreign = client.get(
        f"/api/v1/scan/{scan_id}",
        headers={"X-Anonymous-ID": browser_b},
    )
    assert foreign.status_code == 404

    search = client.get(
        "/api/v1/history",
        headers={"X-Anonymous-ID": browser_a},
        params={"search": "example.com"},
    )
    assert search.status_code == 200
    assert search.json()["count"] == 1

    deleted = client.delete(
        f"/api/v1/history/{scan_id}",
        headers={"X-Anonymous-ID": browser_a},
    )
    assert deleted.status_code == 200

    empty = client.get(
        "/api/v1/history",
        headers={"X-Anonymous-ID": browser_a},
    )
    assert empty.json()["count"] == 0

    browser_b_history = client.get(
        "/api/v1/history",
        headers={"X-Anonymous-ID": browser_b},
    )
    assert browser_b_history.json()["count"] == 1


def test_history_requires_valid_anonymous_uuid():
    missing = client.get("/api/v1/history")
    assert missing.status_code == 422

    invalid = client.get(
        "/api/v1/history",
        headers={"X-Anonymous-ID": "not-a-uuid"},
    )
    assert invalid.status_code == 422


def test_history_delete_all_is_browser_scoped():
    browser_a = str(uuid4())
    browser_b = str(uuid4())

    for browser_uuid, url in (
        (browser_a, "https://one.example/login"),
        (browser_b, "https://two.example/account"),
    ):
        response = client.post(
            "/api/v1/scan",
            headers={"X-Anonymous-ID": browser_uuid},
            json={"url": url, "language": "en"},
        )
        assert response.status_code == 200

    cleared = client.delete(
        "/api/v1/history",
        headers={"X-Anonymous-ID": browser_a},
    )
    assert cleared.status_code == 200
    assert cleared.json()["deleted_count"] == 1

    remaining = client.get(
        "/api/v1/history",
        headers={"X-Anonymous-ID": browser_b},
    )
    assert remaining.json()["count"] == 1


def test_scan_persists_after_database_connection_restart():
    browser_uuid = str(uuid4())
    created = client.post(
        "/api/v1/scan",
        headers={"X-Anonymous-ID": browser_uuid},
        json={"url": "https://persistent.example/path", "language": "en"},
    )
    scan_id = created.json()["scan_id"]

    reset_database_connection()

    fetched = client.get(
        f"/api/v1/scan/{scan_id}",
        headers={"X-Anonymous-ID": browser_uuid},
    )
    assert fetched.status_code == 200
    assert fetched.json()["normalized_url"].startswith("https://")


def test_cors_exposes_anonymous_id_header():
    response = client.options(
        "/api/v1/history",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-anonymous-id",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
