
import pytest
from fastapi.testclient import TestClient
from unittest.mock import AsyncMock, patch

from app.main import app
from app.database import get_db


client = TestClient(app)


@pytest.fixture
def mock_db():
    from app.database import SessionLocal, Base, engine
    from app import models

    Base.metadata.create_all(bind=engine)

    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()
        
@pytest.fixture
def override_db(mock_db):
    app.dependency_overrides[get_db] = lambda: mock_db

    yield

    app.dependency_overrides.clear()


def test_scan_history_endpoint(override_db):
    response = client.get("/api/v1/scans/")

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert "total" in data
    assert "scans" in data


def test_get_nonexistent_scan(override_db):
    response = client.get("/api/v1/scans/999999")

    assert response.status_code == 404


def test_create_scan_endpoint(override_db):
    mock_result = {
        "url": "https://example.com/",
        "scan_status": "completed",
        "findings": [
            {
                "rule_id": "TS-001",
                "check_name": "HTTPS",
                "status": "pass",
                "severity": "info",
                "confidence": "high",
                "points": 0,
                "message": "HTTPS is enabled.",
                "evidence": {},
                "recommendation": None,
                "owasp_references": [],
            }
        ],
    }

    with patch(
        "app.routes.scans.scan_website",
        new_callable=AsyncMock,
        return_value=mock_result,
    ):
        response = client.post(
            "/api/v1/scans/",
            json={"url": "https://example.com/"},
        )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["url"] == "https://example.com/"
    assert data["risk_score"] == 0
    assert data["risk_level"] == "Low"
    assert len(data["findings"]) == 1
    assert "explanation" in data


def test_get_existing_scan(override_db):
    mock_result = {
        "url": "https://example.com/",
        "scan_status": "completed",
        "findings": [
            {
                "rule_id": "TS-001",
                "check_name": "HTTPS",
                "status": "pass",
                "severity": "info",
                "confidence": "high",
                "points": 0,
                "message": "HTTPS is enabled.",
                "evidence": {},
                "recommendation": None,
                "owasp_references": [],
            }
        ],
    }

    with patch(
        "app.routes.scans.scan_website",
        new_callable=AsyncMock,
        return_value=mock_result,
    ):
        created = client.post(
            "/api/v1/scans/",
            json={"url": "https://example.com/"},
        )

    assert created.status_code == 200

    scan_id = created.json()["scan_id"]

    response = client.get(f"/api/v1/scans/{scan_id}")

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["scan"]["id"] == scan_id
    assert len(data["findings"]) == 1
    assert "explanation" in data
