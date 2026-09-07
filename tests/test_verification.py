from datetime import datetime, timezone
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.verification.models import VerificationResult
from backend.app.verification.verifier import Verifier


client = TestClient(app)
FIXED_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
FIXED_ID = UUID("00000000-0000-0000-0000-000000000001")


def verifier() -> Verifier:
    return Verifier(clock=lambda: FIXED_TIME, id_factory=lambda: FIXED_ID)


def test_matching_outcome_is_verified() -> None:
    record = verifier().verify({"status": "created"}, {"status": "created"})

    assert record.status is VerificationResult.VERIFIED
    assert record.verification_id == FIXED_ID
    assert record.timestamp == FIXED_TIME


def test_mismatching_outcome_fails() -> None:
    record = verifier().verify({"status": "created"}, {"status": "failed"})

    assert record.status is VerificationResult.FAILED


def test_missing_observation_is_not_run() -> None:
    record = verifier().verify({"status": "created"}, None)

    assert record.status is VerificationResult.NOT_RUN


def test_verifier_does_not_execute_supplied_observation() -> None:
    executed = False

    def forbidden_action() -> None:
        nonlocal executed
        executed = True

    verifier().verify({"action": "inspect"}, {"callable": forbidden_action})

    assert executed is False


def test_verification_objects_are_immutable() -> None:
    record = verifier().verify({}, {})

    with pytest.raises((TypeError, ValueError)):
        record.status = VerificationResult.FAILED


def test_verify_endpoint_returns_verification_result() -> None:
    response = client.post(
        "/verify",
        json={
            "expected_outcome": {"status": "created"},
            "observed_outcome": {"status": "created"},
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "VERIFIED"