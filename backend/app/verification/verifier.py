from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from backend.app.verification.models import VerificationRecord, VerificationResult


class Verifier:
    """Evaluates supplied evidence without performing the proposed action."""

    def __init__(
        self,
        clock: Callable[[], datetime] | None = None,
        id_factory: Callable[[], UUID] | None = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._id_factory = id_factory or uuid4

    def verify(
        self,
        expected_outcome: dict[str, Any],
        observed_outcome: dict[str, Any] | None,
    ) -> VerificationRecord:
        if observed_outcome is None:
            status = VerificationResult.NOT_RUN
            explanation = "No observed outcome was supplied; verification was not run."
        elif observed_outcome == expected_outcome:
            status = VerificationResult.VERIFIED
            explanation = "The observed outcome matches the expected outcome."
        else:
            status = VerificationResult.FAILED
            explanation = "The observed outcome does not match the expected outcome."

        return VerificationRecord(
            verification_id=self._id_factory(),
            timestamp=self._clock(),
            expected_outcome=expected_outcome,
            observed_outcome=observed_outcome,
            status=status,
            explanation=explanation,
        )