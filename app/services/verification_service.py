"""Full-chain cryptographic verification service."""

from app.core.constants import GENESIS_HASH
from app.core.logging import get_logger
from app.repositories.audit_repository import AuditRepository
from app.schemas.verification_schema import VerificationResponse, ViolationType
from app.services.hash_chain_service import HashChainService

logger = get_logger(__name__)


class VerificationService:
    """Walks the complete audit chain (active + archived) to detect tampering or gaps."""

    def __init__(self, repository: AuditRepository) -> None:
        self._repository = repository

    async def verify_chain(self) -> VerificationResponse:
        """Verify every record in sequence order starting from the genesis hash."""
        records, active_count, archived_count = (
            await self._repository.fetch_all_chain_records_ordered()
        )
        total_records = len(records)

        if total_records == 0:
            chain_head = await self._repository.get_chain_head()
            if chain_head is not None and (
                chain_head.current_sequence != 0 or chain_head.current_hash != GENESIS_HASH
            ):
                return VerificationResponse(
                    intact=False,
                    total_records=0,
                    verified_records=0,
                    first_broken_record=1,
                    violation_type=ViolationType.MISSING_SEQUENCE,
                    message="Chain head indicates events existed, but no records were found",
                    active_records=0,
                    archived_records=0,
                )
            return VerificationResponse(
                intact=True,
                total_records=0,
                verified_records=0,
                first_broken_record=None,
                violation_type=None,
                message="Audit chain is empty and intact at genesis state",
                active_records=0,
                archived_records=0,
            )

        expected_sequence = 1
        expected_previous_hash = GENESIS_HASH
        verified_count = 0

        for record in records:
            violation = HashChainService.verify_record(
                record,
                expected_sequence=expected_sequence,
                expected_previous_hash=expected_previous_hash,
            )
            if violation is not None:
                broken_seq = (
                    expected_sequence
                    if violation == ViolationType.MISSING_SEQUENCE
                    else record.sequence_number
                )
                logger.warning(
                    "Audit chain verification failed",
                    extra={
                        "first_broken_record": broken_seq,
                        "violation_type": violation.value,
                        "verified_records": verified_count,
                    },
                )
                return VerificationResponse(
                    intact=False,
                    total_records=total_records,
                    verified_records=verified_count,
                    first_broken_record=broken_seq,
                    violation_type=violation,
                    message="Audit record integrity verification failed",
                    active_records=active_count,
                    archived_records=archived_count,
                )

            verified_count += 1
            expected_sequence += 1
            expected_previous_hash = record.record_hash

        # Verify chain_head matches the final verified record to detect tail truncation.
        chain_head = await self._repository.get_chain_head()
        if chain_head is not None and (
            chain_head.current_sequence != records[-1].sequence_number
            or chain_head.current_hash != records[-1].record_hash
        ):
            return VerificationResponse(
                intact=False,
                total_records=total_records,
                verified_records=verified_count,
                first_broken_record=records[-1].sequence_number + 1,
                violation_type=ViolationType.MISSING_SEQUENCE,
                message="Audit chain tail mismatch against chain_head",
                active_records=active_count,
                archived_records=archived_count,
            )

        return VerificationResponse(
            intact=True,
            total_records=total_records,
            verified_records=verified_count,
            first_broken_record=None,
            violation_type=None,
            message="Audit chain verification successful",
            active_records=active_count,
            archived_records=archived_count,
        )
