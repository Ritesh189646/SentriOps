"""PostgreSQL persistence for Service Testing registered targets and run history."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import psycopg

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure, sanitize_text
from app.models.service_testing import (
    ServiceCheckDetail,
    ServiceTargetRecord,
    ServiceTestRunRecord,
)


class ServiceTestingPersistenceError(RuntimeError):
    """Raised when reading or writing service testing records in PostgreSQL fails."""


class ServiceTestingRepository:
    """Stores and retrieves registered monitored services and test runs in PostgreSQL."""

    @staticmethod
    def _row_to_service(row: tuple[Any, ...]) -> ServiceTargetRecord:
        return ServiceTargetRecord(
            service_id=row[0],
            name=row[1],
            base_url=row[2],
            health_path=row[3],
            authorized_by=row[4],
            authorization_note=row[5],
            ownership_confirmed=bool(row[6]),
            authorization_status=row[7],
            approval_id=row[8],
            check_health=bool(row[9]),
            check_http_status=bool(row[10]),
            check_response_time=bool(row[11]),
            check_ssl=bool(row[12]),
            expected_status_code=int(row[13]),
            max_response_time_ms=int(row[14]),
            ssl_expiry_warning_days=int(row[15]),
            auto_diagnose_on_failure=bool(row[16]),
            last_test_status=row[17],
            last_tested_at=row[18],
            created_at=row[19],
            updated_at=row[20],
        )

    @staticmethod
    def _row_to_run(row: tuple[Any, ...]) -> ServiceTestRunRecord:
        raw_checks = row[9] if isinstance(row[9], list) else json.loads(row[9])
        return ServiceTestRunRecord(
            test_run_id=row[0],
            service_id=row[1],
            triggered_by=row[2],
            overall_status=row[3],
            http_status=row[4],
            response_time_ms=row[5],
            ssl_valid=row[6],
            ssl_days_remaining=row[7],
            ssl_expires_at=row[8],
            checks=[ServiceCheckDetail.model_validate(item) for item in raw_checks],
            failure_reason=row[10],
            incident_id=row[11],
            diagnosis_id=row[12],
            started_at=row[13],
            completed_at=row[14],
        )

    def create_service(self, settings: Settings, record: ServiceTargetRecord) -> None:
        secrets = settings.get_all_secrets()
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO monitored_services (
                            service_id, name, base_url, health_path,
                            authorized_by, authorization_note, ownership_confirmed,
                            authorization_status, approval_id,
                            check_health, check_http_status, check_response_time, check_ssl,
                            expected_status_code, max_response_time_ms, ssl_expiry_warning_days,
                            auto_diagnose_on_failure, last_test_status, last_tested_at,
                            created_at, updated_at
                        )
                        VALUES (
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s
                        );
                        """,
                        (
                            record.service_id,
                            sanitize_text(record.name, secrets=secrets),
                            sanitize_text(record.base_url, secrets=secrets),
                            sanitize_text(record.health_path, secrets=secrets),
                            sanitize_text(record.authorized_by, secrets=secrets),
                            sanitize_text(record.authorization_note, secrets=secrets),
                            record.ownership_confirmed,
                            record.authorization_status,
                            record.approval_id,
                            record.check_health,
                            record.check_http_status,
                            record.check_response_time,
                            record.check_ssl,
                            record.expected_status_code,
                            record.max_response_time_ms,
                            record.ssl_expiry_warning_days,
                            record.auto_diagnose_on_failure,
                            record.last_test_status,
                            record.last_tested_at,
                            record.created_at,
                            record.updated_at,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to create monitored service in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def update_service(self, settings: Settings, record: ServiceTargetRecord) -> None:
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE monitored_services
                        SET authorization_status = %s,
                            approval_id = %s,
                            last_test_status = %s,
                            last_tested_at = %s,
                            updated_at = %s
                        WHERE service_id = %s;
                        """,
                        (
                            record.authorization_status,
                            record.approval_id,
                            record.last_test_status,
                            record.last_tested_at,
                            record.updated_at,
                            record.service_id,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to update monitored service in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def get_service(self, settings: Settings, service_id: UUID) -> ServiceTargetRecord | None:
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT service_id, name, base_url, health_path,
                               authorized_by, authorization_note, ownership_confirmed,
                               authorization_status, approval_id,
                               check_health, check_http_status, check_response_time, check_ssl,
                               expected_status_code, max_response_time_ms, ssl_expiry_warning_days,
                               auto_diagnose_on_failure, last_test_status, last_tested_at,
                               created_at, updated_at
                        FROM monitored_services
                        WHERE service_id = %s;
                        """,
                        (service_id,),
                    )
                    row = cur.fetchone()
            return self._row_to_service(row) if row else None
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to fetch monitored service ({type(exc).__name__})"
            ) from exc

    def get_by_approval_id(
        self, settings: Settings, approval_id: UUID
    ) -> ServiceTargetRecord | None:
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT service_id, name, base_url, health_path,
                               authorized_by, authorization_note, ownership_confirmed,
                               authorization_status, approval_id,
                               check_health, check_http_status, check_response_time, check_ssl,
                               expected_status_code, max_response_time_ms, ssl_expiry_warning_days,
                               auto_diagnose_on_failure, last_test_status, last_tested_at,
                               created_at, updated_at
                        FROM monitored_services
                        WHERE approval_id = %s
                        LIMIT 1;
                        """,
                        (approval_id,),
                    )
                    row = cur.fetchone()
            return self._row_to_service(row) if row else None
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to look up service by approval_id ({type(exc).__name__})"
            ) from exc

    def list_services(
        self, settings: Settings, *, limit: int = 100, offset: int = 0
    ) -> list[ServiceTargetRecord]:
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT service_id, name, base_url, health_path,
                               authorized_by, authorization_note, ownership_confirmed,
                               authorization_status, approval_id,
                               check_health, check_http_status, check_response_time, check_ssl,
                               expected_status_code, max_response_time_ms, ssl_expiry_warning_days,
                               auto_diagnose_on_failure, last_test_status, last_tested_at,
                               created_at, updated_at
                        FROM monitored_services
                        ORDER BY created_at DESC
                        LIMIT %s OFFSET %s;
                        """,
                        (limit, offset),
                    )
                    rows = cur.fetchall()
            return [self._row_to_service(row) for row in rows]
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to list monitored services ({type(exc).__name__})"
            ) from exc

    def create_test_run(self, settings: Settings, record: ServiceTestRunRecord) -> None:
        secrets = settings.get_all_secrets()
        checks_json = json.dumps(
            sanitize_structure(
                [c.model_dump(mode="json") for c in record.checks],
                secrets=secrets,
            )
        )
        clean_reason = (
            sanitize_text(record.failure_reason, secrets=secrets)
            if record.failure_reason
            else None
        )
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO service_test_runs (
                            test_run_id, service_id, triggered_by, overall_status,
                            http_status, response_time_ms, ssl_valid, ssl_days_remaining,
                            ssl_expires_at, checks, failure_reason, incident_id,
                            diagnosis_id, started_at, completed_at
                        )
                        VALUES (
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s::jsonb, %s, %s,
                            %s, %s, %s
                        );
                        """,
                        (
                            record.test_run_id,
                            record.service_id,
                            sanitize_text(record.triggered_by, secrets=secrets),
                            record.overall_status,
                            record.http_status,
                            record.response_time_ms,
                            record.ssl_valid,
                            record.ssl_days_remaining,
                            record.ssl_expires_at,
                            checks_json,
                            clean_reason,
                            record.incident_id,
                            record.diagnosis_id,
                            record.started_at,
                            record.completed_at,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to persist service test run ({type(exc).__name__})"
            ) from exc

    def list_test_runs(
        self,
        settings: Settings,
        *,
        service_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ServiceTestRunRecord]:
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    if service_id is not None:
                        cur.execute(
                            """
                            SELECT test_run_id, service_id, triggered_by, overall_status,
                                   http_status, response_time_ms, ssl_valid, ssl_days_remaining,
                                   ssl_expires_at, checks, failure_reason, incident_id,
                                   diagnosis_id, started_at, completed_at
                            FROM service_test_runs
                            WHERE service_id = %s
                            ORDER BY started_at DESC
                            LIMIT %s OFFSET %s;
                            """,
                            (service_id, limit, offset),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT test_run_id, service_id, triggered_by, overall_status,
                                   http_status, response_time_ms, ssl_valid, ssl_days_remaining,
                                   ssl_expires_at, checks, failure_reason, incident_id,
                                   diagnosis_id, started_at, completed_at
                            FROM service_test_runs
                            ORDER BY started_at DESC
                            LIMIT %s OFFSET %s;
                            """,
                            (limit, offset),
                        )
                    rows = cur.fetchall()
            return [self._row_to_run(row) for row in rows]
        except psycopg.Error as exc:
            raise ServiceTestingPersistenceError(
                f"Failed to list service test runs ({type(exc).__name__})"
            ) from exc


_SERVICE_TESTING_REPOSITORY = ServiceTestingRepository()


def get_service_testing_repository() -> ServiceTestingRepository:
    """Return the shared ServiceTestingRepository singleton."""
    return _SERVICE_TESTING_REPOSITORY
