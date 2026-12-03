import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from fastapi import Response
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.domain_verification import issue_owner_key
from app.engines.base import EngineResult
from app.gemini_analysis import GeminiAnalysisError
from app.main import create_scan
from app.models import Domain, DomainAccess, Scan, ScanReport
from app.schemas import (
    AIAnalysisResult,
    ScanCreateRequest,
    ScanReportFinding,
    ScanReportResponse,
)
from app.tasks import prepare_scan
from app.target_policy import LAB_TARGET_URL


class ScanTaskFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)
        self.session_factory = sessionmaker(
            bind=self.engine,
            autoflush=False,
            expire_on_commit=False,
        )
        self.request = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))

    def tearDown(self) -> None:
        self.session.close()
        self.engine.dispose()

    def _run_api_and_task(
        self,
        analysis_result: AIAnalysisResult | None = None,
        analysis_error: GeminiAnalysisError | None = None,
        target_url: str = LAB_TARGET_URL,
    ) -> tuple[str, list[Mock]]:
        hostname = urlsplit(target_url).hostname
        if hostname is None:
            self.fail("Test target URL must contain a hostname.")
        owner_key, owner_key_hash = issue_owner_key()
        domain = Domain(
            id=f"{hostname}-domain",
            hostname=hostname,
            verified_at=datetime.now(timezone.utc),
        )
        self.session.add(domain)
        self.session.add(
            DomainAccess(domain_id=domain.id, owner_key_hash=owner_key_hash)
        )
        self.session.commit()

        engine_mocks = [
            Mock(
                return_value=EngineResult(
                    tool_name=f"mock-engine-{index}",
                    status="completed",
                )
            )
            for index in range(10)
        ]
        mock_stages = tuple(
            (45 + index, f"Mock engine {index}", run_engine)
            for index, run_engine in enumerate(engine_mocks)
        )
        with ExitStack() as stack:
            stack.enter_context(
                patch("app.main.settings.allowed_targets", target_url)
            )
            stack.enter_context(patch("app.main.settings.lab_mode_enabled", True))
            stack.enter_context(patch("app.main.enforce_rate_limits"))
            stack.enter_context(patch("app.tasks.settings.lab_mode_enabled", True))
            stack.enter_context(patch("app.tasks.SessionLocal", self.session_factory))
            stack.enter_context(
                patch("app.tasks.check_lab_http_and_headers", return_value={})
            )
            stack.enter_context(patch("app.tasks._ENGINE_STAGES", mock_stages))
            analyzer = stack.enter_context(
                patch(
                    "app.tasks.analyze_engine_results",
                    return_value=analysis_result,
                    side_effect=analysis_error,
                )
            )
            stack.enter_context(
                patch(
                    "app.main.prepare_scan.delay",
                    side_effect=lambda scan_id: prepare_scan.run(scan_id),
                )
            )
            response = create_scan(
                ScanCreateRequest(
                    domain_id=domain.id,
                    authorization_confirmed=True,
                ),
                self.request,
                Response(),
                owner_key,
                self.session,
            )

        self.session.expire_all()
        scan = self.session.get(Scan, response.id)
        self.assertIsNotNone(scan)
        self.assertEqual(scan.target_url, target_url)
        analyzer.assert_called_once()
        self.assertEqual(len(analyzer.call_args.args[0]), 10)
        for run_engine in engine_mocks:
            run_engine.assert_called_once_with(target_url)

        return response.id, engine_mocks

    def test_api_queued_task_completes_and_persists_combined_report(self) -> None:
        analysis = AIAnalysisResult(
            security_score=92,
            executive_summary="Mock analiz tamamlandı.",
            finding_locations_summary="Tarayıcı kanıtında etkilenen endpoint bulunmadı.",
            findings=[],
        )

        scan_id, _ = self._run_api_and_task(analysis_result=analysis)

        scan = self.session.get(Scan, scan_id)
        report = self.session.get(ScanReport, scan_id)
        self.assertEqual(scan.status, "completed")
        self.assertEqual(scan.progress, 100)
        self.assertIsNotNone(report)
        self.assertEqual(report.results["security_score"], 92)
        self.assertEqual(report.results["scan_id"], scan_id)
        self.assertEqual(len(report.results["engines"]), 10)
        self.assertEqual(report.results["iso_27005_risk_level"], "Düşük")
        self.assertEqual(report.results["severity_distribution"]["info"], 0)
        self.assertEqual(report.results["priority_action_plan"], [])
        self.assertIn("risk matrisi", report.results["risk_assessment_methodology"])

    def test_api_and_worker_scan_the_second_allowlisted_lab_target(self) -> None:
        analysis = AIAnalysisResult(
            security_score=75,
            executive_summary="İkinci laboratuvar mock analizi.",
            finding_locations_summary="Mock konum özeti.",
            findings=[],
        )

        scan_id, _ = self._run_api_and_task(
            analysis_result=analysis,
            target_url="http://vuln-lab:8081",
        )

        scan = self.session.get(Scan, scan_id)
        self.assertEqual(scan.target_url, "http://vuln-lab:8081")
        self.assertEqual(scan.status, "completed")

    def test_gemini_failure_marks_task_failed_without_saving_a_report(self) -> None:
        scan_id, _ = self._run_api_and_task(
            analysis_error=GeminiAnalysisError("GEMINI_API_KEY bulunamadı.")
        )

        scan = self.session.get(Scan, scan_id)
        report = self.session.get(ScanReport, scan_id)
        self.assertEqual(scan.status, "failed")
        self.assertIn("GEMINI_API_KEY", scan.message)
        self.assertIsNone(report)

    def test_existing_reports_get_defaults_for_new_finding_details(self) -> None:
        finding = ScanReportFinding(
            title="Legacy finding",
            severity="high",
            owasp_category="A05:2021 Security Misconfiguration",
            source_tool="zap",
            description="Older stored finding.",
            remediation_code="Review configuration.",
        )

        self.assertIn("belirtilmemiş", finding.location)
        self.assertEqual(finding.short_term_actions, [])
        self.assertEqual(finding.long_term_actions, [])
        report = ScanReportResponse(
            scan_id="legacy-scan",
            target_url=LAB_TARGET_URL,
            checked_at=datetime.now(timezone.utc),
            checked_ip=None,
            http_status=200,
            http_error=None,
            tls={
                "valid": False,
                "subject": None,
                "issuer": None,
                "not_before": None,
                "not_after": None,
                "days_remaining": None,
                "error": None,
            },
            security_headers=[],
            findings=[finding],
        )
        self.assertEqual(report.severity_distribution.high, 1)
        self.assertEqual(report.iso_27005_risk_level, "Orta")
        self.assertEqual(report.priority_action_plan[0].title, "Legacy finding")
        self.assertIn("Aksiyon önerisi", report.priority_action_plan[0].action)


if __name__ == "__main__":
    unittest.main()
