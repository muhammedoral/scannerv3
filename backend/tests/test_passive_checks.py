import unittest
from unittest.mock import patch

from app.passive_checks import check_lab_http_and_headers
from app.schemas import ScanReportResponse
from app.target_policy import VULN_LAB_URL


class FakeHTTPResponse:
    status = 200

    def getheaders(self) -> list[tuple[str, str]]:
        return [
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
        ]

    def close(self) -> None:
        return None


class FakeHTTPConnection:
    def __init__(self) -> None:
        self.request_args: tuple | None = None
        self.request_kwargs: dict | None = None

    def request(self, *args: object, **kwargs: object) -> None:
        self.request_args = args
        self.request_kwargs = kwargs

    def getresponse(self) -> FakeHTTPResponse:
        return FakeHTTPResponse()

    def close(self) -> None:
        return None


class PassiveChecksTests(unittest.TestCase):
    def test_lab_check_sends_one_get_to_fixed_service_and_reports_http_only(self) -> None:
        connection = FakeHTTPConnection()
        with patch(
            "app.passive_checks.http.client.HTTPConnection",
            return_value=connection,
        ) as connect:
            report = check_lab_http_and_headers()

        self.assertEqual(connection.request_args, ("GET", "/"))
        self.assertEqual(connection.request_kwargs["headers"]["Host"], "juice-shop:3000")
        self.assertEqual(connect.call_args.args, ("juice-shop", 3000))
        self.assertEqual(report["scan_mode"], "lab")
        self.assertEqual(report["http_status"], 200)
        self.assertFalse(report["tls"]["valid"])
        self.assertTrue(report["security_headers"][1]["present"])

        report["scan_id"] = "lab-scan"
        report["target_url"] = "http://juice-shop:3000"
        parsed_report = ScanReportResponse.model_validate(report)
        self.assertEqual(parsed_report.scan_mode, "lab")
        self.assertEqual(parsed_report.engines, [])

    def test_lab_check_uses_configured_second_target(self) -> None:
        connection = FakeHTTPConnection()
        with (
            patch("app.target_policy.settings.allowed_targets", VULN_LAB_URL),
            patch(
                "app.passive_checks.http.client.HTTPConnection",
                return_value=connection,
            ) as connect,
        ):
            report = check_lab_http_and_headers(VULN_LAB_URL)

        self.assertEqual(connect.call_args.args, ("vuln-lab", 8081))
        self.assertEqual(connection.request_kwargs["headers"]["Host"], "vuln-lab:8081")
        self.assertEqual(report["target_url"], VULN_LAB_URL)

if __name__ == "__main__":
    unittest.main()
