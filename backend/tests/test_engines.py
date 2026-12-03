import json
import socket
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import Literal
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from app.engines.base import EngineFinding, EngineResult
from app.engines.nmap_engine import run_nmap_engine
from app.engines.nikto_engine import run_nikto_engine
from app.engines.nuclei_engine import NUCLEI_TEMPLATE_PATHS, run_nuclei_engine
from app.engines.cmseek_engine import run_cmseek_engine
from app.engines.fuzz_engine import FFUF_WORDLIST, run_fuzz_engine
from app.engines.observatory_engine import run_observatory_engine
from app.engines.shodan_engine import run_shodan_engine
from app.engines.ssl_engine import run_ssl_engine
from app.engines.wapiti_engine import WAPITI_MODULES, run_wapiti_engine
from app.engines.zap_engine import run_zap_engine
from app.gemini_analysis import GeminiAnalysisError, analyze_engine_results
from app.schemas import AIAnalysisFinding, AIAnalysisResult
from app.target_policy import TargetPolicyError


class EngineTests(unittest.TestCase):
    def test_nmap_scans_only_allowlisted_service_port_and_parses_services(self) -> None:
        xml_output = (
            '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            '<ports><port protocol="tcp" portid="3000">'
            '<state state="open"/><service name="http" product="Node.js" '
            'version="22.1" method="probed"/></port>'
            '<port protocol="tcp" portid="443"><state state="closed"/></port>'
            "</ports></host></nmaprun>"
        )
        with patch(
            "app.engines.nmap_engine.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=xml_output, stderr=""),
        ) as run:
            result = run_nmap_engine()

        command = run.call_args.args[0]
        self.assertEqual(command[-1], "juice-shop")
        self.assertIn("-sV", command)
        self.assertEqual(command[command.index("--top-ports") + 1], "100")
        self.assertEqual(
            command[command.index("--script") + 1],
            "http-title,http-server-header,ssl-cert",
        )
        self.assertEqual(command[command.index("--script-timeout") + 1], "8s")
        self.assertEqual(command[command.index("--host-timeout") + 1], "90s")
        self.assertEqual(command[command.index("-oX") + 1], "-")
        self.assertEqual(run.call_args.kwargs["timeout"], 105)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].evidence["service"], "http")
        self.assertEqual(result.findings[0].evidence["version"], "22.1")
        serialized = result.model_dump(mode="json")
        self.assertEqual(serialized["tool_name"], "nmap")
        self.assertEqual(serialized["status"], "completed")

    def test_nmap_uses_vuln_lab_service_port(self) -> None:
        xml_output = (
            '<nmaprun><host><status state="up"/><ports>'
            '<port protocol="tcp" portid="8081"><state state="open"/></port>'
            "</ports></host></nmaprun>"
        )
        with (
            patch("app.target_policy.settings.allowed_targets", "http://vuln-lab:8081"),
            patch(
                "app.engines.nmap_engine.subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout=xml_output, stderr=""),
            ) as run,
        ):
            result = run_nmap_engine("http://vuln-lab:8081")

        self.assertEqual(run.call_args.args[0][-1], "vuln-lab")
        self.assertEqual(run.call_args.args[0][run.call_args.args[0].index("-p") + 1], "8081")
        self.assertEqual(result.status, "completed")

    def test_nmap_parses_bounded_safe_nse_observations(self) -> None:
        xml_output = (
            '<nmaprun><host><status state="up"/><ports>'
            '<port protocol="tcp" portid="3000"><state state="open"/>'
            '<script id="http-title" output="Juice Shop application"/>'
            "</port></ports></host></nmaprun>"
        )
        with patch(
            "app.engines.nmap_engine.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=xml_output, stderr=""),
        ):
            result = run_nmap_engine()

        script_finding = result.findings[1]
        self.assertEqual(script_finding.evidence["script_id"], "http-title")
        self.assertEqual(
            script_finding.evidence["script_output"],
            "Juice Shop application",
        )
        self.assertEqual(
            result.raw_summary["ports"][0]["scripts"],
            [{"id": "http-title", "output": "Juice Shop application"}],
        )

    def test_nmap_does_not_report_unconfirmed_table_service_as_a_finding(self) -> None:
        xml_output = (
            '<nmaprun><host><status state="up"/><ports>'
            '<port protocol="tcp" portid="3000"><state state="open"/>'
            '<service name="http" method="table" conf="3"/></port>'
            "</ports></host></nmaprun>"
        )
        with patch(
            "app.engines.nmap_engine.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=xml_output, stderr=""),
        ):
            result = run_nmap_engine()

        self.assertIsNone(result.findings[0].evidence["service"])
        self.assertEqual(result.findings[0].evidence["service_detection"], "unconfirmed")
        self.assertIsNone(result.findings[0].evidence["version"])
        self.assertEqual(result.findings[0].confidence, "Low")

    def test_nmap_rejects_non_allowlisted_target_before_execution(self) -> None:
        with (
            patch("app.engines.nmap_engine.subprocess.run") as run,
            self.assertRaises(TargetPolicyError),
        ):
            run_nmap_engine("http://example.com:80")

        run.assert_not_called()

    def test_nmap_timeout_is_a_timed_out_engine_result(self) -> None:
        with patch(
            "app.engines.nmap_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("nmap", 105),
        ):
            result = run_nmap_engine()

        self.assertEqual(result.status, "timed_out")
        self.assertIn("timeout_seconds", result.raw_summary)

    def test_zap_keeps_header_and_cookie_findings_and_uses_passive_apis(self) -> None:
        responses = iter(
            (
                {"Result": "OK"},
                {"scan": "0"},
                {"status": "100"},
                {"recordsToScan": "0"},
                {
                    "alerts": [
                        {
                            "name": "Content Security Policy Header Not Set",
                            "risk": "Medium",
                            "confidence": "High",
                            "url": "http://juice-shop:3000/",
                            "description": "The CSP header is missing.",
                            "solution": "Set a Content-Security-Policy header.",
                            "pluginId": "10038",
                        },
                        {
                            "name": "Cookie No HttpOnly Flag",
                            "risk": "Low",
                            "confidence": "Medium",
                            "url": "http://juice-shop:3000/login",
                            "description": "A cookie has no HttpOnly flag.",
                            "solution": "Set HttpOnly.",
                            "pluginId": "10010",
                        },
                        {
                            "name": "SQL Injection",
                            "risk": "High",
                            "url": "http://juice-shop:3000/",
                        },
                        {
                            "name": "Missing Security Header",
                            "risk": "High",
                            "url": "https://example.com/",
                        },
                    ]
                },
            )
        )
        requests = []

        def fake_urlopen(request, timeout: int) -> BytesIO:
            requests.append((request, timeout))
            return BytesIO(json.dumps(next(responses)).encode())

        with (
            patch("app.engines.zap_engine.urlopen", side_effect=fake_urlopen),
            patch("app.engines.zap_engine.time.sleep"),
        ):
            result = run_zap_engine()

        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 2)
        self.assertEqual(
            [finding.evidence["category"] for finding in result.findings],
            ["missing_security_header", "cookie_configuration"],
        )
        paths = []
        for request, timeout in requests:
            parsed_url = urlsplit(request.full_url)
            paths.append(parsed_url.path)
            query = parse_qs(parsed_url.query)
            self.assertEqual(timeout, 5)
            self.assertEqual(query["apikey"], ["local-lab-only"])
            if parsed_url.path.endswith("/spider/action/scan/"):
                self.assertEqual(query["url"], ["http://juice-shop:3000"])
                self.assertEqual(query["maxChildren"], ["10"])
            if parsed_url.path.endswith("/core/view/alerts/"):
                self.assertEqual(query["baseurl"], ["http://juice-shop:3000"])

        self.assertEqual(
            paths,
            [
                "/JSON/core/action/newSession/",
                "/JSON/spider/action/scan/",
                "/JSON/spider/view/status/",
                "/JSON/pscan/view/recordsToScan/",
                "/JSON/core/view/alerts/",
            ],
        )
        self.assertFalse(any("/ascan/" in path for path in paths))

    def test_zap_rejects_non_allowlisted_target_before_api_access(self) -> None:
        with (
            patch("app.engines.zap_engine._zap_api_request") as request,
            self.assertRaises(TargetPolicyError),
        ):
            run_zap_engine("http://example.com:80")

        request.assert_not_called()

    def test_zap_api_timeout_returns_timed_out_result(self) -> None:
        with patch(
            "app.engines.zap_engine._zap_api_request",
            side_effect=TimeoutError("request timeout"),
        ):
            result = run_zap_engine()

        self.assertEqual(result.status, "timed_out")

    def test_nuclei_scans_fixed_target_with_bounded_severities_and_jsonl(self) -> None:
        output = "\n".join(
            (
                json.dumps(
                    {
                        "template-id": "local-check",
                        "info": {
                            "name": "Local configuration issue",
                            "severity": "medium",
                            "description": "A test description.",
                        },
                        "host": "http://juice-shop:3000",
                        "matched-at": "http://juice-shop:3000/api",
                        "matcher-name": "matched",
                    }
                ),
                json.dumps(
                    {
                        "template-id": "out-of-scope",
                        "info": {"name": "External finding", "severity": "high"},
                        "matched-at": "https://example.com/",
                    }
                ),
            )
        )
        with patch(
            "app.engines.nuclei_engine.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
        ) as run:
            result = run_nuclei_engine()

        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-u") + 1], "http://juice-shop:3000")
        self.assertEqual(
            command[command.index("-severity") + 1],
            "low,medium,high,critical",
        )
        self.assertEqual(
            command[command.index("-t") + 1],
            ",".join(NUCLEI_TEMPLATE_PATHS),
        )
        self.assertEqual(command[command.index("-pt") + 1], "http")
        self.assertIn("-jsonl", command)
        self.assertIn("-silent", command)
        self.assertEqual(command[command.index("-rl") + 1], "5")
        self.assertEqual(command[command.index("-timeout") + 1], "5")
        self.assertIn("-no-interactsh", command)
        self.assertEqual(run.call_args.kwargs["timeout"], 70)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].severity, "medium")
        self.assertEqual(result.findings[0].evidence["template_id"], "local-check")
        self.assertEqual(result.raw_summary["out_of_scope_matches"], 1)

    def test_nuclei_rejects_non_allowlisted_target_before_execution(self) -> None:
        with (
            patch("app.engines.nuclei_engine.subprocess.run") as run,
            self.assertRaises(TargetPolicyError),
        ):
            run_nuclei_engine("http://example.com:80")

        run.assert_not_called()

    def test_nuclei_timeout_returns_timed_out_result(self) -> None:
        with patch(
            "app.engines.nuclei_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("nuclei", 70),
        ):
            result = run_nuclei_engine()

        self.assertEqual(result.status, "timed_out")

    def test_nikto_parses_header_and_risky_path_findings_as_json(self) -> None:
        report = [
            {
                "host": "juice-shop",
                "server_banner": "Express",
                "vulnerabilities": [
                    {
                        "id": "000001",
                        "method": "GET",
                        "url": "/backup.zip",
                        "msg": "Potentially interesting archive file found.",
                    },
                    {
                        "id": "000002",
                        "method": "GET",
                        "url": "/",
                        "msg": "The X-Frame-Options header is not present.",
                    },
                    {
                        "id": "000003",
                        "method": "GET",
                        "url": "https://example.com/secret",
                        "msg": "An out-of-scope file was reported.",
                    },
                ],
            }
        ]

        def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
            output_path = Path(command[command.index("-output") + 1])
            output_path.write_text(json.dumps(report), encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch(
            "app.engines.nikto_engine.subprocess.run",
            side_effect=fake_run,
        ) as run:
            result = run_nikto_engine()

        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-host") + 1], "http://juice-shop:3000")
        self.assertEqual(command[command.index("-Tuning") + 1], "123b")
        self.assertEqual(command[command.index("-maxtime") + 1], "45s")
        self.assertEqual(command[command.index("-timeout") + 1], "5")
        self.assertEqual(command[command.index("-Pause") + 1], "0.2")
        self.assertEqual(command[command.index("-Format") + 1], "json")
        self.assertNotIn("-nolookup", command)
        self.assertEqual(run.call_args.kwargs["timeout"], 75)
        self.assertEqual(result.status, "completed")
        self.assertEqual(
            [finding.evidence["category"] for finding in result.findings],
            ["server_header", "risky_path", "server_header"],
        )
        self.assertFalse(
            any("example.com" in (finding.url or "") for finding in result.findings)
        )
        self.assertEqual(
            result.findings[1].url,
            "http://juice-shop:3000/backup.zip",
        )

    def test_nikto_host_time_limit_marks_kept_findings_partial(self) -> None:
        report = [
            {
                "host": "juice-shop",
                "vulnerabilities": [
                    {
                        "id": "000001",
                        "method": "GET",
                        "url": "/robots.txt",
                        "msg": "Interesting entry found.",
                    }
                ],
            }
        ]

        def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
            output_path = Path(command[command.index("-output") + 1])
            output_path.write_text(json.dumps(report), encoding="utf-8")
            return SimpleNamespace(
                returncode=0,
                stdout="",
                stderr="+ ERROR: Host maximum execution time reached",
            )

        with patch(
            "app.engines.nikto_engine.subprocess.run",
            side_effect=fake_run,
        ):
            result = run_nikto_engine()

        self.assertEqual(result.status, "partial")
        self.assertTrue(result.raw_summary["time_limit_reached"])
        self.assertEqual(len(result.findings), 1)

    def test_nikto_rejects_non_allowlisted_target_before_execution(self) -> None:
        with (
            patch("app.engines.nikto_engine.subprocess.run") as run,
            self.assertRaises(TargetPolicyError),
        ):
            run_nikto_engine("http://example.com:80")

        run.assert_not_called()

    def test_nikto_timeout_returns_timed_out_result(self) -> None:
        with patch(
            "app.engines.nikto_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("nikto", 75),
        ):
            result = run_nikto_engine()

        self.assertEqual(result.status, "timed_out")

    def test_wapiti_parses_in_scope_vulnerability_report(self) -> None:
        report = {
            "vulnerabilities": {
                "SQL Injection": [
                    {
                        "method": "GET",
                        "path": "/search?q=test",
                        "parameter": "q",
                        "level": 3,
                        "info": "A test injection finding.",
                    },
                    {
                        "method": "GET",
                        "path": "https://example.com/outside",
                        "parameter": "q",
                        "level": 4,
                        "info": "Out-of-scope finding.",
                    },
                ]
            }
        }

        def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
            output_path = Path(command[command.index("-o") + 1])
            output_path.write_text(json.dumps(report), encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch(
            "app.engines.wapiti_engine.subprocess.run",
            side_effect=fake_run,
        ) as run:
            result = run_wapiti_engine()

        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-u") + 1], "http://juice-shop:3000")
        self.assertEqual(command[command.index("--scope") + 1], "url")
        self.assertEqual(command[command.index("-m") + 1], WAPITI_MODULES)
        self.assertNotIn("ssrf", command[command.index("-m") + 1])
        self.assertEqual(command[command.index("--max-scan-time") + 1], "20")
        self.assertIn("--no-bugreport", command)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].severity, "high")
        self.assertEqual(result.findings[0].evidence["parameter"], "q")
        self.assertEqual(result.raw_summary["out_of_scope_findings"], 1)

    def test_wapiti_rejects_non_allowlisted_target_before_execution(self) -> None:
        with (
            patch("app.engines.wapiti_engine.subprocess.run") as run,
            self.assertRaises(TargetPolicyError),
        ):
            run_wapiti_engine("http://example.com:80")

        run.assert_not_called()

    def test_wapiti_timeout_returns_timed_out_engine_result(self) -> None:
        with patch(
            "app.engines.wapiti_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("wapiti", 35),
        ):
            result = run_wapiti_engine()

        self.assertEqual(result.status, "timed_out")

    def test_ffuf_parses_jsonl_and_uses_small_bounded_wordlist(self) -> None:
        output = "\n".join(
            (
                json.dumps(
                    {
                        "input": {"FUZZ": "admin"},
                        "status": 200,
                        "length": 123,
                        "words": 7,
                        "lines": 4,
                        "url": "http://juice-shop:3000/admin",
                    }
                ),
                json.dumps(
                    {
                        "input": {"FUZZ": "external"},
                        "status": 200,
                        "length": 12,
                        "words": 1,
                        "lines": 1,
                        "url": "https://example.com/external",
                    }
                ),
            )
        )

        def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
            wordlist_path = Path(command[command.index("-w") + 1])
            self.assertEqual(
                wordlist_path.read_text(encoding="utf-8").splitlines(),
                list(FFUF_WORDLIST),
            )
            return SimpleNamespace(returncode=0, stdout=output, stderr="")

        with patch(
            "app.engines.fuzz_engine.subprocess.run",
            side_effect=fake_run,
        ) as run:
            result = run_fuzz_engine()

        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-u") + 1], "http://juice-shop:3000/FUZZ")
        self.assertEqual(command[command.index("-rate") + 1], "5")
        self.assertEqual(command[command.index("-maxtime") + 1], "20")
        self.assertIn("-json", command)
        self.assertIn("-ac", command)
        self.assertNotIn("-r", command)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].evidence["word"], "admin")
        self.assertEqual(result.raw_summary["out_of_scope_matches"], 1)

    def test_ffuf_rejects_non_allowlisted_target_before_execution(self) -> None:
        with (
            patch("app.engines.fuzz_engine.subprocess.run") as run,
            self.assertRaises(TargetPolicyError),
        ):
            run_fuzz_engine("http://example.com:80")

        run.assert_not_called()

    def test_ffuf_timeout_returns_timed_out_engine_result(self) -> None:
        with patch(
            "app.engines.fuzz_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("ffuf", 30),
        ):
            result = run_fuzz_engine()

        self.assertEqual(result.status, "timed_out")

    def test_cmseek_parses_cms_and_version_report(self) -> None:
        report = {
            "url": "http://juice-shop:3000",
            "target_url": "http://juice-shop:3000",
            "cms_id": "wordpress",
            "cms_name": "WordPress",
            "cms_version": "6.4",
            "cms_url": "https://wordpress.org",
        }

        with tempfile.TemporaryDirectory() as source_dir:
            source_path = Path(source_dir)
            (source_path / "cmseek.py").write_text("", encoding="utf-8")

            def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
                result_root = Path(command[-2])
                report_path = result_root / "Result" / "juice-shop_3000" / "cms.json"
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(json.dumps(report), encoding="utf-8")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                patch("app.engines.cmseek_engine.CMSEEK_ROOT", source_path),
                patch(
                    "app.engines.cmseek_engine.subprocess.run",
                    side_effect=fake_run,
                ) as run,
            ):
                result = run_cmseek_engine()

        command = run.call_args.args[0]
        launcher = command[2]
        self.assertIn("--light-scan", launcher)
        self.assertIn("--no-redirect", launcher)
        self.assertIn("AllowlistedRedirectHandler", launcher)
        self.assertEqual(run.call_args.kwargs["timeout"], 30)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].evidence["cms_version"], "6.4")
        self.assertEqual(result.findings[0].severity, "info")

    def test_cmseek_rejects_non_allowlisted_target_before_execution(self) -> None:
        with (
            patch("app.engines.cmseek_engine.subprocess.run") as run,
            self.assertRaises(TargetPolicyError),
        ):
            run_cmseek_engine("http://example.com:80")

        run.assert_not_called()

    def test_cmseek_timeout_returns_timed_out_engine_result(self) -> None:
        with tempfile.TemporaryDirectory() as source_dir:
            with (
                patch("app.engines.cmseek_engine.CMSEEK_ROOT", Path(source_dir)),
                patch(
                    "app.engines.cmseek_engine.subprocess.run",
                    side_effect=subprocess.TimeoutExpired("cmseek", 30),
                ),
            ):
                result = run_cmseek_engine()

        self.assertEqual(result.status, "timed_out")

    def test_shodan_parses_mock_internetdb_ports_and_cves(self) -> None:
        report = {
            "ip": "8.8.8.8",
            "ports": [80, 443, 0, "22"],
            "vulns": ["CVE-2025-12345", "not-a-cve"],
            "cpes": ["cpe:/a:example:server:1.0"],
        }
        with (
            patch(
                "app.engines.shodan_engine.socket.getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 3000))
                ],
            ),
            patch("app.engines.shodan_engine._request_internetdb", return_value=report),
        ):
            result = run_shodan_engine()

        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 3)
        self.assertEqual(result.findings[0].evidence["port"], 80)
        self.assertEqual(result.findings[-1].evidence["cve"], "CVE-2025-12345")
        self.assertEqual(result.findings[-1].severity, "unknown")
        self.assertEqual(result.raw_summary["ip"], "8.8.8.8")

    def test_shodan_skips_private_target_ip_without_external_request(self) -> None:
        with (
            patch(
                "app.engines.shodan_engine.socket.getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.18.0.5", 3000))
                ],
            ),
            patch("app.engines.shodan_engine._request_internetdb") as request,
        ):
            result = run_shodan_engine()

        request.assert_not_called()
        self.assertEqual(result.status, "completed")
        self.assertTrue(result.raw_summary["skipped"])
        self.assertEqual(result.raw_summary["ip"], "172.18.0.5")

    def test_shodan_rejects_non_allowlisted_target_before_resolution(self) -> None:
        with (
            patch("app.engines.shodan_engine.socket.getaddrinfo") as resolve,
            self.assertRaises(TargetPolicyError),
        ):
            run_shodan_engine("http://example.com:80")

        resolve.assert_not_called()

    def test_observatory_skips_local_docker_service_without_remote_submission(self) -> None:
        with patch("app.engines.observatory_engine._request_observatory") as request:
            result = run_observatory_engine()

        request.assert_not_called()
        self.assertEqual(result.status, "completed")
        self.assertTrue(result.raw_summary["skipped"])
        self.assertIsNone(result.raw_summary["tls_score"])

    def test_observatory_parses_mocked_aggregate_header_summary(self) -> None:
        report = {
            "grade": "B",
            "score": 75,
            "tests_failed": 2,
            "tests_passed": 8,
            "tests_quantity": 10,
        }
        with (
            patch(
                "app.engines.observatory_engine.validate_allowed_target_url",
                return_value="https://example.com:443",
            ),
            patch(
                "app.engines.observatory_engine._is_public_fqdn",
                return_value=True,
            ),
            patch(
                "app.engines.observatory_engine._request_observatory",
                return_value=report,
            ),
        ):
            result = run_observatory_engine("https://example.com:443")

        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].evidence["tests_failed"], 2)
        self.assertIsNone(result.raw_summary["tls_score"])
        self.assertIn("aggregate", result.findings[0].description)

    def test_sslyze_skips_http_target_without_resolving_or_scanning(self) -> None:
        with (
            patch("app.engines.ssl_engine.socket.getaddrinfo") as resolve,
            patch("app.engines.ssl_engine._scan_server") as scan,
        ):
            result = run_ssl_engine()

        resolve.assert_not_called()
        scan.assert_not_called()
        self.assertEqual(result.status, "completed")
        self.assertTrue(result.raw_summary["skipped"])

    def test_sslyze_parses_mocked_protocol_cipher_and_certificate_results(self) -> None:
        completed = SimpleNamespace(value="COMPLETED")
        not_after = datetime.now(timezone.utc) + timedelta(days=120)
        not_before = datetime.now(timezone.utc) - timedelta(days=10)
        weak_cipher = SimpleNamespace(
            cipher_suite=SimpleNamespace(name="TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        )
        modern_cipher = SimpleNamespace(
            cipher_suite=SimpleNamespace(name="TLS_AES_128_GCM_SHA256")
        )

        def cipher_attempt(supported: bool, accepted: list[object]) -> SimpleNamespace:
            return SimpleNamespace(
                status=completed,
                result=SimpleNamespace(
                    is_tls_version_supported=supported,
                    accepted_cipher_suites=accepted,
                ),
            )

        certificate = SimpleNamespace(
            subject=SimpleNamespace(rfc4514_string=lambda: "CN=juice-shop"),
            issuer=SimpleNamespace(rfc4514_string=lambda: "CN=local-ca"),
            not_valid_after_utc=not_after,
            not_valid_before_utc=not_before,
        )
        deployment = SimpleNamespace(
            received_certificate_chain=[certificate],
            path_validation_results=[
                SimpleNamespace(was_validation_successful=True)
            ],
            received_chain_has_valid_order=True,
        )
        scan = SimpleNamespace(
            scan_status=SimpleNamespace(value="COMPLETED"),
            scan_result=SimpleNamespace(
                ssl_2_0_cipher_suites=cipher_attempt(False, []),
                ssl_3_0_cipher_suites=cipher_attempt(False, []),
                tls_1_0_cipher_suites=cipher_attempt(True, [weak_cipher]),
                tls_1_1_cipher_suites=cipher_attempt(False, []),
                tls_1_2_cipher_suites=cipher_attempt(True, [modern_cipher]),
                tls_1_3_cipher_suites=cipher_attempt(True, [modern_cipher]),
                certificate_info=SimpleNamespace(
                    status=completed,
                    result=SimpleNamespace(certificate_deployments=[deployment]),
                ),
            ),
        )

        with (
            patch(
                "app.engines.ssl_engine.validate_allowed_target_url",
                return_value="https://juice-shop:3443",
            ),
            patch(
                "app.engines.ssl_engine.socket.getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.18.0.5", 3443))
                ],
            ),
            patch("app.engines.ssl_engine._scan_server", return_value=scan) as scan_server,
        ):
            result = run_ssl_engine("https://juice-shop:3443")

        scan_server.assert_called_once_with("juice-shop", 3443, "172.18.0.5")
        self.assertEqual(result.status, "completed")
        self.assertEqual(
            result.raw_summary["supported_protocols"],
            ["TLS 1.0", "TLS 1.2", "TLS 1.3"],
        )
        self.assertEqual(result.raw_summary["weak_cipher_count"], 1)
        self.assertTrue(
            any("3DES" in finding.title for finding in result.findings)
        )

    def test_sslyze_refuses_public_dns_result_before_scanning(self) -> None:
        with (
            patch(
                "app.engines.ssl_engine.validate_allowed_target_url",
                return_value="https://juice-shop:3443",
            ),
            patch(
                "app.engines.ssl_engine.socket.getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 3443))
                ],
            ),
            patch("app.engines.ssl_engine._scan_server") as scan,
        ):
            result = run_ssl_engine("https://juice-shop:3443")

        scan.assert_not_called()
        self.assertEqual(result.status, "failed")

    def test_gemini_aggregates_findings_redacts_sensitive_context_and_parses_report(self) -> None:
        engine_result = EngineResult(
            tool_name="nmap",
            status="completed",
            findings=[
                EngineFinding(
                    finding_id="nmap-port-3000",
                    title="HTTP service detected",
                    severity="info",
                    description="A local service is responding.",
                    confidence="High",
                    url="http://juice-shop:3000/admin?token=private-value",
                    evidence={"password": "private-value"},
                )
            ],
        )
        generated_report = {
            "security_score": 82,
            "executive_summary": "Yerel laboratuvarda iyileştirme gerektiren bulgular var.",
            "finding_locations_summary": "/admin endpoint'i ve token parametresi.",
            "findings": [
                {
                    "title": "HTTP servisini güvenli yapılandırın",
                    "severity": "medium",
                    "owasp_category": "A05:2021 Security Misconfiguration",
                    "source_tool": "nmap",
                    "location": "/admin endpoint'i; token parametresi",
                    "threat_scenario": "Yanlış yapılandırılmış servisten yetkisiz erişim denenebilir.",
                    "impact": "Hassas uygulama bilgileri açığa çıkabilir.",
                    "risk_likelihood": "Orta",
                    "confidentiality_impact": "Orta",
                    "integrity_impact": "Düşük",
                    "availability_impact": "Yok",
                    "business_continuity_impact": "Yönetim iş akışında sınırlı kesinti olabilir.",
                    "risk_rationale": "Kanıt yalnızca yönetim rotasının erişilebilirliğini gösteriyor.",
                    "risk_treatment": "Azaltma",
                    "description": "Servis yapılandırmasını gözden geçirin.",
                    "short_term_actions": ["Gereksiz yönetim rotasını erişime kapatın."],
                    "long_term_actions": ["Yönetim rotaları için merkezi erişim denetimi uygulayın."],
                    "remediation_code": "app.disable('x-powered-by');",
                }
            ],
        }
        api_response = {
            "candidates": [
                {
                    "content": {
                        "parts": [{"text": json.dumps(generated_report, ensure_ascii=False)}]
                    }
                }
            ]
        }
        with (
            patch("app.gemini_analysis.os.getenv", return_value="unit-test-key"),
            patch("app.gemini_analysis.settings.llm_provider", "gemini"),
            patch("app.gemini_analysis.settings.gemini_api_key", None),
            patch("app.gemini_analysis.settings.allowed_targets", "http://juice-shop:3000"),
            patch(
                "app.gemini_analysis.urlopen",
                return_value=BytesIO(json.dumps(api_response).encode("utf-8")),
            ) as request,
        ):
            result = analyze_engine_results([engine_result])

        request_object = request.call_args.args[0]
        request_headers = {
            name.lower(): value for name, value in request_object.headers.items()
        }
        request_body = request_object.data.decode("utf-8")
        self.assertEqual(request_headers["x-goog-api-key"], "unit-test-key")
        self.assertNotIn("unit-test-key", request_object.full_url)
        self.assertNotIn("private-value", request_body)
        self.assertIn("/admin", request_body)
        self.assertIn("token", request_body)
        self.assertIn("HTTP service detected", request_body)
        self.assertEqual(result.security_score, 82)
        self.assertEqual(result.iso_27005_risk_level, "Orta")
        self.assertEqual(result.findings[0].risk_score, 4)
        self.assertEqual(result.findings[0].risk_level, "Orta")
        self.assertEqual(result.severity_distribution.medium, 1)
        self.assertEqual(result.priority_action_plan[0].action, "Gereksiz yönetim rotasını erişime kapatın.")
        self.assertIn("tek bir evrensel formül dayatmaz", result.risk_assessment_methodology)
        self.assertIn("/admin", result.finding_locations_summary)
        self.assertEqual(result.findings[0].source_tool, "nmap")
        self.assertEqual(result.findings[0].location, "/admin endpoint'i; token parametresi")
        self.assertEqual(result.findings[0].short_term_actions[0], "Gereksiz yönetim rotasını erişime kapatın.")

    def test_iso_risk_matrix_drives_overall_level_and_priority_actions(self) -> None:
        def make_finding(
            title: str,
            severity: Literal["info", "low", "medium", "high", "critical", "unknown"],
            likelihood: Literal["Düşük", "Orta", "Yüksek"],
            cia_impact: Literal["Yok", "Düşük", "Orta", "Yüksek", "Belirsiz"],
            action: str,
        ) -> AIAnalysisFinding:
            return AIAnalysisFinding(
                title=title,
                severity=severity,
                owasp_category="N/A",
                source_tool="nmap",
                location="TCP port 3000",
                threat_scenario="Servis yapılandırması kötüye kullanılabilir.",
                impact="Uygulama verileri etkilenebilir.",
                risk_likelihood=likelihood,
                confidentiality_impact=cia_impact,
                integrity_impact=cia_impact,
                availability_impact=cia_impact,
                business_continuity_impact="Kısa kesinti olasılığı.",
                risk_rationale="Örnek test kanıtına dayalı değerlendirme.",
                risk_treatment="Azaltma",
                description="Test bulgusu.",
                short_term_actions=[action],
                long_term_actions=["Düzenli yapılandırma kontrolü uygulayın."],
                remediation_code="N/A",
            )

        result = AIAnalysisResult(
            security_score=70,
            executive_summary="Risk değerlendirme testi.",
            finding_locations_summary="TCP port 3000.",
            findings=[
                make_finding("Kritik önem, düşük risk", "critical", "Düşük", "Düşük", "Aksiyon A"),
                make_finding("Orta önem, kritik risk", "medium", "Yüksek", "Yüksek", "Aksiyon B"),
            ],
        )

        self.assertEqual(result.findings[0].risk_score, 1)
        self.assertEqual(result.findings[1].risk_score, 9)
        self.assertEqual(result.findings[1].risk_level, "Kritik")
        self.assertEqual(result.iso_27005_risk_level, "Kritik")
        self.assertEqual(result.severity_distribution.critical, 1)
        self.assertEqual(result.severity_distribution.medium, 1)
        self.assertEqual(result.priority_action_plan[0].title, "Orta önem, kritik risk")
        self.assertEqual(result.priority_action_plan[0].action, "Aksiyon B")

    def test_gemini_missing_key_stops_without_request_or_fallback(self) -> None:
        with (
            patch("app.gemini_analysis.os.getenv", return_value=None),
            patch("app.gemini_analysis.settings.llm_provider", "gemini"),
            patch("app.gemini_analysis.settings.gemini_api_key", None),
            patch("app.gemini_analysis.settings.allowed_targets", "http://juice-shop:3000"),
            patch("app.gemini_analysis.urlopen") as request,
            self.assertRaisesRegex(GeminiAnalysisError, "GEMINI_API_KEY"),
        ):
            analyze_engine_results([])

        request.assert_not_called()

    def test_gemini_authentication_and_quota_errors_stop_analysis(self) -> None:
        failures = (
            (401, "kimlik doğrulaması"),
            (403, "kimlik doğrulaması"),
            (429, "kota"),
        )
        for status_code, message in failures:
            with self.subTest(status_code=status_code):
                error = HTTPError(
                    "https://generativelanguage.googleapis.com/",
                    status_code,
                    "mocked API failure",
                    None,
                    BytesIO(b""),
                )
                with (
                    patch("app.gemini_analysis.os.getenv", return_value="unit-test-key"),
                    patch("app.gemini_analysis.settings.llm_provider", "gemini"),
                    patch("app.gemini_analysis.settings.gemini_api_key", None),
                    patch("app.gemini_analysis.settings.allowed_targets", "http://juice-shop:3000"),
                    patch("app.gemini_analysis.urlopen", side_effect=error),
                    self.assertRaisesRegex(GeminiAnalysisError, message),
                ):
                    analyze_engine_results([])

    def test_gemini_connection_failure_is_explicit(self) -> None:
        with (
            patch("app.gemini_analysis.os.getenv", return_value="unit-test-key"),
            patch("app.gemini_analysis.settings.llm_provider", "gemini"),
            patch("app.gemini_analysis.settings.gemini_api_key", None),
            patch("app.gemini_analysis.settings.allowed_targets", "http://juice-shop:3000"),
            patch(
                "app.gemini_analysis.urlopen",
                side_effect=URLError("offline"),
            ),
            self.assertRaisesRegex(GeminiAnalysisError, "bağlanılamadı"),
        ):
            analyze_engine_results([])

    def test_openai_missing_key_fails_without_fallback(self) -> None:
        with (
            patch("app.gemini_analysis.settings.llm_provider", "openai"),
            patch("app.gemini_analysis.settings.openai_api_key", None),
            patch("app.gemini_analysis.settings.allowed_targets", "http://juice-shop:3000"),
            patch("app.gemini_analysis.os.getenv", return_value=None),
            patch("app.gemini_analysis.urlopen") as request,
            self.assertRaisesRegex(GeminiAnalysisError, "OPENAI_API_KEY"),
        ):
            analyze_engine_results([])

        request.assert_not_called()

    def test_openai_uses_selected_model_and_validates_json_report(self) -> None:
        generated_report = {
            "security_score": 90,
            "executive_summary": "Mock OpenAI raporu.",
            "finding_locations_summary": "Kanıta dayalı bulgu yok.",
            "findings": [],
        }
        response_body = {
            "choices": [
                {"message": {"content": json.dumps(generated_report, ensure_ascii=False)}}
            ]
        }
        with (
            patch("app.gemini_analysis.settings.llm_provider", "openai"),
            patch("app.gemini_analysis.settings.openai_api_key", None),
            patch("app.gemini_analysis.settings.allowed_targets", "http://juice-shop:3000"),
            patch("app.gemini_analysis.os.getenv", return_value="openai-test-key"),
            patch(
                "app.gemini_analysis.urlopen",
                return_value=BytesIO(json.dumps(response_body).encode("utf-8")),
            ) as request,
        ):
            result = analyze_engine_results([])

        self.assertEqual(result.security_score, 90)
        request_object = request.call_args.args[0]
        self.assertIn("api.openai.com", request_object.full_url)
        self.assertEqual(
            json.loads(request_object.data)["model"],
            "gpt-4o-mini",
        )
        self.assertNotIn("openai-test-key", request_object.data.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
