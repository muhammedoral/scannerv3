import unittest

from app.correlator import correlate_findings
from app.engines.base import EngineFinding, EngineResult
from app.target_policy import LAB_TARGET_URL


class CorrelatorTests(unittest.TestCase):
    def test_multiple_engines_correlate_by_path_and_parameter_name(self) -> None:
        results = [
            EngineResult(
                tool_name="zap",
                status="completed",
                findings=[
                    EngineFinding(
                        finding_id="zap-1",
                        title="Reflected input observed",
                        severity="medium",
                        description="A query parameter is reflected in the response.",
                        url=f"{LAB_TARGET_URL}/search?q=first-value",
                        evidence={"parameter": "q"},
                    )
                ],
            ),
            EngineResult(
                tool_name="wapiti",
                status="completed",
                findings=[
                    EngineFinding(
                        finding_id="wapiti-1",
                        title="Possible reflected XSS",
                        severity="low",
                        description="Reflected input was observed.",
                        url=f"{LAB_TARGET_URL}/search?q=second-value",
                        evidence={"parameter": "q"},
                    )
                ],
            ),
        ]

        confirmed, candidates = correlate_findings(results, LAB_TARGET_URL)

        self.assertEqual(len(confirmed), 1)
        self.assertEqual(confirmed[0].source_tools, ["wapiti", "zap"])
        self.assertEqual(confirmed[0].confidence_score, 90)
        self.assertFalse(confirmed[0].false_positive_candidate)
        self.assertEqual(confirmed[0].parameters, ["q"])
        self.assertEqual(candidates, [])

    def test_single_weak_observation_is_separated_as_candidate(self) -> None:
        result = EngineResult(
            tool_name="nmap",
            status="completed",
            findings=[
                EngineFinding(
                    finding_id="port-8081",
                    title="Open TCP port 8081",
                    severity="info",
                    description="An open service port was observed.",
                    evidence={"port": 8081},
                )
            ],
        )

        confirmed, candidates = correlate_findings([result], LAB_TARGET_URL)

        self.assertEqual(confirmed, [])
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].confidence_score, 35)
        self.assertTrue(candidates[0].false_positive_candidate)

    def test_findings_on_different_paths_do_not_merge(self) -> None:
        result = EngineResult(
            tool_name="nikto",
            status="completed",
            findings=[
                EngineFinding(
                    finding_id=f"path-{path}",
                    title="Exposed directory",
                    severity="low",
                    description="A test route is accessible.",
                    url=f"{LAB_TARGET_URL}/{path}",
                    evidence={"path": f"/{path}"},
                )
                for path in ("admin", "api/debug")
            ],
        )

        confirmed, candidates = correlate_findings([result], LAB_TARGET_URL)

        self.assertEqual(len(confirmed) + len(candidates), 2)


if __name__ == "__main__":
    unittest.main()
