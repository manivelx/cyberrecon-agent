from __future__ import annotations

import unittest

from agents.analyzer_agent import AnalyzerAgent


class AnalyzerAgentTest(unittest.TestCase):
    def test_run_flags_risky_services(self) -> None:
        analysis = AnalyzerAgent().run({
            "hosts": [{
                "ports": [
                    {"portid": 23, "protocol": "tcp", "state": "open", "service": {"name": "telnet"}},
                    {"portid": 80, "protocol": "tcp", "state": "open", "service": {"name": "http"}},
                ]
            }]
        })
        self.assertEqual(analysis["summary"]["open_port_count"], 2)
        self.assertTrue(any("telnet" in risk for risk in analysis["risks"]))

    def test_recommendations_match_exposed_services(self) -> None:
        analysis = AnalyzerAgent().run({
            "hosts": [{
                "ports": [
                    {"portid": 23, "protocol": "tcp", "state": "open", "service": {"name": "telnet"}},
                    {"portid": 445, "protocol": "tcp", "state": "open", "service": {"name": "microsoft-ds"}},
                    {"portid": 3306, "protocol": "tcp", "state": "open", "service": {"name": "mysql"}},
                ]
            }]
        })
        recommendations = " ".join(analysis["recommendations"]).lower()
        self.assertIn("ssh", recommendations)
        self.assertIn("smb", recommendations)
        self.assertIn("mysql", recommendations)

    def test_non_open_ports_do_not_generate_service_recommendations(self) -> None:
        analysis = AnalyzerAgent().run({
            "hosts": [{
                "ports": [
                    {"portid": 23, "protocol": "tcp", "state": "closed", "service": {"name": "telnet"}},
                ]
            }]
        })
        self.assertEqual(analysis["summary"]["open_port_count"], 0)
        self.assertFalse(any("telnet" in item.lower() for item in analysis["recommendations"]))
        self.assertTrue(any("No open ports" in item for item in analysis["recommendations"]))

    def test_unknown_service_gets_scoped_recommendation(self) -> None:
        analysis = AnalyzerAgent().run({
            "hosts": [{
                "ports": [
                    {"portid": 4444, "protocol": "tcp", "state": "open", "service": {"name": "custom-app"}},
                ]
            }]
        })
        self.assertTrue(any("custom-app on port 4444" in item for item in analysis["recommendations"]))


if __name__ == "__main__":
    unittest.main()
