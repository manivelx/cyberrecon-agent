"""A real, bounded Nmap smoke test against this runner's loopback interface."""
from __future__ import annotations

import shutil
import unittest

from tools.nmap_tools import parse_nmap_xml, run_nmap_scan


@unittest.skipUnless(shutil.which("nmap"), "Nmap binary is not installed")
class LiveNmapSmokeTest(unittest.TestCase):
    def test_tcp_connect_scan_of_loopback_returns_parseable_xml(self) -> None:
        # Loopback is the only target. The scan is limited to three common TCP
        # ports and uses a connect scan, so it does not require raw-socket privileges.
        xml_text = run_nmap_scan(
            "127.0.0.1",
            nmap_args="-sT -Pn -n --host-timeout 20s -p 22,80,443",
        )
        parsed = parse_nmap_xml(xml_text)
        self.assertEqual(parsed["scanner"], "nmap")
        self.assertIsInstance(parsed["hosts"], list)
        self.assertTrue(parsed["hosts"], "Nmap should report the loopback host")


if __name__ == "__main__":
    unittest.main()
