"""Analyzer agent for interpreting Nmap results."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


RISKY_SERVICES = {
    "ftp", "telnet", "rdp", "ms-wbt-server", "smb", "microsoft-ds",
    "netbios-ssn", "mongodb", "redis", "vnc",
}

PORT_RECOMMENDATIONS = {
    21: "FTP is commonly unencrypted; disable it or replace it with SFTP/FTPS and restrict access.",
    23: "Telnet sends session data without transport encryption; disable it and use SSH instead.",
    80: "Review the HTTP service, enforce HTTPS where credentials or sensitive data are handled, and keep the server patched.",
    445: "Restrict SMB to trusted network segments, disable SMBv1, and review share permissions.",
    1433: "Restrict database access to approved application hosts and require authenticated, encrypted connections.",
    3306: "Restrict MySQL access to approved application hosts and require strong authentication and TLS.",
    3389: "Keep RDP off public networks; require a VPN or zero-trust gateway and multi-factor authentication.",
    5432: "Restrict PostgreSQL access to approved application hosts and require strong authentication and TLS.",
    5900: "Do not expose VNC directly; place remote access behind a VPN or authenticated gateway.",
    6379: "Keep Redis on a private interface, require authentication, and restrict access with network policy.",
    8080: "Identify the HTTP application on this port; restrict administrative consoles and enforce authenticated access.",
    9200: "Restrict Elasticsearch to trusted application networks and enable authentication and TLS.",
    27017: "Bind MongoDB to trusted interfaces, enable authentication, and restrict network access.",
}

SERVICE_RECOMMENDATIONS = {
    "ftp": PORT_RECOMMENDATIONS[21],
    "telnet": PORT_RECOMMENDATIONS[23],
    "ms-wbt-server": PORT_RECOMMENDATIONS[3389],
    "rdp": PORT_RECOMMENDATIONS[3389],
    "microsoft-ds": PORT_RECOMMENDATIONS[445],
    "smb": PORT_RECOMMENDATIONS[445],
    "netbios-ssn": PORT_RECOMMENDATIONS[445],
    "redis": PORT_RECOMMENDATIONS[6379],
    "mongodb": PORT_RECOMMENDATIONS[27017],
    "vnc": PORT_RECOMMENDATIONS[5900],
}


@dataclass
class AnalyzerAgent:
    """Rule-based analyzer. It flags well-known risky ports and services."""

    name: str = "AnalyzerAgent"

    def run(self, nmap_data: dict[str, Any]) -> dict[str, Any]:
        hosts = nmap_data.get("hosts", [])
        open_ports: list[dict[str, Any]] = []
        risks: list[str] = []
        recommendations: list[str] = []

        for host in hosts:
            for port in host.get("ports", []):
                if port.get("state") != "open":
                    continue

                open_ports.append(port)
                service_name = str((port.get("service") or {}).get("name") or "unknown").strip().lower()
                port_id = port.get("portid")
                try:
                    port_number = int(port_id)
                except (TypeError, ValueError):
                    port_number = None

                if port_number in {21, 23, 80, 8080, 3306, 5432, 6379, 9200, 27017, 445, 1433, 3389, 5900}:
                    risks.append(
                        f"Port {port_number}/{service_name} is exposed and should be reviewed for access control."
                    )

                if service_name in RISKY_SERVICES:
                    risks.append(
                        f"Service {service_name} on port {port_id} may require hardening or network restriction."
                    )

                recommendation = SERVICE_RECOMMENDATIONS.get(service_name)
                if recommendation is None and port_number is not None:
                    recommendation = PORT_RECOMMENDATIONS.get(port_number)
                if recommendation is None:
                    recommendation = (
                        f"Confirm that {service_name} on port {port_id} is required, patched, "
                        "authenticated, and reachable only from intended network sources."
                    )
                recommendations.append(recommendation)

        if not open_ports:
            recommendations.append(
                "No open ports were reported; verify host reachability and scan coverage before treating this as proof of no exposure."
            )
        recommendations.append(
            "Confirm that every exposed service is required and restricted to its intended users and network segments."
        )

        summary = {
            "host_count": len(hosts),
            "open_port_count": len(open_ports),
            "service_count": len({
                str((port.get("service") or {}).get("name") or "unknown").lower()
                for port in open_ports
            }),
        }
        return {
            "hosts": hosts,
            "open_ports": open_ports,
            "risks": sorted(set(risks)),
            "summary": summary,
            "recommendations": list(dict.fromkeys(recommendations)),
        }
