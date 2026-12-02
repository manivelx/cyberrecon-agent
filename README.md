<h1 align="center">CyberRecon Agent</h1>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=18&duration=2800&pause=900&color=E53935&center=true&vCenter=true&width=900&lines=PYTHON%20%20%C2%B7%20%20NMAP%20%20%C2%B7%20%20NETWORK-SECURITY%20%20%C2%B7%20%20MCP" alt="python, nmap, network-security, mcp" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-171717?style=for-the-badge&labelColor=E53935" alt="python" />
  <img src="https://img.shields.io/badge/NMAP-171717?style=for-the-badge&labelColor=E53935" alt="nmap" />
  <img src="https://img.shields.io/badge/NETWORK-SECURITY-171717?style=for-the-badge&labelColor=E53935" alt="network-security" />
  <img src="https://img.shields.io/badge/MCP-171717?style=for-the-badge&labelColor=E53935" alt="mcp" />
</p>

<p align="center">
  <a href="https://github.com/manivelx">GITHUB</a> · <a href="https://manivelx.github.io">PORTFOLIO</a>
</p>

---

small Nmap recon pipeline that only scans private addresses. It runs a scan, parses the XML, flags risky ports and services with fixed rules, and writes a markdown report. It also exposes the scan and parse steps as local MCP tools.

Originally built for the Kaggle Vibe Coding Capstone, then cleaned up.

**What it is not:** the "agents" are plain Python classes in a pipeline. There is no LLM call and no API key. The analyzer is a rule list, so it flags well-known ports, not vulnerabilities.

## Try it in two minutes (no Nmap needed)

```bash
pip install -r requirements.txt
python main.py --target 192.168.1.1 --demo-mode
```

Demo mode replays `sample_data/nmap_demo_192_168_1_1.xml` through the real parsing, analysis and report code. See [`examples/sample_report.md`](examples/sample_report.md) for the output.

Live scans need Nmap installed and permission to scan the target:

```bash
python main.py --target 192.168.1.20 --scan-type version
```

Live mode has not been run in automated tests. UDP and SYN scans usually need root.

## Safety rules and where they are enforced

| Rule | Where | Test |
|---|---|---|
| Targets must be IPv4 in `10.0.0.0/8`, `192.168.0.0/16` or `127.0.0.0/8`. Hostnames, CIDR ranges, IPv6 and public IPs are rejected | `tools/security.py` | `tests/test_hardening.py`, `tests/test_security.py` |
| Scan type is one of `syn`, `connect`, `udp`, `version`, mapped to fixed Nmap arguments. No free-form arguments | `tools/mcp_server_tools.py` | `tests/test_nmap_tools.py`, `tests/test_hardening.py` |
| XML input is size-limited, must be Nmap XML, and may not contain DOCTYPE or ENTITY declarations | `tools/security.py`, `tools/nmap_tools.py` | `tests/test_hardening.py` |
| Every request is written to a JSON-lines audit log with status `requested`, `completed`, `failed` or `rejected`. Rejected input is not copied into the log | `tools/audit_log.py`, `agents/pipeline.py`, `mcp_server.py` | `tests/test_hardening.py` |
| No secrets in source; `.env` is git-ignored | `.gitignore` | none |

Only scan systems you own or have written permission to test. The tool restricts targets to private ranges, but it cannot check that you are authorized.

## MCP server

```bash
python mcp_server.py   # listens on 127.0.0.1:8080
```

Tools: `run_nmap_scan(target_ip, scan_type)` returns Nmap XML, and `parse_scan_results(xml_data)` returns a JSON summary. The server binds to localhost only.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Layout

- `agents/`: `ReconAgent`, `AnalyzerAgent`, `ReporterAgent` and the pipeline that connects them
- `tools/`: input validation, Nmap run and parse helpers, audit log, report rendering
- `mcp_server.py`: local MCP server
- `sample_data/`: demo Nmap XML
- `examples/`: sample report from a demo run
- `CONTEXT.md`: the security rules the code is held to

## Known limits

- Risk flags come from a fixed list of ports and service names. Absence of a flag does not mean a host is safe.
- Recommendations are deterministic service/port guidance, not vulnerability verification; unknown services receive a generic exposure review.
- Only one demo fixture ships.

## License

MIT, see `LICENSE`.
