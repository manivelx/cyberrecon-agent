<p align="center"><img src="./logo.svg" width="76" alt="Recon radar mark" /></p>

<h1 align="center">CyberRecon Agent</h1>
<p align="center"><strong>Private-network reconnaissance. Strict boundaries. Evidence you can inspect.</strong></p>

CyberRecon Agent provides a constrained Nmap reconnaissance workflow for **private IPv4 targets**. It runs or replays a scan, validates Nmap XML, applies deterministic service and port rules, and produces an auditable Markdown report.

Originally built for the Kaggle Vibe Coding Capstone and subsequently hardened.

## Try the offline demonstration

No Nmap installation or network scan is needed in demo mode.

```bash
pip install -r requirements.txt
python main.py --target 192.168.1.1 --demo-mode
```

The sample at `sample_data/nmap_demo_192_168_1_1.xml` passes through the real parsing, analysis and report pipeline. See [the sample report](examples/sample_report.md).

## Run a permitted live scan

Install Nmap first. Only scan systems you own or have explicit permission to assess.

```bash
python main.py --target 192.168.1.20 --scan-type version
```

Live scanning has not been exercised by the automated test suite. UDP and SYN scans commonly require elevated privileges.

## Target and input boundaries

- Accepted targets are IPv4 addresses in `10.0.0.0/8`, `192.168.0.0/16` and `127.0.0.0/8`.
- Hostnames, CIDR ranges, IPv6 and public addresses are rejected.
- Scan types map to fixed Nmap arguments; arbitrary command-line arguments are not accepted.
- XML input is size-limited, must be Nmap XML, and rejects DOCTYPE and ENTITY declarations.
- Requests are written to a JSON-lines audit log with requested, completed, failed or rejected status.

These controls constrain the tool; they do not establish that a scan is authorised. Obtain permission before scanning.

## Local MCP interface

```bash
python mcp_server.py
```

The server binds to `127.0.0.1:8080` and exposes:

- `run_nmap_scan(target_ip, scan_type)`
- `parse_scan_results(xml_data)`

It is intended for local clients, not public exposure.

## Verify the project

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Code map

- `agents/` — reconnaissance, analysis, reporting and pipeline orchestration.
- `tools/` — target/XML validation, Nmap helpers, MCP functions and audit logging.
- `sample_data/` — offline Nmap XML fixture.
- `examples/` — generated example report.
- `CONTEXT.md` — project security constraints.

## Reading results correctly

The analyzer uses a fixed list of ports and service names. A flagged service is an exposure worth reviewing, not a confirmed vulnerability; an unflagged host is not necessarily secure. Only one demo fixture is included.

MIT licensed; see [LICENSE](LICENSE).