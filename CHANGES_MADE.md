# Changes Made

## 2026-12-28 — Repository review documentation

- Added this file to record the repository review and the steps for applying and verifying fixes.
- No application source files were changed in this update. The findings below are recommendations, not claims that the fixes have already been implemented.

## Highest-priority findings and recommended changes

| Priority | Finding | Relevant paths | Recommended change |
| --- | --- | --- | --- |
| 1 | HTTP responses can raise `AttributeError` with current Scapy because the detector reads `Reason` instead of `Reason_Phrase`. | `dpi/protocols/http.py`, `requirements.txt`, `tests/test_protocols.py` | Add compatible response-field handling, pin or test supported Scapy versions, and add a real response-packet regression test. |
| 2 | API signature additions update a different matcher from the one used by the engine; signature lists are also shared between instances. | `dpi/engine.py`, `dpi/api/server.py`, `dpi/detection/signatures.py` | Use one active matcher, make signature state instance-local, and validate/compile signatures before atomically updating them. |
| 3 | `waitress` is imported by the API but is not declared in either dependency manifest. | `dpi/api/server.py`, `requirements.txt`, `setup.py` | Declare the server dependency and smoke-test API startup. |
| 4 | The API/dashboard control plane is unauthenticated, binds to all interfaces by default, accepts arbitrary rules/regexes, and the dashboard renders alert fields with `innerHTML`. | `dpi/api/server.py`, `dpi/dashboard/app.py`, `dpi/dashboard/templates/dashboard.html` | Use loopback defaults or authentication, restrict origins, validate input, and render alert data with safe DOM APIs. |
| 5 | Rule conditions use substring matching, default rules produce false positives, and rule alerts are omitted from alert/threat reporting. | `dpi/detection/rules.py`, `dpi/detection/custom_rules.yaml`, `dpi/engine.py` | Use typed matching for exact fields, correct rule conditions, and route all alert types through one reporting path. |
| 6 | Engine restart and concurrent start/stop behavior are unsafe; resources are closed without guaranteed cleanup. | `dpi/engine.py`, `dpi/dashboard/app.py` | Add a synchronized lifecycle state machine, `try/finally` cleanup, and explicit restart/shutdown behavior. |
| 7 | Detection is packet-local rather than flow-based, so segmented attacks and protocol messages can be missed. | `dpi/engine.py`, `dpi/protocols/` | Add flow-aware reassembly with timeouts and segmented-traffic tests. |
| 8 | The GitHub Actions file is under `.github/workflow/` instead of `.github/workflows/`. | `.github/workflow/ci.yml` | Move it to the discovered workflow path and make the configured checks pass. |
| 9 | Built wheels omit the CLI module, dashboard template, and default rules file. | `setup.py`, `dpi/dashboard/`, `dpi/detection/` | Declare the module and package data, exclude tests, and test the built artifact. |
| 10 | TLS and FTP detection have direction/port false positives and false negatives. | `dpi/protocols/tls.py`, `dpi/protocols/ftp.py` | Validate protocol payloads and handle appropriate source/destination ports in both directions. |
| 11 | GeoIP is initialized but never used by packet processing. | `dpi/engine.py`, `dpi/geoip/mapper.py` | Connect lookups to results and CSV output, and implement or correct the documented environment configuration. |
| 12 | Dashboard statistics broadcasting is not reliably started or restarted with capture. | `dpi/dashboard/app.py`, `main.py` | Tie broadcasting to the capture lifecycle and emit initial/final stats. |
| 13 | Important engine, TLS, rule, dashboard, GeoIP, API-mutation, and packaging behavior lacks regression tests. | `tests/` | Add focused unit tests plus packet/PCAP, API, lifecycle, and install integration tests. |
| 14 | Docker Compose uses conflicting host-network/port and capability settings. | `docker/docker-compose.yml`, `main.py` | Simplify the service topology and align capabilities, ports, and CLI/environment settings. |
| 15 | Whole-PCAP loading and per-row flushing can hurt large-capture performance. | `dpi/engine.py`, `dpi/utils/logger.py` | Stream PCAP input and batch or rotate log writes. |
| 16 | Documentation is incomplete and contains a placeholder clone URL and duplicate README. | `README.md`, `readme.md`, `project_overview.html` | Provide accurate quickstart, API, rules, GeoIP, Docker, privilege, and security documentation. |

## How to apply and confirm the changes

Work on the current branch and apply the selected fixes. Do not assume the review findings above are already fixed.

```bash
git status --short
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -e '.[dev]'
python -m pip install flake8 black isort build
```

Run focused tests while making changes:

```bash
pytest tests/test_protocols.py tests/test_detection.py tests/test_api.py -q
```

Then run the full test, coverage, lint, formatting, import-order, and container checks:

```bash
pytest tests/ -q
pytest tests/ --cov=dpi --cov-report=term --cov-report=xml
flake8 dpi/ --max-line-length=100 --extend-ignore=E203
black --check dpi/ tests/
isort --check-only dpi/ tests/
docker build -f docker/Dockerfile -t dpi-engine .
```

After fixing packaging, build and install the wheel to verify the console command:

```bash
python -m build
python -m pip install --force-reinstall dist/deep_packet_inspection-2.0.0-py3-none-any.whl
dpi --help
```

For offline analysis, also run a known PCAP and inspect the CSV output. For live capture, use appropriate privileges or capabilities and only interfaces you are authorized to inspect.

## Validation performed during the review

- A temporary environment resolving Scapy 2.8.0 ran the suite with **23 passed, 1 failed**; the failure was the HTTP response fixture using the incompatible `Reason` field.
- Targeted reproductions confirmed the inactive API signature matcher, shared signature state, false-positive rules, closed-file restart failure, TLS false positives, and missing wheel contents.
- The configured flake8, Black, and isort checks failed in the review environment.
- No repository files were changed during the review itself; this documentation file is the only intended repository update.
