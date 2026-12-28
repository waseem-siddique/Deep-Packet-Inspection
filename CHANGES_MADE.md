# Changes Made

## 2026-12-28 — DPI reliability, security, and delivery fixes

The review recommendations were implemented on `arena/21fc40fd-deep-packet-inspection`.

### Detection and reporting

- Added Scapy-compatible HTTP request/response parsing, including raw payloads and legacy/current reason fields.
- Validated TLS records and SNI parsing, supported both traffic directions, and stopped port-only TLS/SSH false positives.
- Added FTP response detection in both directions, exact command matching, and masked `PASS` metadata for rules.
- Made signature state instance-local and connected API signature updates to the engine's active matcher.
- Added signature/rule validation, exact scalar rule matching, text/regex/numeric/length conditions, and atomic rule updates.
- Corrected default rules: exact IP/port matching, FTP credential metadata, and a real DNS payload-size threshold.
- Added directional TCP stream buffering with retransmission, overlap, and out-of-order segment handling, plus flow/buffer bounds.
- Unified signature and rule alerts in statistics, API/dashboard alerts, and CSV output.
- Integrated GeoIP lookups into packet results and CSV output, including `GEOIP_DB_PATH` support and IPv4/IPv6 private-address handling.

### Lifecycle and performance

- Added synchronized engine lifecycle state, restart-safe CSV handling, streaming `PcapReader` input, and active live-sniffer shutdown.
- Added per-packet error accounting and guaranteed capture cleanup.
- Made CSV logging thread-safe and restart-safe; normal rows are batched, high-severity alerts flush immediately, and close flushes remaining rows.
- Fixed dashboard broadcasts so stats continue while stopped and restart with capture.
- Made offline CLI failures return a nonzero exit status and added environment fallback handling for interface/output settings.

### Web security

- Changed API and dashboard defaults to loopback and removed wildcard SocketIO origins.
- Added optional API bearer-token authentication (`DPI_API_TOKEN`) and rejected unauthenticated remote API listeners.
- Rejected remote dashboard listeners in favor of a loopback authenticating reverse proxy.
- Added validated API rule/signature mutations and safe alert-limit handling.
- Replaced dynamic dashboard `innerHTML` rendering with `textContent` and DOM construction to prevent alert-data XSS.

### Packaging, CI, Docker, and documentation

- Added the missing `waitress` runtime dependency.
- Fixed wheel/sdist contents with `py_modules`, package data, `pyproject.toml`, and `MANIFEST.in`; tests are excluded from wheels.
- Moved CI to `.github/workflows/ci.yml`, added distribution builds, and aligned lint/format/import checks.
- Simplified Docker Compose to one host-networked capture service with explicit capabilities and working environment configuration.
- Rewrote `README.md`, removed duplicate `readme.md`, and corrected overview claims.

## Verification performed

- **55 tests passed** with `pytest tests/ -q`.
- flake8, Black, and isort checks passed.
- Source and wheel distributions built successfully with `python -m build`.
- Wheel inspection confirmed `main.py`, `dpi/dashboard/templates/dashboard.html`, and `dpi/detection/custom_rules.yaml` are present and tests are excluded.
- Installed-wheel import and dashboard rendering smoke test passed.
- Offline CLI analysis and missing-PCAP nonzero-exit smoke tests passed.
- CI, Compose, and rules YAML files parsed successfully.
- Docker could not be executed in the review sandbox because Docker is not installed; the Docker build remains a CI check.

## Repeat verification

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
pytest tests/ -q
flake8 dpi/ tests/ main.py setup.py --max-line-length=100 --extend-ignore=E203
black --check dpi/ tests/ main.py setup.py
isort --check-only dpi/ tests/ main.py setup.py
python -m build
```

For live capture, use appropriate privileges and only interfaces you are authorized to inspect.
