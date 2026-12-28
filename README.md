# Deep Packet Inspection Engine

A Python DPI engine for live packet capture and offline PCAP analysis. It identifies common application protocols, matches threat signatures, evaluates YAML rules, records alerts and CSV reports, and provides optional local dashboard and REST API interfaces.

> **Security and authorization:** Only inspect traffic you own or are authorized to monitor. Packet payloads and reports can contain sensitive data. The web services bind to loopback by default; do not expose them without authentication and a suitable access-control layer.

## Features

- Live interface capture and streaming PCAP analysis
- HTTP, DNS, TLS/SNI, SSH, and FTP detection
- Direction-aware protocol checks and directional TCP stream buffering for signatures split across segments
- Instance-local, runtime-extensible signature matching
- Validated YAML rules with exact, text, regex, numeric, and length conditions
- Unified signature/rule alerts, statistics, and CSV output
- Optional MaxMind GeoLite2 City lookups
- Local SocketIO dashboard and Waitress REST API

## Installation

Clone the repository and create a virtual environment:

```bash
git clone https://github.com/waseem-siddique/Deep-Packet-Inspection.git
cd Deep-Packet-Inspection
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

For a regular installation without development tools, use `python -m pip install .`. Install the `full` extra for GeoIP and all optional tooling:

```bash
python -m pip install '.[full]'
```

The package includes the `dpi` console command and the dashboard/rules package data. `requirements.txt` is also available for Docker and existing environments.

## Quick start

Analyze a PCAP without live capture privileges:

```bash
dpi -r capture.pcap -o report.csv
```

Capture on an interface (use appropriate privileges):

```bash
sudo dpi -i eth0 -o report.csv
```

Start the local dashboard and API together:

```bash
dpi -i eth0 --dashboard --api
```

The default addresses are:

- Dashboard: <http://127.0.0.1:5000>
- API health: <http://127.0.0.1:8000/health>
- API statistics: <http://127.0.0.1:8000/api/v1/stats>

Use `--dashboard-host`, `--dashboard-port`, `--api-host`, and `--api-port` to change the listeners. Loopback is the safe default. A non-loopback API listener requires `DPI_API_TOKEN` (used with `Authorization: Bearer <token>` or `X-API-Token` headers). Non-loopback dashboard listeners are rejected; place the dashboard behind a loopback authenticating reverse proxy instead. Always add appropriate network access controls when exposing either service.

`DPI_INTERFACE` and `DPI_OUTPUT` provide fallback interface/output settings for container deployments. An explicit `-r` PCAP takes precedence over the interface fallback.

## Rules

Rules are loaded from `dpi/detection/custom_rules.yaml` by default or from `--rules /path/to/rules.yaml`. A rule has a name, severity, action, message, conditions, and `AND`/`OR` logic:

```yaml
rules:
  - name: "Suspicious port"
    severity: "HIGH"
    action: "alert"
    message: "Traffic to port 4444"
    logic: "AND"
    conditions:
      dst_port: "4444"
```

IP, port, protocol, command, and severity fields use exact, case-insensitive matching. Text fields such as `details` and `payload` use case-insensitive substring matching by default. Conditions also support:

- `equals` and `contains`
- `regex`
- `min` and `max` for numeric values
- `min_length` and `max_length` for text lengths

For example:

```yaml
conditions:
  protocol: "DNS"
  payload_length:
    min: 100
```

Only the `log` and `alert` actions are supported; the engine does not silently drop or block packets. API rule updates are validated before replacing the active set.

## GeoIP

Install the optional dependency and provide a MaxMind GeoLite2 City database:

```bash
python -m pip install geoip2
export GEOIP_DB_PATH=/path/to/GeoLite2-City.mmdb
dpi -r capture.pcap
```

`--geoip-db /path/to/GeoLite2-City.mmdb` can be used instead. Country values are included in packet results and CSV output; detailed lookup dictionaries are also returned by the engine API.

## Docker

Build and start the single capture service:

```bash
docker compose -f docker/docker-compose.yml up --build
```

The Compose file uses host networking so libpcap can inspect host interfaces and grants `NET_ADMIN` and `NET_RAW`. Set `DPI_INTERFACE` to select the interface. Reports are written to `./data/dpi_report.csv`. The dashboard and API default to loopback inside the host-networked container. A remote API listener requires `DPI_API_TOKEN`; a remote dashboard listener is rejected in favor of a loopback authenticating reverse proxy.

## Development and verification

```bash
pytest tests/ -q
pytest tests/ --cov=dpi --cov-report=term --cov-report=xml
flake8 dpi/ tests/ main.py setup.py --max-line-length=100 --extend-ignore=E203
black --check dpi/ tests/ main.py setup.py
isort --check-only dpi/ tests/ main.py setup.py
python -m build
```

The GitHub Actions workflow is in `.github/workflows/ci.yml` and runs the test matrix, lint checks, distribution build, and Docker build.

## Reports and limitations

CSV reports contain timestamps, endpoints, ports, detected protocol, details, severity, and GeoIP country fields. Normal rows are batched; high-severity alerts flush immediately, and closing the logger flushes remaining rows. Signature and rule alerts are both included in API/dashboard alert data. FTP `PASS` values are masked, but other application details can still contain sensitive information.

This is signature/rule-based inspection, not a complete intrusion prevention system. TCP buffering is directional and intended to catch messages split across segments; captures that begin mid-stream or severe packet loss can limit reassembly and detection. Review detections before taking action.
