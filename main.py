#!/usr/bin/env python3
import argparse
import os
import threading

from dpi.engine import DPIEngine

BANNER = """
  ____  ____  ___
 |  _ \\|  _ \\|_ _|
 | | | | |_) || |
 | |_| |  __/ | |
 |____/|_|   |___|

  Deep Packet Inspection Engine v2.0
  Developed by Mohammed Waseem Siddique
"""


def _parser():
    parser = argparse.ArgumentParser(
        description="Deep Packet Inspection Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  dpi -i eth0                          Live capture on eth0
  dpi -r capture.pcap                  Analyze PCAP file
  dpi -i eth0 --dashboard              Live capture with web dashboard
  dpi -i eth0 --api                    Live capture with REST API
  dpi -i eth0 --dashboard --api        Both dashboard and API
  dpi -r capture.pcap -o report.csv    Save results to CSV
        """,
    )
    parser.add_argument("-i", "--interface", help="Network interface for live capture")
    parser.add_argument("-r", "--pcap", help="PCAP file for offline analysis")
    parser.add_argument(
        "-o",
        "--output",
        default=os.environ.get("DPI_OUTPUT", "dpi_report.csv"),
        help="Output CSV file",
    )
    parser.add_argument("--geoip-db", help="Path to GeoLite2-City.mmdb database")
    parser.add_argument("--rules", help="Path to custom YAML rules file")
    parser.add_argument("--dashboard", action="store_true", help="Launch web dashboard")
    parser.add_argument(
        "--dashboard-host",
        default=os.environ.get("DPI_DASHBOARD_HOST", "127.0.0.1"),
        help="Dashboard bind address",
    )
    parser.add_argument(
        "--dashboard-port", type=int, default=5000, help="Dashboard port"
    )
    parser.add_argument("--api", action="store_true", help="Launch REST API server")
    parser.add_argument(
        "--api-host",
        default=os.environ.get("DPI_API_HOST", "127.0.0.1"),
        help="API bind address",
    )
    parser.add_argument("--api-port", type=int, default=8000, help="API port")
    parser.add_argument("--no-banner", action="store_true", help="Suppress banner")
    return parser


def main():
    parser = _parser()
    args = parser.parse_args()
    if not args.no_banner:
        print(BANNER)
    # Environment configuration is a fallback for live capture only; an
    # explicit PCAP must not accidentally become a live interface capture.
    if not args.interface and not args.pcap:
        args.interface = os.environ.get("DPI_INTERFACE")
    if not args.interface and not args.pcap:
        parser.error("specify either -i for live capture or -r for PCAP analysis")
    if args.interface and args.pcap:
        parser.error("-i and -r are mutually exclusive")

    engine = DPIEngine(
        interface=args.interface,
        pcap_file=args.pcap,
        output_csv=args.output,
        geoip_db=args.geoip_db,
        rules_file=args.rules,
    )
    dashboard = None
    api = None
    if args.dashboard:
        from dpi.dashboard import DashboardApp

        dashboard = DashboardApp(
            engine, host=args.dashboard_host, port=args.dashboard_port
        )
    if args.api:
        from dpi.api import APIServer

        api = APIServer(engine, host=args.api_host, port=args.api_port)

    if dashboard is None and api is None:
        try:
            engine.start()
        except KeyboardInterrupt:
            engine.stop()
        finally:
            engine.close()
        return

    engine_thread = threading.Thread(target=engine.start, daemon=True)
    api_thread = None
    try:
        engine_thread.start()
        if dashboard and api:
            api_thread = threading.Thread(target=api.run, daemon=True)
            api_thread.start()
            dashboard.run()
        elif dashboard:
            dashboard.run()
        else:
            api.run()
    except KeyboardInterrupt:
        print("\nStopping engine...")
    finally:
        engine.stop()
        engine_thread.join(timeout=5)
        if dashboard is not None:
            dashboard.close()
        engine.close()
        if api_thread is not None:
            api_thread.join(timeout=2)


if __name__ == "__main__":
    main()
