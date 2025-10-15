#!/usr/bin/env python3

from __future__ import annotations

import time
import argparse
import csv
import io
import json
import os
import re
import sys

from datetime import timedelta
from typing import Dict, Iterable, List, Optional, Tuple, Any
from badges import Badges, Tables, Map
from urllib import request, parse
from urllib.error import HTTPError, URLError
from logashka.analyzer import LogAnalyzer, LogEvent


# -------------------------- Badges UI (global) --------------------------------

ui = Badges()
tbl = Tables()


def configure_ui(args: argparse.Namespace) -> None:
    if args.log_file:
        ui.set_log(args.log_file)
    if args.history:
        ui.set_history(args.history)
    ui.set_less(not args.no_pager)


# -------------------------- Helpers & Utilities -------------------------------

def parse_window(s: str) -> timedelta:
    """
    Parse a simple duration string to timedelta.
    Accepts forms like '600s', '10m', '2h', or bare seconds '600'.
    """
    s = s.strip().lower()
    if s.endswith("s"):
        return timedelta(seconds=int(s[:-1]))
    if s.endswith("m"):
        return timedelta(minutes=int(s[:-1]))
    if s.endswith("h"):
        return timedelta(hours=int(s[:-1]))
    # bare seconds
    return timedelta(seconds=int(s))


def iter_paths(paths: List[str]) -> Iterable[str]:
    for p in paths:
        if not os.path.exists(p):
            ui.print_error(f"File not found: {p}")
            continue
        with open(p, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                yield line.rstrip("\n")


def build_analyzer(args: argparse.Namespace) -> LogAnalyzer:
    extra_failed = []
    extra_success = []

    if args.count_invalid:
        # Count "Invalid user ..." as failures
        extra_failed.append(re.compile(
            r"""(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+
                (?P<host>\S+)\s+(?P<service>[a-zA-Z0-9_\-/]+)(?:\[\d+\])?:\s+
                Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b
            """, re.VERBOSE))

    if args.accept_publickey:
        # Count "Accepted publickey ..." as successes
        extra_success.append(re.compile(
            r"""(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+
                (?P<host>\S+)\s+(?P<service>[a-zA-Z0-9_\-/]+)(?:\[\d+\])?:\s+
                Accepted\s+publickey\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b
            """, re.VERBOSE))

    return LogAnalyzer(
        brute_force_threshold=args.threshold,
        brute_force_window=parse_window(args.window),
        default_year=args.year,
        extra_failed_patterns=extra_failed or None,
        extra_success_patterns=extra_success or None,
    )


def parse_all(an: LogAnalyzer, files: List[str]) -> None:
    ui.print_process("Parsing logs...")
    an.parse_lines(iter_paths(files))
    ui.print_success(f"Parsed {len(an.all_events())} events.")


def fmt_dt(dt) -> str:
    return dt.isoformat(sep=" ") if dt else "-"


def print_kv_table(title: str, rows: List[Tuple[str, Any]]) -> None:
    # Render a simple two-column table
    tbl.print_table(title, ("Key", "Value"), *[(k, str(v)) for k, v in rows])


def output_json(data: Any, out_path: Optional[str], pretty: bool = True) -> None:
    text = json.dumps(data, default=_json_default, indent=2 if pretty else None)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text)
        ui.print_success(f"Wrote JSON to {out_path}")
    else:
        ui.print_information(text)


def _json_default(o):
    if isinstance(o, LogEvent):
        return {
            "timestamp": o.timestamp.isoformat(),
            "ip": o.ip,
            "username": o.username,
            "service": o.service,
            "action": o.action,
            "raw": o.raw,
        }
    try:
        import datetime as _dt
        if isinstance(o, _dt.datetime):
            return o.isoformat()
        if isinstance(o, _dt.timedelta):
            return int(o.total_seconds())
    except Exception:
        pass
    return str(o)


# -------------------------- Subcommand Handlers -------------------------------

def cmd_summary(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)
    s = an.stats_summary()

    rows = [
        ("Total events", s["total_events"]),
        ("Failed logins", s["total_failed_logins"]),
        ("Successful logins", s["total_successful_logins"]),
        ("Unique IPs", s["unique_ips"]),
    ]
    print_kv_table("Summary", rows)

    # Events by day
    if s["events_by_day"]:
        day_rows = [(k, v) for k, v in sorted(s["events_by_day"].items())]
        tbl.print_table("Events by day", ("Day", "Count"), *day_rows)

    # Top IPs
    if s["top_failed_ips"]:
        tbl.print_table("Top attacker IPs", ("IP", "Failed Count"), *s["top_failed_ips"])
    if s["top_success_ips"]:
        tbl.print_table("Top success IPs", ("IP", "Success Count"), *s["top_success_ips"])

    # Users
    if s["usernames_failed"]:
        tbl.print_table("Usernames (failed)", ("User", "Count"), *s["usernames_failed"])
    if s["usernames_success"]:
        tbl.print_table("Usernames (success)", ("User", "Count"), *s["usernames_success"])


def cmd_failed(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)
    data = an.failed_logins_by_ip()
    if not data:
        ui.print_warning("No failed login events found.")
        return
    rows = []
    for ip, info in sorted(data.items(), key=lambda kv: kv[1]["count"], reverse=True):
        rows.append((ip, info["count"], fmt_dt(info["first_seen"]), fmt_dt(info["last_seen"])))
    tbl.print_table("Failed logins by IP", ("IP", "Count", "First Seen", "Last Seen"), *rows)


def cmd_success(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)
    data = an.successful_logins_by_ip()
    if not data:
        ui.print_warning("No successful login events found.")
        return
    rows = []
    for ip, info in sorted(data.items(), key=lambda kv: kv[1]["count"], reverse=True):
        rows.append((ip, info["count"], fmt_dt(info["first_seen"]), fmt_dt(info["last_seen"])))
    tbl.print_table("Successful logins by IP", ("IP", "Count", "First Seen", "Last Seen"), *rows)


def cmd_brute(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)
    incidents = an.detect_bruteforce()
    if not incidents:
        ui.print_information("No brute-force windows detected.")
        return
    rows = []
    for inc in sorted(incidents, key=lambda x: (x["ip"], x["start"])):
        rows.append((inc["ip"], inc["count"], fmt_dt(inc["start"]), fmt_dt(inc["end"])))
    tbl.print_table(
        f"Brute-force incidents (≥{args.threshold} in {args.window})",
        ("IP", "Count", "Start", "End"), *rows
    )


def cmd_report(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)
    report = an.structured_report()
    output_json(report, args.out, pretty=not args.minify)


def cmd_chart(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)
    try:
        png = an.attacker_bar_chart_png(min_count=args.min_count, top_n=args.top)
    except ImportError:
        ui.print_error("matplotlib is required for 'chart'. Install it and retry.")
        return
    except ValueError as e:
        ui.print_warning(str(e))
        return

    out = args.out or "attackers.png"
    with open(out, "wb") as f:
        f.write(png)
    ui.print_success(f"Chart saved to {out}")


def cmd_sqlmap(args: argparse.Namespace) -> None:
    configure_ui(args)
    an = build_analyzer(args)
    parse_all(an, args.files)

    sens = args.paths or None
    by_ip = an.detect_sqlmap_attacks(
        sensitive_paths=sens,
        require_sqlmap_ua=not args.no_require_ua,
        include_suspect_queries=args.include_suspect,
    )

    if not by_ip:
        ui.print_information("No sqlmap/SQLi probes detected for the given criteria.")
        return

    # Summary table
    rows = []
    for ip, rec in sorted(by_ip.items(), key=lambda kv: kv[1]["count"], reverse=True):
        rows.append((
            ip,
            rec["count"],
            ",".join(rec["methods"]),
            ";".join(rec["paths"])[:60] + ("…" if len(";".join(rec["paths"])) > 60 else ""),
            ",".join(rec["reasons"]),
            fmt_dt(rec["first_seen"]),
            fmt_dt(rec["last_seen"]),
        ))
    tbl.print_table(
        "SQLi/sqlmap Probes",
        ("IP","Count","Methods","Paths","Reasons","First","Last"),
        *rows
    )

    # Optional samples
    if args.show_samples > 0:
        for ip, rec in sorted(by_ip.items(), key=lambda kv: kv[1]["count"], reverse=True):
            ui.print_information(f"\n%bold%lineSamples for {ip} (up to {args.show_samples})%end")
            for req in rec["requests"][: args.show_samples]:
                ui.print_empty(
                    f"{fmt_dt(req.timestamp)}  {req.method} {req.path}  {req.status}  UA={req.ua}",
                    time=False
                )


def cmd_geo(args: argparse.Namespace) -> None:
    """
    Enrich IPs using a simple CSV mapping:
      ip,country,lat,lon[,city]
    Then print a table and, if --map, plot a dot for each enriched IP.
    """
    configure_ui(args)
    if not args.geo_csv or not os.path.exists(args.geo_csv):
        ui.print_error("--geo-csv file is required and must exist.")
        return

    # Load CSV mapper
    geo_index: Dict[str, Dict[str, Any]] = {}
    with open(args.geo_csv, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ip = row.get("ip")
            if not ip:
                continue
            try:
                lat = float(row.get("lat", "") or "0")
                lon = float(row.get("lon", "") or "0")
            except ValueError:
                lat, lon = 0.0, 0.0
            geo_index[ip] = {
                "country": row.get("country") or "",
                "city": row.get("city") or "",
                "lat": lat,
                "lon": lon,
            }

    def resolver(ip: str) -> Optional[Dict[str, Any]]:
        return geo_index.get(ip)

    an = build_analyzer(args)
    parse_all(an, args.files)
    enriched = an.geolocate_ips(resolver, include_successful=args.include_success)

    # Table
    rows = []
    for ip, info in sorted(enriched.items(), key=lambda kv: kv[1]["failed_count"], reverse=True):
        geo = info["geo"] or {}
        loc = geo.get("city") or ""
        if geo.get("country"):
            loc = f"{loc}, {geo['country']}" if loc else geo["country"]
        rows.append((
            ip,
            info["failed_count"],
            info["success_count"],
            loc or "-",
            f"{geo.get('lat','-')},{geo.get('lon','-')}" if info.get("geo") else "-"
        ))
    tbl.print_table("IP Enrichment", ("IP", "Failed", "Success", "Location", "Coords"), *rows)

    # ASCII map
    if args.map:
        world = Map()
        for ip, info in enriched.items():
            geo = info.get("geo")
            if not geo:
                continue
            try:
                world.deploy(float(geo["lat"]), float(geo["lon"]))
            except Exception:
                continue
        ui.print_information(world.get_map())

def cmd_geo_fetch(args: argparse.Namespace) -> None:
    configure_ui(args)
    if args.provider != "ip-api":
        ui.print_error("Only ip-api is implemented in this CLI example.")
        return

    # Parse logs first to collect IPs
    an = build_analyzer(args)
    parse_all(an, args.files)

    ips = set(an.failed_logins_by_ip().keys())
    if args.include_success:
        ips.update(an.successful_logins_by_ip().keys())
    ips = sorted(ips)

    if not ips:
        ui.print_warning("No IPs found to geolocate.")
        return

    ui.print_process(f"Fetching geodata for {len(ips)} IPs via ip-api batch...")
    rows = [("ip","country","lat","lon","city","asn","org")]

    def ip_api_batch(chunk: list[str]) -> list[dict]:
        url = "http://ip-api.com/batch"  # free, no key
        q = [{"query": ip, "fields": "status,country,city,lat,lon,as,org,query"} for ip in chunk]
        data = json.dumps(q).encode("utf-8")
        req = request.Request(url, data=data, headers={"Content-Type":"application/json"})
        try:
            with request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except HTTPError as e:
            # 429 when throttled
            if e.code == 429:
                ui.print_warning("Rate-limited by provider (HTTP 429). Sleeping...")
                time.sleep(max(args.sleep, 5.0))
                return ip_api_batch(chunk)
            raise
        except URLError as e:
            ui.print_error(f"Network error: {e}")
            return []

    chunk = max(1, min(args.chunk, 100))
    for i in range(0, len(ips), chunk):
        part = ips[i:i+chunk]
        payload = ip_api_batch(part)
        for item in payload:
            if not isinstance(item, dict):
                continue
            status = item.get("status")
            ip = item.get("query") or ""
            if status != "success":
                rows.append((ip,"","","","","",""))
                continue
            rows.append((
                ip,
                item.get("country",""),
                str(item.get("lat","")),
                str(item.get("lon","")),
                item.get("city",""),
                item.get("as",""),
                item.get("org",""),
            ))
        if i + chunk < len(ips):
            time.sleep(args.sleep)  # be nice to the API

    # Save CSV
    with open(args.out_csv, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        for r in rows:
            w.writerow(r)
    ui.print_success(f"Saved geodata CSV to {args.out_csv}")

    # Show table & map
    if len(rows) > 1:
        tbl.print_table("Fetched IP Geodata", ("IP","Country","Lat","Lon","City","ASN","Org"), *rows[1:])
        if args.map:
            world = Map()
            for r in rows[1:]:
                try:
                    lat = float(r[2]) if r[2] else None
                    lon = float(r[3]) if r[3] else None
                    if lat is not None and lon is not None:
                        world.deploy(lat, lon)
                except Exception:
                    pass
            ui.print_information(world.get_map())

# -------------------------- Interactive Shell --------------------------------

def cmd_shell(args: argparse.Namespace) -> None:
    """
    Interactive shell using Badges Cmd/Command.
    Optimized geo/geo-fetch commands with proper options & help.
    """
    configure_ui(args)
    try:
        from badges.cmd import Cmd, Command
    except Exception:
        ui.print_error("Badges 'cmd' shell not available. Update Badges to use 'shell'.")
        return

    an = build_analyzer(args)

    class LAShell(Cmd):
        def __init__(self):
            super().__init__(
                prompt='%greenlogcli> %end',
                intro='%bold%lineLogAnalyzer shell%end\nType "help" for commands.'
            )
            self.files: List[str] = []

            # --- Commands that use Badges' Command parser (optimized: geo, geo-fetch) ---
            self.add_external([
                # geo: offline enrichment via CSV
                Command({
                    'Name': "geo",
                    'Category': "enrichment",
                    'Description': "Enrich IPs from CSV and optionally render ASCII world map.",
                    'Usage': "geo --geo-csv PATH [--include-success] [--map]",
                    'Options': [
                        (('--geo-csv',),      {'help': "CSV with columns: ip,country,lat,lon[,city,asn,org]", 'required': True}),
                        (('--include-success',), {'help': "Include IPs seen only in successful logins", 'action': 'store_true'}),
                        (('--map',),             {'help': "Render ASCII world map", 'action': 'store_true'}),
                    ],
                    'Examples': [
                        "geo --geo-csv ip_geo.csv",
                        "geo --geo-csv ip_geo.csv --include-success --map",
                    ],
                    'Shorts': {
                        'geo+': ['geo --geo-csv ip_geo.csv --include-success --map', 'Geo (all + map)']
                    },
                    'Method': self.cmd_geo
                }),

                # geo-fetch: online fetch from ip-api.com, save CSV, (optional) map
                Command({
                    'Name': "geo-fetch",
                    'Category': "enrichment",
                    'Description': "Fetch IP geodata from ip-api.com batch and save CSV.",
                    'Usage': "geo-fetch [--include-success] [--out OUT.csv] [--chunk N] [--sleep S] [--map]",
                    'Options': [
                        (('--include-success',), {'help': "Include IPs seen only in successful logins", 'action': 'store_true'}),
                        (('--out', '--out-csv'), {'help': "Output CSV path", 'default': "ip_geo.csv"}),
                        (('--chunk',),           {'help': "Batch size (1..100), ip-api.com max=100", 'type': int, 'default': 100}),
                        (('--sleep',),           {'help': "Seconds to sleep between batches", 'type': float, 'default': 5.0}),
                        (('--map',),             {'help': "Render ASCII world map after fetching", 'action': 'store_true'}),
                    ],
                    'Examples': [
                        "geo-fetch --out ip_geo.csv --map",
                        "geo-fetch --include-success --out all_ips.csv --chunk 100 --sleep 5",
                    ],
                    'Shorts': {
                        'geo!': ['geo-fetch --include-success --out all_ips.csv --chunk 100 --sleep 5 --map', 'Fetch all + map']
                    },
                    'Method': self.cmd_geo_fetch
                }),
                Command({
                    'Name': "sqlmap",
                    'Category': "detection",
                    'Description': "Detect sqlmap/SQLi probes on sensitive paths.",
                    'Usage': "sqlmap [--paths /login /admin.php /api/] [--no-require-ua] [--include-suspect] [--show-samples N]",
                    'Options': [
                        (('--paths',),           {'help': "Sensitive paths/prefixes (space-separated).", 'nargs': '*', 'default': []}),
                        (('--no-require-ua',),   {'help': "Do not require 'sqlmap' UA (use heuristics).", 'action': 'store_true'}),
                        (('--include-suspect',), {'help': "Also flag heuristic SQLi query payloads.", 'action': 'store_true'}),
                        (('--show-samples',),    {'help': "Show up to N sample requests per IP.", 'type': int, 'default': 5}),
                    ],
                    'Examples': [
                        "sqlmap --paths /login /admin.php /api/ --include-suspect",
                        "sqlmap --no-require-ua --include-suspect --show-samples 10",
                        "sqlmap"  # uses built-in sensitive paths and requires UA=sqlmap
                    ],
                    'Shorts': {
                        'sqlmap+': ['sqlmap --paths /login /admin.php /api/ --include-suspect --show-samples 10', 'SQLi wide scan']
                    },
                    'Method': self.cmd_sqlmap
                }),
            ])

        # ---------------- basic workflow commands (simple, no Command wrapper) ----------------

        def do_load(self, args_line: list):
            """Load log files. Usage: load /path/one.log [/path/two.log ...]"""
            files = args_line[1:]
            if not files:
                self.print_warning("Provide at least one file path.")
                return
            missing = [p for p in files if not os.path.exists(p)]
            if missing:
                for p in missing:
                    self.print_error(f"Not found: {p}")
                return
            self.files = files
            an.reset()
            parse_all(an, self.files)

        def do_summary(self, _):
            """Show statistical summary."""
            if not self._ensure_loaded():
                return
            s = an.stats_summary()
            print_kv_table("Summary", [
                ("Total events", s["total_events"]),
                ("Failed logins", s["total_failed_logins"]),
                ("Successful logins", s["total_successful_logins"]),
                ("Unique IPs", s["unique_ips"]),
            ])
            if s["top_failed_ips"]:
                tbl.print_table("Top attacker IPs", ("IP", "Failed Count"), *s["top_failed_ips"])
            if s["top_success_ips"]:
                tbl.print_table("Top success IPs", ("IP", "Success Count"), *s["top_success_ips"])

        def do_failed(self, _):
            """List failed logins by IP."""
            if not self._ensure_loaded():
                return
            data = an.failed_logins_by_ip()
            if not data:
                self.print_information("No failed login events.")
                return
            rows = []
            for ip, info in sorted(data.items(), key=lambda kv: kv[1]["count"], reverse=True):
                rows.append((ip, info["count"], fmt_dt(info["first_seen"]), fmt_dt(info["last_seen"])))
            tbl.print_table("Failed by IP", ("IP", "Count", "First", "Last"), *rows)

        def do_success(self, _):
            """List successful logins by IP."""
            if not self._ensure_loaded():
                return
            data = an.successful_logins_by_ip()
            if not data:
                self.print_information("No successful login events.")
                return
            rows = []
            for ip, info in sorted(data.items(), key=lambda kv: kv[1]["count"], reverse=True):
                rows.append((ip, info["count"], fmt_dt(info["first_seen"]), fmt_dt(info["last_seen"])))
            tbl.print_table("Success by IP", ("IP", "Count", "First", "Last"), *rows)

        def do_brute(self, _):
            """Detect brute-force windows."""
            if not self._ensure_loaded():
                return
            incidents = an.detect_bruteforce()
            if not incidents:
                self.print_information("No incidents detected.")
                return
            rows = []
            for inc in sorted(incidents, key=lambda x: (x["ip"], x["start"])):
                rows.append((inc["ip"], inc["count"], fmt_dt(inc["start"]), fmt_dt(inc["end"])))
            tbl.print_table(
                f"Incidents (≥{an.brute_force_threshold} in {an.brute_force_window})",
                ("IP", "Count", "Start", "End"), *rows
            )

        def do_export(self, args_line: list):
            """Export full JSON report. Usage: export [report.json]"""
            path = (args_line[1].strip() or "report.json")
            report = an.structured_report()
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(json.dumps(report, default=_json_default, indent=2))
            except OSError as e:
                self.print_error(f"Failed to write: {e}")
                return
            self.print_success(f"Wrote {path}")

        def do_reset(self, _):
            """Clear loaded data."""
            an.reset()
            self.files = []
            self.print_success("State cleared.")

        def cmd_sqlmap(self, args) -> None:
            if not self._ensure_loaded():
                return
            sens = getattr(args, 'paths', []) or None
            by_ip = an.detect_sqlmap_attacks(
                sensitive_paths=sens,
                require_sqlmap_ua=not getattr(args, 'no_require_ua', False),
                include_suspect_queries=bool(getattr(args, 'include_suspect', False)),
            )
            if not by_ip:
                self.print_information("No sqlmap/SQLi probes detected.")
                return

            rows = []
            for ip, rec in sorted(by_ip.items(), key=lambda kv: kv[1]["count"], reverse=True):
                rows.append((
                    ip,
                    rec["count"],
                    ",".join(rec["methods"]),
                    ";".join(rec["paths"])[:60] + ("…" if len(";".join(rec["paths"])) > 60 else ""),
                    ",".join(rec["reasons"]),
                    fmt_dt(rec["first_seen"]),
                    fmt_dt(rec["last_seen"]),
                ))
            tbl.print_table("SQLi/sqlmap Probes", ("IP","Count","Methods","Paths","Reasons","First","Last"), *rows)

            n = int(getattr(args, 'show_samples', 5) or 0)
            if n > 0:
                for ip, rec in sorted(by_ip.items(), key=lambda kv: kv[1]["count"], reverse=True):
                    self.print_information(f"\n%bold%lineSamples for {ip} (up to {n})%end")
                    for req in rec["requests"][: n]:
                        self.print_empty(f"{fmt_dt(req.timestamp)}  {req.method} {req.path}  {req.status}  UA={req.ua}")

        # ---------------------- optimized geo (offline CSV) ----------------------

        def cmd_geo(self, args) -> None:
            if not self._ensure_loaded():
                return

            geo_csv = getattr(args, 'geo_csv')
            include_success = bool(getattr(args, 'include_success', False))
            draw_map = bool(getattr(args, 'map', False))

            if not geo_csv or not os.path.exists(geo_csv):
                self.print_error("--geo-csv is required and must exist")
                return

            # Load CSV into index
            geo_index: Dict[str, Dict[str, Any]] = {}
            with open(geo_csv, "r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    ip = row.get("ip")
                    if not ip:
                        continue
                    def _flt(x, default=0.0):
                        try: return float(x)
                        except Exception: return default
                    geo_index[ip] = {
                        "country": row.get("country") or "",
                        "city": row.get("city") or "",
                        "lat": _flt(row.get("lat", "")),
                        "lon": _flt(row.get("lon", "")),
                        "asn": row.get("asn") or "",
                        "org": row.get("org") or "",
                    }

            def resolver(ip: str) -> Optional[Dict[str, Any]]:
                return geo_index.get(ip)

            enriched = an.geolocate_ips(resolver, include_successful=include_success)
            rows = []
            for ip, info in sorted(enriched.items(), key=lambda kv: kv[1]["failed_count"], reverse=True):
                geo = info["geo"] or {}
                loc = geo.get("city") or ""
                if geo.get("country"):
                    loc = f"{loc}, {geo['country']}" if loc else geo["country"]
                rows.append((
                    ip,
                    info["failed_count"],
                    info["success_count"],
                    loc or "-",
                    f"{geo.get('lat','-')},{geo.get('lon','-')}" if info.get("geo") else "-",
                    geo.get("asn",""),
                    geo.get("org",""),
                ))
            tbl.print_table("IP Enrichment", ("IP","Failed","Success","Location","Coords","ASN","Org"), *rows)

            if draw_map and rows:
                world = Map()
                for _, _, _, _, coords, _, _ in rows:
                    if coords != "-":
                        try:
                            lat_str, lon_str = coords.split(",", 1)
                            world.deploy(float(lat_str), float(lon_str))
                        except Exception:
                            pass
                self.print_information(world.get_map())

        # ---------------------- optimized geo-fetch (ip-api.com) ----------------------

        def cmd_geo_fetch(self, args) -> None:
            if not self._ensure_loaded():
                return

            include_success = bool(getattr(args, 'include_success', False))
            out_csv = getattr(args, 'out') or getattr(args, 'out_csv', "ip_geo.csv")
            chunk = max(1, min(int(getattr(args, 'chunk', 100)), 100))
            pause = float(getattr(args, 'sleep', 5.0))
            draw_map = bool(getattr(args, 'map', False))

            ips = set(an.failed_logins_by_ip().keys())
            if include_success:
                ips.update(an.successful_logins_by_ip().keys())
            ips = sorted(ips)
            if not ips:
                self.print_warning("No IPs found to geolocate.")
                return

            ui.print_process(f"Fetching geodata for {len(ips)} IPs (batch size {chunk})...")

            from urllib import request
            from urllib.error import HTTPError, URLError

            def ip_api_batch(chunk_ips: List[str]) -> List[dict]:
                url = "http://ip-api.com/batch"
                q = [{"query": ip, "fields": "status,country,city,lat,lon,as,org,query"} for ip in chunk_ips]
                data = json.dumps(q).encode("utf-8")
                req = request.Request(url, data=data, headers={"Content-Type":"application/json"})
                try:
                    with request.urlopen(req, timeout=15) as resp:
                        return json.loads(resp.read().decode("utf-8"))
                except HTTPError as e:
                    if e.code == 429:
                        self.print_warning("Rate-limited (429). Sleeping and retrying...")
                        time.sleep(max(pause, 5.0))
                        return ip_api_batch(chunk_ips)
                    self.print_error(f"HTTP error {e.code}")
                    return []
                except URLError as e:
                    self.print_error(f"Network error: {e}")
                    return []

            rows = [("ip","country","lat","lon","city","asn","org")]
            for i0 in range(0, len(ips), chunk):
                part = ips[i0:i0+chunk]
                payload = ip_api_batch(part)
                for item in payload:
                    if not isinstance(item, dict):
                        continue
                    status = item.get("status")
                    ip = item.get("query") or ""
                    if status != "success":
                        rows.append((ip,"","","","","",""))
                        continue
                    rows.append((
                        ip,
                        item.get("country",""),
                        str(item.get("lat","")),
                        str(item.get("lon","")),
                        item.get("city",""),
                        item.get("as",""),
                        item.get("org",""),
                    ))
                if i0 + chunk < len(ips):
                    time.sleep(pause)

            try:
                with open(out_csv, "w", encoding="utf-8", newline="") as f:
                    w = csv.writer(f)
                    for r in rows:
                        w.writerow(r)
                self.print_success(f"Saved geodata CSV to {out_csv}")
            except OSError as e:
                self.print_error(f"Failed writing CSV: {e}")
                return

            if len(rows) > 1:
                tbl.print_table("Fetched IP Geodata", ("IP","Country","Lat","Lon","City","ASN","Org"), *rows[1:])
                if draw_map:
                    world = Map()
                    for r in rows[1:]:
                        try:
                            lat = float(r[2]) if r[2] else None
                            lon = float(r[3]) if r[3] else None
                            if lat is not None and lon is not None:
                                world.deploy(lat, lon)
                        except Exception:
                            pass
                    self.print_information(world.get_map())

        # ---------------------- helper ----------------------

        def _ensure_loaded(self) -> bool:
            if not self.files:
                self.print_warning("No files loaded. Use: load <files>")
                return False
            return True

    LAShell().loop()


# ------------------------------- Main CLI ------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logcli",
        description="Badges-powered CLI for LogAnalyzer"
    )
    p.add_argument("files", nargs="*", help="Log file(s) to parse")

    # global options
    p.add_argument("--year", type=int, default=None, help="Assume year for syslog timestamps")
    p.add_argument("--window", default="10m", help="Sliding window for brute-force, e.g. 600s, 10m, 1h")
    p.add_argument("--threshold", type=int, default=5, help="Failures required in window to flag brute-force")
    p.add_argument("--count-invalid", action="store_true", help="Count 'Invalid user ...' as failed")
    p.add_argument("--accept-publickey", action="store_true", help="Count 'Accepted publickey ...' as success")
    p.add_argument("--no-pager", action="store_true", help="Disable less-like pager")
    p.add_argument("--log-file", default=None, help="Log all output/prompts to file")
    p.add_argument("--history", default=None, help="Enable input history (used by 'shell')")

    subs = p.add_subparsers(dest="cmd", required=True)

    s = subs.add_parser("summary", help="Show statistical summary")
    s.set_defaults(func=cmd_summary)

    f = subs.add_parser("failed", help="List failed logins grouped by IP")
    f.set_defaults(func=cmd_failed)

    sc = subs.add_parser("success", help="List successful logins grouped by IP")
    sc.set_defaults(func=cmd_success)

    b = subs.add_parser("brute", help="Detect brute-force windows")
    b.set_defaults(func=cmd_brute)

    r = subs.add_parser("report", help="Output full JSON report")
    r.add_argument("--out", "-o", default=None, help="Write JSON to file (otherwise print)")
    r.add_argument("--minify", action="store_true", help="Minify JSON (no indentation)")
    r.set_defaults(func=cmd_report)

    c = subs.add_parser("chart", help="Save PNG chart of attacker IPs")
    c.add_argument("--out", "-o", default=None, help="Output PNG path (default attackers.png)")
    c.add_argument("--top", type=int, default=20, help="Top N IPs to include")
    c.add_argument("--min-count", type=int, default=1, help="Minimum failed count to include")
    c.set_defaults(func=cmd_chart)

    g = subs.add_parser("geo", help="Enrich IPs from CSV and optionally plot ASCII map")
    g.add_argument("--geo-csv", required=True, help="CSV with columns: ip,country,lat,lon[,city]")
    g.add_argument("--include-success", action="store_true", help="Include IPs present only in successful logins")
    g.add_argument("--map", action="store_true", help="Render ASCII world map with dots")
    g.set_defaults(func=cmd_geo)

    sh = subs.add_parser("shell", help="Interactive shell (load, summary, failed, brute, export, ...)")
    sh.set_defaults(func=cmd_shell)

    gf = subs.add_parser("geo-fetch", help="Fetch IP geolocation via ip-api.com and save CSV")
    gf.add_argument("--include-success", action="store_true",
                    help="Include IPs that appear only in successful logins")
    gf.add_argument("--provider", default="ip-api", choices=["ip-api"],
                    help="Geolocation provider (default: ip-api)")
    gf.add_argument("--out-csv", default="ip_geo.csv", help="Where to save CSV (default: ip_geo.csv)")
    gf.add_argument("--chunk", type=int, default=100, help="Batch size per request (default 100, max 100)")
    gf.add_argument("--sleep", type=float, default=5.0, help="Seconds to sleep between batches")
    gf.add_argument("--map", action="store_true", help="Show ASCII map after fetching")
    gf.set_defaults(func=cmd_geo_fetch)

    sm = subs.add_parser("sqlmap", help="Detect sqlmap/SQLi probes on sensitive paths")
    sm.add_argument("--paths", nargs="*", default=[],
                    help="Sensitive paths/prefixes to watch (space-separated). "
                         "Exact match unless ends with '/'; default built-ins.")
    sm.add_argument("--no-require-ua", action="store_true",
                    help="Do not require 'sqlmap' user-agent; rely on heuristics/paths.")
    sm.add_argument("--include-suspect", action="store_true",
                    help="Also flag heuristic SQLi query patterns (union/select/' or 1=1, etc.).")
    sm.add_argument("--show-samples", type=int, default=5,
                    help="Show up to N sample requests per IP (default 5).")
    sm.set_defaults(func=cmd_sqlmap)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd != "shell" and not args.files:
        parser.error("provide at least one log file (or use 'shell')")
    try:
        args.func(args)  # type: ignore[attr-defined]
        return 0
    except KeyboardInterrupt:
        ui.print_warning("Interrupted by user.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
