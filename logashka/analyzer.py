"""
log_analyzer.py

A pure-Python module that exposes a LogAnalyzer class to parse server logs,
detect failed login attempts, identify brute-force activity, and produce
structured results without any CLI/printing side effects.

Core features:
- Incremental line-by-line parsing with lightweight regex-based extraction.
- Failed login detection, grouped by source IP.
- Brute-force detection: ≥ 5 failed logins within a 10-minute sliding window (configurable).
- Structured report generation (dicts), plus a statistical summary.
- Optional geolocation enrichment via dependency injection (user-provided resolver).
- Optional visualization: returns a PNG (bytes) bar chart of attacker IPs (requires matplotlib).

This module intentionally contains no I/O, printing, or CLI logic.
"""

from __future__ import annotations

import re
import json

from urllib.parse import urlsplit
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Dict, Iterable, List, Optional, Tuple, Any, Union, DefaultDict
from collections import defaultdict, Counter


# ------------------------------- Data Models ---------------------------------


@dataclass(frozen=True)
class LogEvent:
    """
    A normalized representation of a single parsed log event.

    Attributes:
        timestamp: A timezone-naive or aware datetime parsed from the log line.
                   If a syslog-style timestamp without year is used, the year
                   comes from LogAnalyzer.year (default: current year at init).
        ip:        Source IP address, if extracted; None if unavailable.
        username:  Username associated with the event, if extracted.
        service:   Subsystem/service (e.g., 'sshd') if identified.
        action:    Canonical action label, one of:
                     - 'failed_login'
                     - 'successful_login'
                     - 'other'
        raw:       The original log line.
    """
    timestamp: datetime
    ip: Optional[str]
    username: Optional[str]
    service: Optional[str]
    action: str
    raw: str


@dataclass(frozen=True)
class WebRequest:
    """
    Normalized HTTP access log request (Common/Combined Log Format).
    Attributes:
        timestamp:  datetime (usually with tzinfo from access logs)
        ip:         client IP
        method:     HTTP method (GET/POST/...)
        path:       request target (path + optional ?query)
        status:     int HTTP status code
        size:       int bytes (0 if '-')
        referer:    referer string (may be "-")
        ua:         user-agent string (may be "-")
        raw:        original line
    """
    timestamp: datetime
    ip: str
    method: str
    path: str
    status: int
    size: int
    referer: str
    ua: str
    raw: str


# ------------------------------ Main Analyzer --------------------------------


class LogAnalyzer:
    """
    Analyze authentication-related events in text logs.

    This class is designed for programmatic use (no printing/CLI). You can feed
    log lines incrementally via `add_line()` or parse entire files with
    `parse_file()` (which yields events so you can stream/process large files).

    It includes:
        - Normalized event extraction via regex patterns (customizable).
        - Failed login counting by IP.
        - Brute-force detection (threshold in a time window).
        - Statistical summaries and structured reports.
        - Optional geolocation enrichment with a supplied resolver.
        - Optional chart generation (PNG bytes) for attacker IP counts.

    The default patterns focus on common Linux sshd/auth.log formats like:
        "Failed password for invalid user <user> from <ip> port ... ssh2"
        "Failed password for <user> from <ip> port ... ssh2"
        "Accepted password for <user> from <ip> port ... ssh2"
        Syslog timestamps like "Jan  2 03:04:05 host sshd[1234]: ..."

    You can extend/override the patterns through the constructor if your data
    uses different formats.
    """

    # --- Default regex patterns for common sshd/auth.log lines ---

    # Syslog prefix (month day time host service[pid]):
    _SYSLOG_PREFIX = r"""
        (?P<month>\w{3})\s+
        (?P<day>\d{1,2})\s+
        (?P<time>\d{2}:\d{2}:\d{2})\s+
        (?P<host>[^\s]+)\s+
        (?P<service>[a-zA-Z0-9_\-/]+)(?:\[\d+\])?:\s+
    """

    # Failed password (valid or invalid user):
    _RE_FAILED = re.compile(
        rf"{_SYSLOG_PREFIX}"
        r"(?:Failed\s+password\s+for(?:\s+invalid\s+user)?\s+(?P<user>[^\s]+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b.*)",
        re.VERBOSE,
    )

    # Successful password:
    _RE_ACCEPTED = re.compile(
        rf"{_SYSLOG_PREFIX}"
        r"(?:Accepted\s+password\s+for\s+(?P<user>[^\s]+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b.*)",
        re.VERBOSE,
    )

    # Fallback ISO-like timestamp pattern (allows custom logs/JSON):
    _RE_ISO = re.compile(
        r"(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:Z|[+\-]\d{2}:?\d{2})?)"
        r".*?(?P<service>\bsshd\b)?.*?\bfrom\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b.*?(?P<status>Failed|Accepted)\s+password\s+for\s+(?:invalid\s+user\s+)?(?P<user>[^\s]+)",
        re.IGNORECASE,
    )

    _RE_INVALID_USER = re.compile(
        r"""(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+
            (?P<host>\S+)\s+(?P<service>[a-zA-Z0-9_\-/]+)(?:\[\d+\])?:\s+
            Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b
        """,
        re.VERBOSE
    )

    _RE_ACCEPTED_PUBLICKEY = re.compile(
        r"""(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+
            (?P<host>\S+)\s+(?P<service>[a-zA-Z0-9_\-/]+)(?:\[\d+\])?:\s+
            Accepted\s+publickey\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b
        """,
        re.VERBOSE
    )

    _RE_ACCESS = re.compile(
        r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+\['
        r'(?P<dt>\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+\-]\d{4})\]'
        r'\s+"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+(?P<proto>HTTP/\d\.\d)"\s+'
        r'(?P<status>\d{3})\s+(?P<size>\d+|-)\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"',
    )

    # Map month abbreviations to month numbers for syslog parsing:
    _MONTHS = {m: i for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

    def __init__(
        self,
        *,
        brute_force_threshold: int = 5,
        brute_force_window: timedelta = timedelta(minutes=10),
        default_year: Optional[int] = None,
        extra_failed_patterns: Optional[List[re.Pattern]] = None,
        extra_success_patterns: Optional[List[re.Pattern]] = None,
    ):
        """
        Initialize the analyzer.

        Args:
            brute_force_threshold:
                Minimum number of failed logins within the window to flag a brute-force attack.
                Default: 5.
            brute_force_window:
                The sliding time window for brute-force detection.
                Default: 10 minutes.
            default_year:
                Year to assume for syslog-style timestamps without year.
                Defaults to the current year at construction time.
            extra_failed_patterns:
                List of additional compiled regex patterns to match failed logins.
                Each must define 'ip', 'user' (optional), 'service' (optional), and
                either syslog groups ('month','day','time') or a timestamp (e.g., 'ts') you can parse.
            extra_success_patterns:
                Like extra_failed_patterns, but for successful logins.
        """
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window = brute_force_window
        self.year = default_year or datetime.now().year

        # Storage
        self._events: List[LogEvent] = []
        self._failed_by_ip: DefaultDict[str, List[datetime]] = defaultdict(list)
        self._failed_by_ip_details: DefaultDict[str, List[LogEvent]] = defaultdict(list)
        self._success_by_ip: DefaultDict[str, List[datetime]] = defaultdict(list)
        self._by_day: Counter[str] = Counter()
        self._unique_ips: set[str] = set()

        # Patterns
        self._failed_patterns: List[re.Pattern] = [self._RE_FAILED]
        self._success_patterns: List[re.Pattern] = [self._RE_ACCEPTED]
        if extra_failed_patterns:
            self._failed_patterns.extend(extra_failed_patterns)
        if extra_success_patterns:
            self._success_patterns.extend(extra_success_patterns)

        self._web_requests: List[WebRequest] = []

    # ---------------------------- Parsing Helpers -----------------------------

    def _parse_access_dt(self, dt: str) -> datetime:
        """
        Parse CLF datetime like '10/Mar/2025:13:45:12 +0000' into aware datetime.
        """
        return datetime.strptime(dt, "%d/%b/%Y:%H:%M:%S %z")

    def _match_access(self, line: str) -> Optional[WebRequest]:
        m = self._RE_ACCESS.search(line)
        if not m:
            return None
        ts = self._parse_access_dt(m.group("dt"))
        size = m.group("size")
        return WebRequest(
            timestamp=ts,
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("target"),  # may include query string
            status=int(m.group("status")),
            size=int(size) if size.isdigit() else 0,
            referer=m.group("referer"),
            ua=m.group("ua"),
            raw=line,
        )


    def _parse_syslog_ts(self, month_abbr: str, day: str, time_str: str) -> datetime:
        """
        Convert a syslog-style timestamp (e.g., 'Jan  2 03:04:05') into a datetime.

        The year is derived from `self.year`. The returned datetime is naive
        (no timezone info) to keep parsing simple and consistent. You can
        localize/convert later as needed.

        Args:
            month_abbr: Three-letter month abbreviation, e.g., 'Jan'.
            day:       Day of month as string, e.g., '2' or '02'.
            time_str:  Time as 'HH:MM:SS'.

        Returns:
            datetime: A naive datetime carrying the analyzer's assumed year.
        """
        month = self._MONTHS.get(month_abbr, 1)
        day_i = int(day)
        return datetime.strptime(f"{self.year}-{month:02d}-{day_i:02d} {time_str}", "%Y-%m-%d %H:%M:%S")

    def _parse_iso_ts(self, ts: str) -> datetime:
        """
        Parse a flexible ISO-like timestamp string.

        Supports:
            - 'YYYY-MM-DDTHH:MM:SSZ'
            - 'YYYY-MM-DD HH:MM:SS'
            - 'YYYY-MM-DDTHH:MM:SS±HH:MM'
            - 'YYYY-MM-DDTHH:MM:SS±HHMM'

        Args:
            ts: The timestamp string captured by _RE_ISO.

        Returns:
            datetime: Parsed datetime (aware if timezone info present).
        """
        # Try multiple formats
        fmts = [
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S%z",  # covers ±HH:MM and ±HHMM
        ]
        for f in fmts:
            try:
                return datetime.strptime(ts, f)
            except ValueError:
                continue
        # Fallback: let fromisoformat try (handles many cases without 'Z')
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            # If all else fails, return naive now to avoid hard failure (but preserve analysis flow)
            return datetime.now()

    def _match_known_patterns(self, line: str) -> Optional[LogEvent]:
        """
        Attempt to parse a line using known patterns for failed/successful logins.

        This method first tries syslog-style patterns (_RE_FAILED / _RE_ACCEPTED)
        and then a generic ISO-like pattern (_RE_ISO). If none match, returns None.

        Args:
            line: Raw log line.

        Returns:
            LogEvent or None if not recognized as an auth-related event.
        """
        # Failed (syslog style)
        for pat in self._failed_patterns:
            m = pat.search(line)
            if m:
                if "month" in m.groupdict():
                    ts = self._parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"))
                    service = m.group("service")
                else:
                    # Custom pattern must provide a parseable timestamp (ts)
                    iso_ts = m.groupdict().get("ts")
                    ts = self._parse_iso_ts(iso_ts) if iso_ts else datetime.now()
                    service = m.groupdict().get("service")
                return LogEvent(
                    timestamp=ts,
                    ip=m.groupdict().get("ip"),
                    username=m.groupdict().get("user"),
                    service=service,
                    action="failed_login",
                    raw=line,
                )

        # Accepted (syslog style)
        for pat in self._success_patterns:
            m = pat.search(line)
            if m:
                if "month" in m.groupdict():
                    ts = self._parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"))
                    service = m.group("service")
                else:
                    iso_ts = m.groupdict().get("ts")
                    ts = self._parse_iso_ts(iso_ts) if iso_ts else datetime.now()
                    service = m.groupdict().get("service")
                return LogEvent(
                    timestamp=ts,
                    ip=m.groupdict().get("ip"),
                    username=m.groupdict().get("user"),
                    service=service,
                    action="successful_login",
                    raw=line,
                )

        # ISO-like generic (captures both Failed/Accepted if present)
        m = self._RE_ISO.search(line)
        if m:
            ts = self._parse_iso_ts(m.group("ts"))
            status = m.group("status").lower()
            action = "failed_login" if "fail" in status else "successful_login"
            return LogEvent(
                timestamp=ts,
                ip=m.groupdict().get("ip"),
                username=m.groupdict().get("user"),
                service=m.groupdict().get("service"),
                action=action,
                raw=line,
            )

        return None

    # ----------------------------- Public API ---------------------------------

    def add_line(self, line: str) -> Optional[LogEvent]:
        """
        Parse and record a single log line.

        If the line is recognized as an authentication event (failed/successful),
        the normalized LogEvent is appended to internal storage and returned.
        Otherwise, returns None.

        Args:
            line: A raw log line string.

        Returns:
            LogEvent if parsed; otherwise None.
        """
        evt = self._match_known_patterns(line)
        if not evt:
            return None

        # Record global stats
        self._events.append(evt)
        if evt.ip:
            self._unique_ips.add(evt.ip)
        day_key = evt.timestamp.strftime("%Y-%m-%d")
        self._by_day[day_key] += 1

        # Track failed/success by IP
        if evt.action == "failed_login" and evt.ip:
            self._failed_by_ip[evt.ip].append(evt.timestamp)
            self._failed_by_ip_details[evt.ip].append(evt)
        elif evt.action == "successful_login" and evt.ip:
            self._success_by_ip[evt.ip].append(evt.timestamp)

        # If not an auth event, try to capture an access log request
        if not evt:
            req = self._match_access(line)

            if req:
                self._web_requests.append(req)
                # Global daily/IP stats for overall activity
                self._unique_ips.add(req.ip)
                day_key = req.timestamp.strftime("%Y-%m-%d")
                self._by_day[day_key] += 1

        return evt

    def parse_lines(self, lines: Iterable[str]) -> List[LogEvent]:
        """
        Parse an iterable of lines (e.g., file, list, generator), recording events.

        Useful for streaming large logs. Returns all LogEvents parsed from the
        provided lines (note: these are also stored internally).

        Args:
            lines: Any iterable of raw log lines.

        Returns:
            List of LogEvent objects parsed from the input lines.
        """
        out: List[LogEvent] = []
        for line in lines:
            evt = self.add_line(line)
            if evt:
                out.append(evt)
        return out

    def parse_file(self, path: str, encoding: str = "utf-8", errors: str = "ignore") -> List[LogEvent]:
        """
        Parse a file from disk, line-by-line, without loading the entire file in memory.

        Args:
            path:     Filesystem path to the log file.
            encoding: File encoding (default 'utf-8').
            errors:   Error handling for decoding issues (default 'ignore').

        Returns:
            List of LogEvent objects parsed from the file.
        """
        out: List[LogEvent] = []
        with open(path, "r", encoding=encoding, errors=errors) as fh:
            for line in fh:
                evt = self.add_line(line.rstrip("\n"))
                if evt:
                    out.append(evt)
        return out

    def failed_logins_by_ip(self) -> Dict[str, Dict[str, Any]]:
        """
        Return failed login details grouped by IP.

        Returns:
            A dict mapping IP -> {
                "count": int,
                "first_seen": datetime or None,
                "last_seen": datetime or None,
                "events": List[LogEvent]
            }
            IPs with zero events are not present.
        """
        result: Dict[str, Dict[str, Any]] = {}
        for ip, times in self._failed_by_ip.items():
            times_sorted = sorted(times)
            result[ip] = {
                "count": len(times_sorted),
                "first_seen": times_sorted[0] if times_sorted else None,
                "last_seen": times_sorted[-1] if times_sorted else None,
                "events": list(self._failed_by_ip_details[ip]),
            }
        return result

    def successful_logins_by_ip(self) -> Dict[str, Dict[str, Any]]:
        """
        Return successful login counts grouped by IP.

        Returns:
            A dict mapping IP -> {
                "count": int,
                "first_seen": datetime or None,
                "last_seen": datetime or None,
            }
        """
        result: Dict[str, Dict[str, Any]] = {}
        for ip, times in self._success_by_ip.items():
            times_sorted = sorted(times)
            result[ip] = {
                "count": len(times_sorted),
                "first_seen": times_sorted[0] if times_sorted else None,
                "last_seen": times_sorted[-1] if times_sorted else None,
            }
        return result

    def detect_sqlmap_attacks(
        self,
        *,
        sensitive_paths: Optional[List[str]] = None,
        require_sqlmap_ua: bool = True,
        include_suspect_queries: bool = False,
    ) -> Dict[str, Dict[str, Any]]:
        """
        Detect suspected SQL injection probes (esp. sqlmap) in access logs.

        Strategy:
          - Consider only GET/POST.
          - Path must match one of `sensitive_paths` (prefix or exact).
          - If `require_sqlmap_ua` is True (default), UA must contain 'sqlmap'.
          - If `include_suspect_queries` is True, also flag heuristic SQLi payloads
            in the query string (even when UA isn't 'sqlmap').

        Args:
            sensitive_paths:
                List of paths or prefixes to watch (e.g., ['/login', '/admin.php', '/api/']).
                Default: common sensitive endpoints.
            require_sqlmap_ua:
                Only flag if the user-agent contains 'sqlmap' (case-insensitive).
                Default: True.
            include_suspect_queries:
                If True, also detect classic SQLi patterns in the query string:
                ' or 1=1, union select, %27, %22, --, ;, etc. Default: False.

        Returns:
            Dict[ip] -> {
                'count': int,
                'first_seen': datetime,
                'last_seen': datetime,
                'requests': List[WebRequest],   # capped to 50 per IP
                'ua_samples': List[str],        # distinct UAs seen
                'paths': List[str],             # distinct paths (no query)
                'methods': List[str],           # distinct methods
                'reasons': List[str],           # reasons matched (ua/query)
            }
        """
        sens = sensitive_paths or [
            "/login", "/index.php", "/admin.php", "/admin/", "/api/", "/phpinfo.php",
            "/wp-login.php", "/robots.txt", "/dashboard",
        ]

        def path_matches(target: str) -> bool:
            # target can include query; compare path part
            p = urlsplit(target).path
            for s in sens:
                if s.endswith("/"):
                    if p.startswith(s):
                        return True
                else:
                    if p == s:
                        return True
            return False

        # Basic SQLi query heuristics (percent-encoded variants included)
        sqli_regex = re.compile(
            r"(\bunion\b|\bselect\b|\binformation_schema\b|(?:%27|')\s*or\s*(?:%27|')?\s*1\s*=\s*1|--|%2d%2d|%3b|;)",
            re.IGNORECASE,
        )

        by_ip: Dict[str, Dict[str, Any]] = {}

        for req in self._web_requests:
            if req.method not in ("GET", "POST"):
                continue
            if not path_matches(req.path):
                continue

            ua_reason = "ua:sqlmap" if ("sqlmap" in req.ua.lower()) else None
            query = urlsplit(req.path).query or ""
            q_reason = "query:suspect" if (include_suspect_queries and sqli_regex.search(query)) else None

            if require_sqlmap_ua and not ua_reason:
                # Skip if we strictly require sqlmap UA
                continue
            if not require_sqlmap_ua and not (ua_reason or q_reason):
                # If not requiring UA, still need at least some reason
                continue

            rec = by_ip.setdefault(req.ip, {
                "count": 0,
                "first_seen": req.timestamp,
                "last_seen": req.timestamp,
                "requests": [],
                "ua_samples": set(),
                "paths": set(),
                "methods": set(),
                "reasons": set(),
            })
            rec["count"] += 1
            rec["first_seen"] = min(rec["first_seen"], req.timestamp)
            rec["last_seen"] = max(rec["last_seen"], req.timestamp)
            if len(rec["requests"]) < 50:
                rec["requests"].append(req)
            if ua_reason:
                rec["reasons"].add(ua_reason)
            if q_reason:
                rec["reasons"].add(q_reason)
            rec["ua_samples"].add(req.ua)
            rec["paths"].add(urlsplit(req.path).path)
            rec["methods"].add(req.method)

        # Normalize sets → sorted lists
        for ip, rec in by_ip.items():
            rec["ua_samples"] = sorted(rec["ua_samples"])[:10]
            rec["paths"] = sorted(rec["paths"])
            rec["methods"] = sorted(rec["methods"])
            rec["reasons"] = sorted(rec["reasons"])

        return by_ip

    def detect_bruteforce(
        self,
        *,
        threshold: Optional[int] = None,
        window: Optional[timedelta] = None,
    ) -> List[Dict[str, Any]]:
        """
        Identify brute-force windows for each IP using a sliding-window approach.

        An IP is flagged if it has >= threshold failed logins within the `window`.
        Defaults use the analyzer's configured `brute_force_threshold` and
        `brute_force_window`.

        Args:
            threshold: Override the configured minimum number of failed logins.
            window:    Override the configured time window (timedelta).

        Returns:
            A list of brute-force incidents. Each incident is a dict:
                {
                    "ip": str,
                    "count": int,
                    "start": datetime,
                    "end": datetime,
                    "sample_events": List[LogEvent],  # subset of events in window
                }
            There may be multiple incidents per IP if distinct windows qualify.
        """
        k = threshold if threshold is not None else self.brute_force_threshold
        w = window if window is not None else self.brute_force_window

        incidents: List[Dict[str, Any]] = []

        for ip, times in self._failed_by_ip.items():
            ts = sorted(times)
            if len(ts) < k:
                continue

            left = 0
            # Sliding window over sorted timestamps
            for right in range(len(ts)):
                while ts[right] - ts[left] > w:
                    left += 1
                window_count = (right - left + 1)
                if window_count >= k:
                    start_dt = ts[left]
                    end_dt = ts[right]
                    # Collect sample events (limit to 20 for brevity, but deterministic)
                    events_in_window = [
                        e for e in self._failed_by_ip_details[ip]
                        if start_dt <= e.timestamp <= end_dt
                    ][:20]
                    incidents.append({
                        "ip": ip,
                        "count": window_count,
                        "start": start_dt,
                        "end": end_dt,
                        "sample_events": events_in_window,
                    })
                    # Move left forward to look for subsequent distinct windows
                    left += 1

        return incidents

    def stats_summary(self) -> Dict[str, Any]:
        """
        Build a statistical summary across all parsed events.

        Returns:
            dict with keys:
                - total_events: int
                - total_failed_logins: int
                - total_successful_logins: int
                - unique_ips: int
                - events_by_day: Dict[YYYY-MM-DD] -> count
                - top_failed_ips: List[Tuple[ip, count]] (sorted desc)
                - top_success_ips: List[Tuple[ip, count]] (sorted desc)
                - usernames_failed: List[Tuple[username, count]]
                - usernames_success: List[Tuple[username, count]]
        """
        failed_counts = {ip: len(ts) for ip, ts in self._failed_by_ip.items()}
        success_counts = {ip: len(ts) for ip, ts in self._success_by_ip.items()}

        usernames_fail: Counter[str] = Counter()
        usernames_succ: Counter[str] = Counter()
        for e in self._events:
            if e.username:
                if e.action == "failed_login":
                    usernames_fail[e.username] += 1
                elif e.action == "successful_login":
                    usernames_succ[e.username] += 1

        return {
            "total_events": len(self._events),
            "total_failed_logins": sum(failed_counts.values()),
            "total_successful_logins": sum(success_counts.values()),
            "unique_ips": len(self._unique_ips),
            "events_by_day": dict(self._by_day),
            "top_failed_ips": sorted(failed_counts.items(), key=lambda kv: kv[1], reverse=True),
            "top_success_ips": sorted(success_counts.items(), key=lambda kv: kv[1], reverse=True),
            "usernames_failed": usernames_fail.most_common(),
            "usernames_success": usernames_succ.most_common(),
        }

    def structured_report(self) -> Dict[str, Any]:
        """
        Produce a comprehensive report assembling failed login groups,
        brute-force incidents, and statistical summary.

        Returns:
            dict:
                {
                    "failed_logins_by_ip": { ip -> {...} },
                    "successful_logins_by_ip": { ip -> {...} },
                    "bruteforce_incidents": [ {...}, ... ],
                    "summary": {...}
                }
        """
        return {
            "failed_logins_by_ip": self.failed_logins_by_ip(),
            "successful_logins_by_ip": self.successful_logins_by_ip(),
            "bruteforce_incidents": self.detect_bruteforce(),
            "summary": self.stats_summary(),
        }

    def to_json(self, data: Optional[Dict[str, Any]] = None, *, pretty: bool = True) -> str:
        """
        Serialize a dict (e.g., from `structured_report`) into JSON.

        Args:
            data:   Dict to serialize. If None, uses `structured_report()`.
            pretty: If True, output is indented; otherwise compact.

        Returns:
            JSON string.
        """
        payload = data if data is not None else self.structured_report()

        def _default(o: Any):
            if isinstance(o, datetime):
                # ISO format for portability
                return o.isoformat()
            if isinstance(o, LogEvent):
                return {
                    "timestamp": o.timestamp.isoformat(),
                    "ip": o.ip,
                    "username": o.username,
                    "service": o.service,
                    "action": o.action,
                    "raw": o.raw,
                }
            raise TypeError(f"Object of type {type(o)} is not JSON serializable")

        if pretty:
            return json.dumps(payload, default=_default, indent=2)
        return json.dumps(payload, default=_default, separators=(",", ":"))

    def geolocate_ips(
        self,
        resolver: Callable[[str], Optional[Dict[str, Any]]],
        *,
        include_successful: bool = False,
    ) -> Dict[str, Dict[str, Any]]:
        """
        Enrich IP entries with geolocation (or any metadata) using a resolver.

        The resolver is a user-supplied function like:
            resolver(ip: str) -> { "country": "IE", "city": "Dublin", "lat": 53.3, "lon": -6.2 } or None

        Args:
            resolver:           Callable that takes an IP and returns a dict (or None).
            include_successful: If True, include IPs that only appear in successful logins.

        Returns:
            Dict mapping IP -> {
                "failed_count": int,
                "success_count": int,
                "geo": dict | None
            }
        """
        ips = set(self._failed_by_ip.keys())
        if include_successful:
            ips.update(self._success_by_ip.keys())

        enriched: Dict[str, Dict[str, Any]] = {}
        for ip in sorted(ips):
            geo = resolver(ip)
            enriched[ip] = {
                "failed_count": len(self._failed_by_ip.get(ip, [])),
                "success_count": len(self._success_by_ip.get(ip, [])),
                "geo": geo,
            }
        return enriched

    def attacker_bar_chart_png(
        self, *, min_count: int = 1, top_n: Optional[int] = 20
    ) -> bytes:
        """
        Generate a bar chart of attacker IPs by failed-login count as PNG bytes.

        This method requires matplotlib. It does NOT display the chart; it only
        returns the PNG bytes so callers can save/embed it as needed.

        Args:
            min_count: Minimum failed count required for an IP to be included.
            top_n:     If provided, include only the top N IPs by count.

        Returns:
            PNG image bytes representing the bar chart.

        Raises:
            ImportError: If matplotlib is not installed.
            ValueError:  If there are no IPs meeting the criteria.
        """
        try:
            import matplotlib.pyplot as plt
        except Exception as e:
            raise ImportError("matplotlib is required for chart generation") from e

        counts = [(ip, len(ts)) for ip, ts in self._failed_by_ip.items() if len(ts) >= min_count]
        if not counts:
            raise ValueError("No attacker IPs meet the specified min_count")

        counts.sort(key=lambda kv: kv[1], reverse=True)
        if top_n is not None:
            counts = counts[:top_n]

        ips = [ip for ip, _ in counts]
        vals = [c for _, c in counts]

        # Build figure
        fig = plt.figure(figsize=(10, 5))
        ax = fig.add_subplot(111)
        ax.bar(ips, vals)
        ax.set_title("Failed Logins by Source IP")
        ax.set_xlabel("Source IP")
        ax.set_ylabel("Failed Login Count")
        ax.set_xticklabels(ips, rotation=45, ha="right")

        # Serialize to PNG bytes
        import io
        buf = io.BytesIO()
        fig.tight_layout()
        fig.savefig(buf, format="png", dpi=144)
        plt.close(fig)
        buf.seek(0)
        return buf.read()

    def reset(self) -> None:
        """
        Clear all accumulated state/events.

        Use this to reuse the analyzer instance for a new dataset without
        constructing a new object.
        """
        self._events.clear()
        self._failed_by_ip.clear()
        self._failed_by_ip_details.clear()
        self._success_by_ip.clear()
        self._by_day.clear()
        self._unique_ips.clear()

    # ----------------------------- Introspection ------------------------------

    def all_events(self) -> List[LogEvent]:
        """
        Return a copy of all parsed/recorded LogEvent objects.

        Returns:
            List[LogEvent]: Shallow copy of the internal events list.
        """
        return list(self._events)

    def config(self) -> Dict[str, Any]:
        """
        Introspect the current configuration.

        Returns:
            dict with keys:
                - brute_force_threshold
                - brute_force_window (seconds)
                - year
                - failed_patterns (count)
                - success_patterns (count)
        """
        return {
            "brute_force_threshold": self.brute_force_threshold,
            "brute_force_window_seconds": int(self.brute_force_window.total_seconds()),
            "year": self.year,
            "failed_patterns": len(self._failed_patterns),
            "success_patterns": len(self._success_patterns),
        }
