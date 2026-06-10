#!/usr/bin/env python3
"""
Parse Cobalt Strike TeamServer .bin files into a concise analyst report.

Default output is intentionally small:
  * timeline.csv  - timestamped pertinent events
  * commands.csv  - operator commands and shell/powershell commands
  * files.csv     - uploads, downloads, and file indicators
  * victims.csv   - victim hosts, sessions, beacons, and C2 context

No MITRE/category mapping is performed. Existing tactic fields from the source
archives are preserved only when they were present in the raw data.

Dependency:
  pip install javaobj-py3
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

try:
    import javaobj
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Missing dependency: pip install javaobj-py3") from exc


TIME_FIELDS = {"when", "opened", "last", "added"}
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
WEBHIT_RE = re.compile(r"visit to (?P<uri>\S+).*? by (?P<src>[0-9a-fA-F:.]+)")
CHECKIN_BYTES_RE = re.compile(r"sent:\s+(?P<bytes>\d+)\s+bytes", re.IGNORECASE)
FILE_INDICATOR_RE = re.compile(
    r"file:\s+(?P<hash>[a-fA-F0-9]{32,64})\s+(?P<size>\d+)\s+bytes\s+(?P<name>.+)$",
    re.IGNORECASE,
)
UPLOAD_TASK_RE = re.compile(
    r"upload file \(size: (?P<size>[^,]+), md5: (?P<hash>[a-fA-F0-9]{32})\).*?"
    r"from: \((?P<src>.*?)\) to: \((?P<dst>.*?)\)",
    re.IGNORECASE,
)
STARTED_DOWNLOAD_RE = re.compile(r"started download of (?P<path>.+?) \((?P<size>\d+) bytes\)", re.IGNORECASE)
DOWNLOAD_COMPLETE_RE = re.compile(r"download of (?P<name>.+?) is complete", re.IGNORECASE)
CONNECT_RE = re.compile(r"\bconnect\s+(?P<host>[0-9.]+)\s+(?P<port>\d+)", re.IGNORECASE)
RPORTFWD_RE = re.compile(r"\brportfwd\s+(?P<port>\d+|stop)(?:\s+(?P<rest>.*))?", re.IGNORECASE)
SOCKS_RE = re.compile(r"\bsocks(?:\s+(?P<port>\d+))?", re.IGNORECASE)


TIMELINE_COLUMNS = [
    "timestamp_utc",
    "event_type",
    "beacon_id",
    "parent_beacon_id",
    "session_type",
    "computer",
    "internal_ip",
    "external_ip",
    "user",
    "process",
    "pid",
    "listener",
    "c2_endpoint",
    "command",
    "shell_command",
    "file_direction",
    "file_name",
    "file_hash",
    "file_size",
    "source_path",
    "destination_path",
    "description",
    "source_file",
    "source_event_type",
    "event_time_ms",
    "tactic",
]

COMMAND_COLUMNS = [
    "timestamp_utc",
    "beacon_id",
    "parent_beacon_id",
    "session_type",
    "computer",
    "internal_ip",
    "external_ip",
    "user",
    "process",
    "pid",
    "listener",
    "c2_endpoint",
    "command_type",
    "command",
    "shell_command",
    "destination_ip",
    "destination_port",
    "source_event_type",
    "source_file",
]

FILE_COLUMNS = [
    "timestamp_utc",
    "first_seen_utc",
    "last_seen_utc",
    "request_time_utc",
    "confirmed_time_utc",
    "indicator_time_utc",
    "started_time_utc",
    "complete_time_utc",
    "direction",
    "beacon_id",
    "computer",
    "internal_ip",
    "external_ip",
    "user",
    "process",
    "file_name",
    "file_hash",
    "file_size",
    "source_path",
    "destination_path",
    "command",
    "description",
    "source_event_type",
    "source_file",
]

VICTIM_COLUMNS = [
    "beacon_id",
    "parent_beacon_id",
    "child_beacon_ids",
    "session_type",
    "first_seen_utc",
    "last_seen_utc",
    "opened_utc",
    "last_checkin_utc",
    "alive",
    "listener",
    "c2_endpoint",
    "c2_proto",
    "c2_domains",
    "c2_port",
    "computer",
    "internal_ip",
    "external_ip",
    "host",
    "user",
    "process",
    "pid",
    "os",
    "arch",
    "barch",
    "ver",
    "checkin_count",
    "checkin_bytes_sent",
    "command_count",
    "shell_command_count",
    "upload_count",
    "download_count",
    "source_files",
]


def to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def epoch_ms_to_iso(value: Any) -> str:
    ms = to_int(value)
    if not ms:
        return ""
    try:
        return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def normalize_scalar(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return json.dumps([normalize_scalar(item) for item in value], ensure_ascii=False)
    if isinstance(value, dict):
        return json.dumps({str(k): normalize_scalar(v) for k, v in value.items()}, ensure_ascii=False)
    return str(value)


def clean_external_ip(value: Any) -> str:
    text = str(value or "")
    match = IP_RE.search(text)
    return match.group(0) if match else text.strip()


def filename_from_path(value: str) -> str:
    text = str(value or "").strip().strip('"')
    if not text:
        return ""
    return text.replace("\\", "/").rstrip("/").split("/")[-1]


def strip_quotes(value: str) -> str:
    return str(value or "").strip().strip('"')


def split_command(value: str) -> list[str]:
    text = str(value or "").strip()
    if not text:
        return []
    parts: list[str] = []
    current = []
    quote = ""
    for ch in text:
        if quote:
            if ch == quote:
                quote = ""
            else:
                current.append(ch)
        elif ch in {"'", '"'}:
            quote = ch
        elif ch.isspace():
            if current:
                parts.append("".join(current))
                current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current))
    return parts


def is_probable_hashmap_header(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 8 and any(ord(ch) < 32 for ch in value)


def java_class_name(obj: Any) -> str:
    try:
        cls = obj.get_class()
        if getattr(cls, "name", None):
            return str(cls.name)
    except Exception:
        pass
    desc = getattr(obj, "classdesc", "")
    return str(getattr(desc, "name", "") or desc)


def archive_map_to_record(obj: Any) -> dict[str, Any]:
    annotations = list(getattr(obj, "annotations", []))
    if annotations and is_probable_hashmap_header(annotations[0]):
        annotations = annotations[1:]
    record: dict[str, Any] = {}
    for idx in range(0, len(annotations) - 1, 2):
        key = annotations[idx]
        if isinstance(key, str):
            record[key] = normalize_scalar(annotations[idx + 1])
    return record


def java_object_to_record(obj: Any) -> dict[str, Any]:
    if "ArchiveMap" in java_class_name(obj):
        return archive_map_to_record(obj)

    record: dict[str, Any] = {}
    for key, value in vars(obj).items():
        if key in {"classdesc", "annotations"} or key.startswith("ptr_"):
            continue
        record[key] = normalize_scalar(value)
    return record


def add_time_columns(record: dict[str, Any]) -> None:
    for field_name in TIME_FIELDS:
        if field_name in record:
            iso = epoch_ms_to_iso(record.get(field_name))
            if iso:
                record[f"{field_name}_utc"] = iso


def object_to_rows(obj: Any, source_file: Path, root: Path) -> list[dict[str, Any]]:
    rel = source_file.relative_to(root).as_posix()
    rows: list[dict[str, Any]] = []

    if isinstance(obj, dict):
        iterator = obj.items()
    elif isinstance(obj, list):
        iterator = enumerate(obj)
    else:
        iterator = [(0, obj)]

    for key, value in iterator:
        if isinstance(value, dict):
            record = {str(k): normalize_scalar(v) for k, v in value.items()}
        elif hasattr(value, "__dict__"):
            record = java_object_to_record(value)
        else:
            record = {"value": normalize_scalar(value)}
        record["_key"] = str(key)
        record["_source_file"] = source_file.name
        record["_source_relpath"] = rel
        add_time_columns(record)
        rows.append(record)

    return rows


def load_bins(root: Path) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    rows_by_stem: dict[str, list[dict[str, Any]]] = defaultdict(list)
    errors: list[dict[str, Any]] = []
    for bin_file in sorted(root.rglob("*.bin")):
        try:
            obj = javaobj.loads(bin_file.read_bytes())
            rows_by_stem[bin_file.stem].extend(object_to_rows(obj, bin_file, root))
        except Exception as exc:
            errors.append(
                {
                    "file": bin_file.name,
                    "source_relpath": bin_file.relative_to(root).as_posix(),
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            )
    return rows_by_stem, errors


def write_csv(path: Path, rows: Iterable[dict[str, Any]], columns: list[str]) -> None:
    rows = list(rows)
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: normalize_scalar(value) for key, value in row.items()})


def endpoint_from_c2(row: dict[str, Any]) -> str:
    domain = str(row.get("domains") or "")
    port = str(row.get("port") or "")
    proto = str(row.get("proto") or "")
    if domain and port and proto:
        return f"{proto}://{domain}:{port}"
    if domain and port:
        return f"{domain}:{port}"
    return domain


def session_context(row: dict[str, Any], c2_by_bid: dict[str, dict[str, Any]]) -> dict[str, str]:
    beacon_id = str(row.get("id") or row.get("_key") or "")
    c2 = c2_by_bid.get(beacon_id, {})
    return {
        "beacon_id": beacon_id,
        "parent_beacon_id": str(row.get("pbid") or ""),
        "session_type": str(row.get("session") or "beacon"),
        "listener": str(row.get("listener") or row.get("lname") or ""),
        "c2_endpoint": endpoint_from_c2(c2),
        "host": str(row.get("host") or row.get("internal") or row.get("intz") or ""),
        "computer": str(row.get("computer") or row.get("comp") or ""),
        "internal_ip": str(row.get("internal") or row.get("intz") or row.get("host") or ""),
        "external_ip": clean_external_ip(row.get("external") or row.get("ext") or ""),
        "user": str(row.get("user") or ""),
        "process": str(row.get("process") or row.get("proc") or ""),
        "pid": str(row.get("pid") or ""),
        "os": str(row.get("os") or ""),
    }


def command_type(command: str) -> str:
    verb = (split_command(command) or [""])[0].lower()
    if verb == "shell":
        return "shell"
    if verb == "powershell":
        return "powershell"
    if verb in {"upload", "download"}:
        return verb
    if verb in {"connect", "rportfwd", "socks", "portscan", "hashdump", "logonpasswords", "inject", "net"}:
        return verb
    if verb in {"cd", "dir", "type", "whoami"}:
        return "shell"
    return verb or "command"


def is_control_command(command: str) -> bool:
    verb = (split_command(command) or [""])[0].lower()
    return verb in {"sleep"} or str(command or "").lower().startswith("become interactive")


def shell_command_from_input(command: str) -> str:
    text = str(command or "").strip()
    lowered = text.lower()
    if lowered.startswith("shell "):
        return text[6:].strip()
    if lowered.startswith("powershell "):
        return text[11:].strip()
    if lowered.split(" ", 1)[0] in {"cd", "dir", "type", "whoami"}:
        return text
    return ""


def parse_command_destination(command: str) -> tuple[str, str]:
    text = str(command or "")
    match = CONNECT_RE.search(text)
    if match:
        return match.group("host"), match.group("port")
    match = RPORTFWD_RE.search(text)
    if match and match.group("port").isdigit():
        return "", match.group("port")
    match = SOCKS_RE.search(text)
    if match and match.group("port"):
        return "", match.group("port")
    return "", ""


def parse_input_file_event(command: str) -> dict[str, str] | None:
    parts = split_command(command)
    if not parts:
        return None
    verb = parts[0].lower()
    if verb == "upload" and len(parts) >= 2:
        source_path = strip_quotes(parts[1])
        destination_path = strip_quotes(parts[2]) if len(parts) >= 3 else filename_from_path(source_path)
        return {
            "direction": "upload_request",
            "source_path": source_path,
            "destination_path": destination_path,
            "file_name": filename_from_path(destination_path or source_path),
        }
    if verb == "download" and len(parts) >= 2:
        source_path = strip_quotes(parts[1])
        return {
            "direction": "download_request",
            "source_path": source_path,
            "file_name": filename_from_path(source_path),
        }
    return None


def parse_archive_file_event(row: dict[str, Any]) -> dict[str, str] | None:
    text = str(row.get("data") or "")
    event_type = str(row.get("type") or "")

    if event_type == "indicator":
        match = FILE_INDICATOR_RE.search(text)
        if match:
            return {
                "direction": "file_indicator",
                "file_hash": match.group("hash").lower(),
                "file_size": match.group("size"),
                "file_name": match.group("name").strip(),
            }

    match = UPLOAD_TASK_RE.search(text)
    if match:
        return {
            "direction": "upload",
            "source_path": match.group("src"),
            "destination_path": match.group("dst"),
            "file_name": filename_from_path(match.group("dst") or match.group("src")),
            "file_hash": match.group("hash").lower(),
            "file_size": match.group("size"),
        }

    match = STARTED_DOWNLOAD_RE.search(text)
    if match:
        path = match.group("path").strip()
        return {
            "direction": "download_started",
            "source_path": path,
            "file_name": filename_from_path(path),
            "file_size": match.group("size"),
        }

    match = DOWNLOAD_COMPLETE_RE.search(text)
    if match:
        name = match.group("name").strip()
        return {
            "direction": "download_complete",
            "file_name": filename_from_path(name),
        }

    input_event = parse_input_file_event(text)
    if input_event:
        return input_event
    return None


def merge_context(row: dict[str, Any], ctx: dict[str, str]) -> dict[str, Any]:
    merged = dict(row)
    merged.update(ctx)
    return merged


def iso_to_datetime(value: Any) -> datetime | None:
    text = str(value or "")
    if not text:
        return None
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def seconds_between(left: Any, right: Any) -> float | None:
    left_dt = iso_to_datetime(left)
    right_dt = iso_to_datetime(right)
    if not left_dt or not right_dt:
        return None
    return abs((left_dt - right_dt).total_seconds())


def append_unique(existing: Any, value: Any, separator: str = " || ") -> str:
    value = str(value or "").strip()
    existing = str(existing or "").strip()
    if not value:
        return existing
    if not existing:
        return value
    parts = [part.strip() for part in existing.split(separator)]
    if value not in parts:
        parts.append(value)
    return separator.join(parts)


def build_commands(
    archives: list[dict[str, Any]],
    sessions_by_id: dict[str, dict[str, Any]],
    c2_by_bid: dict[str, dict[str, Any]],
    include_control: bool,
) -> list[dict[str, Any]]:
    commands: list[dict[str, Any]] = []
    for row in archives:
        if row.get("type") != "input":
            continue
        command = str(row.get("data") or "")
        if not include_control and is_control_command(command):
            continue
        bid = str(row.get("bid") or "")
        ctx = session_context(sessions_by_id.get(bid, {"id": bid}), c2_by_bid)
        destination_ip, destination_port = parse_command_destination(command)
        commands.append(
            {
                "timestamp_utc": row.get("when_utc") or epoch_ms_to_iso(row.get("when")),
                "beacon_id": bid,
                "parent_beacon_id": ctx["parent_beacon_id"],
                "session_type": ctx["session_type"],
                "computer": ctx["computer"],
                "internal_ip": ctx["internal_ip"],
                "external_ip": ctx["external_ip"],
                "user": ctx["user"],
                "process": ctx["process"],
                "pid": ctx["pid"],
                "listener": ctx["listener"],
                "c2_endpoint": ctx["c2_endpoint"],
                "command_type": command_type(command),
                "command": command,
                "shell_command": shell_command_from_input(command),
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "source_event_type": "input",
                "source_file": row.get("_source_relpath") or row.get("_source_file") or "archives.bin",
            }
        )
    return sorted(commands, key=lambda row: row.get("timestamp_utc") or "")


def raw_file_events(
    archives: list[dict[str, Any]],
    sessions_by_id: dict[str, dict[str, Any]],
    c2_by_bid: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    for row in archives:
        file_event = parse_archive_file_event(row)
        if not file_event:
            continue
        bid = str(row.get("bid") or "")
        ctx = session_context(sessions_by_id.get(bid, {"id": bid}), c2_by_bid)
        event = {
            "timestamp_utc": row.get("when_utc") or epoch_ms_to_iso(row.get("when")),
            "beacon_id": bid,
            "computer": ctx["computer"],
            "internal_ip": ctx["internal_ip"],
            "external_ip": ctx["external_ip"],
            "user": ctx["user"],
            "process": ctx["process"],
            "command": row.get("data", "") if row.get("type") == "input" else "",
            "description": row.get("data", ""),
            "source_event_type": row.get("type", ""),
            "source_file": row.get("_source_relpath") or row.get("_source_file") or "archives.bin",
        }
        event.update(file_event)
        files.append(event)
    return sorted(files, key=lambda row: row.get("timestamp_utc") or "")


def file_event_family(direction: str) -> str:
    if direction.startswith("download"):
        return "download"
    if direction.startswith("upload"):
        return "upload"
    return "file_indicator"


def file_events_match(existing: dict[str, Any], event: dict[str, Any], window_seconds: int = 600) -> bool:
    if str(existing.get("beacon_id") or "") != str(event.get("beacon_id") or ""):
        return False
    existing_family = file_event_family(str(existing.get("direction") or ""))
    event_family = file_event_family(str(event.get("direction") or ""))
    if existing_family != event_family and {existing_family, event_family} != {"upload", "file_indicator"}:
        return False
    gap = seconds_between(existing.get("timestamp_utc"), event.get("timestamp_utc"))
    if gap is not None and gap > window_seconds:
        return False

    existing_hash = str(existing.get("file_hash") or "")
    event_hash = str(event.get("file_hash") or "")
    if existing_hash and event_hash and existing_hash == event_hash:
        return True

    existing_name = str(existing.get("file_name") or "").lower()
    event_name = str(event.get("file_name") or "").lower()
    if existing_name and event_name and existing_name == event_name:
        return True

    for field_name in ("source_path", "destination_path"):
        existing_path = str(existing.get(field_name) or "").lower()
        event_path = str(event.get(field_name) or "").lower()
        if existing_path and event_path and existing_path == event_path:
            return True
    return False


def merge_file_event(existing: dict[str, Any], event: dict[str, Any]) -> None:
    timestamp = str(event.get("timestamp_utc") or "")
    if timestamp:
        if not existing.get("first_seen_utc") or timestamp < existing["first_seen_utc"]:
            existing["first_seen_utc"] = timestamp
            existing["timestamp_utc"] = timestamp
        if not existing.get("last_seen_utc") or timestamp > existing["last_seen_utc"]:
            existing["last_seen_utc"] = timestamp

    direction = str(event.get("direction") or "")
    if direction.endswith("_request"):
        existing["request_time_utc"] = append_unique(existing.get("request_time_utc"), timestamp, "; ")
    elif direction == "upload":
        existing["confirmed_time_utc"] = append_unique(existing.get("confirmed_time_utc"), timestamp, "; ")
    elif direction == "file_indicator":
        existing["indicator_time_utc"] = append_unique(existing.get("indicator_time_utc"), timestamp, "; ")
    elif direction == "download_started":
        existing["started_time_utc"] = append_unique(existing.get("started_time_utc"), timestamp, "; ")
    elif direction == "download_complete":
        existing["complete_time_utc"] = append_unique(existing.get("complete_time_utc"), timestamp, "; ")

    for field_name in (
        "computer",
        "internal_ip",
        "external_ip",
        "user",
        "process",
        "file_name",
        "file_hash",
        "file_size",
        "source_path",
        "destination_path",
        "command",
    ):
        if not existing.get(field_name) and event.get(field_name):
            existing[field_name] = event[field_name]

    existing["description"] = append_unique(existing.get("description"), event.get("description"))
    existing["source_event_type"] = append_unique(existing.get("source_event_type"), event.get("source_event_type"), "; ")
    existing["source_file"] = append_unique(existing.get("source_file"), event.get("source_file"), "; ")


def build_files(
    archives: list[dict[str, Any]],
    sessions_by_id: dict[str, dict[str, Any]],
    c2_by_bid: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    grouped: list[dict[str, Any]] = []
    for event in raw_file_events(archives, sessions_by_id, c2_by_bid):
        family = file_event_family(str(event.get("direction") or ""))
        group = None
        for candidate in reversed(grouped):
            if file_events_match(candidate, event):
                group = candidate
                break
        if group is None:
            group = {
                "timestamp_utc": event.get("timestamp_utc", ""),
                "first_seen_utc": event.get("timestamp_utc", ""),
                "last_seen_utc": event.get("timestamp_utc", ""),
                "direction": family,
                "beacon_id": event.get("beacon_id", ""),
            }
            grouped.append(group)
        merge_file_event(group, event)

        if family == "download":
            group["direction"] = "download"
        elif family == "upload":
            group["direction"] = "upload"
        elif group.get("direction") != "upload":
            group["direction"] = "file_indicator"

    return sorted(grouped, key=lambda row: row.get("timestamp_utc") or "")


def build_victims(
    sessions: list[dict[str, Any]],
    beacons: list[dict[str, Any]],
    archives: list[dict[str, Any]],
    c2_by_bid: dict[str, dict[str, Any]],
    commands: list[dict[str, Any]],
    files: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}

    def ensure(beacon_id: str) -> dict[str, Any]:
        if beacon_id not in by_id:
            by_id[beacon_id] = {
                "beacon_id": beacon_id,
                "source_files": set(),
                "child_beacon_ids": set(),
                "checkin_count": 0,
                "checkin_bytes_sent": 0,
                "command_count": 0,
                "shell_command_count": 0,
                "upload_count": 0,
                "download_count": 0,
            }
        return by_id[beacon_id]

    def touch_time(victim: dict[str, Any], timestamp: str) -> None:
        if not timestamp:
            return
        if not victim.get("first_seen_utc") or timestamp < victim["first_seen_utc"]:
            victim["first_seen_utc"] = timestamp
        if not victim.get("last_seen_utc") or timestamp > victim["last_seen_utc"]:
            victim["last_seen_utc"] = timestamp

    for row in sessions:
        beacon_id = str(row.get("id") or row.get("_key") or "")
        if not beacon_id:
            continue
        victim = ensure(beacon_id)
        ctx = session_context(row, c2_by_bid)
        c2 = c2_by_bid.get(beacon_id, {})
        opened = row.get("opened_utc") or epoch_ms_to_iso(row.get("opened"))
        victim.update(
            {
                "parent_beacon_id": ctx["parent_beacon_id"],
                "session_type": ctx["session_type"],
                "opened_utc": opened,
                "alive": row.get("alive", ""),
                "listener": ctx["listener"],
                "c2_endpoint": ctx["c2_endpoint"],
                "c2_proto": c2.get("proto", ""),
                "c2_domains": c2.get("domains", ""),
                "c2_port": c2.get("port", ""),
                "computer": ctx["computer"],
                "internal_ip": ctx["internal_ip"],
                "external_ip": ctx["external_ip"],
                "host": ctx["host"],
                "user": ctx["user"],
                "process": ctx["process"],
                "pid": ctx["pid"],
                "os": ctx["os"],
                "arch": row.get("arch", ""),
                "barch": row.get("barch", ""),
                "ver": row.get("ver", ""),
            }
        )
        victim["source_files"].add(row.get("_source_relpath") or row.get("_source_file") or "sessions.bin")
        touch_time(victim, opened)
        last = row.get("last_utc") or epoch_ms_to_iso(row.get("last"))
        if last and not last.startswith("1970-01-01"):
            touch_time(victim, last)

    for row in beacons:
        beacon_id = str(row.get("id") or row.get("_key") or "")
        if not beacon_id:
            continue
        victim = ensure(beacon_id)
        ctx = session_context(row, c2_by_bid)
        victim.update(
            {
                "parent_beacon_id": victim.get("parent_beacon_id") or ctx["parent_beacon_id"],
                "session_type": victim.get("session_type") or ctx["session_type"],
                "alive": row.get("alive", victim.get("alive", "")),
                "listener": victim.get("listener") or ctx["listener"],
                "c2_endpoint": victim.get("c2_endpoint") or ctx["c2_endpoint"],
                "computer": victim.get("computer") or ctx["computer"],
                "internal_ip": victim.get("internal_ip") or ctx["internal_ip"],
                "external_ip": victim.get("external_ip") or ctx["external_ip"],
                "host": victim.get("host") or ctx["host"],
                "user": victim.get("user") or ctx["user"],
                "process": victim.get("process") or ctx["process"],
                "pid": victim.get("pid") or ctx["pid"],
                "barch": victim.get("barch") or row.get("barch", ""),
                "ver": victim.get("ver") or row.get("ver", ""),
            }
        )
        victim["source_files"].add(row.get("_source_relpath") or row.get("_source_file") or "beacons.bin")
        touch_time(victim, row.get("last_utc") or epoch_ms_to_iso(row.get("last")))

    for row in archives:
        bid = str(row.get("bid") or "")
        if not bid:
            continue
        victim = ensure(bid)
        timestamp = row.get("when_utc") or epoch_ms_to_iso(row.get("when"))
        touch_time(victim, timestamp)
        victim["source_files"].add(row.get("_source_relpath") or row.get("_source_file") or "archives.bin")
        if row.get("type") == "checkin":
            victim["checkin_count"] += 1
            victim["last_checkin_utc"] = timestamp
            match = CHECKIN_BYTES_RE.search(str(row.get("data") or ""))
            if match:
                victim["checkin_bytes_sent"] += int(match.group("bytes"))

    for row in commands:
        bid = str(row.get("beacon_id") or "")
        if not bid:
            continue
        victim = ensure(bid)
        victim["command_count"] += 1
        if row.get("shell_command"):
            victim["shell_command_count"] += 1

    for row in files:
        bid = str(row.get("beacon_id") or "")
        if not bid:
            continue
        victim = ensure(bid)
        direction = str(row.get("direction") or "")
        if direction.startswith("upload"):
            victim["upload_count"] += 1
        if direction.startswith("download"):
            victim["download_count"] += 1

    for victim in by_id.values():
        parent_id = str(victim.get("parent_beacon_id") or "")
        if parent_id and parent_id in by_id:
            by_id[parent_id]["child_beacon_ids"].add(str(victim["beacon_id"]))

    rows: list[dict[str, Any]] = []
    for victim in by_id.values():
        new_row = dict(victim)
        new_row["child_beacon_ids"] = "; ".join(sorted(victim["child_beacon_ids"]))
        new_row["source_files"] = "; ".join(sorted(victim["source_files"]))
        rows.append(new_row)
    return sorted(rows, key=lambda row: (row.get("first_seen_utc") or "", row.get("beacon_id") or ""))


def build_timeline(
    archives: list[dict[str, Any]],
    sessions: list[dict[str, Any]],
    beacons: list[dict[str, Any]],
    c2_by_bid: dict[str, dict[str, Any]],
    commands: list[dict[str, Any]],
    files: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    timeline: list[dict[str, Any]] = []
    sessions_by_id = {str(row.get("id") or row.get("_key")): row for row in sessions}
    command_keys = {(row.get("timestamp_utc"), row.get("beacon_id"), row.get("command")) for row in commands}
    file_keys = {
        (row.get("timestamp_utc"), row.get("beacon_id"), row.get("source_event_type"), row.get("description"))
        for row in files
    }

    for row in sessions:
        bid = str(row.get("id") or row.get("_key") or "")
        ctx = session_context(row, c2_by_bid)
        timestamp = row.get("opened_utc") or epoch_ms_to_iso(row.get("opened"))
        if not timestamp:
            continue
        timeline.append(
            merge_context(
                {
                    "timestamp_utc": timestamp,
                    "event_type": "session_opened",
                    "description": f"{ctx['session_type']} opened on {ctx['computer'] or ctx['host']} as {ctx['user']}",
                    "source_file": row.get("_source_relpath") or row.get("_source_file") or "sessions.bin",
                    "source_event_type": "session",
                    "event_time_ms": row.get("opened", ""),
                },
                ctx,
            )
        )

    for row in beacons:
        bid = str(row.get("id") or row.get("_key") or "")
        ctx = session_context(row, c2_by_bid)
        timestamp = row.get("last_utc") or epoch_ms_to_iso(row.get("last"))
        if not timestamp:
            continue
        timeline.append(
            merge_context(
                {
                    "timestamp_utc": timestamp,
                    "event_type": "beacon_last_seen",
                    "description": f"beacon last seen on {ctx['computer'] or ctx['host']} as {ctx['user']}",
                    "source_file": row.get("_source_relpath") or row.get("_source_file") or "beacons.bin",
                    "source_event_type": "beacon",
                    "event_time_ms": row.get("last", ""),
                },
                ctx,
            )
        )

    for row in archives:
        event_type = str(row.get("type") or "")
        if event_type not in {"beacon_initial", "ssh_initial"}:
            continue
        bid = str(row.get("bid") or "")
        ctx = session_context(sessions_by_id.get(bid, {"id": bid}), c2_by_bid)
        timestamp = row.get("when_utc") or epoch_ms_to_iso(row.get("when"))
        timeline.append(
            merge_context(
                {
                    "timestamp_utc": timestamp,
                    "event_type": event_type,
                    "description": row.get("data", ""),
                    "source_file": row.get("_source_relpath") or row.get("_source_file") or "archives.bin",
                    "source_event_type": event_type,
                    "event_time_ms": row.get("when", ""),
                    "tactic": row.get("tactic", ""),
                },
                ctx,
            )
        )

    for row in commands:
        key = (row.get("timestamp_utc"), row.get("beacon_id"), row.get("command"))
        if key not in command_keys:
            continue
        timeline.append(
            {
                "timestamp_utc": row.get("timestamp_utc", ""),
                "event_type": "command",
                "beacon_id": row.get("beacon_id", ""),
                "parent_beacon_id": row.get("parent_beacon_id", ""),
                "session_type": row.get("session_type", ""),
                "computer": row.get("computer", ""),
                "internal_ip": row.get("internal_ip", ""),
                "external_ip": row.get("external_ip", ""),
                "user": row.get("user", ""),
                "process": row.get("process", ""),
                "pid": row.get("pid", ""),
                "listener": row.get("listener", ""),
                "c2_endpoint": row.get("c2_endpoint", ""),
                "command": row.get("command", ""),
                "shell_command": row.get("shell_command", ""),
                "description": row.get("command", ""),
                "source_file": row.get("source_file", ""),
                "source_event_type": row.get("source_event_type", ""),
            }
        )

    for row in files:
        key = (row.get("timestamp_utc"), row.get("beacon_id"), row.get("source_event_type"), row.get("description"))
        if key not in file_keys:
            continue
        timeline.append(
            {
                "timestamp_utc": row.get("timestamp_utc", ""),
                "event_type": "file",
                "beacon_id": row.get("beacon_id", ""),
                "computer": row.get("computer", ""),
                "internal_ip": row.get("internal_ip", ""),
                "external_ip": row.get("external_ip", ""),
                "user": row.get("user", ""),
                "process": row.get("process", ""),
                "file_direction": row.get("direction", ""),
                "file_name": row.get("file_name", ""),
                "file_hash": row.get("file_hash", ""),
                "file_size": row.get("file_size", ""),
                "source_path": row.get("source_path", ""),
                "destination_path": row.get("destination_path", ""),
                "command": row.get("command", ""),
                "description": row.get("description", ""),
                "source_file": row.get("source_file", ""),
                "source_event_type": row.get("source_event_type", ""),
            }
        )

    return sorted(timeline, key=lambda row: (row.get("timestamp_utc") or "", row.get("event_type") or ""))


def clean_output_dir(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    for csv_file in output.glob("*.csv"):
        if csv_file.is_file():
            csv_file.unlink()


def parse_bins(root: Path, output: Path, include_control: bool = False, no_clean: bool = False) -> dict[str, int]:
    root = root.resolve()
    output = output.resolve()
    if no_clean:
        output.mkdir(parents=True, exist_ok=True)
    else:
        clean_output_dir(output)

    rows_by_stem, errors = load_bins(root)
    sessions = rows_by_stem.get("sessions", [])
    beacons = rows_by_stem.get("beacons", [])
    archives = rows_by_stem.get("archives", [])
    c2info = rows_by_stem.get("c2info", [])
    c2_by_bid = {str(row.get("bid") or row.get("_key")): row for row in c2info}
    sessions_by_id = {str(row.get("id") or row.get("_key")): row for row in sessions}

    commands = build_commands(archives, sessions_by_id, c2_by_bid, include_control)
    files = build_files(archives, sessions_by_id, c2_by_bid)
    victims = build_victims(sessions, beacons, archives, c2_by_bid, commands, files)
    timeline = build_timeline(archives, sessions, beacons, c2_by_bid, commands, files)

    write_csv(output / "timeline.csv", timeline, TIMELINE_COLUMNS)
    write_csv(output / "commands.csv", commands, COMMAND_COLUMNS)
    write_csv(output / "files.csv", files, FILE_COLUMNS)
    write_csv(output / "victims.csv", victims, VICTIM_COLUMNS)
    if errors:
        write_csv(output / "load_errors.csv", errors, ["file", "source_relpath", "error_type", "error"])

    return {
        "bin_files": len(list(root.rglob("*.bin"))),
        "load_errors": len(errors),
        "timeline": len(timeline),
        "commands": len(commands),
        "files": len(files),
        "victims": len(victims),
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse Cobalt Strike TeamServer .bin files into concise CSVs.")
    parser.add_argument("directory", nargs="?", default=".", help="Directory containing Cobalt Strike .bin files.")
    parser.add_argument("-o", "--output", default="cs_report", help="Output directory. Default: cs_report")
    parser.add_argument(
        "--include-control-commands",
        action="store_true",
        help="Include sleep/become-interactive control commands in commands.csv and timeline.csv.",
    )
    parser.add_argument(
        "--no-clean",
        action="store_true",
        help="Do not remove existing CSV files from the output directory before writing.",
    )
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    counts = parse_bins(
        Path(args.directory),
        Path(args.output),
        include_control=args.include_control_commands,
        no_clean=args.no_clean,
    )
    print("[+] Parsed Cobalt Strike .bin files")
    for key, value in counts.items():
        print(f"    {key}: {value}")
    print(f"[+] Concise CSV report written to: {Path(args.output).resolve()}")


if __name__ == "__main__":
    main()
