#!/usr/bin/env python3
"""Collect Proxmox guest update results and render a mail body. Never sends mail."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from zoneinfo import ZoneInfo


ZONE = ZoneInfo(os.environ.get("AI_MONITOR_TIMEZONE", "UTC"))


@dataclass(frozen=True)
class Target:
    vmid: int
    kind: str
    name: str
    schedule: str
    grace_minutes: int = 10
    timer: str = "guest-security-update.timer"

    def __post_init__(self):
        if type(self.vmid) is not int or not 100 <= self.vmid <= 999999999:
            raise ValueError("invalid VM ID")
        if self.kind not in ("qemu", "lxc") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", self.name):
            raise ValueError("invalid guest identity")
        if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", self.schedule):
            raise ValueError("expected HH:MM local time")
        if type(self.grace_minutes) is not int or not 1 <= self.grace_minutes <= 1440:
            raise ValueError("invalid grace period")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,100}[.]timer", self.timer):
            raise ValueError("invalid timer name")


def targets(path):
    data = read_json(path)
    if not isinstance(data, dict) or not data:
        raise ValueError("expected inventory by site")
    sites = {}
    for site, rows in data.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", site) or not isinstance(rows, list) or not rows:
            raise ValueError("invalid inventory site")
        hosts = [Target(**row) for row in rows]
        if len({host.vmid for host in hosts}) != len(hosts):
            raise ValueError("duplicate guest ID")
        sites[site] = hosts
    return sites


RESULTS = {
    "updates-applied": "Updates applied",
    "no-applicable-updates": "No applicable security updates",
    "refresh-failed": "Repository refresh failed",
    "upgrade-failed": "Update failed",
    "completion-unverified": "Completion unverified",
    "in-progress": "Update in progress",
}
FAILURES = {"refresh-failed", "upgrade-failed"}
PACKAGE_KEYS = ("changed", "held", "deferred", "remaining_all_origins")
PACKAGE_SAMPLE_LIMIT = 20
FETCH = r'''
set -o pipefail
report_packages() {
    LC_ALL=C awk -v limit="$2" '
        /^(changed|held|deferred|remaining_all_origins)=/ {
            equals = index($0, "=")
            key = substr($0, 1, equals - 1)
            value = substr($0, equals + 1)
            if (value == "unknown") { print; next }
            item_count = split(value, items, /[[:space:]]+/)
            count = 0
            sample = ""
            valid = 1
            for (i = 1; i <= item_count; i++) {
                item = items[i]
                if (item == "") continue
                if (length(item) > 255 || item !~ /^[A-Za-z0-9][A-Za-z0-9.+~:=-]*$/) {
                    valid = 0
                    break
                }
                count++
                if (count <= limit && length(sample) + length(item) + 1 <= 2048) {
                    sample = sample (sample == "" ? "" : " ") item
                }
            }
            if (valid) {
                print key "=" sample
                printf "%s_count=%d\n", key, count
            } else {
                print key "=unknown"
            }
            next
        }
        /^(mode|started_utc|finished_utc|status|detail)=/ { print }
    ' "$1"
}
for name in status last-failure; do
    file=/var/lib/guest-security-update/$name
    if [ -L "$file" ] || { [ -e "$file" ] && [ ! -f "$file" ]; }; then
        printf 'invalid\n'
    elif [ -f "$file" ]; then
        if encoded=$(report_packages "$file" "$2" | head -c 16385 | base64 -w0); then
            printf 'data %s\n' "$encoded"
        else
            printf 'invalid\n'
        fi
    else
        printf 'absent\n'
    fi
done
if [ -e /run/reboot-required ]; then
    printf 'required\n'
else
    printf 'no-indicator\n'
fi
if [ -n "${1-}" ] && command -v systemctl >/dev/null; then
    systemctl show --no-pager -p LoadState -p ActiveState -p UnitFileState -- "$1" 2>/dev/null || :
fi
'''


def now_utc():
    return datetime.now(timezone.utc)


def stamp(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value):
        raise ValueError("invalid UTC timestamp")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def local_time(moment):
    return moment.astimezone(ZONE).strftime("%Y-%m-%d %H:%M %Z")


def atomic_json(path, data):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix="." + path.name + ".", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(data, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def read_json(path, limit=524288):
    with path.open("r", encoding="utf-8") as handle:
        payload = handle.read(limit + 1)
    if len(payload) > limit:
        raise ValueError("oversized data file")
    return json.loads(payload)


def command(args):
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=18, check=True)
    return result.stdout


def validate_status(values, moment):
    if not isinstance(values, dict) or values.get("mode") != "live":
        raise ValueError("invalid update mode")
    status = values.get("status")
    if not isinstance(status, str) or status not in RESULTS:
        raise ValueError("unrecognized update result")
    started = instant(values.get("started_utc"))
    finished = values.get("finished_utc")
    if started > moment + timedelta(minutes=5):
        raise ValueError("future update timestamp")
    if status == "in-progress":
        if finished != "-":
            raise ValueError("unexpected in-progress finish time")
    elif not started <= instant(finished) <= moment + timedelta(minutes=5):
        raise ValueError("invalid finish time")
    detail = values.get("detail", "")
    output = {"mode": "live", "status": status, "started_utc": stamp(started), "finished_utc": finished}
    if isinstance(detail, str) and re.fullmatch(r"[a-z0-9-]{1,80}", detail):
        output["detail"] = detail
    for key in PACKAGE_KEYS:
        value = values.get(key, "unknown")
        output[key] = "unknown"
        if not isinstance(value, str) or value == "unknown" or len(value) > 16384:
            continue
        parts = value.split()
        if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+~:=-]{0,254}", part) for part in parts):
            continue
        count_key = key + "_count"
        count = values.get(count_key, len(parts))
        if isinstance(count, str) and re.fullmatch(r"[0-9]{1,9}", count):
            count = int(count)
        if type(count) is not int or not len(parts) <= count <= 999999999 or bool(parts) != bool(count):
            continue
        output[key] = " ".join(parts[:PACKAGE_SAMPLE_LIMIT])
        output[count_key] = count
    return output


def parse_record(line, moment):
    if line == "absent":
        return None
    if not line.startswith("data "):
        raise ValueError("unreadable status record")
    payload = base64.b64decode(line[5:], validate=True)
    if len(payload) > 16384:
        raise ValueError("oversized status record")
    values = {}
    for entry in payload.decode("utf-8").splitlines():
        key, separator, value = entry.partition("=")
        if not separator or key in values:
            raise ValueError("malformed status record")
        values[key] = value
    return validate_status(values, moment)


def collect_guest(target, resources):
    guest_id, kind, name = target.vmid, target.kind, target.name
    guest = resources.get(str(guest_id), {})
    row = {"power": "unknown", "source": "inventory-missing"}
    if guest.get("type") != kind or guest.get("name") != name:
        return str(guest_id), row
    power = guest.get("status")
    if power in ("running", "stopped", "paused", "suspended"):
        row["power"] = power
    if power != "running":
        return str(guest_id), row
    expected_timer = target.timer
    guest_args = ["/bin/bash", "-c", FETCH, "guest-security-report", expected_timer, str(PACKAGE_SAMPLE_LIMIT)]
    try:
        if kind == "lxc":
            output = command(["pct", "exec", str(guest_id), "--", *guest_args])
        else:
            result = json.loads(command(["qm", "guest", "exec", str(guest_id), "--timeout", "10", "--", *guest_args]))
            if result.get("exited") != 1 or result.get("exitcode") != 0 or result.get("out-truncated"):
                raise ValueError("guest command did not complete")
            output = result.get("out-data", "")
        current, last_failure, reboot, *timer_properties = output.splitlines()
        row["source"] = "read"
        if reboot in ("required", "no-indicator"):
            row["reboot"] = reboot
        properties = dict(line.split("=", 1) for line in timer_properties if "=" in line)
        if properties.get("LoadState") == "not-found":
            row["timer"] = "absent"
        elif properties.get("LoadState") == "loaded":
            row["timer"] = "active" if properties.get("ActiveState") == "active" else "inactive"
            if properties.get("UnitFileState") in ("disabled", "masked", "masked-runtime"):
                row["timer_boot"] = "disabled"
        for key, line in (("result", current), ("last_failure", last_failure)):
            try:
                row[key] = parse_record(line, now_utc())
            except (ValueError, TypeError):
                row[key + "_invalid"] = True
    except (subprocess.SubprocessError, OSError, ValueError, TypeError, AttributeError):
        row["source"] = "guest-unreachable"
    return str(guest_id), row


def collect(args):
    selected = targets(args.inventory)[args.site]
    inventory = json.loads(command(["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"]))
    if not isinstance(inventory, list):
        raise ValueError("invalid Proxmox inventory")
    resources = {str(entry.get("vmid")): entry for entry in inventory
                 if isinstance(entry, dict) and entry.get("node") == args.node}
    if not resources:
        raise ValueError("no guest inventory for the specified node")
    with ThreadPoolExecutor(max_workers=4) as executor:
        rows = dict(executor.map(lambda target: collect_guest(target, resources), selected))
    for target in selected:
        rows[str(target.vmid)].update(name=target.name, kind=target.kind)
    atomic_json(args.output, {"site": args.site, "collected_utc": stamp(now_utc()), "rows": rows})


def snapshot(path, site, moment, max_age):
    if path is None:
        return {}, "snapshot path unavailable"
    try:
        payload = read_json(path)
        collected = instant(payload["collected_utc"])
        if payload["site"] != site or not isinstance(payload["rows"], dict):
            return {}, "snapshot site or format invalid"
    except FileNotFoundError:
        return {}, "snapshot missing"
    except (OSError, ValueError, KeyError, TypeError):
        return {}, "snapshot unreadable"
    if collected > moment + timedelta(minutes=5):
        return {}, "snapshot timestamp is in the future"
    if moment - collected > timedelta(minutes=max_age):
        return {}, "snapshot stale since " + local_time(collected)
    return payload["rows"], "collected " + local_time(collected)


def record_from(row, key, moment):
    try:
        return validate_status(row.get(key), moment)
    except (ValueError, TypeError):
        return None


def due_at(schedule, moment):
    hour, minute = map(int, schedule.split(":"))
    return moment.astimezone(ZONE).replace(hour=hour, minute=minute, second=0, microsecond=0)


def packages(result):
    labels = ("Applied changes", "Held", "Deferred", "Remaining (all configured origins)")
    for key, label in zip(PACKAGE_KEYS, labels):
        value = result[key]
        if not value:
            continue
        tokens = value.split()
        count = result.get(key + "_count")
        if count is None:
            print(f"    {label}: unknown")
            continue
        remaining = count - len(tokens)
        suffix = f" (+{remaining} more)" if remaining else ""
        print(f"    {label} ({count}): {' '.join(tokens)}{suffix}")


def show_daily(target, row, moment):
    guest_id, kind, name, schedule = target.vmid, target.kind, target.name, target.schedule
    kind_label = "CT" if kind == "lxc" else "VM"
    prefix = f"  {kind_label} {guest_id} {name}"
    result = record_from(row, "result", moment)
    reboot = " | reboot required" if row.get("reboot") == "required" else ""
    fresh = False
    expected = due_at(schedule, moment)
    deadline = expected + timedelta(minutes=target.grace_minutes)
    if row.get("power") in ("stopped", "paused", "suspended"):
        summary = f"Offline ({row['power']})"
    elif row.get("source") != "read":
        summary = "Inaccessible (guest command failed)" if row.get("source") == "guest-unreachable" else "Unknown (no current inventory)"
    elif result is None:
        if row.get("result_invalid") is True:
            summary = "Unverified (unreadable update record)"
        elif row.get("timer") == "absent":
            summary = "No update record (scheduled timer absent)"
        elif row.get("timer") == "inactive":
            summary = "No update record (scheduled timer inactive)"
        elif moment < deadline:
            summary = "No record yet (scheduled window pending)"
        elif row.get("timer") != "active":
            summary = "No update record (scheduled timer unverified)"
        else:
            summary = "Missed scheduled run (no report)"
    else:
        started = instant(result["started_utc"])
        fresh = started >= expected
        summary = RESULTS[result["status"]]
        if result["status"] == "in-progress" and moment - started > timedelta(minutes=90):
            summary = "Completion unverified (run has not recorded an outcome)"
        if not fresh:
            if row.get("timer") in ("absent", "inactive"):
                summary = "Previous result: " + summary
            elif moment < deadline:
                summary = "Scheduled window pending | previous result: " + summary
            elif row.get("timer") != "active":
                summary = "Scheduled timer unverified | previous result: " + summary
            else:
                summary = "Missed scheduled run | previous result: " + summary
        when = started if result["finished_utc"] == "-" else instant(result["finished_utc"])
        summary += " at " + local_time(when)
        if result.get("detail") and result["status"] in FAILURES | {"completion-unverified"}:
            summary += f" ({result['detail']})"
        if row.get("timer") in ("absent", "inactive"):
            summary += " | scheduled timer " + row["timer"]
        elif row.get("timer_boot") == "disabled":
            summary += " | scheduled timer disabled at boot"
    print(f"{prefix} | {summary}{reboot}")
    if fresh and result is not None:
        packages(result)


def fail_record(row, moment):
    records = [record_from(row, key, moment) for key in ("last_failure", "result")]
    failures = [record for record in records if record is not None and record["status"] in FAILURES]
    return max(failures, key=lambda record: record["finished_utc"], default=None)


def failure_ids(path, *, required=False):
    try:
        values = read_json(path, 262144)
    except FileNotFoundError:
        if required:
            raise
        return set()
    if not isinstance(values, list) or any(not isinstance(value, str) or len(value) > 128 for value in values):
        raise ValueError("invalid failure acknowledgement file")
    return set(values)


def render(args):
    moment = now_utc()
    seen = failure_ids(args.seen) if args.failures else set()
    event_ids = []
    messages = []
    if not args.failures:
        print(f"Linux guest security update status | {local_time(moment)}")
    for site, hosts in targets(args.inventory).items():
        rows, state = snapshot(args.snapshots / (site + ".json"), site, moment, args.max_snapshot_minutes)
        if not args.failures:
            print(f"\n{site.title()} | {state}")
        for target in hosts:
            guest_id, kind, name = target.vmid, target.kind, target.name
            row = rows.get(str(guest_id), {})
            if not isinstance(row, dict) or row.get("name") != name or row.get("kind") != kind:
                row = {}
            if not args.failures:
                show_daily(target, row, moment)
                continue
            failure = fail_record(row, moment)
            if failure is None:
                continue
            finished = instant(failure["finished_utc"])
            if finished < moment - timedelta(hours=args.failure_lookback_hours):
                continue
            event_id = f"{site}/{kind}/{guest_id}/{failure['status']}/{failure['finished_utc']}"
            if event_id in seen:
                continue
            event_ids.append(event_id)
            detail = failure.get("detail", "unspecified")
            messages.append(f"{site.title()} {'CT' if kind == 'lxc' else 'VM'} {guest_id} {name} | "
                            f"{RESULTS[failure['status']]} at {local_time(finished)} ({detail})")
    if args.failures:
        atomic_json(args.pending, event_ids)
        if messages:
            print("Linux guest security update failure\n")
            print("\n".join(messages))


def acknowledge(args):
    cutoff = stamp(now_utc() - timedelta(days=30))
    combined = failure_ids(args.seen) | failure_ids(args.pending, required=True)
    atomic_json(args.seen, sorted(value for value in combined if value.rsplit("/", 1)[-1] >= cutoff))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collector = commands.add_parser("collect")
    collector.add_argument("--site", required=True)
    collector.add_argument("--inventory", type=Path, required=True)
    collector.add_argument("--node", required=True, help="Exact Proxmox node name")
    collector.add_argument("--output", type=Path, required=True)
    renderer = commands.add_parser("render")
    renderer.add_argument("--inventory", type=Path, required=True)
    renderer.add_argument("--snapshots", type=Path, required=True)
    renderer.add_argument("--max-snapshot-minutes", type=int, default=35)
    renderer.add_argument("--failure-lookback-hours", type=int, default=48)
    renderer.add_argument("--failures", action="store_true")
    renderer.add_argument("--seen", type=Path)
    renderer.add_argument("--pending", type=Path)
    ack = commands.add_parser("ack", help="Remember pending failures after successful mail")
    ack.add_argument("--seen", type=Path, required=True)
    ack.add_argument("--pending", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "render" and args.failures and (args.seen is None or args.pending is None):
        parser.error("--failures requires --seen and --pending")
    if args.command == "render" and (args.max_snapshot_minutes < 1 or not 1 <= args.failure_lookback_hours <= 720):
        parser.error("snapshot age must be positive and failure lookback must be 1 to 720 hours")
    if args.command == "render" and args.failures and args.seen.resolve() == args.pending.resolve():
        parser.error("pending and seen files must differ")
    try:
        {"collect": collect, "render": render, "ack": acknowledge}[args.command](args)
    except (KeyError, TypeError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{args.command} failed ({type(error).__name__}); check paths and permissions\n")


if __name__ == "__main__":
    main()
