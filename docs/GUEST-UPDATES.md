# Proxmox guest update report

An active timer tells you a job is scheduled. The guest's last result tells you whether it finished. This optional Python tool checks both for Linux containers and VMs. It reads existing update records, prints a summary and can track which failures have already been reported. It never installs packages, schedules an update, wakes a machine or sends mail.

## What the guest must provide

The tool expects a job that atomically writes a small UTF-8 file at `/var/lib/guest-security-update/status` and optionally saves the most recent failed run as `last-failure` in the same directory. These are custom records. A stock Proxmox or unattended-upgrades installation needs an adapter to produce them. A missing record stays visible as missing.

```text
mode=live
status=updates-applied
started_utc=2025-05-03T09:00:00Z
finished_utc=2025-05-03T09:01:00Z
changed=example-library=2.1
held=example-driver
deferred=
remaining_all_origins=
```

Use UTC timestamps and one key per line. Supported results are `updates-applied`, `no-applicable-updates`, `refresh-failed`, `upgrade-failed`, `completion-unverified` and `in-progress`. Set `finished_utc=-` while running. An optional `detail` may contain a short lowercase reason code. Package fields accept space-separated entries, an empty value for zero or `unknown`. The collector counts entries in the guest and sends at most 20 examples per field.

## Collect and render

Keep a private inventory outside the repository. In this synthetic example, each key represents one Proxmox node. Each node may reuse the same guest IDs. Supply the actual Proxmox guest name and type. The collector skips guests whose ID, type or name fails to match.

```json
{
  "east": [
    {"vmid": 501, "kind": "qemu", "name": "demo-api", "schedule": "09:00"},
    {"vmid": 502, "kind": "lxc", "name": "demo-worker", "schedule": "09:10", "grace_minutes": 30}
  ]
}
```

The default timer is `guest-security-update.timer`. Use the optional `timer` field for another systemd timer. The default grace period is 10 minutes. Use `AI_MONITOR_TIMEZONE` for the expected schedule and display times. The standalone script defaults to UTC. Render after the daily window on the same local date.

Run collection on the intended Proxmox node with an authorized account that can read inventory and execute the fixed read-only check through `pct exec` or the QEMU guest agent. Guests need Bash, awk, GNU core utilities and systemd for timer status. Run from a trusted checkout and keep the inventory and snapshot directory private. Snapshots include guest names and package examples.

```bash
umask 077
mkdir -p private/snapshots
python3 -I src/guest_security_report.py collect --inventory private/guests.json \
  --site east --node example-node --output private/snapshots/east.json
python3 -I src/guest_security_report.py render --inventory private/guests.json \
  --snapshots private/snapshots
```

For multiple nodes, bring the site-named snapshots together through your existing private transfer process. The renderer can run without Proxmox access. Missing, mismatched or stale snapshots produce an explicit warning in the daily output. Snapshots expire after 35 minutes by default. Use `--max-snapshot-minutes` to match your collection interval. The renderer works separately from the dashboard, Ollama and Gmail.

## Optional failure tracking

Add `--failures --seen private/seen.json --pending private/pending.json` to the render command to print only recent refresh or upgrade failures. It checks the most recent failure per guest within 48 hours. An empty alert list can also mean that snapshots were unavailable, so check the daily summary for missing coverage.

After successful delivery by your own process, run the following command with the same paths. Keep one delivery cycle active at a time. If delivery fails, leave the event unacknowledged for the next check.

```bash
python3 -I src/guest_security_report.py ack --seen private/seen.json --pending private/pending.json
```

To try the flow without any infrastructure, run `python3 tests/test_guest_security_report.py`. The tests simulate Proxmox, including a guest with thousands of held packages and a failed run that reappears until acknowledged.
