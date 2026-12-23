"""Exercise guest update reporting with in-memory command responses only."""
import base64
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import guest_security_report as report


NOW = datetime(2025, 5, 3, 12, tzinfo=timezone.utc)
GUEST = dict(vmid=501, kind='qemu', name='demo-api', schedule='09:00')


def record(**fields):
    values = dict(started_utc='2025-05-03T09:10:00Z', finished_utc='2025-05-03T09:11:00Z',
                  status='no-applicable-updates', mode='live', held='', changed='')
    values.update(fields)
    payload = '\n'.join(f'{k}={v}' for k, v in values.items())
    return 'data ' + base64.b64encode(payload.encode()).decode()


class GuestReportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.path = self.base / 'inventory.json'
        self.path.write_text(json.dumps({'east': [GUEST]}))
        self.inventory = ['--inventory', str(self.path)]
        self.show = ['render', *self.inventory, '--snapshots', str(self.base)]
        self.failure_files = ['--pending', str(self.base / 'pending'), '--seen', str(self.base / 'seen')]
        self.enterContext(patch.object(report, 'now_utc', return_value=NOW))
        self.enterContext(patch.object(report, 'ZONE', timezone.utc))
        self.command = self.enterContext(patch.object(report, 'command', side_effect=AssertionError('unexpected command')))

    def cli(self, *args):
        with patch.object(sys, 'argv', ['report', *args]), redirect_stdout(StringIO()) as output:
            report.main()
        return output.getvalue()

    def collect(self, data, **overrides):
        guest = dict(vmid=501, type='qemu', name='demo-api', node='example', status='running')
        guest.update(overrides)
        self.command.side_effect = [
            json.dumps([guest]),
            json.dumps({'exited': 1, 'exitcode': 0, 'out-data': data + '\nabsent\nrequired\nLoadState=loaded\nActiveState=active\n'})
        ]
        self.cli('collect', *self.inventory, '--site', 'east', '--node', 'example',
                 '--output', str(self.base / 'east.json'))

    def test_package_counts_survive_sampling(self):
        self.collect(record(held=' '.join(f'demo-{i}' for i in range(20)), held_count=2500))
        text = self.cli(*self.show)
        self.assertIn('No applicable security updates', text)
        self.assertIn('reboot required', text)
        self.assertIn('Held (2500)', text)
        self.assertIn('(+2480 more)', text)
        self.assertEqual([call.args[0][0] for call in self.command.call_args_list], ['pvesh', 'qm'])
        invalid = report.parse_record(record(held='foo bar', held_count=1), NOW)
        self.assertEqual(invalid['held'], 'unknown')

    def test_inactive_guest_or_reused_id_is_never_queried(self):
        self.collect('absent', status='stopped')
        self.assertIn('Offline (stopped)', self.cli(*self.show))
        self.collect('absent', name='different-guest')
        self.assertIn('Unknown (no current inventory)', self.cli(*self.show))
        self.assertEqual([call.args[0][0] for call in self.command.call_args_list], ['pvesh', 'pvesh'])

    def test_bad_stale_missing_and_wrong_site_results(self):
        self.assertIn('snapshot missing', self.cli(*self.show))
        self.collect(record(mode='dry-run'))
        self.assertIn('unreadable update record', self.cli(*self.show))
        self.collect('absent')
        self.assertIn('Missed scheduled run', self.cli(*self.show))
        with patch.object(report, 'now_utc', return_value=NOW + timedelta(hours=2)):
            self.assertIn('snapshot stale', self.cli(*self.show))
        self.path.write_text(json.dumps({'west': [GUEST]}))
        (self.base / 'east.json').rename(self.base / 'west.json')
        self.assertIn('snapshot site or format invalid', self.cli(*self.show))

    def test_failure_is_repeatable_until_acknowledged(self):
        self.collect(record(status='refresh-failed'))
        command = [*self.show, '--failures', *self.failure_files]
        first = self.cli(*command)
        self.assertIn('Repository refresh failed', first)
        self.assertEqual(self.cli(*command), first)
        self.cli('ack', *self.failure_files)
        self.assertEqual(self.cli(*command), '')
        self.assertIn('Repository refresh failed', self.cli(*self.show))

    def test_duplicate_ids_and_invalid_settings_rejected(self):
        for rows in ([GUEST, GUEST], [dict(GUEST, schedule='32:00')], [dict(GUEST, timer='-bad.timer')]):
            self.path.write_text(json.dumps({'east': rows}))
            with self.assertRaises(ValueError):
                report.targets(self.path)


if __name__ == '__main__':
    unittest.main()
