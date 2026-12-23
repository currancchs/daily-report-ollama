from datetime import datetime, timedelta
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))

import daily_job as job
import publish_report as publisher
import wake_ollama as wake


URL = '/controls/schedule'
WAKE_AT = datetime(2026, 11, 2, 3, 30, tzinfo=job.ZONE)
BUILD_AT = WAKE_AT.replace(hour=4, minute=0)
SEND_AT = BUILD_AT.replace(hour=5)


class ScheduleForm(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.data = {}
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag in ('input', 'button') and fields.get('name') in ('csrf', 'mode'):
            self.data[fields['name']] = fields['value']


class ReportScheduleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        (self.base / 'schedule').mkdir()

    def scheduled_wake(self, at):
        with patch.object(wake, 'datetime') as clock, patch.object(wake, 'wake') as send_packet, \
             patch.object(sys, 'argv', ['wake_ollama', '--scheduled', '--data-dir', str(self.base)]), \
             patch('builtins.print') as output:
            clock.now.return_value = at
            self.assertEqual(wake.main(), 0)
        return json.loads(output.call_args.args[0])['status'], send_packet

    def test_schedule_form_pauses_and_resumes_through_dispatcher(self):
        from werkzeug.test import Client
        from werkzeug.wrappers import Response
        import report_web as web

        host = web.publisher.SETTINGS['viewer_origin']
        client = Client(web.create_dispatcher(base=self.base, secret=b'test-secret' * 4,
                                              clock=lambda: BUILD_AT.timestamp()), Response)
        response = client.get(URL, base_url=host)
        self.assertEqual(response.status_code, 200)
        self.assertIn("frame-ancestors 'self'", response.headers['Content-Security-Policy'])
        self.assertEqual(client.get(URL, base_url='http://other.invalid').status_code, 400)
        form = ScheduleForm(response).data
        self.assertEqual(form['mode'], 'paused')

        response = client.post(URL, data={'mode': 'paused'}, base_url=host, headers={'Origin': host})
        self.assertEqual(response.status_code, 403)
        response = client.post(URL, data=form, base_url=host, headers={'Origin': 'http://other.invalid'})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(job.schedule.status(self.base, BUILD_AT.date()), 'enabled')

        response = client.post(URL, data=form, base_url=host, headers={'Origin': host}, follow_redirects=True)
        self.assertEqual(response.history[0].status_code, 303)
        self.assertEqual(job.schedule.status(self.base, BUILD_AT.date()), 'paused')
        form = ScheduleForm(response).data
        self.assertEqual(form['mode'], 'enabled')

        response = client.post(URL, data=form, base_url=host, headers={'Origin': host}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(ScheduleForm(response).data['mode'], 'paused')
        self.assertEqual(job.schedule.status(self.base, BUILD_AT.date()), 'resuming')
        self.assertEqual(job.schedule.status(self.base, BUILD_AT.date() + timedelta(days=1)), 'enabled')

    def test_paused_and_resuming_skip_scheduled_side_effects(self):
        job.schedule.set_mode(self.base, 'paused', WAKE_AT - timedelta(minutes=1))
        collector = Mock()
        sender = Mock()
        config = self.base / 'unused.json'

        for setting in ('paused', 'resuming'):
            with self.subTest(setting=setting):
                if setting == 'resuming':
                    job.schedule.set_mode(self.base, 'enabled', WAKE_AT)
                status, send_packet = self.scheduled_wake(WAKE_AT)
                self.assertEqual(status, setting)
                send_packet.assert_not_called()
                self.assertEqual(job.build(self.base, now=BUILD_AT.timestamp(), collector=collector), {'phase': setting})
                self.assertEqual(job.send(self.base, config, now=SEND_AT.timestamp(), sender=sender), {'status': setting})
                self.assertFalse((self.base / 'daily').exists())
        collector.assert_not_called()
        sender.assert_not_called()
        next_wake = WAKE_AT + timedelta(days=1)
        (self.base / 'daily' / next_wake.date().isoformat()).mkdir(parents=True)
        status, send_packet = self.scheduled_wake(next_wake)
        self.assertEqual(status, 'wake_packet_sent')
        send_packet.assert_called_once_with()

    def test_already_woken_cycle_can_build_but_does_not_send_when_paused(self):
        folder = self.base / 'daily' / WAKE_AT.date().isoformat()
        folder.mkdir(parents=True)
        job.dashboard_progress.wake_status(folder, 'wake_packet_sent')
        job.schedule.set_mode(self.base, 'paused', WAKE_AT + timedelta(minutes=5))
        collector = Mock()
        checker = Mock()
        with patch.object(job.shutil, 'disk_usage') as usage:
            usage.return_value.free = 10 * 1024 ** 3
            state = job.build(self.base, now=BUILD_AT.timestamp(), collector=collector, checker=checker,
                              maintenance=Mock())
        collector.assert_called_once_with(self.base, folder)
        checker.assert_not_called()
        self.assertEqual(state['phase'], 'failed')  # The fixture supplies no site registry.
        sender = Mock()
        result = job.send(self.base, self.base / 'unused.json', now=SEND_AT.timestamp(), sender=sender)
        self.assertEqual(result, {'status': 'paused'})
        self.assertFalse((folder / 'failure.txt').exists())
        sender.assert_not_called()

    def test_paused_report_still_publishes_pipeline_status(self):
        public = self.base / 'public'
        public.mkdir()
        job.schedule.set_mode(self.base, 'paused', WAKE_AT - timedelta(minutes=1))
        with patch.dict(os.environ, AI_MONITOR_CONTROLS='1'):
            result = publisher.publish(self.base, public, now=SEND_AT.timestamp())

        self.assertEqual(result['status'], 'paused')
        dashboard = (public / 'index.html').read_text(encoding='utf-8')
        pipeline = dashboard[dashboard.index('<h2>Pipeline status</h2>'):dashboard.index('<section id="overview">')]
        self.assertIn('src="/controls/schedule"', pipeline)
        self.assertEqual(pipeline.count('>Paused</span>'), 4)
        self.assertIn('>Unconfirmed</span>', pipeline)
        report = (public / 'report.html').read_text(encoding='utf-8')
        self.assertIn('Daily report paused', report)


if __name__ == '__main__':
    unittest.main()
