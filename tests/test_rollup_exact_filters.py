from contextlib import closing
from pathlib import Path
import importlib.util
import json
import sqlite3
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('daily', ROOT / 'src/daily_report.py')
daily = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daily)

NOW = 1793385000
SOURCE = 'PBX'
registry = {'format_version': 1, 'sites': {
    'home': {'status': 'complete', 'sources': {SOURCE: {'exported_utc': NOW}}},
    'work': {'status': 'complete', 'sources': {SOURCE: {'exported_utc': NOW}}},
}}

with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    history = base / 'events.sqlite'
    with closing(sqlite3.connect(history)) as database, database:
        database.execute('CREATE TABLE events(fingerprint TEXT PRIMARY KEY, site TEXT, source TEXT, '
                         'utcsec INTEGER, r_utcsec INTEGER, first_seen_utc INTEGER, raw_json TEXT)')
        for port, site in ((31000, 'home'), (31001, 'home'), (31002, 'home'), (31000, 'work')):
            raw = dict(host=SOURCE, ip='192.0.2.10', prog='sshd', llevel='info', prio=6,
                       tag='test', msg=f'Connection closed by 192.0.2.5 port {port}')
            database.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',
                             (f'{site}-{port}', site, SOURCE, NOW - 2, NOW - 1, NOW, json.dumps(raw)))
    store = daily.filters.database_path(base)
    daily.filters.initialize(store)
    with patch.object(daily, 'family_rollup', side_effect=lambda raw, message: (message, '', {})):
        prior = daily.collect(history, base, now=NOW, registry=registry)
    target = next(group for group in prior['sites']['home']['groups'] if group['message'].endswith('31000'))
    daily.filters.create(store, 'home', target, now=NOW)
    result = daily.collect(history, base, now=NOW, registry=registry)
    home = result['sites']['home']
    assert home['suppressed_records'] == 1 and home['groups_total'] == 1
    assert home['suppressed_groups'][0]['id'] == target['id']
    assert home['groups'][0]['count'] == 2 and home['groups'][0]['message_variants'] == 2
    assert home['groups'][0]['varied_fields']['peer_source_port']['examples'] == ['31001', '31002']
    work = result['sites']['work']
    assert work['suppressed_records'] == 0 and work['groups'][0]['count'] == 1
    assert work['groups'][0]['example_message'].endswith('31000')

print('PASS: existing exact filters retain their original records and stay scoped to site and source.')
