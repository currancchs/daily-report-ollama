from contextlib import closing
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('daily', ROOT / 'src/daily_report.py')
daily = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daily)
NOW = 1793385000
PROBE = 'ieee80211_send_probereq: chan=64, v54_ie2_size=15 '
ANNOUNCEMENT = 'INFO (MainThread) [supervisor.resolution.checks.base] Run check for dns_server_failed/dns_server'
SSH = 'Connection closed by 192.0.2.5 port 31000'
ASTERISK = ("WARNING[12345]: pbx_config.c:1894 in pbx_load_config: The use of '_.' for an extension is strongly "
            "discouraged and can have unexpected behavior.  Please use '_X.' instead at line 200 of extensions.conf")
PLEX = 'Nov  9, 2026 03:00:31.726 [123456789] WARN - NAT: PMP, timed out waiting for response.'
OPENVPN = 'udp4:192.0.2.20:61067 peer info: IV_MTU=1600'
SYSTEMD = ' pve-guest-watchdog.service: Consumed 3.160s CPU time, 152.1M memory peak.'
NETSTAT = 'INFO:2026-11-28 03:32:19,260:hass_configurator.configurator:127.0.0.1 - "GET /api/netstat HTTP/1.1" 200 -'
PATCHMON = ('{"time":"2026-11-28T08:40:00.369434427Z","level":"INFO","msg":"patch run cleanup completed",'
            '"version":"2.1.8","port":3000,"stall_min":30}')
SSH_AUTH_ATTEMPT = 'Connection reset by authenticating user root 192.0.2.15 port 50022 [preauth]'
SSH_AUTH_ACCEPTED = 'Accepted publickey for operator from 2001:db8::15 port 50022 ssh2: ED25519 SHA256:example'


def entry(n, message, source='AP', program='kernel', level='warning', site='home'):
    raw = dict(id=n, host=source, ip='192.0.2.10', prog=program, llevel=level,
               prio=level, tag='test', msg=message, utcsec=NOW-60-n, r_utcsec=NOW-59-n)
    return str(n), site, source, raw['utcsec'], raw['r_utcsec'], NOW, json.dumps(raw)


rows = [
    entry(1, '[1787675.097083] ' + PROBE),
    entry(2, '[1787675.097108] ' + PROBE),
    entry(3, '[1787675.097108] ' + PROBE.replace('chan=64', 'chan=136')),
    entry(4, '[1787675.097108] ' + PROBE, source='ap'),
    entry(5, '[1787675.097108] ' + PROBE, level='err'),
    entry(6, '[1787675.097083] ' + PROBE, program='stamgr'),
    entry(7, '[1787675.097108] ' + PROBE, program='stamgr'),
    entry(8, '[123.000001] Error peer 192.0.2.1'),
    entry(9, '[124.000001] Error peer 192.0.2.2'),
    entry(10, '[123.000001] Error code -12'),
    entry(11, '[124.000001] Error code -13'),
    entry(12, ANNOUNCEMENT, source='HA', program='hassio_supervisor', level='info'),
    entry(13, ANNOUNCEMENT.replace('dns_server_failed', 'dns_server_ipv6_error'), source='HA', program='hassio_supervisor', level='info'),
    entry(14, 'ERROR (MainThread) [supervisor.resolution.checks.base] DNS server failed', source='HA', program='hassio_supervisor', level='info'),
    entry(15, ANNOUNCEMENT, source='HA', program='hassio_supervisor', level='warning'),
    entry(16, ANNOUNCEMENT, source='HA', program='other', level='info'),
    entry(17, 'SYSTEM: [Local][Local USB Storage] Failed to start backup task. (The backup destination does not exist.) [Path: usbshare1]',
          source='NAS/syslog', program='Hyper_Backup', level='err', site='work'),
    entry(18, SSH, source='PBX', program='sshd', level='info'),
    entry(19, SSH.replace('31000', '31001'), source='PBX', program='sshd', level='info'),
    entry(20, SSH + ' [preauth]', source='PBX', program='sshd', level='info'),
    entry(21, SSH.replace('192.0.2.5', '192.0.2.6'), source='PBX', program='sshd', level='info'),
    entry(22, SSH, source='PBX', program='sshd', level='err'),
    entry(23, 'error: kex_exchange_identification: Connection closed by remote host', source='PBX', program='sshd', level='err'),
    entry(24, ASTERISK, source='PBX', program='asterisk', level='warning'),
    entry(25, ASTERISK.replace('[12345]', '[23456]').replace('line 200', 'line 201'),
          source='PBX', program='asterisk', level='warning'),
    entry(26, ASTERISK.replace('extensions.conf', '/etc/asterisk/extensions_additional.conf'),
          source='PBX', program='asterisk', level='warning'),
    entry(27, ASTERISK, source='PBX', program='asterisk', level='crit'),
    entry(28, PLEX, source='Plex', program='plex'),
    entry(29, PLEX.replace('.726', '.124').replace('123456789', '987654321'), source='Plex', program='plex'),
    entry(30, PLEX.replace('WARN -', 'ERROR -'), source='Plex', program='plex'),
    entry(31, PLEX.replace('waiting for response', 'waiting for renewal'), source='Plex', program='plex'),
    entry(32, PLEX.replace('123456789', 'unknown'), source='Plex', program='plex'),
    entry(33, OPENVPN, source='VPN', program='openvpn', level='notice', site='work'),
    entry(34, OPENVPN.replace('61067', '62000'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(35, OPENVPN.replace('192.0.2.20', '192.0.2.30'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(36, OPENVPN.replace('1600', '1700'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(37, OPENVPN.replace('IV_MTU', 'IV_PROTO'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(38, OPENVPN, source='VPN', program='openvpn', level='warning', site='work'),
    entry(39, OPENVPN.replace('192.0.2.20', '192.0.2.300'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(40, OPENVPN.replace('61067', '119'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(41, OPENVPN.replace('IV_MTU', 'IV_UNKNOWN'), source='VPN', program='openvpn', level='notice', site='work'),
    entry(42, OPENVPN.replace('peer info: IV_MTU=1600', 'TLS Error: AUTH_FAILED'),
          source='VPN', program='openvpn', level='notice', site='work'),
    entry(43, SYSTEMD, source='PVE', program='systemd', level='info'),
    entry(44, SYSTEMD.replace('3.160', '4.501').replace('152.1', '164.2'), source='PVE', program='systemd', level='info'),
    entry(45, SYSTEMD.replace('3.160', '5.000'), source='PVE', program='systemd', level='info'),
    entry(46, SYSTEMD.replace('152.1', '256.0'), source='PVE', program='systemd', level='info'),
    entry(47, SYSTEMD.replace('pve-guest-watchdog', 'wazuh-relay-agent-health'), source='PVE', program='systemd', level='info'),
    entry(48, SYSTEMD.replace('3.160', '60.000'), source='PVE', program='systemd', level='info'),
    entry(49, SYSTEMD, source='PVE', program='systemd', level='warning'),
    entry(50, SYSTEMD.replace('pve-guest-watchdog', 'arbitrary-service'), source='PVE', program='systemd', level='info'),
    entry(51, NETSTAT, source='HA', program='app_core_configurator', level='info', site='work'),
    entry(52, NETSTAT.replace('19,260', '20,431'), source='HA', program='app_core_configurator', level='info', site='work'),
    entry(53, NETSTAT.replace('/api/netstat', '/'), source='HA', program='app_core_configurator', level='info', site='work'),
    entry(54, NETSTAT.replace('200 -', '500 -'), source='HA', program='app_core_configurator', level='info', site='work'),
    entry(55, PATCHMON, source='PatchMon', program='patchmon-server', level='info', site='work'),
    entry(56, PATCHMON.replace('08:40:', '08:45:'), source='PatchMon', program='patchmon-server', level='info', site='work'),
    entry(57, PATCHMON.replace('"stall_min":30', '"stall_min":45'), source='PatchMon', program='patchmon-server', level='info', site='work'),
    entry(58, PATCHMON.replace('patch run cleanup completed', 'host status monitor completed').replace('"stall_min":30', '"alerts_created":1'),
          source='PatchMon', program='patchmon-server', level='info', site='work'),
    entry(59, 'Invalid user example', source='PVE', program='sshd', level='info'),
    entry(60, ' ' + SSH_AUTH_ATTEMPT, source='PVE', program='sshd-session', level='info'),
    entry(61, SSH_AUTH_ACCEPTED, source='PVE', program='sshd-auth', level='info'),
    entry(62, SSH_AUTH_ATTEMPT, source='PVE', program='other', level='info'),
    entry(63, 'Invalid user example', source='PVE', program='sshd', level='err'),
    entry(64, 'Failed password for operator from 192.0.2.15 port 50022 ssh2', source='PVE', program='sshd', level='info'),
]
with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
    base = Path(tmp)
    history = base / 'events.sqlite'
    with closing(sqlite3.connect(history)) as db, db:
        db.execute('CREATE TABLE events(fingerprint TEXT PRIMARY KEY,site TEXT,source TEXT,utcsec INTEGER,r_utcsec INTEGER,first_seen_utc INTEGER,raw_json TEXT)')
        db.executemany('INSERT INTO events VALUES(?,?,?,?,?,?,?)', rows)
    original = history.read_bytes()
    registry = {'format_version': 1, 'sites': {site: {'status': 'complete', 'warnings': [],
        'sources': {source: {'exported_utc': NOW, 'warnings': []} for source in sorted({r[2] for r in rows if r[1] == site})}}
        for site in ('home', 'work')}}
    result = daily.collect(history, base, now=NOW, registry=registry)
    home = result['sites']['home']
    assert home['rows_in_window'] == 45 and home['groups_total'] == 40
    assert home['kernel_uptime_rows'] == 9 and home['ha_check_announcement_rows'] == 2
    pair = next(g for g in home['groups'] if g['message'] == PROBE and g['normalized_kernel_uptime'] and g['count'] == 2)
    assert pair['message'] == PROBE and pair['priority_hint'] == 1
    assert pair['normalized_kernel_uptime'] and pair['example_message'].startswith('[1787675.')
    assert pair['first'] < pair['last'] and pair['source'] == 'AP' and pair['reported_level'] == 'warning'
    by_id = {int(g['example_fingerprint']): g for g in home['groups']}
    assert by_id[12]['priority_hint'] == by_id[13]['priority_hint'] == 3
    assert by_id[14]['priority_hint'] < 3 and by_id[15]['priority_hint'] == 1 and by_id[16]['priority_hint'] == 2
    work_by_id = {int(g['example_fingerprint']): g for g in result['sites']['work']['groups']}
    assert work_by_id[17]['priority_hint'] == 1 and 'usbshare1' in work_by_id[17]['message']
    assert by_id[6]['message'].startswith('[1787675.') and by_id[7]['message'].startswith('[1787675.')
    assert by_id[8]['message'] != by_id[9]['message'] and by_id[10]['message'] != by_id[11]['message']
    ssh_group = by_id[18]
    assert ssh_group['count'] == 2 and ssh_group['message_variants'] == 2 and ssh_group['priority_hint'] == 3
    assert ssh_group['varied_fields'] == {'peer_source_port': {'distinct': 2, 'examples': ['31000', '31001']}}
    assert ssh_group['example_message'] == SSH and ssh_group['first'] < ssh_group['last']
    assert len({ssh_group['message'], by_id[20]['message'], by_id[21]['message']}) == 3
    assert by_id[22]['priority_hint'] == by_id[23]['priority_hint'] == 1
    assert all('rollup_rule' not in by_id[n] for n in (22, 23, 27))
    asterisk_group = by_id[24]
    assert asterisk_group['count'] == 2 and asterisk_group['message_variants'] == 2 and asterisk_group['priority_hint'] == 1
    assert asterisk_group['reported_level'] == 'warning'
    assert asterisk_group['varied_fields'] == {'config_line': {'distinct': 2, 'examples': ['200', '201']},
                                               'pid': {'distinct': 2, 'examples': ['12345', '23456']}}
    assert asterisk_group['example_message'] == ASTERISK and asterisk_group['first'] < asterisk_group['last']
    assert asterisk_group['message'] != by_id[26]['message'] and by_id[26]['priority_hint'] == 1
    assert by_id[27]['priority_hint'] == 0
    plex_group = by_id[28]
    assert plex_group['count'] == 2 and plex_group['message_variants'] == 2 and plex_group['priority_hint'] == 1
    assert plex_group['example_message'] == PLEX and plex_group['first'] < plex_group['last']
    assert plex_group['varied_fields']['thread_id'] == {'distinct': 2, 'examples': ['123456789', '987654321']}
    assert len({plex_group['message'], by_id[30]['message'], by_id[31]['message']}) == 3
    assert 'rollup_rule' not in by_id[32]
    vpn_group = work_by_id[33]
    assert vpn_group['count'] == 2 and vpn_group['message_variants'] == 2 and vpn_group['priority_hint'] == 3
    assert vpn_group['example_message'] == OPENVPN and vpn_group['first'] < vpn_group['last']
    assert vpn_group['varied_fields'] == {'peer_source_port': {'distinct': 2, 'examples': ['61067', '62000']}}
    assert len({work_by_id[n]['message'] for n in (33, 35, 36, 37)}) == 4
    assert all('rollup_rule' not in work_by_id[n] for n in range(38, 43))
    assert work_by_id[38]['priority_hint'] == 1 and work_by_id[42]['priority_hint'] == 2
    systemd_group = by_id[43]
    assert systemd_group['count'] == 2 and systemd_group['message_variants'] == 2 and systemd_group['priority_hint'] == 3
    assert '[1,5)s CPU time, [128,256)M memory peak' in systemd_group['message']
    assert systemd_group['varied_fields'] == {'cpu_seconds': {'distinct': 2, 'examples': ['3.160', '4.501']},
                                              'peak_memory_m': {'distinct': 2, 'examples': ['152.1', '164.2']}}
    assert len({by_id[n]['message'] for n in (43, 45, 46, 47)}) == 4
    assert all('rollup_rule' not in by_id[n] for n in (48, 49, 50)) and by_id[49]['priority_hint'] == 1
    assert (work_by_id[51]['count'], work_by_id[51]['rollup_rule']) == (2, 'configurator_local_netstat_http200')
    assert work_by_id[53]['rollup_rule'] == 'configurator_local_http200'
    assert work_by_id[53]['message'] == NETSTAT.replace('2026-11-28 03:32:19,260', '<varies>').replace('/api/netstat', '/')
    assert 'rollup_rule' not in work_by_id[54]
    patchmon_group = work_by_id[55]
    assert patchmon_group['count'] == 2 and patchmon_group['message_variants'] == 2 and patchmon_group['priority_hint'] == 3
    assert json.loads(patchmon_group['message'])['time'] == '<varies>'
    assert patchmon_group['example_message'] == PATCHMON
    assert work_by_id[57]['message'] != patchmon_group['message'] and 'rollup_rule' not in work_by_id[58]
    assert [by_id[n]['priority_hint'] for n in range(59, 65)] == [2, 2, 2, 3, 1, 2]
    assert all('rollup_rule' not in by_id[n] for n in range(59, 65))
    assert history.read_bytes() == original
    rendered = daily.render(result, daily.ZoneInfo('America/New_York'))
    assert 'leading kernel uptime timestamp in 9 records' in rendered
    assert '2 Home Assistant INFO records announce named DNS checks' in rendered
    audited = daily.audit(result)
    assert audited['sites']['home']['kernel_uptime_rows'] == 9

assert daily.prepare({'prog': 'kernel', 'msg': '[123.0]   '})[3] is False
assert daily.prepare({'prog': 'kernel', 'msg': '[ERROR] code 123'})[3] is False
mac_a = daily.prepare({'prog': 'kernel', 'msg': '[123.0] station aa:bb:cc:dd:ee:01 failed'})[0]
mac_b = daily.prepare({'prog': 'kernel', 'msg': '[124.0] station aa:bb:cc:dd:ee:02 failed'})[0]
assert mac_a == 'station aa:bb:cc:dd:ee:01 failed' and mac_a != mac_b
ssh_info = {'prog': 'sshd', 'llevel': 'info'}
for auth_message in (
        'Invalid user example from 192.0.2.15 port 50022',
        SSH_AUTH_ATTEMPT.replace('reset by authenticating', 'closed by invalid'),
        SSH_AUTH_ATTEMPT.replace('Connection reset by', 'Disconnected from'),
        'ROOT LOGIN REFUSED FROM 192.0.2.15 port 50022',
        'Authentication refused for operator: bad ownership or modes for file /home/operator/.ssh/authorized_keys'):
    assert daily.classify_priority(ssh_info, auth_message) == (2, False)
for routine_message in (SSH + ' [preauth]', 'banner exchange: Connection from 192.0.2.15 port 50022',
                        SSH_AUTH_ATTEMPT.removesuffix(' [preauth]'), 'banner says Invalid user example'):
    assert daily.classify_priority(ssh_info, routine_message) == (3, False)
assert daily.classify_priority(dict(ssh_info, llevel='crit'), SSH_AUTH_ACCEPTED) == (0, False)
patchmon_info = {'prog': 'patchmon-server', 'llevel': 'info'}
for job in ('system statistics completed', 'compliance scan cleanup completed', 'host status monitor completed'):
    detail = json.loads(PATCHMON)
    del detail['stall_min']
    detail['msg'] = job
    if job == 'host status monitor completed':
        detail['alerts_created'] = 0
    original = json.dumps(detail, separators=(',', ':'))
    message, rule, varied = daily.family_rollup(patchmon_info, original)
    assert rule == 'patchmon_job_completed' and varied == {'log_timestamp': detail['time']}
    assert json.loads(message) == dict(detail, time='<varies>')
for original in (PATCHMON.replace('"INFO"', '"ERROR"'), PATCHMON.replace('"stall_min":30', '"stall_min":30,"stall_min":30'),
                 PATCHMON.replace('"stall_min":30', '"stall_min":true'), PATCHMON.replace('completed', 'failed'),
                 PATCHMON.replace('"stall_min":30', '"stall_min":30,"extra":1'), PATCHMON.replace('11-28', '11-31')):
    assert daily.family_rollup(patchmon_info, original) == (original, '', {})
print('PASS: observed variants merge while retaining counts, times, evidence, distinct fields and severity; exact INFO check announcements lose only keyword false flags; DNS, backup and authentication errors remain flagged.')
