"""Narrow grouping rules for recurring log messages.

Only named volatile fields vary. Unknown formats remain unchanged; grouped denials still require review.
This module performs no I/O and does not discard records or classify them benign.
"""
from datetime import datetime
import ipaddress
import json
import re

VERSION = 'event-rollups-v4-review'

NOTES = {
    'ami_denied_session': 'Repeated AMI RequestNotAllowed errors grouped by account, request type, service, addresses and transport. Only PID, timestamps, session ID and remote source port vary. These denials remain errors for review; grouping does not resolve or suppress them.',
    'nas_ftp_logout_bytes': 'Repeated NAS FTP logout records grouped by user, client and protocol. Only uploaded/downloaded byte totals vary; counts, time range and sampled totals are retained. This is not a transfer-volume audit; raw records remain in history.',
    'ami_success_session': 'Repeated AMI SuccessfulAuth events grouped by account, service, addresses, transport and password-use flag. PID, timestamps, session ID and remote source port vary. Counts and time range are retained; successful authentication does not establish authorized use.',
    'kea_dhcp4_info': 'Repeated Kea DHCPv4 INFO events grouped by client MAC/client ID, event type and lease address. Process/thread/transaction IDs vary; LEASE_REUSE remaining seconds may vary. Counts and time range are retained. INIT_REBOOT is a DHCP state, not proof of a device reboot.',
    'configurator_local_http200': 'Repeated File Editor localhost GET / HTTP 200 access entries; only the embedded log timestamp varies. Count, time range and original examples are retained. These responses do not establish overall Home Assistant health.',
    'configurator_local_netstat_http200': 'Repeated File Editor localhost GET /api/netstat HTTP 200 access entries. Only the embedded timestamp varies. Counts, time range and original examples are retained.',
    'openssh_connection_closed': 'Repeated OpenSSH connection closes grouped by peer address and authentication stage. Only the peer source port varies. Counts, time range and port samples are retained.',
    'asterisk_wildcard_extension': 'Repeated Asterisk wildcard extension configuration warnings grouped by configuration file. Only the process ID and line in that configuration file vary. Line samples and original records are retained.',
    'plex_log_header': 'Repeated Plex log entries grouped by embedded severity and the full message body. Only the embedded timestamp and thread ID vary. Counts, time range and original examples are retained.',
    'openvpn_peer_capability': 'Repeated OpenVPN peer capability announcements grouped by peer address, capability and advertised value. Only the peer source port varies. Counts, time range and port samples are retained.',
    'systemd_service_resource_usage': 'Repeated systemd CPU and peak memory accounting for the same service and resource ranges. Exact value samples and original records are retained.',
    'patchmon_job_completed': 'Repeated PatchMon completion logs with identical job details. Only the embedded timestamp varies. Counts, time range and original examples are retained.',
}
AMI_PREFIX = re.compile(r'^SECURITY\[(?P<pid>\d+)\]: res_security_log\.c:\d+ in security_event_stasis_cb: ')
PAIR = re.compile(r'([A-Za-z][A-Za-z0-9]*)="([^"\r\n\\]*)"')
AMI_KEYS = {'SecurityEvent','EventTV','Severity','Service','EventVersion','AccountID',
            'SessionID','LocalAddress','RemoteAddress','UsingPassword','SessionTV'}
ADDRESS = re.compile(r'^(IPV[46])/(TCP|TLS|UDP)/([^/]+)/(\d{1,5})$')
KEA_HEADER = re.compile(r'^(?P<host>[A-Za-z0-9_.:-]+) kea-dhcp4 (?P<pid>\d+) - - INFO\s+'
                        r'\[(?P<logger>kea-dhcp4\.[A-Za-z0-9_.-]+)\.(?P<thread>0x[0-9a-fA-F]+)\] ')
KEA_SHORT_HEADER = re.compile(r'^INFO[ \t]+\[(?P<logger>kea-dhcp4\.[A-Za-z0-9_.-]+)\.'
                              r'(?P<thread>0x[0-9a-fA-F]+)\] ')
CONFIGURATOR_GET = re.compile(
    r'^INFO:(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}):'
    r'hass_configurator\.configurator:127\.0\.0\.1 - "GET (?P<path>/|/api/netstat) HTTP/1\.1" 200 -$')
KEA_BODY = re.compile(r'^(?P<event>DHCP4_LEASE_ALLOC|DHCP4_LEASE_REUSE|DHCP4_INIT_REBOOT|DHCP4_LEASE_OFFER) '
    r'\[hwtype=(?P<hwtype>\d+) (?P<mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\], '
    r'cid=\[(?P<cid>no info|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})*)\], '
    r'tid=(?P<tid>0x[0-9a-fA-F]+): (?P<detail>.*)$')
DETAILS = {
    'DHCP4_LEASE_ALLOC': re.compile(r'lease (?P<ip>[0-9.]+) has been allocated for (?P<seconds>\d+) seconds'),
    'DHCP4_LEASE_REUSE': re.compile(r'lease (?P<ip>[0-9.]+) has been reused for (?P<seconds>\d+) seconds'),
    'DHCP4_INIT_REBOOT': re.compile(r'client is in INIT-REBOOT state and requests address (?P<ip>[0-9.]+)'),
    'DHCP4_LEASE_OFFER': re.compile(r'lease (?P<ip>[0-9.]+) will be offered'),
}
SSH_CONNECTION_CLOSED = re.compile(
    r'[ \t]*Connection closed by (?P<peer>[A-Fa-f0-9:.]+) port (?P<port>[0-9]{1,5})(?: \[preauth\])?')
ASTERISK_WILDCARD_EXTENSION = re.compile(
    r"WARNING\[(?P<pid>[0-9]+)\]: pbx_config\.c:[0-9]+ in pbx_load_config: "
    r"The use of '_\.' for an extension is strongly discouraged and can have unexpected behavior\."
    r" +Please use '_X\.' instead at line (?P<line>[0-9]+) of [A-Za-z0-9_./-]+\.conf")
PLEX_HEADER = re.compile(
    r'(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (?: ?[1-9]|0[1-9]|[12][0-9]|3[01]), '
    r'[0-9]{4} (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{3}) '
    r'\[(?P<thread>[0-9]+)\] (?P<body>(?:WARN|ERROR) - [^\r\n]+)')
OPENVPN_PEER_INFO = re.compile(
    r'udp4:(?P<peer>[0-9.]+):(?P<port>[0-9]{1,5}) peer info: '
    r'(?P<capability>IV_[A-Za-z0-9_]+)=[A-Za-z0-9_.:+,/-]{1,160}')
OPENVPN_CAPABILITIES = {
    'IV_BS64DL', 'IV_CIPHERS', 'IV_COMP_STUB', 'IV_COMP_STUBv2', 'IV_GUI_VER',
    'IV_LZO_STUB', 'IV_MTU', 'IV_NCP', 'IV_PLAT', 'IV_PROTO', 'IV_SSO', 'IV_TCPNL', 'IV_VER',
}
SYSTEMD_RESOURCE_USAGE = re.compile(
    r'[ \t]*(?P<service>pve-guest-watchdog|wazuh-relay-agent-health|patchmon-pve-enrollment|wazuh-syslog-device-inventory)'
    r'\.service: Consumed (?P<cpu>[0-9]{1,3}\.[0-9]{3})s CPU time, (?P<memory>[0-9]{1,4}\.[0-9])M memory peak\.')
SYSTEMD_CPU_BOUNDS = (1, 5, 10, 30, 60)
SYSTEMD_MEMORY_BOUNDS = (64, 128, 256, 512, 1024)
PATCHMON_TIMESTAMP = re.compile(
    r'^\{"time":"(?P<timestamp>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z)",')
PATCHMON_FIELDS = {'time', 'level', 'msg', 'version', 'port'}
PATCHMON_JOB_FIELDS = {
    'patch run cleanup completed': {'stall_min'},
    'host status monitor completed': {'alerts_created'},
    'system statistics completed': set(),
    'compliance scan cleanup completed': set(),
}

def timestamp(value):
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except (ValueError, TypeError):
        return False

def address(value):
    found = ADDRESS.fullmatch(value)
    if not found or not 0 <= int(found[4]) <= 65535:
        return None
    try:
        parsed = ipaddress.ip_address(found[3])
    except ValueError:
        return None
    return found if str(parsed.version) == found[1][-1] else None

def ami(raw, message):
    if raw.get('prog') != 'asterisk':
        return None
    prefix = AMI_PREFIX.match(message)
    if not prefix:
        return None
    text = message[prefix.end():]
    pairs = list(PAIR.finditer(text))
    # Reconstruct the entire body: reject trailing text, missing separators,
    # duplicate keys, escaped strings and unknown security schema extensions.
    if ','.join(p[0] for p in pairs) != text:
        return None
    fields = {p[1]: p[2] for p in pairs}
    denied = fields.get('SecurityEvent') == 'RequestNotAllowed'
    expected = (AMI_KEYS - {'UsingPassword'}) | {'RequestType'} if denied else AMI_KEYS
    if len(fields) != len(pairs) or set(fields) not in (expected, expected | {'Module'}):
        return None
    if (fields['SecurityEvent'] != ('RequestNotAllowed' if denied else 'SuccessfulAuth') or fields['Service'] != 'AMI' or
        fields['Severity'] != ('Error' if denied else 'Informational') or fields['EventVersion'] != '1' or
        (not fields['RequestType'] if denied else fields['UsingPassword'] not in ('0','1')) or not fields['AccountID'] or
        not re.fullmatch(r'0x[0-9a-fA-F]+', fields['SessionID']) or
        not timestamp(fields['EventTV']) or not timestamp(fields['SessionTV'])):
        return None
    remote, local = address(fields['RemoteAddress']), address(fields['LocalAddress'])
    if not remote or not local:
        return None
    varied = {'pid':prefix['pid'], 'event_time':fields['EventTV'], 'session_time':fields['SessionTV'],
              'session_id':fields['SessionID'], 'remote_source_port':remote[4]}
    replacements = {'EventTV':'<varies>','SessionTV':'<varies>','SessionID':'<varies>',
                    'RemoteAddress':'/'.join(remote.group(1,2,3)) + '/<varies>'}
    normalized = 'SECURITY[<varies>]' + message[prefix.end('pid')+1:prefix.end()]
    normalized += ','.join(k+'="'+replacements.get(k,v)+'"' for k,v in (p.group(1,2) for p in pairs))
    return normalized, 'ami_denied_session' if denied else 'ami_success_session', varied

def kea(raw, message):
    # DSM's observed RFC5424 ingestion stores VERSION=1 as prog. Match the full
    # embedded hostname/application/header; never treat arbitrary prog=1 as Kea.
    if str(raw.get('prog')) not in ('1','kea-dhcp4'):
        return None
    header = KEA_HEADER.match(message)
    short_header = False
    # Some parsed syslog has the application in prog and no embedded hostname.
    # Require that application and INFO severity before accepting the short form.
    if (header is None and raw.get('prog') == 'kea-dhcp4' and
            str(raw.get('llevel', '')).lower() == 'info'):
        header = KEA_SHORT_HEADER.match(message)
        short_header = header is not None
    if not header:
        return None
    body = KEA_BODY.fullmatch(message[header.end():])
    if not body:
        return None
    detail = DETAILS[body['event']].fullmatch(body['detail'])
    if not detail:
        return None
    try:
        ipaddress.IPv4Address(detail['ip'])
    except ValueError:
        return None
    varied = {'thread_id':header['thread'],'transaction_id':body['tid']}
    if not short_header:
        varied['pid'] = header['pid']
    tail = body['detail']
    if body['event'] == 'DHCP4_LEASE_REUSE':
        varied['remaining_lease_seconds'] = detail['seconds']
        tail = tail[:detail.start('seconds')] + '<varies>' + tail[detail.end('seconds'):]
    prefix = 'INFO [' if short_header else header['host']+' kea-dhcp4 <varies> - - INFO ['
    normalized = (prefix+header['logger']+'.<varies>] '+
        body['event']+' [hwtype='+body['hwtype']+' '+body['mac']+'], cid=['+body['cid']+'], tid=<varies>: '+tail)
    return normalized, 'kea_dhcp4_info', varied


def configurator(raw, message):
    if (raw.get('prog') != 'app_core_configurator' or
            str(raw.get('llevel', '')).lower() != 'info'):
        return None
    found = CONFIGURATOR_GET.fullmatch(message)
    if not found:
        return None
    try:
        datetime.strptime(found['timestamp'], '%Y-%m-%d %H:%M:%S,%f')
    except ValueError:
        return None
    normalized = message[:found.start('timestamp')] + '<varies>' + message[found.end('timestamp'):]
    rule = 'configurator_local_http200' if found['path'] == '/' else 'configurator_local_netstat_http200'
    return normalized, rule, {'log_timestamp': found['timestamp']}


FTP_LOGOUT = re.compile(r'^User \[[^\]\r\n]+\] from \[[^\]\r\n]+\] logged out the server via \[FTP\] '
    r'with totally \[(?P<uploaded>\s*\d+(?:\.\d+)? (?:bytes|KB|MB|GB|TB))\] uploaded and '
    r'\[(?P<downloaded>\s*\d+(?:\.\d+)? (?:bytes|KB|MB|GB|TB))\] downloaded\.$')


def ftp_logout(raw, message):
    if raw.get('prog') != 'Connection' or str(raw.get('llevel', '')).lower() != 'info':
        return None
    wrapper = None
    text = message
    if message.startswith('{'):
        try:
            wrapper = json.loads(message)
        except ValueError:
            return None
        if (not isinstance(wrapper, dict) or set(wrapper) != {'luser', 'msg', 'synology_table'} or
                wrapper['synology_table'] != 'connection_log' or not isinstance(wrapper['msg'], str)):
            return None
        text = wrapper['msg']
    found = FTP_LOGOUT.fullmatch(text)
    if not found:
        return None
    normalized = text
    for field in ('downloaded', 'uploaded'):
        normalized = normalized[:found.start(field)] + '<varies>' + normalized[found.end(field):]
    if wrapper is not None:
        wrapper['msg'] = normalized
        normalized = json.dumps(wrapper, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return normalized, 'nas_ftp_logout_bytes', {k:found[k].strip() for k in ('uploaded','downloaded')}


def openssh(raw, message):
    if raw.get('prog') not in ('sshd', 'sshd-session') or str(raw.get('llevel', '')).lower() != 'info':
        return None
    found = SSH_CONNECTION_CLOSED.fullmatch(message)
    if not found or not 1 <= int(found['port']) <= 65535:
        return None
    try:
        ipaddress.ip_address(found['peer'])
    except ValueError:
        return None
    normalized = message[:found.start('port')] + '<varies>' + message[found.end('port'):]
    return normalized, 'openssh_connection_closed', {'peer_source_port': found['port']}


def asterisk_wildcard(raw, message):
    if raw.get('prog') != 'asterisk' or str(raw.get('llevel', '')).lower() not in ('warn', 'warning'):
        return None
    found = ASTERISK_WILDCARD_EXTENSION.fullmatch(message)
    if not found:
        return None
    normalized = (message[:found.start('pid')] + '<varies>' +
                  message[found.end('pid'):found.start('line')] + '<varies>' + message[found.end('line'):])
    return normalized, 'asterisk_wildcard_extension', {'pid': found['pid'], 'config_line': found['line']}


def plex_header(raw, message):
    if raw.get('prog') != 'plex':
        return None
    found = PLEX_HEADER.fullmatch(message)
    if not found:
        return None
    return ('<varies> [<varies>] ' + found['body'], 'plex_log_header',
            {'log_timestamp': found['timestamp'], 'thread_id': found['thread']})


def openvpn_peer_info(raw, message):
    if raw.get('prog') != 'openvpn' or str(raw.get('llevel', '')).lower() not in ('info', 'notice'):
        return None
    found = OPENVPN_PEER_INFO.fullmatch(message)
    if not found or found['capability'] not in OPENVPN_CAPABILITIES or not 1024 <= int(found['port']) <= 65535:
        return None
    try:
        ipaddress.IPv4Address(found['peer'])
    except ValueError:
        return None
    normalized = message[:found.start('port')] + '<varies>' + message[found.end('port'):]
    return normalized, 'openvpn_peer_capability', {'peer_source_port': found['port']}


def resource_band(value, bounds):
    lower = 0
    for upper in bounds:
        if value < upper:
            return f'[{lower},{upper})'
        lower = upper
    return None


def systemd_usage(raw, message):
    if raw.get('prog') != 'systemd' or str(raw.get('llevel', '')).lower() != 'info':
        return None
    found = SYSTEMD_RESOURCE_USAGE.fullmatch(message)
    if not found:
        return None
    cpu_band = resource_band(float(found['cpu']), SYSTEMD_CPU_BOUNDS)
    memory_band = resource_band(float(found['memory']), SYSTEMD_MEMORY_BOUNDS)
    if cpu_band is None or memory_band is None:
        return None
    normalized = (message[:found.start('cpu')] + cpu_band + message[found.end('cpu'):found.start('memory')] +
                  memory_band + message[found.end('memory'):])
    return (normalized, 'systemd_service_resource_usage',
            {'cpu_seconds': found['cpu'], 'peak_memory_m': found['memory']})


def patchmon_job(raw, message):
    if raw.get('prog') != 'patchmon-server' or str(raw.get('llevel', '')).lower() != 'info':
        return None
    found = PATCHMON_TIMESTAMP.match(message)
    if not found or not timestamp(found['timestamp'][:-1] + '+00:00'):
        return None
    try:
        detail = json.loads(message)
    except ValueError:
        return None
    if not isinstance(detail, dict) or not isinstance(detail.get('msg'), str):
        return None
    job = detail['msg']
    if job not in PATCHMON_JOB_FIELDS or set(detail) != PATCHMON_FIELDS | PATCHMON_JOB_FIELDS[job]:
        return None
    if (detail['level'] != 'INFO' or not isinstance(detail['version'], str) or
            not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', detail['version']) or
            type(detail['port']) is not int or not 1 <= detail['port'] <= 65535):
        return None
    if job == 'patch run cleanup completed' and (type(detail['stall_min']) is not int or detail['stall_min'] < 0):
        return None
    if job == 'host status monitor completed' and (type(detail['alerts_created']) is not int or detail['alerts_created'] != 0):
        return None
    # Require the observed compact JSON serialization. Duplicate fields or
    # unexpected formatting do not enter the rollup.
    if json.dumps(detail, ensure_ascii=False, separators=(',', ':')) != message:
        return None
    normalized = message[:found.start('timestamp')] + '<varies>' + message[found.end('timestamp'):]
    return normalized, 'patchmon_job_completed', {'log_timestamp': found['timestamp']}


def rollup(raw, message):
    if not isinstance(message, str):
        return message, '', {}
    return (ami(raw, message) or kea(raw, message) or configurator(raw, message) or ftp_logout(raw, message) or
            openssh(raw, message) or asterisk_wildcard(raw, message) or plex_header(raw, message) or
            openvpn_peer_info(raw, message) or systemd_usage(raw, message) or patchmon_job(raw, message) or (message, '', {}))
