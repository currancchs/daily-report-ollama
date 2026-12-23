"""Persist the coordinator's daily report schedule setting."""
from datetime import date, time, timedelta
import json
import os
from pathlib import Path
import tempfile


WAKE_TIME = time(3, 30)


def state_path(base):
    return Path(base) / 'schedule' / 'state.json'


def read(base):
    try:
        value = json.loads(state_path(base).read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}
    if not isinstance(value, dict) or value.get('mode') not in ('paused', 'enabled'):
        raise ValueError('Invalid report schedule state')
    if 'resume_on' in value:
        if value['mode'] != 'enabled' or not isinstance(value['resume_on'], str):
            raise ValueError('Invalid report resume date')
        date.fromisoformat(value['resume_on'])
    return value


def status(base, day):
    value = read(base)
    if value.get('mode') == 'paused':
        return 'paused'
    if 'resume_on' in value and day < date.fromisoformat(value['resume_on']):
        return 'resuming'
    return 'enabled'


def set_mode(base, mode, local):
    if mode not in ('paused', 'enabled'):
        raise ValueError('Invalid report schedule setting')
    if read(base).get('mode', 'enabled') == mode:
        return
    value = {'mode': mode}
    if mode == 'enabled':
        resume = local.date() + timedelta(days=int(local.time() >= WAKE_TIME))
        value['resume_on'] = resume.isoformat()
    path = state_path(base)
    output = tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.schedule-', delete=False)
    try:
        with output:
            json.dump(value, output)
            output.write('\n')
        os.replace(output.name, path)
    finally:
        Path(output.name).unlink(missing_ok=True)
