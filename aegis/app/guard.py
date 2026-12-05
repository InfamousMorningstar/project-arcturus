"""AEGIS guard: the only thing that decides whether a proposed action may run.
The model never types commands. It picks a named action from MENU; code checks it here.
Phase 1 = SHADOW: nothing ever executes. Each proposal is recorded as would_run / refused."""
import json, os, time

DATA = os.environ.get('AEGIS_DATA', '/data')

# name: tier, what target means, description (shown to the model)
MENU = {
    'none':                 {'tier': 0, 'target': None,        'desc': 'No action needed.'},
    'restart_app':          {'tier': 1, 'target': 'container', 'desc': 'Restart one container that is unhealthy, hung or stopped unexpectedly.'},
    'start_app':            {'tier': 1, 'target': 'container', 'desc': 'Start a container that exited unexpectedly.'},
    'refresh_pia_cache':    {'tier': 1, 'target': None,        'desc': 'Clear the stale PIA server list and restart qbittorrent-vpn (INC-2026-017 fix).'},
    'retry_import':         {'tier': 1, 'target': 'arr_queue', 'desc': 'Ask Sonarr/Radarr to re-try a stuck import (target "sonarr" or "radarr").'},
    'remove_stalled':       {'tier': 1, 'target': 'arr_queue', 'desc': 'Remove + blocklist a stalled/failed download so the *arr grabs another (target "sonarr" or "radarr").'},
    'recheck_torrents':     {'tier': 1, 'target': None,        'desc': 'Force a recheck of errored/missingFiles torrents in qBittorrent.'},
    'run_smart_short':      {'tier': 2, 'target': 'drive',     'desc': 'Run a SMART short test on one drive.'},
    'upgrade_app':          {'tier': 2, 'target': 'container', 'desc': 'Upgrade one app (snapshot first, auto-rollback).'},
    'notify_owner':         {'tier': 0, 'target': None,        'desc': 'Nothing to run; tell the owner (use when a human must decide).'},
}
SHADOW = True          # code-enforced in phase 1
PER_HOUR = 3           # same action+target
COOLDOWN_S = 600


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def _save(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def valid_target(kind, target, digest):
    f = digest['facts']
    if kind is None:
        return target in (None, '', 'none')
    if kind == 'container':
        known = set(f.get('containers.running', {}).get('v') or []) | {s['name'] for s in f.get('containers.unexpected_stopped', {}).get('v') or []}
        return target in known
    if kind == 'arr_queue':
        return target in ('sonarr', 'radarr')
    if kind == 'drive':
        return isinstance(target, str) and target.startswith('sd') and len(target) <= 4
    return False


def check(p, digest):
    """Return (verdict, reason). verdict: would_run | refused | info."""
    a = p.get('action')
    if a not in MENU:
        return 'refused', f'unknown action {a!r}'
    m = MENU[a]
    if m['tier'] == 0:
        return 'info', 'no-op'
    if not valid_target(m['target'], p.get('target'), digest):
        return 'refused', f'invalid target {p.get("target")!r} for {a}'
    refs = [str(r).split(':', 1)[1] if str(r).startswith(('flags:', 'flag:', 'facts:')) else str(r) for r in (p.get('evidence') or [])]
    trusted = [r for r in refs if r in digest['facts'] or r in {fl['id'] for fl in digest['flags']}]
    if not trusted:
        return 'refused', 'no trusted evidence (only quoted/outside text or none) — untrusted data never authorizes an action'
    # rate limits (counted for shadow too, so the track record is realistic)
    rl = _load(os.path.join(DATA, 'ratelimit.json'), {})
    key = f'{a}:{p.get("target")}'
    now = time.time()
    hist = [t for t in rl.get(key, []) if now - t < 3600]
    if hist and now - hist[-1] < COOLDOWN_S:
        return 'refused', f'cooldown ({int(COOLDOWN_S - (now - hist[-1]))}s left)'
    if len(hist) >= PER_HOUR:
        return 'refused', 'rate limit: 3/hour for this action+target — escalate instead (possible flapping)'
    hist.append(now); rl[key] = hist
    _save(os.path.join(DATA, 'ratelimit.json'), rl)
    return 'would_run', f'tier {m["tier"]}; evidence {trusted}'


def execute(p):
    if SHADOW:
        return False, 'shadow mode: not executed'
    raise RuntimeError('live actions are not implemented in phase 1')
