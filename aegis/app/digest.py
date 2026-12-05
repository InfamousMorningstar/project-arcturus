"""AEGIS digest: turns ARCTURUS collector output into one small, typed JSON.
Every fact has an id, a value and a source. Numbers are computed here, never by the model.
Text written by outsiders (torrent/release names, titles, event text, usernames) goes ONLY
under 'quoted' and is cut short; it can never justify an action (see guard.py)."""
import json, time, os

IN = os.environ.get('AEGIS_IN', '/in')


def _load(name):
    with open(os.path.join(IN, name)) as f:
        return json.load(f)


def U(s, n=90):
    """Untrusted text: single line, short."""
    return ' '.join(str(s if s is not None else '').split())[:n]


def _num(x):
    try:
        return float(str(x).rstrip('%GTMiB '))
    except Exception:
        return None


def _stats(t, series, since):
    vals = [v for ts, v in zip(t, series) if ts >= since and isinstance(v, (int, float))]
    if not vals:
        return None
    s = sorted(vals)
    return {'avg': round(sum(s) / len(s), 2), 'p95': round(s[int(0.95 * (len(s) - 1))], 2),
            'max': round(s[-1], 2), 'min': round(s[0], 2), 'n': len(s)}


EXPECTED_EXIT = ('permissions', '-init-', '_upgrade-', 'recyclarr')  # one-shot helpers; exit 0 is normal


def build():
    now = time.time()
    d = _load('data.json')
    e = _load('ext.json')
    try:
        h = _load('history.json')
    except Exception:
        h = {}
    facts, quoted, flags = {}, {}, []

    def F(k, v, src):
        facts[k] = {'v': v, 'src': src}

    F('collector.age_s', round(now - d.get('ts', 0)), 'code')
    if now - d.get('ts', 0) > 180:
        flags.append({'id': 'collector.stale', 'sev': 'high', 'ref': ['collector.age_s']})

    # --- compute ---
    F('cpu.pct', d.get('cpu_pct'), 'data.json')
    F('cpu.threads', d.get('threads'), 'data.json')
    la = d.get('load') or [None, None, None]
    F('load.1m', la[0], 'data.json'); F('load.15m', la[2], 'data.json')
    mem = d.get('mem') or {}
    F('mem.avail_gib', mem.get('avail_gib'), 'data.json'); F('mem.total_gib', mem.get('total_gib'), 'data.json')
    arc = d.get('arc') or {}
    F('arc.size_gib', arc.get('size_gib'), 'data.json'); F('arc.hit_pct', arc.get('hit_pct'), 'data.json')
    F('zfs.txg_max_s', d.get('txg_max_s'), 'data.json')
    if (d.get('txg_max_s') or 0) >= 10:
        flags.append({'id': 'zfs.txg_stall', 'sev': 'high', 'ref': ['zfs.txg_max_s'], 'note': 'matches INC-2026-016 signature'})

    # --- storage ---
    for p in d.get('pools') or []:
        n = p.get('name')
        cap = _num(p.get('cap'))
        F(f'pool.{n}.cap_pct', cap, 'zpool'); F(f'pool.{n}.health', p.get('health'), 'zpool')
        F(f'pool.{n}.free', p.get('free'), 'zpool'); F(f'pool.{n}.frag_pct', _num(p.get('frag')), 'zpool')
        if p.get('health') != 'ONLINE':
            flags.append({'id': f'pool.{n}.degraded', 'sev': 'critical', 'ref': [f'pool.{n}.health']})
        if cap is not None and cap >= 90:
            flags.append({'id': f'pool.{n}.full', 'sev': 'high', 'ref': [f'pool.{n}.cap_pct']})
        elif cap is not None and cap >= 80:
            flags.append({'id': f'pool.{n}.filling', 'sev': 'medium', 'ref': [f'pool.{n}.cap_pct']})
    temps = d.get('temps') or {}
    hdd = {k: v for k, v in temps.items() if k.startswith('sd') and isinstance(v, (int, float))}
    if hdd:
        F('temp.hdd_max_c', max(hdd.values()), 'smart'); F('temp.hdd_hottest', max(hdd, key=hdd.get), 'smart')
        if max(hdd.values()) >= 50:
            flags.append({'id': 'temp.hdd_hot', 'sev': 'high', 'ref': ['temp.hdd_max_c']})
    F('temp.nvme_c', temps.get('nvme0n1'), 'smart'); F('temp.cpu_c', d.get('cpu_temp'), 'sensors')
    bad = []
    for dev, dr in ((e.get('medic') or {}).get('drives') or {}).items():
        if dr.get('verdict') != 'OK':
            bad.append(dev)
            F(f'drive.{dev}.verdict', dr.get('verdict'), 'smart')
            F(f'drive.{dev}.counters', {k: dr.get(k) for k in ('realloc', 'pending', 'uncorr', 'crc_new')}, 'smart')
    F('drive.not_ok', bad, 'smart')
    if bad:
        flags.append({'id': 'drive.warning', 'sev': 'high', 'ref': ['drive.not_ok'] + [f'drive.{b}.counters' for b in bad]})

    # --- containers ---
    running = sorted(c.get('name') for c in d.get('containers') or [] if c.get('name'))
    stopped = [s for s in d.get('stopped') or []
               if not any(x in s.get('name', '') for x in EXPECTED_EXIT)]
    F('containers.running', running, 'docker')
    F('containers.unexpected_stopped', [{'name': s.get('name'), 'status': U(s.get('status'), 40)} for s in stopped], 'docker')
    if stopped:
        flags.append({'id': 'containers.stopped', 'sev': 'medium', 'ref': ['containers.unexpected_stopped']})
    for c in d.get('containers') or []:
        cpu = _num(c.get('cpu'))
        if cpu is not None and cpu >= 150:
            F(f'container.{c["name"]}.cpu_pct', cpu, 'docker')

    # --- downloads ---
    q = d.get('qbit') or {}
    F('qbit.connection', q.get('connection_status'), 'qbit')
    F('qbit.dl_MBps', round((q.get('dl_info_speed') or 0) / 1e6, 1), 'qbit')
    F('qbit.up_MBps', round((q.get('up_info_speed') or 0) / 1e6, 1), 'qbit')
    tor = (d.get('slow') or {}).get('torrents') or {}
    st = tor.get('states') or {}
    F('qbit.torrents', tor.get('total'), 'qbit'); F('qbit.states', st, 'qbit')
    F('qbit.missingFiles', st.get('missingFiles', 0), 'qbit')
    F('qbit.errored', st.get('error', 0), 'qbit')
    if q.get('connection_status') not in ('connected', None):
        flags.append({'id': 'qbit.disconnected', 'sev': 'high', 'ref': ['qbit.connection'], 'note': 'check INC-2026-017 (PIA stale server); watchdog cron id 10 normally fixes in <10 min'})
    if st.get('missingFiles', 0) > 0:
        flags.append({'id': 'qbit.missing_files', 'sev': 'medium', 'ref': ['qbit.missingFiles']})
    if st.get('error', 0) > 0:
        flags.append({'id': 'qbit.errored', 'sev': 'medium', 'ref': ['qbit.errored']})

    net = e.get('network') or {}
    vpn = net.get('vpn') or {}
    ts = net.get('tailscale') or {}
    F('vpn.country', vpn.get('country'), 'network'); F('vpn.leak_ok', net.get('leak_ok'), 'network')
    F('tailscale.state', ts.get('state'), 'tailscale')
    F('tailscale.peers_offline', sorted(p.get('name') for p in ts.get('peers') or [] if not p.get('online')), 'tailscale')
    if net.get('leak_ok') is False:
        flags.append({'id': 'vpn.leak', 'sev': 'critical', 'ref': ['vpn.leak_ok']})
    if ts.get('state') and ts.get('state') != 'Running':
        flags.append({'id': 'tailscale.down', 'sev': 'high', 'ref': ['tailscale.state']})

    # --- media pipeline ---
    pl = e.get('pipeline') or {}
    issues = [x for x in pl.get('queue') or [] if x.get('status') not in ('ok', None) or x.get('msg')]
    F('pipeline.queue_len', len(pl.get('queue') or []), 'arr')
    F('pipeline.queue_issues', len(issues), 'arr')
    if issues:
        flags.append({'id': 'pipeline.issues', 'sev': 'low', 'ref': ['pipeline.queue_issues']})
    quoted['queue_issues'] = [{'app': x.get('app'), 'name': U(x.get('name'), 60), 'ep': U(x.get('ep'), 12),
                               'state': U(x.get('state'), 20), 'status': U(x.get('status'), 20), 'msg': U(x.get('msg'), 120)}
                              for x in issues[:10]]

    ss = (d.get('sessions') or {}).get('list') or []
    F('streams.count', len(ss), 'plex/jellyfin')
    F('streams.transcodes', sum(1 for s in ss if s.get('method') == 'TRANSCODE'), 'plex/jellyfin')
    quoted['streams'] = [{'srv': s.get('srv'), 'user': U(s.get('user'), 24), 'title': U(s.get('title'), 50),
                          'method': s.get('method'), 'state': s.get('state'), 'player': U(s.get('player'), 30)} for s in ss[:8]]
    quoted['top_torrents'] = [{'name': U(t.get('name'), 60), 'cat': U(t.get('cat'), 15),
                               'dl_MBps': round((t.get('dl') or 0) / 1e6, 1), 'up_MBps': round((t.get('up') or 0) / 1e6, 1)}
                              for t in (d.get('top') or [])[:5]]
    ev = [x for x in e.get('events') or [] if now - (x.get('ts') or 0) < 6 * 3600]
    quoted['events_6h'] = [{'age_min': round((now - x['ts']) / 60), 'kind': U(x.get('kind'), 12), 'src': U(x.get('src'), 12),
                            'text': U(x.get('text'), 80)} for x in ev[-25:]]

    # --- 24 h context, computed ---
    t = h.get('t') or []
    since = now - 86400
    for k in ('cpu', 'load', 'mem_avail', 'tank_w', 'net_rx', 'streams'):
        if k in h:
            s = _stats(t, h[k], since)
            if s:
                F(f'h24.{k}', s, 'history (code)')
    if 'cpu_max' in h:
        s = _stats(t, h['cpu_max'], since)
        if s:
            F('h24.cpu_peak', s['max'], 'history (code)')

    sev_rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    flags.sort(key=lambda f: -sev_rank.get(f['sev'], 0))
    return {'generated_at': int(now), 'host': 'truenas (ARCTURUS)', 'facts': facts, 'flags': flags, 'quoted': quoted}


if __name__ == '__main__':
    import sys
    dg = build()
    s = json.dumps(dg, separators=(',', ':'))
    print(len(s), 'bytes ~', len(s) // 4, 'tokens;', len(dg['facts']), 'facts;', 'flags:', [f['id'] for f in dg['flags']], file=sys.stderr)
    print(json.dumps(dg, indent=1)[:4000] if '-v' in sys.argv else '')
