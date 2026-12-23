#!/usr/bin/env python3
# ARCTURUS live collector v3 (CHG-2026-037). Long-running; kept alive by TrueNAS cron every minute:
#   flock -n /run/centauri.lock python3 -I /mnt/app-pool/config/centauri/live.py
# Outputs (www/, served read-only by nginx :7576):
#   data.json     every 1 s   fast metrics (also pushed live over SSE on :7577/stream)
#   ext.json      every <=5 s  medic, pipeline, events, intel, network
#   history.json  every 60 s  24 h of 1-min averages + 24 h temps
#   history30.json every 15 min 30 days of 15-min averages + pool size + measured tank used/avail (CHG-2026-060)
# NEVER put credentials in any output. Optional keys file (root 600): keys.json {"jellyfin": "..."}
import json, os, re, subprocess, threading, time, urllib.request, urllib.parse, datetime
from collections import Counter, deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
BASE = '/mnt/app-pool/config/centauri'; WWW = BASE + '/www'
os.makedirs(WWW, exist_ok=True)
try: os.nice(10)
except Exception: pass

# ---------------- helpers ----------------
def sh(c, t=40):
    try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t).stdout.strip()
    except Exception: return ''
def get(u, h=None, t=10):
    try: return json.load(urllib.request.urlopen(urllib.request.Request(u, headers=h or {}), timeout=t))
    except Exception: return None
def arrkey(app):
    try: return re.search('<ApiKey>(.*?)</ApiKey>', open(f'/mnt/app-pool/config/{app}/config.xml').read()).group(1)
    except Exception: return None
def tautkey():
    try: return re.search(r'^api_key\s*=\s*"?([0-9a-fA-F]+)', open('/mnt/app-pool/config/tautulli/config.ini').read(), re.M).group(1)
    except Exception: return None
def seerrkey(folder):
    try: return json.load(open(f'/mnt/app-pool/config/{folder}/settings.json')).get('main', {}).get('apiKey')
    except Exception: return None
def jfkey():
    try: return json.load(open(BASE + '/keys.json')).get('jellyfin')
    except Exception: return None
def jfh(): k = jfkey(); return {'Authorization': f'MediaBrowser Token="{k}"'} if k else None
def taut(cmd, **kw):
    k = tautkey()
    if not k: return None
    r = get('http://127.0.0.1:8181/api/v2?' + urllib.parse.urlencode({'apikey': k, 'cmd': cmd, **kw}), t=20)
    return ((r or {}).get('response') or {}).get('data')
def wjson(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f: json.dump(obj, f, separators=(',', ':'))
    os.chmod(tmp, 0o644); os.replace(tmp, path)
def loadstate(name, default):
    try: return json.load(open(f'{BASE}/{name}.state'))
    except Exception: return default
def savestate(name, obj):
    try:
        with open(f'{BASE}/{name}.state.tmp', 'w') as f: json.dump(obj, f)
        os.replace(f'{BASE}/{name}.state.tmp', f'{BASE}/{name}.state')
    except Exception: pass
def logerr(where, e):
    try: open(BASE + '/live.err', 'a').write(time.strftime('%F %T ') + where + ' ' + repr(e)[:200] + '\n')
    except Exception: pass
def loop(fn, every, delay=0):
    def run():
        time.sleep(delay)
        while True:
            t0 = time.time()
            try: fn()
            except Exception as e: logerr(fn.__name__, e)
            time.sleep(max(1, every - (time.time() - t0)))
    threading.Thread(target=run, daemon=True, name=fn.__name__).start()
def memmib(s):
    m = re.match(r'([\d.]+)\s*([KMG]i?B|B)', s or '')
    if not m: return 0
    return round(float(m.group(1)) * {'B': 1 / 2**20, 'KiB': 1 / 1024, 'KB': 1 / 1024, 'MiB': 1, 'MB': 1, 'GiB': 1024, 'GB': 1024}.get(m.group(2), 1), 1)

QB = 'http://127.0.0.1:8080/api/v2/'
SEERR = {'PLEX': ('overseerr', 5055), 'JELLYFIN': ('seerr-jellyfin', 5056)}
L = threading.Lock()
MED, SLOW, SES, TOP, MED_T = {}, {}, {}, {}, {}
EXT = {'medic': {}, 'pipeline': {}, 'events': [], 'intel': {}, 'network': {}}
EXT_DIRTY = [True]
CH = {}
STATIC = {'cpu_model': sh("lscpu | grep 'Model name' | sed 's/.*: *//'"), 'threads': os.cpu_count(), 'version': sh('cat /etc/version'), 'kernel': os.uname().release}
def ext_set(k, v):
    with L: EXT[k] = v; EXT_DIRTY[0] = True

# ---------------- event log ----------------
EVS = loadstate('events', {'list': [], 'seen': {}})
SEEN = EVS.setdefault('seen', {})
def event(kind, text, src='', ts=None):
    with L:
        EVS['list'].append({'ts': int(ts or time.time()), 'kind': kind, 'text': str(text)[:160], 'src': src})
        EVS['list'] = sorted(EVS['list'], key=lambda e: e['ts'])[-400:]
        EXT['events'] = EVS['list'][-150:]; EXT_DIRTY[0] = True
def iso(s):
    try: return datetime.datetime.fromisoformat(str(s).replace('Z', '+00:00')).timestamp()
    except Exception: return time.time()

# ---------------- medium: containers / pools / restarts (15 s) ----------------
START = {}
def medium():
    m = {}; cs = []
    for l in sh("docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}'", 30).splitlines():
        n, c, mm = l.split('|'); mem = mm.split(' / ')[0]; cpu = float(c.strip('%') or 0)
        h = CH.setdefault(n, {'cpu': deque(maxlen=40), 'mem': deque(maxlen=40)}); h['cpu'].append(cpu); h['mem'].append(memmib(mem))
        cs.append({'name': n, 'cpu': c, 'mem': mem, 'hc': list(h['cpu']), 'hm': list(h['mem'])})
    m['containers'] = cs
    m['stopped'] = [dict(zip(['name', 'status'], l.split('|'))) for l in sh("docker ps -a --filter status=exited --filter status=created --filter status=dead --format '{{.Names}}|{{.Status}}'").splitlines() if l]
    m['pools'] = [dict(zip(['name', 'size', 'alloc', 'free', 'cap', 'frag', 'health'], l.split('\t'))) for l in sh('zpool list -H -o name,size,alloc,free,cap,frag,health').splitlines()]
    tx = [int(l.split()[11]) / 1e9 for l in open('/proc/spl/kstat/zfs/tank/txgs').read().splitlines()[1:] if l.split()[2] == 'C']
    m['txg_max_s'] = round(max(tx[-10:]), 1) if tx else None
    # container start/stop events
    ids = sh('docker ps -aq').split()
    if ids:
        cur = {}
        for l in sh("docker inspect --format '{{.Name}}|{{.State.StartedAt}}|{{.State.Status}}|{{.State.ExitCode}}' " + ' '.join(ids)).splitlines():
            p = l.lstrip('/').split('|')
            if len(p) == 4: cur[p[0]] = p[1:]
        if START:
            for n, (st, status, code) in cur.items():
                was = START.get(n)
                if re.search(r'-(permissions|init)-\d+$|_upgrade-\d+$', n): continue
                if was is None: event('UNIT', f'{n} created ({status})', 'docker')
                elif st != was[0] and status == 'running': event('UNIT', f'{n} (re)started', 'docker')
                elif was[1] == 'running' and status != 'running': event('ALERT' if code not in ('0', '143') else 'UNIT', f'{n} stopped: {status} exit {code}', 'docker')
            for n in START:
                if n not in cur: event('UNIT', f'{n} removed', 'docker')
        START.clear(); START.update(cur)
    m['ts'] = int(time.time())
    with L: MED.clear(); MED.update(m)

# ---------------- sessions (5 s) + Jellyfin viewing stats ----------------
INTEL_JF = loadstate('intel_jf', {})   # {'YYYY-MM-DD': {'users': {u: s}, 'titles': {t: s}, 'hours': {h: s}, 'tc': s, 'dp': s}}
LAST_KEYS = {}
def sessions():
    out = []; s = {'jf_key': False, 'plex_ok': False, 'jf_ok': False}
    d = taut('get_activity')
    if d is not None:
        s['plex_ok'] = True
        for x in d.get('sessions', []):
            out.append({'srv': 'PLEX', 'user': x.get('friendly_name') or x.get('user'), 'title': x.get('full_title') or x.get('title'), 'year': x.get('year'),
                        'type': x.get('media_type'), 'pct': float(x.get('progress_percent') or 0), 'state': x.get('state'),
                        'method': (x.get('transcode_decision') or '').upper(), 'quality': x.get('quality_profile') or x.get('video_full_resolution'),
                        'player': x.get('player') or x.get('platform'), 'kbps': int(x.get('bandwidth') or 0), 'location': x.get('location')})
    h = jfh()
    if h:
        s['jf_key'] = True
        js = get('http://127.0.0.1:8096/Sessions?activeWithinSeconds=120', h, 5)
        if js is not None: s['jf_ok'] = True
        for x in js or []:
            it = x.get('NowPlayingItem')
            if not it: continue
            ps = x.get('PlayState') or {}; ti = x.get('TranscodingInfo') or {}
            title = it.get('Name')
            if it.get('SeriesName'): title = f"{it['SeriesName']} - S{it.get('ParentIndexNumber', 0):02d}E{it.get('IndexNumber', 0):02d} - {it.get('Name')}"
            pct = 100 * (ps.get('PositionTicks') or 0) / max(1, it.get('RunTimeTicks') or 1)
            out.append({'srv': 'JELLYFIN', 'user': x.get('UserName'), 'title': title, 'series': it.get('SeriesName') or it.get('Name'), 'year': it.get('ProductionYear'), 'type': it.get('Type'),
                        'pct': round(pct, 1), 'state': 'paused' if ps.get('IsPaused') else 'playing',
                        'method': 'TRANSCODE' if ti else (ps.get('PlayMethod') or '').upper().replace('DIRECTPLAY', 'DIRECT PLAY'),
                        'quality': f"{ti.get('Width', '')}p {ti.get('VideoCodec', '')}".strip() if ti else (it.get('Width') and f"{it.get('Height')}p"),
                        'player': f"{x.get('Client', '')} · {x.get('DeviceName', '')}", 'kbps': int((ti.get('Bitrate') or 0) / 1000),
                        'location': 'lan' if str(x.get('RemoteEndPoint', '')).startswith(('192.168.', '10.', '172.')) else 'wan'})
    # start/stop events
    keys = {f"{x['srv']}|{x['user']}|{x['title']}": x for x in out}
    for k, x in keys.items():
        if k not in LAST_KEYS: event('PLAY', f"{x['user']} started {x['title']} · {x['method'] or '—'}", x['srv'])
    for k, x in LAST_KEYS.items():
        if k not in keys: event('STOP', f"{x['user']} stopped {x['title']} at {round(x['pct'])}%", x['srv'])
    LAST_KEYS.clear(); LAST_KEYS.update(keys)
    # Jellyfin watch-time sampling (Plex history comes from Tautulli)
    day = datetime.date.today().isoformat(); hr = str(datetime.datetime.now().hour)
    with L:
        D = INTEL_JF.setdefault(day, {'users': {}, 'titles': {}, 'hours': {}, 'tc': 0, 'dp': 0})
        for x in out:
            if x['srv'] != 'JELLYFIN' or x['state'] == 'paused': continue
            D['users'][x['user']] = D['users'].get(x['user'], 0) + 5
            D['titles'][x['series']] = D['titles'].get(x['series'], 0) + 5
            D['hours'][hr] = D['hours'].get(hr, 0) + 5
            D['tc' if x['method'] == 'TRANSCODE' else 'dp'] += 5
        for old in [k for k in INTEL_JF if k < (datetime.date.today() - datetime.timedelta(days=31)).isoformat()]: del INTEL_JF[old]
    s['list'] = out; s['ts'] = int(time.time())
    with L: SES.clear(); SES.update(s)

def top():
    tl = get(QB + 'torrents/info?filter=active&sort=upspeed&reverse=true&limit=10', t=5) or []
    t = [{'name': x['name'][:90], 'cat': x['category'], 'up': x['upspeed'], 'dl': x['dlspeed'], 'ratio': round(x['ratio'], 2), 'size': x['size'], 'peers': x.get('num_leechs', 0)} for x in tl]
    with L: TOP.clear(); TOP['list'] = t

# ---------------- slow (5 min) ----------------
def slow():
    S = {'ts': int(time.time())}
    tl = get(QB + 'torrents/info?filter=all', t=60) or []
    S['torrents'] = {'total': len(tl), 'states': dict(Counter(x['state'] for x in tl)), 'cats': dict(Counter(x['category'] or 'none' for x in tl)), 'size_tb': round(sum(x['size'] for x in tl) / 1e12, 2)}
    ss = (get(QB + 'sync/maindata', t=60) or {}).get('server_state', {}); S['qbs'] = {k: ss.get(k) for k in ('alltime_ul', 'alltime_dl', 'global_ratio', 'total_peer_connections')}
    for app, port, ver in (('radarr', 7878, 'v3'), ('sonarr', 8989, 'v3'), ('prowlarr', 9696, 'v1')):
        k = arrkey(app); h = {'X-Api-Key': k} if k else {}; b = f'http://127.0.0.1:{port}/api/{ver}/'; r = {}
        hl = get(b + 'health', h); r['up'] = hl is not None; r['health'] = [x.get('source', '') for x in (hl or [])]
        if app == 'radarr':
            mv = get(b + 'movie', h, 60) or []; r.update(total=len(mv), on_disk=sum(1 for x in mv if x.get('hasFile')), size_tb=round(sum(x.get('sizeOnDisk', 0) for x in mv) / 1e12, 2))
        if app == 'sonarr':
            sv = get(b + 'series', h, 60) or []; r.update(series=len(sv), episodes=sum(x.get('statistics', {}).get('episodeFileCount', 0) for x in sv), size_tb=round(sum(x.get('statistics', {}).get('sizeOnDisk', 0) for x in sv) / 1e12, 2))
        if app == 'prowlarr': r['indexers'] = len(get(b + 'indexer', h) or [])
        else: r['queue'] = (get(b + 'queue?pageSize=1', h) or {}).get('totalRecords')
        S[app] = r
    hst = taut('get_history', length=12)
    S['recent'] = [{'srv': 'PLEX', 'user': x.get('friendly_name'), 'title': x.get('full_title'), 'when': x.get('date'), 'pct': x.get('percent_complete'), 'method': (x.get('transcode_decision') or '').upper()} for x in ((hst or {}).get('data') or [])]
    h = jfh()
    if h:
        al = get('http://127.0.0.1:8096/System/ActivityLog/Entries?limit=15&hasUserId=true', h, 10) or {}
        S['jf_activity'] = [{'when': x.get('Date'), 'text': x.get('Name')} for x in al.get('Items', []) if 'playing' in (x.get('Name') or '').lower()][:10]
    S['models'] = {l.split()[0]: ' '.join(l.split()[2:]) for l in sh('lsblk -dno NAME,SIZE,MODEL').splitlines() if re.match(r'sd|nvme', l)}
    S['sizes'] = {l.split()[0]: l.split()[1] for l in sh('lsblk -dno NAME,SIZE').splitlines()}
    S['datasets'] = [dict(zip(['name', 'used'], l.split('\t'))) for l in sh('zfs list -H -o name,used -d 2 tank').splitlines()[1:]]
    S['snapshots'] = len(sh('zfs list -H -t snapshot -o name').splitlines())
    sc = re.search(r'scan: (.*)', sh('zpool status tank')); S['scrub'] = sc.group(1).strip() if sc else ''
    with L: SLOW.clear(); SLOW.update(S)
    savestate('intel_jf', INTEL_JF); savestate('events', EVS)

# ---------------- MEDIC: SMART health (30 min) ----------------
def attr(out, name):
    m = re.search(rf'^\s*\d+\s+{name}\s+\S+\s+(\d+)\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+)', out, re.M)
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)
def medic():
    res = {}
    for d in re.findall(r'^(sd[a-z]+|nvme\d+n\d+)', sh('lsblk -dno NAME'), re.M):
        out = sh(f'smartctl -n standby -H -A -i -l selftest -l devstat /dev/{d}', 40)
        r = {'dev': d, 'model': (re.search(r'(?:Device Model|Model Number):\s+(.*)', out) or [None, ''])[1].strip(), 'serial_tail': ((re.search(r'Serial Number:\s+(\S+)', out) or [None, ''])[1])[-4:],
             'health': 'PASSED' if 'PASSED' in out else ('FAILED' if 'FAILED' in out else '?')}
        if d.startswith('nvme'):
            g = lambda k: (re.search(rf'{k}:\s+([\d,]+)', out) or [None, None])[1]
            r.update(poh=int((g('Power On Hours') or '0').replace(',', '')), used_pct=int(g('Percentage Used') or 0), spare=int(g('Available Spare') or 0),
                     media_err=int((g('Media and Data Integrity Errors') or '0').replace(',', '')), unsafe=int((g('Unsafe Shutdowns') or '0').replace(',', '')),
                     written_tb=round(int((g('Data Units Written') or '0').replace(',', '')) * 512000 / 1e12, 1))
        else:
            r['poh'] = attr(out, 'Power_On_Hours')[1]; r['realloc'] = attr(out, 'Reallocated_Sector_Ct')[1]; r['pending'] = attr(out, 'Current_Pending_Sector')[1]
            r['uncorr'] = attr(out, 'Offline_Uncorrectable')[1]; r['crc'] = attr(out, 'UDMA_CRC_Error_Count')[1]
            ds = re.search(r'(\d+)\s+\S+\s+Percentage Used Endurance Indicator', out)
            if ds:
                r['used_pct'] = int(ds.group(1)) if ds else None
                hw = attr(out, 'Host_Writes_GiB')[1]; r['written_tb'] = round(hw * 2**30 / 1e12, 1) if hw else None
        st = re.search(r'^# 1\s+(.+?)\s{2,}(.+?)\s{2,}\d+%\s+(\d+)', out, re.M)
        if st: r['last_test'] = {'type': st.group(1).strip(), 'status': st.group(2).strip(), 'at_hours': int(st.group(3))}
        bad = sum(x or 0 for x in (r.get('realloc'), r.get('pending'), r.get('uncorr'), r.get('media_err')))
        # CRC errors are lifetime cable/backplane counters: baseline them, flag only NEW ones
        if r.get('crc') is not None:
            base = SEEN.setdefault('crc_' + d, r['crc']); r['crc_base'] = base; r['crc_new'] = max(0, r['crc'] - base)
            if r['crc_new'] and SEEN.get('crc_alerted_' + d) != r['crc']:
                SEEN['crc_alerted_' + d] = r['crc']; event('ALERT', f"{d}: {r['crc_new']} new CRC errors (cable/backplane), total {r['crc']}", 'medic')
        r['verdict'] = 'FAIL' if r['health'] == 'FAILED' else 'WATCH' if bad or (r.get('crc_new') or 0) > 0 or (r.get('used_pct') or 0) >= 80 or (r.get('last_test') and 'without error' not in r['last_test']['status']) else 'OK'
        r['notes'] = ([f"{r['crc']} lifetime CRC errors (cable history), none new"] if r.get('crc') and not r.get('crc_new') else [])
        res[d] = r
    prev = EXT.get('medic', {}).get('drives', {})
    for d, r in res.items():
        p = prev.get(d)
        if p and p.get('verdict') != r['verdict']: event('ALERT' if r['verdict'] != 'OK' else 'UNIT', f"{d} health {p.get('verdict')} → {r['verdict']}", 'medic')
    ext_set('medic', {'ts': int(time.time()), 'drives': res})

# ---------------- PIPELINE + arr/qbit/seerr events (60 s) ----------------
TITLES = {}
def tleft(s):
    if not s: return None
    m = re.match(r'(?:(\d+)\.)?(\d+):(\d+):(\d+)', s)
    return (int(m.group(1) or 0) * 86400 + int(m.group(2)) * 3600 + int(m.group(3)) * 60 + int(m.group(4))) if m else None
def seerr_title(port, key, mtype, tmdb):
    k = f'{mtype}{tmdb}'
    if k not in TITLES:
        j = get(f'http://127.0.0.1:{port}/api/v1/{"movie" if mtype == "movie" else "tv"}/{tmdb}', {'X-Api-Key': key}, 10) or {}
        TITLES[k] = j.get('title') or j.get('name') or f'tmdb {tmdb}'
    return TITLES[k]
def pipeline():
    P = {'ts': int(time.time()), 'queue': [], 'calendar': [], 'requests': [], 'downloading': [], 'counts': {}}
    today = datetime.date.today(); end = today + datetime.timedelta(days=7)
    for app, port, inc in (('sonarr', 8989, 'includeSeries=true&includeEpisode=true'), ('radarr', 7878, 'includeMovie=true')):
        k = arrkey(app); h = {'X-Api-Key': k} if k else {}; b = f'http://127.0.0.1:{port}/api/v3/'
        q = get(b + f'queue?pageSize=60&{inc}', h, 20) or {}
        for r in q.get('records', []):
            name = (r.get('series') or {}).get('title') or (r.get('movie') or {}).get('title') or r.get('title')
            ep = r.get('episode') or {}
            P['queue'].append({'app': app, 'name': name, 'ep': f"S{ep.get('seasonNumber', 0):02d}E{ep.get('episodeNumber', 0):02d}" if ep else '', 'release': (r.get('title') or '')[:80],
                               'state': r.get('trackedDownloadState') or r.get('status'), 'status': r.get('trackedDownloadStatus'), 'size': r.get('size') or 0, 'left': r.get('sizeleft') or 0,
                               'eta': tleft(r.get('timeleft')), 'msg': '; '.join(m for x in (r.get('statusMessages') or []) for m in (x.get('messages') or []))[:140]})
        P['counts'][app] = q.get('totalRecords', 0)
        if app == 'sonarr':
            for c in get(b + f'calendar?start={today}&end={end}&includeSeries=true', h, 20) or []:
                P['calendar'].append({'app': 'TV', 'when': c.get('airDateUtc'), 'name': (c.get('series') or {}).get('title'), 'ep': f"S{c.get('seasonNumber', 0):02d}E{c.get('episodeNumber', 0):02d}", 'title': c.get('title'), 'has': c.get('hasFile')})
        else:
            for c in get(b + f'calendar?start={today}&end={end}', h, 20) or []:
                rel = [(k2, c.get(k2)) for k2 in ('digitalRelease', 'physicalRelease', 'inCinemas') if c.get(k2) and str(today) <= c.get(k2)[:10] <= str(end)]
                for kind, when in rel[:1]:
                    P['calendar'].append({'app': 'MOVIE', 'when': when, 'name': c.get('title'), 'ep': str(c.get('year') or ''), 'title': {'digitalRelease': 'digital', 'physicalRelease': 'physical', 'inCinemas': 'cinemas'}[kind], 'has': c.get('hasFile')})
        # history -> events
        hs = get(b + 'history?pageSize=25&sortKey=date&sortDirection=descending&' + inc, h, 20) or {}
        last = SEEN.get(app, 0); mx = last
        for r in reversed(hs.get('records', [])):
            if r['id'] <= last: continue
            mx = max(mx, r['id'])
            if last == 0: continue  # first run: baseline only
            et = r.get('eventType'); name = (r.get('series') or {}).get('title') or (r.get('movie') or {}).get('title') or ''
            ep = r.get('episode') or {}; tag = f" S{ep.get('seasonNumber', 0):02d}E{ep.get('episodeNumber', 0):02d}" if ep else ''
            kind = {'grabbed': 'GRAB', 'downloadFolderImported': 'IMPORT', 'downloadFailed': 'FAIL', 'episodeFileDeleted': 'DELETE', 'movieFileDeleted': 'DELETE', 'episodeFileRenamed': 'RENAME', 'movieFileRenamed': 'RENAME'}.get(et)
            if kind: event(kind, f"{name}{tag} · {(r.get('quality') or {}).get('quality', {}).get('name', '')}", app.upper(), iso(r.get('date')))
        SEEN[app] = mx
    P['calendar'].sort(key=lambda x: x['when'] or '')
    # qBittorrent downloading + completed events (cross-seed injections excluded)
    for x in get(QB + 'torrents/info?filter=downloading&sort=dlspeed&reverse=true&limit=20', t=10) or []:
        P['downloading'].append({'name': x['name'][:90], 'cat': x['category'], 'pct': round(100 * x['progress'], 1), 'dl': x['dlspeed'], 'eta': x['eta'] if x['eta'] < 8640000 else None, 'size': x['size'], 'state': x['state']})
    last = SEEN.get('qbit', 0); mx = last
    for x in get(QB + 'torrents/info?filter=completed&sort=completion_on&reverse=true&limit=20', t=10) or []:
        co = x.get('completion_on') or 0; mx = max(mx, co)
        if last and co > last and x['category'] != 'cross-seed': event('COMPLETE', f"{x['name'][:100]} ({x['category'] or 'none'})", 'CONVOY', co)
    SEEN['qbit'] = mx
    # Seerr requests
    for srv, (folder, port) in SEERR.items():
        k = seerrkey(folder)
        if not k: continue
        h = {'X-Api-Key': k}
        cnt = get(f'http://127.0.0.1:{port}/api/v1/request/count', h, 10) or {}
        P['counts']['req_' + srv] = {x: cnt.get(x) for x in ('pending', 'approved', 'processing', 'available', 'total')}
        rq = get(f'http://127.0.0.1:{port}/api/v1/request?take=15&skip=0&sort=added&filter=all', h, 15) or {}
        last = SEEN.get('seerr_' + srv, 0); mx = last
        for r in rq.get('results', []):
            md = r.get('media') or {}; title = seerr_title(port, k, md.get('mediaType'), md.get('tmdbId'))
            who = (r.get('requestedBy') or {}).get('displayName') or '?'
            status = {1: 'PENDING', 2: 'APPROVED', 3: 'DECLINED', 4: 'FAILED', 5: 'COMPLETED'}.get(r.get('status'), str(r.get('status')))
            avail = {1: 'unknown', 2: 'pending', 3: 'processing', 4: 'partial', 5: 'available'}.get(md.get('status'), '')
            P['requests'].append({'srv': srv, 'title': title, 'type': md.get('mediaType'), 'who': who, 'status': status, 'media': avail, 'when': r.get('createdAt')})
            if last and r['id'] > last: event('REQUEST', f"{who} requested {title}", srv, iso(r.get('createdAt')))
            mx = max(mx, r['id'])
        SEEN['seerr_' + srv] = mx
    P['requests'].sort(key=lambda x: x['when'] or '', reverse=True)
    ext_set('pipeline', P)

# ---------------- INTEL: viewing stats (10 min) ----------------
def intel():
    I = {'ts': int(time.time()), 'plex': {}, 'jf': {}}
    for rng in (7, 30):
        hs = taut('get_home_stats', time_range=rng, stats_count=6, stats_type='duration') or []
        st = {x.get('stat_id'): x.get('rows', []) for x in hs}
        I['plex'][str(rng)] = {
            'users': [{'name': r.get('friendly_name'), 'plays': r.get('total_plays'), 'secs': r.get('total_duration')} for r in st.get('top_users', [])],
            'movies': [{'name': r.get('title'), 'plays': r.get('total_plays'), 'secs': r.get('total_duration')} for r in st.get('top_movies', [])],
            'tv': [{'name': r.get('grandparent_title') or r.get('title'), 'plays': r.get('total_plays'), 'secs': r.get('total_duration')} for r in st.get('top_tv', [])],
            'platforms': [{'name': r.get('platform'), 'plays': r.get('total_plays')} for r in st.get('top_platforms', [])],
            'concurrent': [{'name': r.get('title'), 'count': r.get('count')} for r in st.get('most_concurrent', [])]}
    hod = taut('get_plays_by_hourofday', time_range=30, y_axis='duration') or {}
    I['plex']['hours'] = [sum((s.get('data') or [0] * 24)[i] or 0 for s in hod.get('series', [])) for i in range(24)] if hod else []
    stt = taut('get_plays_by_stream_type', time_range=30, y_axis='duration') or {}
    I['plex']['stream_type'] = {s.get('name'): sum(v or 0 for v in s.get('data', [])) for s in stt.get('series', [])} if stt else {}
    byd = taut('get_plays_by_date', time_range=30, y_axis='duration') or {}
    if byd: I['plex']['daily'] = {'dates': byd.get('categories', []), 'secs': [sum((s.get('data') or [])[i] or 0 for s in byd.get('series', [])) for i in range(len(byd.get('categories', [])))]}
    with L: J = json.loads(json.dumps(INTEL_JF))
    for rng in (7, 30):
        cut = (datetime.date.today() - datetime.timedelta(days=rng - 1)).isoformat(); us, ts_ = Counter(), Counter(); tc = dp = 0
        for day, D in J.items():
            if day < cut: continue
            us.update(D['users']); ts_.update(D['titles']); tc += D['tc']; dp += D['dp']
        I['jf'][str(rng)] = {'users': [{'name': k, 'secs': v} for k, v in us.most_common(6)], 'titles': [{'name': k, 'secs': v} for k, v in ts_.most_common(6)], 'tc': tc, 'dp': dp}
    hh = Counter()
    for D in J.values(): hh.update({int(k): v for k, v in D['hours'].items()})
    I['jf']['hours'] = [hh.get(i, 0) for i in range(24)]
    I['jf']['days'] = len(J); I['jf']['daily'] = {'dates': sorted(J), 'secs': [sum(J[d]['users'].values()) for d in sorted(J)]}
    ext_set('intel', I)

# ---------------- NETWORK intel (10 min) ----------------
def network():
    N = {'ts': int(time.time())}
    try: v = json.loads(sh("docker exec qbittorrent-vpn curl -s -m 8 https://ipinfo.io/json", 20) or '{}')
    except Exception: v = {}
    try: w = json.loads(sh('curl -s -m 8 https://ipinfo.io/json', 15) or '{}')
    except Exception: w = {}
    N['vpn'] = {k: v.get(k) for k in ('ip', 'city', 'region', 'country', 'org')}
    N['wan'] = {k: w.get(k) for k in ('ip', 'city', 'country', 'org')}
    N['leak_ok'] = bool(v.get('ip')) and v.get('ip') != w.get('ip')
    prev = EXT.get('network', {})
    if prev.get('vpn', {}).get('ip') and v.get('ip') and prev['vpn']['ip'] != v.get('ip'): event('NET', f"VPN exit changed → {v.get('city')}, {v.get('country')}", 'CONVOY')
    try:
        ts = json.loads(sh('docker exec ix-tailscale-tailscale-1 tailscale status --json', 20) or '{}')
        peers = [{'name': p.get('HostName'), 'os': p.get('OS'), 'online': p.get('Online'), 'last': p.get('LastSeen'), 'exit': p.get('ExitNode')} for p in (ts.get('Peer') or {}).values()]
        N['tailscale'] = {'self': (ts.get('Self') or {}).get('HostName'), 'state': ts.get('BackendState'), 'peers': sorted(peers, key=lambda p: (not p['online'], p['name'] or ''))}
    except Exception: N['tailscale'] = {}
    tun = []
    for c in ('cloudflared', 'cloudflared-arcturus'):
        st = sh(f"docker inspect {c} --format '{{{{.State.Status}}}}|{{{{.State.StartedAt}}}}|{{{{.RestartCount}}}}'").split('|')
        if len(st) < 3: continue
        reg = sh(f"docker logs {c} 2>&1 | grep -c 'Registered tunnel connection'")
        err = sh(f"docker logs --since 1h {c} 2>&1 | grep -cE ' ERR |error='")
        tun.append({'name': c, 'status': st[0], 'since': st[1], 'restarts': int(st[2] or 0), 'registered': int(reg or 0), 'err_1h': int(err or 0)})
    N['tunnels'] = tun
    ext_set('network', N)

# ---------------- long history: 24 h @1 min, 30 d @15 min ----------------
LONG_KEYS = ('cpu', 'net_rx', 'net_tx', 'tank_r', 'tank_w', 'qb_up', 'qb_dl', 'zd', 'load', 'mem_avail', 'streams')
HL = loadstate('history', {})
HL.setdefault('t', []); HL.setdefault('temps_t', []); HL.setdefault('temps', {})
for k in LONG_KEYS: HL.setdefault(k, [])
# per-bucket true max/min (CHG-2026-046), padded with None so they line up with 't'
for k in LONG_KEYS:
    for s in ('_max', '_min'): HL[k + s] = ([None] * len(HL['t']) + HL.get(k + s, []))[-len(HL['t']):] if HL['t'] else HL.get(k + s, [])
H30 = loadstate('history30', {})
H30.setdefault('t', []); H30.setdefault('pool_alloc', []); H30.setdefault('pool_size', None)
# CHG-2026-060: usable bytes from zfs (same as the TrueNAS UI), padded with None to line up with 't'
for k in ('tank_used', 'tank_avail'): H30[k] = ([None] * len(H30['t']) + H30.get(k, []))[-len(H30['t']):] if H30['t'] else H30.get(k, [])
H30.pop('forecast', None)
for k in LONG_KEYS: H30.setdefault(k, [])
for k in LONG_KEYS:
    for s in ('_max', '_min'): H30[k + s] = ([None] * len(H30['t']) + H30.get(k + s, []))[-len(H30['t']):] if H30['t'] else H30.get(k + s, [])
ACC15MX = {k: [] for k in LONG_KEYS}; ACC15MN = {k: [] for k in LONG_KEYS}
ACC = {k: [] for k in LONG_KEYS}; ACC15 = {k: [] for k in LONG_KEYS}
def temps():
    t = {}
    for d in re.findall(r'^(sd[a-z]+|nvme\d+n\d+)', sh('lsblk -dno NAME'), re.M):
        out = sh(f'smartctl -n standby -A /dev/{d}', 20)
        mt = re.search(r'Temperature_Celsius.*?(\d+)(?:\s*\(.*)?$', out, re.M) or re.search(r'Temperature:\s+(\d+)', out)
        t[d] = int(mt.group(1)) if mt else None
    c = re.search(r'\+([\d.]+)', sh("sensors 2>/dev/null | grep -m1 'Package id 0'")); t['cpu'] = float(c.group(1)) if c else None
    with L:
        HL['temps_t'].append(int(time.time())); HL['temps_t'] = HL['temps_t'][-720:]
        for k, v in t.items():
            arr = HL['temps'].setdefault(k, []); arr.append(v)
            while len(arr) < len(HL['temps_t']): arr.insert(0, None)
            HL['temps'][k] = arr[-720:]
        MED_T.clear(); MED_T.update(t)
def flush_long():
    with L:
        HL['t'].append(int(time.time())); HL['t'] = HL['t'][-1440:]
        for k in LONG_KEYS:
            v = ACC[k]; HL[k].append(round(sum(v) / len(v), 2) if v else None); HL[k] = HL[k][-1440:]; ACC15[k].extend(v)
            HL[k + '_max'].append(round(max(v), 2) if v else None); HL[k + '_max'] = HL[k + '_max'][-1440:]
            HL[k + '_min'].append(round(min(v), 2) if v else None); HL[k + '_min'] = HL[k + '_min'][-1440:]
            if v: ACC15MX[k].append(max(v)); ACC15MN[k].append(min(v))
            ACC[k] = []
        snap = json.loads(json.dumps(HL))
    savestate('history', snap); wjson(WWW + '/history.json', snap)
def flush30():
    p = sh('zpool list -Hp -o size,alloc tank').split()
    u = sh('zfs get -Hp -o value used,available tank').split()
    with L:
        H30['t'].append(int(time.time())); H30['t'] = H30['t'][-2880:]
        for k in LONG_KEYS:
            v = ACC15[k]; H30[k].append(round(sum(v) / len(v), 2) if v else None); H30[k] = H30[k][-2880:]; ACC15[k] = []
            H30[k + '_max'].append(round(max(ACC15MX[k]), 2) if ACC15MX[k] else None); H30[k + '_max'] = H30[k + '_max'][-2880:]
            H30[k + '_min'].append(round(min(ACC15MN[k]), 2) if ACC15MN[k] else None); H30[k + '_min'] = H30[k + '_min'][-2880:]
            ACC15MX[k] = []; ACC15MN[k] = []
        if len(p) == 2: H30['pool_size'] = int(p[0]); H30['pool_alloc'].append(int(p[1]))
        else: H30['pool_alloc'].append(None)
        H30['pool_alloc'] = H30['pool_alloc'][-2880:]
        # CHG-2026-060: measured only. No fit, no extrapolation.
        ok = len(u) == 2 and u[0].isdigit() and u[1].isdigit()
        H30['tank_used'].append(int(u[0]) if ok else None); H30['tank_used'] = H30['tank_used'][-2880:]
        H30['tank_avail'].append(int(u[1]) if ok else None); H30['tank_avail'] = H30['tank_avail'][-2880:]
        pts = [(t, a) for t, a in zip(H30['t'], H30['tank_used']) if a is not None]
        def _delta(h):
            # newest real sample minus the newest real sample taken at least h hours earlier (7.5 min grace)
            if len(pts) < 2: return None
            lt, lu = pts[-1]; old = [x for x in pts if x[0] <= lt - h * 3600 + 450]
            if not old: return None
            ot, ou = old[-1]
            return {'bytes': lu - ou, 'from_ts': ot, 'to_ts': lt}
        H30['tank'] = {'used': H30['tank_used'][-1], 'avail': H30['tank_avail'][-1], 'ts': H30['t'][-1],
                       'd24': _delta(24), 'd7': _delta(168), 'since_ts': pts[0][0] if pts else None} if ok else None
        H30.pop('forecast', None)
        snap = json.loads(json.dumps(H30))
    savestate('history30', snap); wjson(WWW + '/history30.json', snap)

# ---------------- SSE push server :7577 ----------------
LATEST = [b'', 0]; COND = threading.Condition(); CLIENTS = [0]
class SSE(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if not self.path.startswith('/stream'):
            self.send_response(404); self.end_headers(); return
        if CLIENTS[0] >= 24:
            self.send_response(503); self.end_headers(); return
        self.send_response(200)
        for k, v in (('Content-Type', 'text/event-stream'), ('Cache-Control', 'no-cache'), ('Access-Control-Allow-Origin', '*'), ('X-Accel-Buffering', 'no')): self.send_header(k, v)
        self.end_headers(); CLIENTS[0] += 1; seq = -1
        try:
            while True:
                with COND:
                    COND.wait_for(lambda: LATEST[1] != seq, timeout=15)
                    data, s2 = LATEST
                if s2 == seq: self.wfile.write(b': ping\n\n')
                else: seq = s2; self.wfile.write(b'data: ' + data + b'\n\n')
                self.wfile.flush()
        except Exception: pass
        finally: CLIENTS[0] -= 1
def serve():
    try:
        srv = ThreadingHTTPServer(('0.0.0.0', 7577), SSE); srv.daemon_threads = True; srv.serve_forever()
    except Exception as e: logerr('sse', e)
threading.Thread(target=serve, daemon=True, name='sse').start()

def ext_writer():
    if EXT_DIRTY[0]:
        with L: snap = json.loads(json.dumps(EXT)); EXT_DIRTY[0] = False
        snap['ts'] = int(time.time()); wjson(WWW + '/ext.json', snap)
with L: EXT['events'] = EVS['list'][-150:]
loop(medium, 15); loop(sessions, 5); loop(top, 5); loop(slow, 300, 2); loop(temps, 120, 3)
loop(medic, 1800, 20); loop(pipeline, 60, 5); loop(intel, 600, 30); loop(network, 600, 10); loop(ext_writer, 5, 8)

# ---------------- fast loop (1 s) ----------------
def cpustat():
    r = []
    for l in open('/proc/stat'):
        if not l.startswith('cpu'): break
        v = [int(x) for x in l.split()[1:]]; r.append((sum(v), v[3] + v[4]))
    return r
def disks():
    r = {}
    for l in open('/proc/diskstats'):
        f = l.split()
        if re.fullmatch(r'sd[a-z]+|nvme\d+n\d+', f[2]): r[f[2]] = (int(f[5]), int(f[9]))
    return r
def net():
    for l in open('/proc/net/dev'):
        if l.strip().startswith('enp3s0:'): f = l.split(':')[1].split(); return int(f[0]), int(f[8])
    return 0, 0
def zdpid():
    p = sh("pgrep -f '^python3 -I zdmig.py run$'").split()
    return p[0] if p else None
ZDL = {'t': 0, 'v': None}
def zdlog():
    # downloads-phase totals/progress from the migration log (CHG-2026-047); cached 15 s
    if time.time() - ZDL['t'] < 15: return ZDL['v']
    ZDL['t'] = time.time(); v = {}
    try:
        lines = open('/mnt/app-pool/config/mig-zerodark/progress.log').read().splitlines()[-400:]
        for l in lines:
            m = re.search(r'downloads phase: (\d+) files, ([\d.]+) TB', l)
            if m: v = {'files_total': int(m.group(1)), 'bytes_total': float(m.group(2)) * 1e12, 'start': time.mktime(time.strptime(l[:19], '%Y-%m-%d %H:%M:%S'))}
            m = re.search(r'downloads (\d+)/(\d+) copied ([\d.]+) TB linked ([\d.]+) TB', l)
            if m and v:
                if 'base_copied' not in v: v['base_copied'] = float(m.group(3)) * 1e12
                v['files_done'] = int(m.group(1)); v['log_ts'] = l[:19]
            if l.find('FINISHED') >= 0 and v: v['finished'] = True
    except Exception: v = {}
    ZDL['v'] = v or None; return ZDL['v']
ZDM = {'t': 0, 'v': None}
def zdlive(start, pid):
    # exact downloads-phase progress (CHG-2026-049): per-file rows from the migration manifest + bytes of files being written now
    if time.time() - ZDM['t'] < 2: return ZDM['v']
    ZDM['t'] = time.time(); v = None
    try:
        import sqlite3
        c = sqlite3.connect('file:/mnt/app-pool/config/mig-zerodark/manifest.db?mode=ro', uri=True, timeout=1)
        r = {(h, st): (n, b or 0) for h, st, n, b in c.execute('select how,status,count(*),sum(size) from f where ts>=? group by how,status', (start,))}
        c.close()
        inflight = 0
        if pid:
            for fd in os.listdir(f'/proc/{pid}/fd'):
                try:
                    t = os.readlink(f'/proc/{pid}/fd/{fd}')
                    if t.endswith('.zdpart'): inflight += os.path.getsize(t)
                except OSError: pass
        cp, ln, er = r.get(('copy', 'ok'), (0, 0)), r.get(('link', 'ok'), (0, 0)), r.get(('copy', 'error'), (0, 0))
        v = {'files_done': cp[0] + ln[0] + er[0], 'copied': cp[1] + inflight, 'linked': ln[1], 'inflight': inflight, 'errors_dl': er[0]}
        v['bytes_done'] = v['copied'] + v['linked']
    except Exception: v = None
    ZDM['v'] = v; return v
def zdio(pid):
    try: return int(re.search(r'write_bytes: (\d+)', open(f'/proc/{pid}/io').read()).group(1))
    except Exception: return None

SK = ('cpu', 'net_tx', 'net_rx', 'tank_r', 'tank_w', 'zd', 'qb_up', 'qb_dl')
HIST = {k: deque(maxlen=300) for k in SK}
DH = {}
pc, pd, pn, pt = cpustat(), disks(), net(), time.time()
pid = zdpid(); pz = zdio(pid) if pid else None; zcheck = 0; lastmin = int(time.time() // 60); last15 = int(time.time() // 900); seq = 0
while True:
    time.sleep(max(0.05, 1 - (time.time() - pt)))
    try:
        now = time.time(); dt = max(0.2, now - pt)
        c, d, n = cpustat(), disks(), net()
        cores = [round(100 * (1 - (c[i][1] - pc[i][1]) / max(1, c[i][0] - pc[i][0])), 1) for i in range(min(len(c), len(pc)))]
        cpu = cores[0]; cores = cores[1:]
        io = {k: {'r_MBps': round((d[k][0] - pd[k][0]) * 512 / dt / 1e6, 1), 'w_MBps': round((d[k][1] - pd[k][1]) * 512 / dt / 1e6, 1)} for k in d if k in pd}
        for k, v in io.items():
            h = DH.setdefault(k, {'r': deque(maxlen=60), 'w': deque(maxlen=60)}); h['r'].append(v['r_MBps']); h['w'].append(v['w_MBps'])
            v['hr'] = list(h['r']); v['hw'] = list(h['w'])
        rx, tx = round((n[0] - pn[0]) / dt / 1e6, 2), round((n[1] - pn[1]) / dt / 1e6, 2)
        pc, pd, pn, pt = c, d, n, now
        if now - zcheck > 10: pid = zdpid(); zcheck = now
        z = zdio(pid) if pid else None
        zrate = round((z - pz) / dt / 1e6, 1) if (z is not None and pz is not None and z >= pz) else 0.0
        pz = z
        m = {l.split(':')[0]: int(l.split()[1]) for l in open('/proc/meminfo')}
        a = {l.split()[0]: int(l.split()[2]) for l in open('/proc/spl/kstat/zfs/arcstats').read().splitlines()[2:]}
        ti = get(QB + 'transfer/info', t=2) or {}
        tank = [k for k in io if re.fullmatch(r'sd[a-h]', k)]
        tr, tw = round(sum(io[k]['r_MBps'] for k in tank)), round(sum(io[k]['w_MBps'] for k in tank))
        load = [float(x) for x in open('/proc/loadavg').read().split()[:3]]
        avail = round(m['MemAvailable'] / 2**20, 1)
        qu, qd = round((ti.get('up_info_speed') or 0) / 1e6, 2), round((ti.get('dl_info_speed') or 0) / 1e6, 2)
        with L: nst = len(SES.get('list', []))
        cur = {'cpu': cpu, 'net_tx': tx, 'net_rx': rx, 'tank_r': tr, 'tank_w': tw, 'zd': zrate, 'qb_up': qu, 'qb_dl': qd}
        for k, v in cur.items(): HIST[k].append(v)
        for k, v in {**cur, 'load': load[0], 'mem_avail': avail, 'streams': nst}.items(): ACC[k].append(v)
        O = {'ts': round(now, 2), **STATIC, 'uptime_s': int(float(open('/proc/uptime').read().split()[0])), 'load': load,
             'cpu_pct': cpu, 'cores': cores, 'mem': {'total_gib': round(m['MemTotal'] / 2**20, 1), 'avail_gib': avail},
             'arc': {'size_gib': round(a['size'] / 2**30, 1), 'max_gib': round(a['c_max'] / 2**30, 1), 'hit_pct': round(100 * a['hits'] / max(1, a['hits'] + a['misses']), 1)},
             'net': {'rx_MBps': rx, 'tx_MBps': tx}, 'disk_io': io, 'tank_io': {'r': tr, 'w': tw},
             'qbit': {k: ti.get(k) for k in ('dl_info_speed', 'up_info_speed', 'dl_info_data', 'up_info_data', 'connection_status', 'dht_nodes')},
             'hist': {k: list(v) for k, v in HIST.items()}, 'sse_clients': CLIENTS[0]}
        try:
            st = json.load(open('/mnt/app-pool/config/mig-zerodark/state.json'))
            O['zerodark'] = {k: st.get(k) for k in ('phase', 'copied_bytes', 'copied_files', 'linked_bytes', 'errors', 'rate_MBps', 'total_movie_bytes', 'elapsed_h')}
            O['zerodark'].update(alive=pid is not None, live_MBps=zrate)
            dl = zdlog()
            if dl and 'base_copied' in dl:
                done = max(0, (st.get('copied_bytes') or 0) - dl['base_copied']) + (st.get('linked_bytes') or 0)
                O['zerodark']['dl'] = {'files_total': dl['files_total'], 'files_done': dl.get('files_done', 0), 'bytes_total': dl['bytes_total'], 'bytes_done': done,
                    'copied': max(0, (st.get('copied_bytes') or 0) - dl['base_copied']), 'linked': st.get('linked_bytes') or 0, 'start': dl.get('start'), 'state_ts': os.path.getmtime('/mnt/app-pool/config/mig-zerodark/state.json'), 'finished': bool(dl.get('finished')) or st.get('phase') == 'done'}
                lv = zdlive(dl.get('start') or 0, pid) if not O['zerodark']['dl']['finished'] else None
                if lv: O['zerodark']['dl'].update(lv, live=True)
        except Exception: O['zerodark'] = None
        with L:
            O.update({k: v for k, v in MED.items() if k != 'ts'}); O['med_ts'] = MED.get('ts'); O['slow'] = dict(SLOW)
            O['sessions'] = dict(SES); O['top'] = TOP.get('list', []); O['temps'] = dict(MED_T)
        O['cpu_temp'] = O['temps'].get('cpu')
        raw = json.dumps(O, separators=(',', ':')).encode()
        tmp = WWW + '/data.json.tmp'
        with open(tmp, 'wb') as f: f.write(raw)
        os.chmod(tmp, 0o644); os.replace(tmp, WWW + '/data.json')
        seq += 1
        with COND: LATEST[0] = raw; LATEST[1] = seq; COND.notify_all()
        if int(now // 60) != lastmin: lastmin = int(now // 60); flush_long()
        if int(now // 900) != last15: last15 = int(now // 900); flush30()
    except Exception as e: logerr('main', e)
