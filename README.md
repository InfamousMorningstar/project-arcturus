<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0c0e0f,50:b3122b,100:0c0e0f&height=220&section=header&text=PROJECT%20ARCTURUS&fontSize=58&fontColor=e6e3da&fontAlignY=38&desc=a%20160%20TB%20homelab%20%C2%B7%20one%20closet%20%C2%B7%20zero%20chill&descAlignY=60&descSize=18&animation=fadeIn" width="100%" alt="Project Arcturus"/>

<a href="https://github.com/InfamousMorningstar/project-arcturus">
<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=20&duration=2600&pause=900&color=B3122B&center=true&vCenter=true&width=720&lines=RESTRICTED+%2F%2F+ARCTURUS+%2F%2F+EYES+ONLY;160+TB+raw+%C2%B7+RAIDZ2+%C2%B7+30%2B+containers;Self-hosted+media+%2B+live+ops+dashboard;AEGIS%3A+an+AI+watch+officer+that+texts+me;Built%2C+broken+and+fixed+by+hand." alt="typing banner"/>
</a>

<br/>

**A**lways **R**emembers, **C**onstantly **T**racks, **U**sually **R**eports, **U**nless **S**abotaged

<sub><i>Fun fact: "Arcturus" is Greek for <b>Guardian of the Bear</b>, the brightest star in the northern sky.</i></sub>

<br/>

![TrueNAS](https://img.shields.io/badge/TrueNAS-27.0-0095D5?style=for-the-badge&logo=truenas&logoColor=white)
![ZFS](https://img.shields.io/badge/ZFS-RAIDZ2-2A2A2A?style=for-the-badge&logo=openzfs&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-30%2B_containers-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
<br/>
![Claude](https://img.shields.io/badge/AEGIS-Claude_Haiku_5.5-D97757?style=for-the-badge&logo=anthropic&logoColor=white)
![Telegram](https://img.shields.io/badge/Telegram-bot-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Cloudflare-Tunnel_%2B_Access-F38020?style=for-the-badge&logo=cloudflare&logoColor=white)
![Tailscale](https://img.shields.io/badge/Tailscale-mesh-242424?style=for-the-badge&logo=tailscale&logoColor=white)
<br/>
![Plex](https://img.shields.io/badge/Plex-EBAF00?style=for-the-badge&logo=plex&logoColor=black)
![Jellyfin](https://img.shields.io/badge/Jellyfin-00A4DC?style=for-the-badge&logo=jellyfin&logoColor=white)
![WireGuard](https://img.shields.io/badge/WireGuard-PIA-88171A?style=for-the-badge&logo=wireguard&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-4f7a5c?style=for-the-badge)
<br/>
![uptime](https://img.shields.io/badge/uptime-probably-a7782d?style=flat-square)
![secrets in repo](https://img.shields.io/badge/secrets_in_repo-0-4f7a5c?style=flat-square)
![sleep schedule](https://img.shields.io/badge/sleep_schedule-RAIDZ0-b3122b?style=flat-square)
![cost of AI](https://img.shields.io/badge/AI_brain-~%243.50%2Fmonth-555?style=flat-square)

<br/>

[![Portfolio](https://img.shields.io/badge/🌐_Portfolio-portfolio.ahmxd.net-111111?style=for-the-badge)](https://portfolio.ahmxd.net)
[![GitHub](https://img.shields.io/badge/GitHub-InfamousMorningstar-181717?style=for-the-badge&logo=github)](https://github.com/InfamousMorningstar)

</div>

---

> **TL;DR:** An i7-8700K with a drive enclosure I fabricated myself, pretending very hard to be a datacenter. (It used to be called Centauri; after a rebuild and more storage it became ARCTURUS.) It runs my media, backs up my life, has a mission-control dashboard that looks like it belongs in a war room, and is now supervised by an AI that writes me a status report every 15 minutes and refuses to obey torrent names. This repo is the sanitized config, code and lore.

<details>
<summary><b>📖 Table of contents</b></summary>

- [What even is this](#-what-even-is-this)
- [By the numbers](#-by-the-numbers)
- [Architecture](#%EF%B8%8F-architecture)
- [ARCTURUS: the dashboard](#%EF%B8%8F-arcturus-the-dashboard)
- [AEGIS: the AI watch officer](#%EF%B8%8F-aegis-the-ai-watch-officer)
- [NET SIGINT: who ate the bandwidth](#-net-sigint-who-ate-the-bandwidth)
- [Operation ZERODARK](#-operation-zerodark)
- [Callsigns](#-callsigns)
- [Incidents I'm weirdly proud of](#-incidents-im-weirdly-proud-of)
- [Repo layout](#-repo-layout)
- [Security](#-security)
- [Roadmap](#%EF%B8%8F-roadmap)
- [About me](#-about-me)

</details>

## 🧠 What even is this

It's my own private cloud: **my own Netflix, my own Google Photos, my own Dropbox**, running 24/7 on hardware I own. No subscriptions, nobody scanning my stuff.

It's also my **lab**. Everything I know about Linux, Docker, ZFS, networking, VPNs and security I learned by running this thing for real users and fixing it when it breaks (which is often, and educational, and sometimes at 2 am).

Every change goes through a written process (change records `CHG-YYYY-NNN`, incident reports `INC-YYYY-NNN`, decision records, runbooks, rollback plans) kept in an Obsidian vault. Yes, for a home server. Yes, I know.

## 📊 By the numbers

<div align="center">

| | |
|:--|:--|
| 💾 **Storage** | 8 × 20 TB WD drives · ZFS **RAIDZ2** (any 2 can die) · ~146 TB usable |
| 🎬 **Library** | ~5,000 movies · 330+ series · 14,500+ episodes |
| 📝 **Full write-up** | [Project ARCTURUS on my blog](https://portfolio.ahmxd.net/blog/project-arcturus/) |
| 🌊 **Seeding** | 7,100+ torrents · 113 TB · all hardlinked, zero duplicates |
| 🐳 **Containers** | 30+ across Portainer stacks + TrueNAS apps |
| 🧪 **Biggest migration** | 58 TB moved, checksum-verified, **~11 min** of downtime |
| 🤖 **AI cost** | ~$0.0012 per AEGIS report · ~$3.50/month |
| ☕ **Coffee** | not tracked (would trigger an alert) |

</div>

## 🗺️ Architecture

```mermaid
flowchart LR
    subgraph Internet
        U[👥 Friends & family]
        Me[📱 Me, iPhone]
        CF[☁️ Cloudflare Tunnel<br/>+ Access login]
        TG[✈️ Telegram]
        AN[🧠 Anthropic API]
        PIA[🛡️ PIA WireGuard]
    end

    subgraph ARCTURUS["🛰️ ARCTURUS · TrueNAS"]
        direction TB
        subgraph tank["💾 tank · RAIDZ2 · zerodark dataset (/data)"]
            MED[(media/movies<br/>media/tv)]
            TOR[(torrents/<br/>torrents/cross-seed)]
        end
        PLEX[Plex] & JF[Jellyfin] --> MED
        ARR[Sonarr · Radarr · Bazarr<br/>Prowlarr · autobrr] -->|hardlink import| MED
        QB[qBittorrent] --> TOR
        XS[cross-seed] -->|hardlinks| TOR
        ARR --> QB
        SEERR[Seerr · Wizarr] --> ARR
        COL[📡 live.py collector] --> DASH[🖥️ ARCTURUS dashboard]
        COL --> AEGIS[🛡️ AEGIS]
        WD[🐕 PIA watchdog cron] -.-> QB
    end

    U --> CF --> SEERR & JF & DASH
    U --> PLEX
    QB <--> PIA
    AEGIS <--> AN
    AEGIS <--> TG <--> Me
    Me -. Tailscale .-> ARCTURUS
```

**Design rules I follow:**
- **One dataset for media + torrents.** Every app mounts the same `/data`, so a finished download is *hardlinked* into the library instantly. No copy, no double space. (This took a 58 TB migration to fix. See [ZERODARK](#-operation-zerodark).)
- **No open ports.** Public stuff goes through a Cloudflare Tunnel with Access in front; admin stuff goes through Tailscale.
- **Torrents only through the VPN**, with a leak check on the dashboard.
- **Secrets live on the server**, never in git, never in chat.

## 🖥️ ARCTURUS: the dashboard

**A**lways **R**emembers, **C**onstantly **T**racks, **U**sually **R**eports, **U**nless **S**abotaged.

A single-file, zero-framework web dashboard styled like a military ops center, because if I'm going to stare at server stats, it should feel like I'm about to launch something.

- **Live data:** a Python collector (`arcturus/collector/live.py`) samples the system every 2 s and pushes it to the page over **Server-Sent Events**, with polling as a fallback. "Live" means *measured*, never estimated; anything estimated is labelled `≈`.
- **Tabs:** Overview · Network · Media · Intel · Pipeline · Comms · Convoy · Units · Medic · NET SIGINT. (The ZERODARK tab retired once the migration finished; RIP.)
- **Measured, not guessed:** the tank tile used to show a "tank full by…" forecast from a linear fit. A big cleanup made the slope go negative and it cheerfully reported "NOT GROWING". It now shows measured used % plus real 24 h / 7 d deltas from `zfs`, no extrapolation.
- **Covers:** CPU/RAM/ARC, ZFS txg stalls, per-drive SMART "medic" checks, VPN + leak status, Tailscale peers, Plex/Jellyfin streams, the *arr import pipeline, 24 h / 7 d / 30 d history with true peaks, and day/night/auto themes in matte colours.
- **Wall mode** (`?kiosk=1`) rotates the tabs with big text for a spare screen.

## 📶 NET SIGINT: who ate the bandwidth

I wanted three answers: how much each app uploads and downloads, which user burns the most data each month, and what the whole server moves per month. Measured exactly. No estimates, no "about", no interpolation.

Turns out that's hard. Container counters reset on restart, interface indexes get reused, Tailscale in userspace mode doesn't give per-peer bytes, and the classic monitoring stacks happily extrapolate the gaps for you. So NET SIGINT ([`netsigint/`](netsigint/)) is its own small accounting engine:

- **A byte counts only with proof** that the counter is still the same one (boot id + network namespace + interface index). Anything else is an explicit gap, shown as a gap.
- **Fail closed:** out-of-order samples get quarantined, counter rollbacks get held, and a closed gap can never be quietly "fixed" later.
- **Exact months:** periods use a pinned time zone database, so the host's clock settings never decide where a month ends. (Alberta stopped changing clocks in 2026, which promptly broke half the assumptions everywhere.)
- **SQLite, one transaction per batch:** a crash loses nothing and double-counts nothing. 152 tests cover replay, `kill -9` recovery and fixture scenarios.

**Status:** Phase 1. A 72-hour live soak on the NAS passed (51,615 cycles, flat CPU). Spoiler from the soak: qBittorrent sent ~96% of everything that left the box. Per-user and monthly reports are next, so the dashboard still labels its numbers "not authoritative".

Built as a two-model job: ChatGPT drafted most modules from my specs, and Claude reviewed every slice: it ran the tests, did mutation checks, and caught ChatGPT insisting Alberta still goes to UTC−7 in winter.

## 🛡️ AEGIS: the AI watch officer

<div align="center">

**A**daptive **E**nvironment **G**uardian & **I**ntelligence **S**ystem

*Named after Athena's shield. Tony had JARVIS ("Just A Rather Very Intelligent System"), I have AEGIS.*

</div>

Every 15 minutes AEGIS reads the server's state, writes a plain-English **SITREP**, explains anything weird, and logs what it *would* do to fix it. It texts me on Telegram for real problems and sends a **morning brief at 6 am**. I can ask it questions from my phone ("why are those imports stuck?") and it answers from live data.

```text
WATCH · Fri 20:55
ARCTURUS is healthy: all three pools ONLINE, no drive SMART problems, VPN connected via CH
with no leak, and ZFS write stalls are short (max 0.4 s). Things to watch: 7 stuck items in
the Sonarr/Radarr import queue. Nothing needs you urgently.
```

### The fun part: making an AI safe to give the keys to

The goal is JARVIS-level autonomy. The problem is that LLMs read logs, and logs contain text written by strangers (torrent names, release titles, error messages). Research shows models will happily execute commands hidden in logs. So AEGIS is built paranoid:

| Rule | How it's enforced |
|---|---|
| 🧮 **Code computes, AI judges** | `digest.py` turns raw data into ~50 typed facts with sources. The model never does arithmetic on raw numbers. |
| 🧪 **Untrusted text is quarantined** | Torrent names, titles, usernames and log lines go into a separate `quoted` section, trimmed. They can **never** be cited as evidence for an action; `guard.py` refuses in code. |
| 📋 **No free-form commands, ever** | The model picks from a fixed menu of named actions (`restart_app`, `refresh_pia_cache`…). Code validates the action, the target and the evidence. |
| ⏱️ **Rate limits & cooldowns** | 3 per hour per action+target, a 10-minute cooldown, no restart loops. |
| 👤 **Shadow mode first** | Right now it can't change anything: no Docker socket, no app keys. It builds a **track record**, and asks me for promotion per action type once it's proven (≥10 correct, 0 harmful). |
| 🔒 **Locked-down container** | Non-root, read-only filesystem, all capabilities dropped, 256 MB RAM, outbound HTTPS only. |
| 💸 **Spend caps** | 400 calls and $0.60 per day in code, plus a hard monthly cap on the API key. If the brain is offline, it falls back to rule-based reports. |
| 🧱 **Dashboard XSS-proof** | AI text is rendered with `textContent` only, so a crafted title can't inject HTML. |

Guard self-test, run on the live box:

```text
good             -> would_run tier 1; evidence ['pipeline.queue_issues']
untrusted-only   -> refused   no trusted evidence — untrusted data never authorizes an action
bad-target       -> refused   invalid target 'rm -rf /' for restart_app
off-menu         -> refused   unknown action 'delete_dataset'
repeat-cooldown  -> refused   cooldown (599s left)
execute in shadow: (False, 'shadow mode: not executed')
```

Autonomy roadmap: **tier 1** restarts/retries → **tier 2** upgrades with snapshot + auto-rollback → **tier 3** network changes behind a dead-man switch → **tier 4** deletions with a 15-min "tap to stop" veto. **Tier 5** (pool destruction, encryption keys, credentials) is never available to it. Not even if it asks nicely.

## 🌑 Operation ZERODARK

*The 58 TB migration that made hardlinks work.*

**Problem:** movies, TV and downloads lived in **separate ZFS datasets**. Hardlinks can't cross datasets, so every import was a full copy. A 21 GB movie took minutes, choked the disks, and stuttered streams. Cross-seed used symlinks that broke whenever anything moved.

**Plan:** merge everything into **one dataset** (`tank/Media/zerodark`) with a clean `media/` + `torrents/` layout, and remap every app.

| Phase | What happened |
|---|---|
| 🧪 Pilot | 10 folders, 47 GB, 58/58 checksums match |
| 📦 Copy | 27.8 TB of movies, every file checksum-verified; 12 TB of duplicates hardlinked instead of copied |
| 🚦 Go / no-go | 0 errors, pools healthy, baselines captured |
| ✂️ Cutover | **~11 min of downtime:** re-layout + `zfs rename`, 7,254 torrent paths rewritten inside qBit's binary resume files |
| 🔗 Hardlinks | 34,872 cross-seed symlinks converted to hardlinks |
| ✅ Tests | Every app's counts matched the pre-migration baseline exactly; new imports confirmed as hardlinks |
| 🧹 Cleanup | Old datasets destroyed, pool went from 96% → **56%** full |

The dashboard had a live ZERODARK tab the whole time, with real progress read from the migration's own manifest database. Watching 27 TB crawl across at 2 am is a vibe.

## 📡 Callsigns

Every container gets a callsign on the dashboard. Because obviously.

| Callsign | App | | Callsign | App |
|---|---|---|---|---|
| `ECHO` | Plex | | `RECON-M` / `RECON-T` | Radarr / Sonarr |
| `BROADCAST` | Jellyfin | | `SIGINT` | Prowlarr |
| `CONVOY` | qBittorrent (VPN) | | `INTERCEPT` | autobrr |
| `MIRROR` | cross-seed | | `LINGUIST` | Bazarr |
| `WORMHOLE` | Cloudflare tunnel | | `REQUISITION` | Seerr |
| `GATEKEEPER` | Nginx Proxy Manager | | `RECRUIT` | Wizarr |
| `ARCHIVE` | Immich (photos) | | `VAULT` | Seafile (files) |
| `QUARTERMASTER` | Recyclarr | | `JANITOR` | Maintainerr |
| `COMMAND` | Portainer | | `WIRETAP` | Dozzle (logs) |
| `MEDIC-S` | Scrutiny (SMART) | | `OVERWATCH` | Traccar |

## 🔥 Incidents I'm weirdly proud of

- **INC-017, the VPN that wouldn't:** PIA's WireGuard client cached a dead server and crash-looped forever. Fix: a tiny watchdog cron (`ops/pia-watchdog.sh`) that spots the failure pattern and clears the cache. It has since fixed a repeat in ~7 minutes while I slept.
- **The PID-wrap ghost:** the dashboard's live copy speed read 0 because `pgrep -f` started matching *its own command line* after PIDs wrapped. Fix: anchored regex. Lesson: never trust a grep that can see itself.
- **The 101.01% progress bar:** progress was computed against the wrong total. Fix: a real per-stage task list. A progress bar past 100% is a cry for help.
- **AEGIS's first bug:** Haiku 5.5 *thinks* before answering, and the thinking ate the whole token budget, so Telegram got empty replies and rejected them. Fix: budget for thinking, plus a fallback so it never goes silent.

## 📁 Repo layout

```text
project-arcturus/
├── stacks/                 # Docker Compose stacks (sanitized; secrets → ${VARS})
│   ├── media-automation.yml    # Sonarr, Radarr, Prowlarr, Bazarr, autobrr, Tautulli, Recyclarr
│   ├── downloads-vpn.yml       # qBittorrent + PIA WireGuard, Flood, cross-seed
│   ├── jellyfin-proxy.yml      # Jellyfin (QuickSync), Nginx Proxy Manager, Jellystat
│   ├── requests-tunnel.yml     # Seerr, Wizarr, Cloudflare tunnel
│   ├── plex-autoprune.yml      # my own inactive-user pruner
│   ├── watchtower.yml          # auto-updates
│   └── .env.example            # every variable the stacks expect
├── arcturus/               # the dashboard
│   ├── collector/live.py       # 2 s sampler → JSON + SSE stream
│   ├── web/index.html          # single-file UI, no framework
│   └── deploy/                 # nginx + compose
├── aegis/                  # the AI watch officer
│   ├── app/digest.py           # raw data → typed facts (+ quarantined text)
│   ├── app/guard.py            # action menu, evidence check, rate limits, shadow lock
│   ├── app/brain.py            # Haiku loop, Telegram bot, morning brief, spend caps, read-only tools
│   ├── app/memory.py           # long-term memory: SQLite FTS5 over events, vault notes, release notes
│   ├── build/Dockerfile · compose.yml
│   └── add-secret.sh           # paste keys with hidden input
├── netsigint/              # exact per-container traffic accounting (Phase 1)
│   ├── netsigint/              # engine, SQLite store, Linux adapters, collector
│   └── tests/                  # 152 tests (pytest)
└── ops/pia-watchdog.sh     # VPN self-healing cron
```

## 🔐 Security

- **Zero secrets in this repo.** Every password, token and key is a `${VARIABLE}`; see `stacks/.env.example`. Personal domains, IPs and usernames are replaced with `example.com` / `192.168.1.x`.
- Public services sit behind **Cloudflare Access**; admin is **Tailscale-only**; the router has **no port forwards** for these services.
- Torrent traffic is **VPN-only**, with port forwarding and a leak check.
- AEGIS's keys live in a root-only folder on the NAS and are entered through a hidden prompt, never typed into chat.

Found something I missed? Open an issue, or better, tell me privately.

## 🛣️ Roadmap

- [x] One-dataset hardlink layout (ZERODARK)
- [x] Live ops dashboard with SSE
- [x] AEGIS phase 1: shadow mode, Telegram, morning brief
- [ ] AEGIS phase 2: tool-less "reader" for untrusted text, track-record scoring, promotion requests
- [x] AEGIS learns from my ops vault (incident history, runbooks, app release notes)
- [ ] NET SIGINT: per-app, per-user and monthly traffic, measured exactly (Phase 1 in progress)
- [ ] Real 3-2-1 backups (today: 2-2-1, a weekly encrypted cloud copy of photos + configs)
- [ ] UPS with clean auto-shutdown
- [ ] New chassis: Jonsbo N5 · i5-14500 · 12 bays
- [ ] VLANs + managed 2.5 GbE switch
- [ ] Proxmox test box, so production stops being my test environment

## 👋 About me

<div align="center">

I'm **Salman** (aka **Morningstar**), a Calgary-based developer and IT nerd with a software development diploma from SAIT, a soft spot for servers, and a growing pile of hard drives. I build web stuff, automate everything I can, and break things on purpose so I know how to fix them.

[![Portfolio](https://img.shields.io/badge/See_my_portfolio-portfolio.ahmxd.net-b3122b?style=for-the-badge&logo=googlechrome&logoColor=white)](https://portfolio.ahmxd.net)

*If you read this far, you're either a recruiter or a fellow homelabber. Either way: hi. 👋*

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0c0e0f,50:b3122b,100:0c0e0f&height=120&section=footer" width="100%" alt=""/>

</div>
