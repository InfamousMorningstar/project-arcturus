#!/bin/sh
# PIA WireGuard watchdog for qbittorrent-vpn (INC-2026-017 / CHG-2026-046).
# If the container keeps failing to fetch a WireGuard config (a dead server from the
# cached PIA list), move the cached list aside so the next start fetches a fresh one.
# It only renames the one cache file: no restarts, no config or credential changes.
C=qbittorrent-vpn
D=/mnt/app-pool/config/qbittorrent/wireguard
S=/mnt/app-pool/config/pia-watchdog
LOG=$S/watchdog.log
STAMP=$S/last-action
mkdir -p "$S"
docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null | grep -q true || exit 0
L=$(docker logs --since 6m "$C" 2>&1)
FAILS=$(printf '%s\n' "$L" | grep -c 'Something went wrong fetching WireGuard config')
OK=$(printf '%s\n' "$L" | grep -c 'Forwarded port \[[0-9]*\] is open')
[ "$FAILS" -ge 3 ] || exit 0
[ "$OK" -eq 0 ] || exit 0
NOW=$(date +%s)
LAST=$(cat "$STAMP" 2>/dev/null || echo 0)
if [ $((NOW - LAST)) -lt 1800 ]; then
  echo "$(date '+%F %T') $FAILS fails in 6m, cooldown active (last action $(( (NOW-LAST)/60 )) min ago), no action" >> "$LOG"
  exit 0
fi
SRV=$(printf '%s\n' "$L" | grep -o 'Found server \[[^]]*\]' | tail -n 1)
if [ -f "$D/pia-regions.json" ]; then
  mv -f "$D/pia-regions.json" "$D/pia-regions.json.watchdog.bak"
  [ -f "$D/pia-regions.txt" ] && mv -f "$D/pia-regions.txt" "$D/pia-regions.txt.watchdog.bak"
  echo "$NOW" > "$STAMP"
  echo "$(date '+%F %T') ACTION: $FAILS WireGuard fetch failures in 6m ($SRV); moved pia-regions.json aside for refetch" >> "$LOG"
else
  echo "$(date '+%F %T') $FAILS fails but no cached pia-regions.json to move; needs a human" >> "$LOG"
fi
