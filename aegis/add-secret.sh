#!/bin/sh
# Usage: sudo sh /mnt/app-pool/config/aegis/add-secret.sh anthropic|telegram
# Reads the secret hidden (nothing shows on screen), writes it root-safe for the AEGIS container (uid 568, mode 600).
set -e
D=/mnt/app-pool/config/aegis/secrets
case "$1" in
  anthropic) F=anthropic.key; P="Paste the Anthropic API key (starts with sk-ant-), then Enter: " ;;
  telegram)  F=telegram.token; P="Paste the Telegram bot token from @BotFather, then Enter: " ;;
  *) echo "usage: sudo sh $0 anthropic|telegram"; exit 1 ;;
esac
printf "%s" "$P"
stty -echo 2>/dev/null || true
read -r S
stty echo 2>/dev/null || true
echo
[ -n "$S" ] || { echo "Nothing pasted, nothing saved."; exit 1; }
umask 077
printf "%s" "$S" > "$D/$F"
chown 568:568 "$D/$F"; chmod 600 "$D/$F"
echo "Saved $F (${#S} characters). AEGIS picks it up within 15 minutes; no restart needed."
