#!/usr/bin/env bash
# Ouvre un port entrant.  Usage : allow.sh <port> [tcp|udp]   (tcp par défaut)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base
_parse_port_proto "${1:-}" "${2:-tcp}"

if _present "$PROTO" "$PORT"; then
    echo "→ $PORT/$PROTO est déjà ouvert."
    exit 0
fi

nft add element $NFT_TABLE "$SET" "{ $PORT }"
_persist
echo "✓ Ouvert : $PORT/$PROTO"
