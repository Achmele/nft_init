#!/usr/bin/env bash
# Ferme un port ouvert à tous.  Usage : deny.sh <port> [tcp|udp]   (tcp par défaut)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base
_parse_port_proto "${1:-}" "${2:-tcp}"

if ! _present "$PROTO" "$PORT"; then
    echo "→ $PORT/$PROTO n'était pas ouvert."
    exit 0
fi

nft delete element $NFT_TABLE "$SET" "{ $PORT }"
_persist
_baseline_save   # la table a changé légitimement -> réajuste la référence d'intégrité
echo "✓ Fermé : $PORT/$PROTO"
