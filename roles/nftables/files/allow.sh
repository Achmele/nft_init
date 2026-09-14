#!/usr/bin/env bash
# Ouvre un port entrant.  Usage : allow.sh <port> [tcp|udp]   (tcp par défaut)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base
_parse_port_proto "${1:-}" "${2:-tcp}"

# Garde : ne pas ouvrir à tous un port protégé par Cloudflare (exposerait l'origine).
if [ "$PROTO" = tcp ] && _in_set cf_ports "$PORT"; then
    _die "$PORT est en Cloudflare-only. Pour l'ouvrir à tous : cf-unlock.sh $PORT  d'abord."
fi

if _present "$PROTO" "$PORT"; then
    echo "→ $PORT/$PROTO est déjà ouvert."
    exit 0
fi

nft add element $NFT_TABLE "$SET" "{ $PORT }"
_persist
_baseline_save   # la table a changé légitimement -> réajuste la référence d'intégrité
echo "✓ Ouvert : $PORT/$PROTO"
