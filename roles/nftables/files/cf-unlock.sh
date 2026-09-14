#!/usr/bin/env bash
# Retire la restriction Cloudflare de un ou plusieurs ports.
# Usage : cf-unlock.sh <port[,port...]>      (ex: cf-unlock.sh 443)
# Après ça le port est FERMÉ (utilise allow.sh <port> pour l'ouvrir à tous).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base
_parse_ports_list "${1:-}"

for p in "${PORTS[@]}"; do
    if _in_set cf_ports "$p"; then
        nft delete element $NFT_TABLE cf_ports "{ $p }"
        echo "✓ $p n'est plus Cloudflare-only (port fermé ; 'allow.sh $p' pour l'ouvrir à tous)."
    else
        echo "→ $p n'était pas en Cloudflare-only."
    fi
done

_persist_cf

# Plus aucun port Cloudflare -> on nettoie : cron retiré + plages d'IP vidées.
if [ -z "$(_elements_of cf_ports)" ]; then
    nft flush set $NFT_TABLE cf_v4 2>/dev/null || true
    nft flush set $NFT_TABLE cf_v6 2>/dev/null || true
    _persist_cf
    _cf_remove_cron
    echo "Plus aucun port Cloudflare : cron retiré et plages d'IP CF vidées."
fi

_baseline_save   # la table a changé légitimement -> réajuste la référence d'intégrité
