#!/usr/bin/env bash
# Restreint un ou plusieurs ports TCP à Cloudflare UNIQUEMENT.
# Usage : cf-lock.sh <port[,port...]>        (ex: cf-lock.sh 80,443)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base
_parse_ports_list "${1:-}"

# Garde : le port d'administration Oxydiane filtre par IP réelle de l'opérateur ;
# derrière Cloudflare il ne verrait que les IP de Cloudflare. Il reste hors cf-lock.
_adm="$(_admin_port)"
for p in "${PORTS[@]}"; do
    [ -n "$_adm" ] && [ "$p" = "$_adm" ] \
        && _die "$p est le port d'administration Oxydiane : il ne passe pas par Cloudflare (le sous-domaine d'admin doit rester en DNS seul)."
done

# 1) Charger / rafraîchir les plages d'IP Cloudflare (sinon on ne peut rien accepter).
if ! /usr/local/bin/update-cloudflare-ips.sh; then
    [ -n "$(_elements_of cf_v4)" ] || _die "IP Cloudflare indisponibles (fetch KO, rien en cache) — abandon."
    echo "⚠ Récupération des IP CF échouée : on garde celles déjà en cache."
fi

# 2) Chaque port : le sortir du public (allow) puis le passer en CF-only.
for p in "${PORTS[@]}"; do
    if _in_set allowed_tcp "$p"; then
        nft delete element $NFT_TABLE allowed_tcp "{ $p }"
        echo "→ $p retiré des ports publics."
    fi
    if _in_set cf_ports "$p"; then
        echo "→ $p est déjà en Cloudflare-only."
    else
        nft add element $NFT_TABLE cf_ports "{ $p }"
        echo "✓ $p est maintenant Cloudflare-only."
    fi
done

# 3) Persister les deux includes (allowed_tcp a pu changer ; cf_* a changé).
_persist
_persist_cf

# 4) Cron hebdo de rafraîchissement des IP (posé une fois).
_cf_install_cron
echo "Cron de mise à jour des IP Cloudflare en place ($CF_CRON)."

_baseline_save   # la table a changé légitimement -> réajuste la référence d'intégrité
