#!/usr/bin/env bash
# Met à jour les plages d'IP Cloudflare dans les sets nftables cf_v4/cf_v6
# (table de base inet filter). PAS de nginx : nft_init ne gère que le pare-feu.
# Lancé par cf-lock.sh (à l'activation) et par le cron hebdo.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base

V4="$(curl -fsS --max-time 20 https://www.cloudflare.com/ips-v4)" || _die "échec fetch ips-v4"
V6="$(curl -fsS --max-time 20 https://www.cloudflare.com/ips-v6)" || _die "échec fetch ips-v6"
[ -n "$V4" ] && [ -n "$V6" ] || _die "liste Cloudflare vide -> on n'écrase rien"

V4_CSV="$(printf '%s\n' "$V4" | grep -vE '^[[:space:]]*$' | paste -sd, -)"
V6_CSV="$(printf '%s\n' "$V6" | grep -vE '^[[:space:]]*$' | paste -sd, -)"

# On conserve les ports CF déjà définis ; on ne change QUE les plages d'IP.
CUR_PORTS="$(_elements_of cf_ports | tr ' ' ',')"

# Écrit cf.nft (validé par nft -c) puis l'applique atomiquement (une transaction).
_cf_render "$CUR_PORTS" "$V4_CSV" "$V6_CSV" | _atomic_write "$CF_FILE"
nft -f "$CF_FILE"

# Le cron hebdo change les plages cf_v4/cf_v6 -> réajuste la référence d'intégrité,
# sinon list.sh signalerait une fausse divergence après chaque passage du cron.
_baseline_save

echo "IP Cloudflare mises à jour ($(printf '%s\n' "$V4" "$V6" | grep -c .) plages)."
