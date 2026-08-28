#!/usr/bin/env bash
# Liste les ports ouverts.  Usage : list.sh [--all]
#   --all : affiche aussi le ruleset nftables complet.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base

tcp="$(_ports_of tcp)"; udp="$(_ports_of udp)"; cf="$(_elements_of cf_ports)"
echo "Ports ouverts à tous (allow.sh) :"
echo "  TCP : ${tcp:-(aucun)}"
echo "  UDP : ${udp:-(aucun)}"
echo "Ports Cloudflare-only (cf-lock.sh) : ${cf:-(aucun)}"
echo "SSH : fixe dans la base (anti-lockout)"

if [ "${1:-}" = "--all" ]; then
    echo
    echo "=== ruleset nftables complet ==="
    nft list ruleset
fi
