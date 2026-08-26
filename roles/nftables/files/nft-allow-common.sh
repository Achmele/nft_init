#!/usr/bin/env bash
# Fonctions communes à allow.sh / delete.sh / list.sh (mini-ufw nftables).
# Source unique de vérité : les sets VIVANTS du noyau (inet filter allowed_*).
# La persistance (reboot) est un simple miroir régénéré dans ports.nft.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

NFT_TABLE="inet filter"
PORTS_FILE="/etc/nftables.d/ports.nft"

_die() { echo "Erreur : $*" >&2; exit 1; }

# Vérifie que la base nft_init est bien chargée (sinon les sets n'existent pas).
_need_base() {
    nft list set $NFT_TABLE allowed_tcp >/dev/null 2>&1 \
        || _die "base nftables absente (sets allowed_tcp/udp introuvables). Applique d'abord le playbook nft_init."
}

# _parse_port_proto <port> [tcp|udp] -> définit PORT, PROTO, SET
_parse_port_proto() {
    PORT="${1:-}"; PROTO="${2:-tcp}"
    [ -n "$PORT" ] || _die "usage : $(basename "$0") <port> [tcp|udp]"
    { [[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } \
        || _die "port invalide : '$PORT' (attendu : 1-65535)"
    case "$PROTO" in
        tcp|udp) ;;
        *) _die "protocole invalide : '$PROTO' (tcp ou udp)";;
    esac
    SET="allowed_$PROTO"
}

# Liste les ports d'un set (proto en $1), à plat : "80 443"
_ports_of() {
    nft list set $NFT_TABLE "allowed_$1" 2>/dev/null | tr '\n' ' ' \
        | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr ',' ' ' | tr -s ' ' \
        | sed 's/^ *//; s/ *$//'
}

# Le port $2 est-il déjà dans le set du proto $1 ?
_present() {
    local p
    for p in $(_ports_of "$1"); do [ "$p" = "$2" ] && return 0; done
    return 1
}

# Régénère ports.nft (miroir persistant des sets vivants) pour le boot.
_persist() {
    mkdir -p "$(dirname "$PORTS_FILE")"
    umask 022
    {
        echo "#!/usr/sbin/nft -f"
        echo "# Ports ouverts — géré par allow.sh / delete.sh. NE PAS éditer à la main."
        local proto list
        for proto in tcp udp; do
            list="$(_ports_of "$proto" | tr ' ' ',')"
            echo "flush set $NFT_TABLE allowed_$proto"
            [ -n "$list" ] && echo "add element $NFT_TABLE allowed_$proto { $list }"
        done
    } > "$PORTS_FILE"
}
