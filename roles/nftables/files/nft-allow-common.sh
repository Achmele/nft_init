#!/usr/bin/env bash
# Fonctions communes aux scripts (mini-ufw nftables).
# Source unique de vérité : les sets VIVANTS du noyau (table inet filter).
# La persistance (reboot) est un miroir régénéré dans des includes :
#   - ports.nft : ports ouverts à tous     (allow.sh / deny.sh)
#   - cf.nft    : ports Cloudflare-only + plages d'IP CF (cf-lock.sh / update-cloudflare-ips.sh)
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

NFT_TABLE="inet filter"
PORTS_FILE="/etc/nftables.d/ports.nft"
CF_FILE="/etc/nftables.d/cf.nft"
CF_CRON="/etc/cron.d/cf-ips-update"
BASELINE_DIR="/var/lib/nft-init"
BASELINE_FILE="$BASELINE_DIR/inet-filter.sha256"

_die() { echo "Erreur : $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Intégrité de NOTRE table (détection d'altération hors nft_init)
# ---------------------------------------------------------------------------
# `table inet filter` est la table PRIVÉE de nft_init : Docker travaille dans
# `ip`/`ip6` (iptables-nft), CrowdSec dans sa propre table. Notre table ne
# devrait donc changer QUE via nos scripts. On garde une empreinte de son état
# vivant ; chaque script mutateur la rafraîchit (_baseline_save), et list.sh la
# vérifie (_baseline_check). Une divergence = quelqu'un a modifié la table à la
# main (`nft add rule/element …`) sans passer par nft_init -> alerte.
# NB : `nft list table` n'affiche PAS les handles -> sortie déterministe ; un
# reboot reconstruit la table à l'identique depuis les includes -> même hash.
#
# EXCEPTION : les sets gérés par Oxydiane changent LÉGITIMEMENT hors nft_init :
#   - oxydiane_admin_v4/v6 : l'agent y pose une IP avec expiration, et le compte à
#     rebours « expires » bouge à chaque seconde ;
#   - oxydiane_honeypot : la liste des ports leurres, éditée par « oxy honeypot
#     ports » ou la console (Oxydiane vérifie lui-même, dans « oxy doctor », que le
#     set vivant correspond à sa liste).
# Leurs ÉLÉMENTS sont donc retirés avant le calcul de l'empreinte ; leur
# DÉCLARATION (type, flags) et les règles qui les utilisent restent couvertes :
# les supprimer ou les modifier est toujours détecté.

DYNAMIC_SETS_RE='oxydiane_(admin_v[46]|honeypot)'

_strip_dynamic_sets() {   # filtre : retire les lignes « elements = { … } » des sets d'Oxydiane
    awk -v re="^[[:space:]]*set ${DYNAMIC_SETS_RE}[[:space:]]" '
        $0 ~ re { inset = 1 }
        inset && /^[[:space:]]*elements = \{/ { skip = 1 }
        skip { if ($0 ~ /\}[[:space:]]*$/) skip = 0; next }
        inset && /^[[:space:]]*\}[[:space:]]*$/ { inset = 0 }
        { print }
    '
}

_baseline_hash() {   # empreinte de la table vivante (structure + éléments des sets, hors sets d'Oxydiane)
    nft list table $NFT_TABLE 2>/dev/null | _strip_dynamic_sets | sha256sum | awk '{print $1}'
}

_baseline_save() {   # (ré)établit la référence à partir de l'état vivant
    local h; h="$(_baseline_hash)"
    [ -n "$h" ] || return 0   # table absente : rien à figer
    mkdir -p "$BASELINE_DIR" && chmod 0700 "$BASELINE_DIR" 2>/dev/null
    printf '%s\n' "$h" > "$BASELINE_FILE" && chmod 0600 "$BASELINE_FILE" 2>/dev/null
    return 0
}

# Renvoie : 0 = intègre, 1 = DIVERGENTE (altération), 2 = pas de référence (auto-amorcée)
_baseline_check() {
    local live saved
    live="$(_baseline_hash)"
    if [ ! -f "$BASELINE_FILE" ]; then _baseline_save; return 2; fi
    saved="$(cat "$BASELINE_FILE" 2>/dev/null)"
    [ "$live" = "$saved" ]
}

# Vérifie que la base nft_init est bien chargée (sinon les sets n'existent pas).
_need_base() {
    nft list set $NFT_TABLE allowed_tcp >/dev/null 2>&1 \
        || _die "base nftables absente (sets introuvables). Applique d'abord le playbook nft_init."
}

# ---------------------------------------------------------------------------
# Lecture des sets
# ---------------------------------------------------------------------------

# Éléments d'un set, à plat séparés par des espaces : "80 443" / "1.2.3.0/24 …"
_elements_of() {   # $1 = nom du set (allowed_tcp, cf_ports, cf_v4, …)
    # NB : les gros sets s'affichent sur plusieurs lignes indentées -> on
    # neutralise retours-ligne ET tabulations, sinon des tabs polluent la sortie.
    nft list set $NFT_TABLE "$1" 2>/dev/null | tr '\n\t' '  ' \
        | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr ',' ' ' | tr -s ' ' \
        | sed 's/^ *//; s/ *$//'
}

# ---------------------------------------------------------------------------
# Porte d'administration Oxydiane (lecture seule : seul l'agent Oxydiane la pilote)
# ---------------------------------------------------------------------------

# Port de la porte d'administration, lu dans la RÈGLE vivante (vide si absente).
_admin_port() {
    nft list chain $NFT_TABLE input 2>/dev/null \
        | sed -n 's/.*tcp dport \([0-9][0-9]*\) ip saddr @oxydiane_admin_v4 accept.*/\1/p' \
        | head -n 1
}

# Entrées d'un set de la porte, une par ligne : « IP (expire dans 29m52s) ».
_admin_gate_entries() {   # $1 = oxydiane_admin_v4 | oxydiane_admin_v6
    nft list set $NFT_TABLE "$1" 2>/dev/null | tr '\n\t' '  ' \
        | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr ',' '\n' \
        | sed -E 's/^ +//; s/ +$//; s/^([^ ]+).* expires ([^ ]+).*/\1 (expire dans \2)/' \
        | sed '/^$/d'
}

# Compat : ports d'un proto (allowed_<proto>)
_ports_of() { _elements_of "allowed_$1"; }

# La valeur $2 est-elle dans le set $1 ?
_in_set() {   # $1 = set, $2 = valeur
    local e
    for e in $(_elements_of "$1"); do [ "$e" = "$2" ] && return 0; done
    return 1
}

# Compat : le port $2 est-il ouvert pour le proto $1 ?
_present() { _in_set "allowed_$1" "$2"; }

# ---------------------------------------------------------------------------
# Validation des entrées
# ---------------------------------------------------------------------------

_valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

# _parse_port_proto <port> [tcp|udp] -> PORT, PROTO, SET
_parse_port_proto() {
    PORT="${1:-}"; PROTO="${2:-tcp}"
    [ -n "$PORT" ] || _die "usage : $(basename "$0") <port> [tcp|udp]"
    _valid_port "$PORT" || _die "port invalide : '$PORT' (attendu : 1-65535)"
    case "$PROTO" in tcp|udp) ;; *) _die "protocole invalide : '$PROTO' (tcp ou udp)";; esac
    SET="allowed_$PROTO"
}

# _parse_ports_list "80,443" | "80 443" -> remplit le tableau PORTS
_parse_ports_list() {
    local raw="${1:-}" p
    [ -n "$raw" ] || _die "usage : $(basename "$0") <port[,port...]>   (ex: 80,443)"
    raw="${raw//,/ }"
    PORTS=()
    for p in $raw; do
        _valid_port "$p" || _die "port invalide : '$p' (attendu : 1-65535)"
        PORTS+=("$p")
    done
    [ "${#PORTS[@]}" -gt 0 ] || _die "aucun port fourni"
}

# ---------------------------------------------------------------------------
# Écriture ATOMIQUE d'un include (temp + validation nft -c + mv)
# -> jamais de fichier tronqué qui casserait le chargement au boot.
# ---------------------------------------------------------------------------
_atomic_write() {   # $1 = destination ; contenu lu sur stdin
    local dest="$1" tmp
    mkdir -p "$(dirname "$dest")"
    tmp="$(mktemp "${dest}.tmp.XXXXXX")" || _die "mktemp a échoué"
    cat > "$tmp"
    if nft -c -f "$tmp" 2>/dev/null; then
        chmod 0644 "$tmp" && mv -f "$tmp" "$dest"
    else
        rm -f "$tmp"
        _die "contenu nftables invalide pour $dest (nft -c) — fichier inchangé"
    fi
}

# ---------------------------------------------------------------------------
# Persistance
# ---------------------------------------------------------------------------

# ports.nft (allow.sh / deny.sh)
_persist() {
    local proto list out
    out="#!/usr/sbin/nft -f"$'\n'
    out+="# Ports ouverts à tous — géré par allow.sh / deny.sh. NE PAS éditer."$'\n'
    for proto in tcp udp; do
        list="$(_ports_of "$proto" | tr ' ' ',')"
        out+="flush set $NFT_TABLE allowed_$proto"$'\n'
        [ -n "$list" ] && out+="add element $NFT_TABLE allowed_$proto { $list }"$'\n'
    done
    printf '%s' "$out" | _atomic_write "$PORTS_FILE"
}

# Rendu du fichier cf.nft à partir de valeurs (CSV, éventuellement vides).
_cf_render() {   # $1 = cf_ports  $2 = cf_v4  $3 = cf_v6  (CSV)
    printf '%s\n' "#!/usr/sbin/nft -f"
    printf '%s\n' "# Cloudflare — géré par cf-lock.sh / update-cloudflare-ips.sh. NE PAS éditer."
    printf '%s\n' "flush set $NFT_TABLE cf_ports"
    printf '%s\n' "flush set $NFT_TABLE cf_v4"
    printf '%s\n' "flush set $NFT_TABLE cf_v6"
    [ -n "$1" ] && printf '%s\n' "add element $NFT_TABLE cf_ports { $1 }"
    [ -n "$2" ] && printf '%s\n' "add element $NFT_TABLE cf_v4 { $2 }"
    [ -n "$3" ] && printf '%s\n' "add element $NFT_TABLE cf_v6 { $3 }"
    return 0   # sinon un dernier test faux (sets vides) ferait échouer la fonction
}

# cf.nft depuis les sets vivants (cf-lock.sh / cf-unlock.sh)
_persist_cf() {
    _cf_render "$(_elements_of cf_ports | tr ' ' ',')" \
               "$(_elements_of cf_v4    | tr ' ' ',')" \
               "$(_elements_of cf_v6    | tr ' ' ',')" | _atomic_write "$CF_FILE"
}

# ---------------------------------------------------------------------------
# Cron de rafraîchissement des IP Cloudflare (posé/retiré à la demande = lazy)
# ---------------------------------------------------------------------------
_cf_install_cron() {   # lundi 04h15 (comme le déploiement axi)
    printf '%s\n' \
        "# Rafraîchit les plages d'IP Cloudflare — posé par cf-lock.sh." \
        "15 4 * * 1 root /usr/local/bin/update-cloudflare-ips.sh >> /var/log/cf-ips.log 2>&1" \
        > "$CF_CRON"
    chmod 0644 "$CF_CRON"
}
_cf_remove_cron() { rm -f "$CF_CRON"; }
