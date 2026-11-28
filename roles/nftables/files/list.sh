#!/usr/bin/env bash
# Liste l'état du pare-feu.  Usage : list.sh [--audit|--all]
#   (rien)  : ce que nft_init GÈRE (ports public / Cloudflare-only / SSH / Docker)
#             + contrôle d'intégrité de la table inet filter.
#   --audit : AUDIT DE CONFIANCE — l'état RÉEL, toutes tables confondues : tables
#             présentes (+ inconnues signalées), chaînes de base (qui hooke quoi),
#             DNAT / ports publiés qui CONTOURNENT le filtre input (ex. Docker -p),
#             et joignabilité effective (ce qui écoute vs ce qu'on autorise).
#   --all   : dump BRUT du ruleset nftables complet.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

_need_base
MODE="${1:-}"

# petite appartenance à une liste séparée par des espaces
_inlist() { local v="$1" x; for x in $2; do [ "$x" = "$v" ] && return 0; done; return 1; }

# --------------------------------------------------------------------------
# Vue par défaut : ce que nft_init gère (table inet filter)
# --------------------------------------------------------------------------
_view_default() {
    local tcp udp cf fwd
    tcp="$(_ports_of tcp)"; udp="$(_ports_of udp)"; cf="$(_elements_of cf_ports)"
    echo "Ports ouverts à tous (allow.sh) :"
    echo "  TCP : ${tcp:-(aucun)}"
    echo "  UDP : ${udp:-(aucun)}"
    echo "Ports Cloudflare-only (cf-lock.sh) : ${cf:-(aucun)}"
    hp="$(_elements_of oxydiane_honeypot)"
    echo "Ports leurres (Oxydiane, oxy honeypot) : ${hp:-(aucun : honeypot désarmé)}"
    echo "SSH : fixe dans la base (anti-lockout)"
    # Mode Docker : lecture UNE fois avec code retour (voir §2.5 doc) ; on ne
    # confond pas un échec de lecture transitoire (base en rechargement) avec inactif.
    if fwd="$(nft list chain $NFT_TABLE forward 2>/dev/null)"; then
        if printf '%s' "$fwd" | grep -q 'iifname "docker\*"'; then
            echo "Mode Docker (dockered.sh) : ACTIF — forward des bridges Docker autorisé"
        else
            echo "Mode Docker (dockered.sh) : inactif — forward en policy drop (conteneurs coupés)"
        fi
    else
        echo "Mode Docker (dockered.sh) : état indéterminé (base en cours de rechargement ?)"
    fi
    _view_admin_gate
}

# Porte d'administration Oxydiane : fermée, ou ouverte pour quelle(s) IP et jusqu'à quand.
_view_admin_gate() {
    local port entries
    port="$(_admin_port)"
    if [ -z "$port" ]; then
        echo "Porte d'administration Oxydiane : absente de la base (nft_admin_gate: false)"
        return
    fi
    entries="$(_admin_gate_entries oxydiane_admin_v4; _admin_gate_entries oxydiane_admin_v6)"
    if [ -z "$entries" ]; then
        echo "Porte d'administration Oxydiane (port $port) : FERMÉE"
    else
        echo "Porte d'administration Oxydiane (port $port) : OUVERTE pour :"
        printf '%s\n' "$entries" | sed 's/^/  /'
    fi
}

# --------------------------------------------------------------------------
# Intégrité : la table inet filter a-t-elle été modifiée HORS nft_init ?
# --------------------------------------------------------------------------
_view_integrity() {
    # NB : on capture le code retour de _baseline_check via `|| rc=$?`. Un
    # `if _baseline_check; then …; fi` suivi de `rc=$?` capturerait le statut du
    # `if` (0 si aucune branche) et PAS celui de la fonction -> bug.
    local rc=0
    _baseline_check || rc=$?
    case "$rc" in
        0) echo "Intégrité (inet filter) : OK — conforme à la référence nft_init" ;;
        2) echo "Intégrité (inet filter) : référence établie (1er contrôle) — état actuel figé comme sain" ;;
        *) echo "!! INTÉGRITÉ : la table inet filter a été MODIFIÉE HORS nft_init !!"
           echo "   L'état vivant diffère de la référence -> règle/élément ajouté à la main"
           echo "   (ou un autre outil écrit dans inet filter). À inspecter : list.sh --audit"
           echo "   Si le changement est LÉGITIME, refige la référence : redéploie nft_init"
           echo "   (ou relance un allow.sh/deny.sh, qui réajuste la référence)." ;;
    esac
}

# --------------------------------------------------------------------------
# Audit de confiance : l'état RÉEL, toutes tables confondues
# --------------------------------------------------------------------------
_view_audit() {
    local a_tcp a_udp cfp sshp dports dnat unknown kw fam name klass admp
    echo "================ AUDIT DE CONFIANCE — état RÉEL du pare-feu ================"
    echo "La vue par défaut ne montre QUE la table inet filter (nft_init). Or un paquet"
    echo "traverse TOUTES les tables (accept non final, drop final). Vue complète :"
    echo

    echo "--- 1. Tables nftables présentes (une table inconnue = drapeau rouge) -------"
    unknown=0
    while read -r kw fam name _rest; do
        [ "$kw" = table ] || continue
        case "$name" in
            filter) [ "$fam" = inet ] && klass="nft_init (toi)" || klass="outil iptables-nft (Docker/fail2ban/…)" ;;
            *crowdsec*)         klass="CrowdSec (bouncer)" ;;
            nat|mangle|raw|security) klass="outil iptables-nft (Docker/fail2ban/…)" ;;
            *)                  klass="INCONNUE — À VÉRIFIER"; unknown=1 ;;
        esac
        printf '  %-5s %-14s -> %s\n' "$fam" "$name" "$klass"
    done < <(nft list tables 2>/dev/null)   # 2>/dev/null : nft crache les "# Warning: managed by iptables-nft" sur stderr
    [ "$unknown" -eq 1 ] && echo "  !! table inconnue détectée : inspecte-la (list.sh --all)."
    echo

    echo "--- 2. Chaînes de BASE : qui accepte/drop/DNAT et dans quel ORDRE -----------"
    echo "    (priorité PLUS BASSE = évaluée AVANT ; ex. CrowdSec en -10 passe avant nft_init)"
    nft list ruleset 2>/dev/null | awk '
        /^table / { tbl=$2" "$3 }
        /type .+ hook / {
            line=$0
            match(line, /hook [a-z0-9]+/); hook=substr(line,RSTART+5,RLENGTH-5)
            p=line; sub(/.*priority /,"",p); sub(/;.*/,"",p)
            pol="-"; if(line ~ /policy /){ q=line; sub(/.*policy /,"",q); sub(/;.*/,"",q); pol=q }
            printf "  %-18s hook %-11s prio %-14s policy %s\n", tbl, hook, p, pol
        }'
    echo

    echo "--- 3. DNAT / ports PUBLIÉS (contournent la chaîne input !) -----------------"
    dnat="$(nft list ruleset 2>/dev/null | grep -iE 'dnat|redirect' | sed 's/^[[:space:]]*/  /' || true)"
    if [ -n "$dnat" ]; then
        printf '%s\n' "$dnat"
        echo "  -> ces règles routent du trafic vers un backend SANS passer par ta chaîne"
        echo "     input (typiquement Docker : 'docker run -p 8080:80'). C'est voulu ?"
    else
        echo "  (aucune règle DNAT/redirect — aucun port publié hors du filtre input)"
    fi
    echo

    echo "--- 4. Joignabilité EFFECTIVE : ce qui ÉCOUTE vs ce que nft_init autorise ----"
    a_tcp="$(_ports_of tcp)"; a_udp="$(_ports_of udp)"; cfp="$(_elements_of cf_ports)"; admp="$(_admin_port)"
    sshp="$(nft list chain $NFT_TABLE input | grep -oE 'tcp dport [0-9]+ accept' | grep -oE '[0-9]+' | tr '\n' ' ' || true)"
    dports="$(nft list ruleset 2>/dev/null | grep -i dnat | grep -oE 'dport [0-9]+' | grep -oE '[0-9]+' | tr '\n' ' ' || true)"
    ss -Htulpn 2>/dev/null | while read -r proto _state _rq _sq local _peer _proc; do
        addr="${local%:*}"; port="${local##*:}"
        [ "$port" -eq "$port" ] 2>/dev/null || continue
        case "$addr" in 127.0.0.1|"[::1]"|::1) continue ;; esac
        l4=tcp; case "$proto" in udp*) l4=udp ;; esac
        wild=0; case "$addr" in 0.0.0.0|"*"|"[::]"|::|"") wild=1 ;; esac
        cov=""
        if [ "$l4" = tcp ]; then
            if _inlist "$port" "$a_tcp"; then cov="autorisé à tous (nft_init)"; fi
            if _inlist "$port" "$sshp"; then cov="SSH fixe (anti-lockout)"; fi
            if _inlist "$port" "$cfp";  then cov="Cloudflare-only (nft_init)"; fi
            if [ -n "$admp" ] && [ "$port" = "$admp" ]; then cov="porte d'administration Oxydiane (une IP à la fois, à la demande, avec expiration)"; fi
        else
            if _inlist "$port" "$a_udp"; then cov="autorisé à tous (nft_init)"; fi
        fi
        if _inlist "$port" "$dports"; then cov="publié via DNAT (contourne input)"; fi
        if [ -n "$cov" ]; then
            cls="$cov"
        elif [ "$wild" -eq 1 ]; then
            cls="écoute 0.0.0.0/:: NON couverte par nft_init — potentiellement exposée, à vérifier"
        else
            cls="écoute sur interface précise ($addr) — pas 0.0.0.0"
        fi
        printf '  %-4s %-26s -> %s\n' "$l4" "$local" "$cls"
    done
    echo
    echo "Note : l'intégrité (ci-dessus) ne surveille QUE la table inet filter (celle de"
    echo "nft_init). Les tables Docker/CrowdSec changent légitimement -> non figées ; cette"
    echo "vue --audit est là pour les rendre VISIBLES. Ruleset brut complet : list.sh --all"
}

# --------------------------------------------------------------------------
# Dispatch
# --------------------------------------------------------------------------
case "$MODE" in
    --audit)
        _view_default; echo
        _view_integrity; echo
        _view_audit
        ;;
    --all)
        _view_default; echo
        _view_integrity; echo
        echo "=== ruleset nftables complet ==="
        nft list ruleset
        ;;
    "")
        _view_default
        _view_integrity
        echo
        echo "Astuce : 'list.sh --audit' pour voir l'état RÉEL (toutes tables, DNAT/ports publiés, joignabilité)."
        ;;
    *)
        _die "usage : $(basename "$0") [--audit|--all]"
        ;;
esac
