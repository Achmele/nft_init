#!/usr/bin/env bash
# Interrupteur du MODE DOCKER de nft_init.
#   dockered.sh on    rend la chaîne forward compatible Docker (laisse passer le
#                     forward des bridges docker*/br-*) -> les conteneurs ont du
#                     réseau. Le forward NON-Docker reste bloqué (policy drop) ;
#                     Docker applique SON filtrage (FORWARD/DOCKER-USER) et le
#                     bouncer CrowdSec hooke aussi forward (les bans couvrent les
#                     conteneurs).
#   dockered.sh off   forward en policy drop pur (coupe le réseau des conteneurs).
# À CHAUD + PERSISTANT au reboot (miroir dans /etc/nftables.d/docker.nft, inclus
# par la base). L'état est affiché par « list.sh ».
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
. /usr/local/lib/nft-allow-common.sh

DOCKER_FILE="/etc/nftables.d/docker.nft"

# Rendu de l'include selon l'état. `flush chain` vide la chaîne forward AVANT de
# (ré)ajouter -> idempotent, et OFF = flush seul (retour à policy drop pur).
_docker_render() {   # $1 = on|off
    printf '%s\n' "#!/usr/sbin/nft -f"
    printf '%s\n' "# Mode Docker — géré par dockered.sh. NE PAS éditer."
    printf '%s\n' "flush chain $NFT_TABLE forward"
    if [ "$1" = on ]; then
        printf '%s\n' "add rule $NFT_TABLE forward ct state established,related accept"
        printf '%s\n' "add rule $NFT_TABLE forward iifname \"docker*\" accept"
        printf '%s\n' "add rule $NFT_TABLE forward oifname \"docker*\" accept"
        printf '%s\n' "add rule $NFT_TABLE forward iifname \"br-*\" accept"
        printf '%s\n' "add rule $NFT_TABLE forward oifname \"br-*\" accept"
    fi
    return 0
}

_need_base
case "${1:-}" in
    on)
        _docker_render on | _atomic_write "$DOCKER_FILE"   # persiste (validé nft -c)
        nft -f "$DOCKER_FILE"                              # applique à chaud
        _baseline_save   # la chaîne forward a changé -> réajuste la référence d'intégrité
        echo "✓ Mode Docker ACTIVÉ (à chaud + persistant). Réseau des conteneurs autorisé."
        echo "  (forward non-Docker toujours bloqué ; bans CrowdSec appliqués au forward)"
        ;;
    off)
        _docker_render off | _atomic_write "$DOCKER_FILE"
        nft -f "$DOCKER_FILE"
        _baseline_save   # la chaîne forward a changé -> réajuste la référence d'intégrité
        echo "✓ Mode Docker DÉSACTIVÉ — forward en policy drop."
        echo "  ⚠ Sur un hôte Docker, cela COUPE le réseau des conteneurs."
        ;;
    *) _die "usage : $(basename "$0") on|off   (l'état s'affiche dans list.sh)" ;;
esac
