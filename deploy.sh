#!/bin/bash
# Crée (si besoin) et met à jour le CT Tor, et installe le routage optionnel sur le CT WireGuard.
# Usage : cp config.env.example config.env ; ./deploy.sh      (depuis un PC qui joint l'hôte Proxmox en ssh)
set -euo pipefail
cd "$(dirname "$0")"
[ -f config.env ] || { echo "config.env manquant : cp config.env.example config.env, puis adaptez-le" >&2; exit 1; }
set -a; . ./config.env; set +a
P="ssh $SSH_HOST"
cx() { $P "pct exec $1 -- bash -euc $(printf %q "$2")"; }   # exécute un script bash dans le CT $1

# fichiers rendus avec les valeurs de config.env (@TOR_IP@, @LAN@…)
OUT=$(mktemp -d); trap 'rm -r -- "$OUT"' EXIT
mkdir -p "$OUT/ct" "$OUT/wireguard"
for f in ct/* wireguard/*; do
  [ -f "$f" ] || continue
  sed -e "s|@TOR_ID@|$TOR_ID|g; s|@TOR_IP@|$TOR_IP|g; s|@LAN@|$LAN|g; s|@WG_ID@|${WG_ID:-?}|g" \
      -e "s|@WG_IP@|${WG_IP:-127.0.0.2}|g; s|@WG_NET@|${WG_NET:-}|g; s|@WG_IF@|${WG_IF:-wg0}|g" "$f" > "$OUT/$f"
done

if ! $P pct status "$TOR_ID" >/dev/null 2>&1; then
  echo "== création du CT $TOR_ID"
  $P pct create "$TOR_ID" "$TEMPLATE" \
    --hostname tor --cores 1 --memory 384 --swap 256 --rootfs "$STORAGE:2" \
    --net0 "name=eth0,bridge=$BRIDGE,gw=$GATEWAY,ip=$TOR_IP/$PREFIX" --nameserver "$DNS" \
    --unprivileged 1 --features nesting=1 --onboot 1 \
    --description "'Tor : pays de sortie au choix, proxy SOCKS, passerelle WireGuard optionnelle. http://$TOR_IP'"
  $P pct start "$TOR_ID"; sleep 5
fi
cx "$TOR_ID" 'command -v tor >/dev/null || { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends tor tor-geoipdb nftables curl python3 openssh-client; }'

echo "== fichiers CT $TOR_ID"
tar -C "$OUT/ct" -cf - torctl webui.py index.html tor-web.service nftables.conf | $P "cat > /tmp/torct-$TOR_ID.tar"
$P "pct push $TOR_ID /tmp/torct-$TOR_ID.tar /tmp/torct.tar && rm -f /tmp/torct-$TOR_ID.tar"
cx "$TOR_ID" '
  mkdir -p /tmp/f /usr/local/lib/torct /etc/tor-ct /var/lib/tor-ct && chmod 700 /etc/tor-ct
  tar -C /tmp/f -xf /tmp/torct.tar
  install -m755 /tmp/f/torctl /usr/local/bin/
  install -m644 /tmp/f/webui.py /tmp/f/index.html /usr/local/lib/torct/
  install -m644 /tmp/f/tor-web.service /etc/systemd/system/
  install -m755 /tmp/f/nftables.conf /etc/nftables.conf
  rm -r /tmp/f; rm /tmp/torct.tar
  [ -f /etc/tor-ct/wg_key ] || ssh-keygen -q -t ed25519 -N "" -C tor-ct -f /etc/tor-ct/wg_key
  python3 -I /usr/local/lib/torct/webui.py --torrc      # écrit /etc/tor/torrc depuis les réglages
  systemctl daemon-reload
  systemctl enable -q --now nftables tor-web
  systemctl restart nftables
  tor_on=$(systemctl is-enabled tor 2>/dev/null || true); [ "$tor_on" = enabled ] && systemctl restart tor@default
  systemctl restart tor-web'

if [ -n "${WG_ID:-}" ]; then
  echo "== routage optionnel sur le CT WireGuard $WG_ID"
  tar -C "$OUT/wireguard" -cf - tor-route tor-route.service | $P "cat > /tmp/torroute-$WG_ID.tar"
  $P "pct push $WG_ID /tmp/torroute-$WG_ID.tar /tmp/torroute.tar && rm -f /tmp/torroute-$WG_ID.tar"
  KEY=$($P pct exec "$TOR_ID" -- cat /etc/tor-ct/wg_key.pub)
  cx "$WG_ID" "
    mkdir -p /tmp/f && tar -C /tmp/f -xf /tmp/torroute.tar
    install -m755 /tmp/f/tor-route /usr/local/sbin/
    install -m644 /tmp/f/tor-route.service /etc/systemd/system/
    rm -r /tmp/f; rm /tmp/torroute.tar
    mkdir -p /root/.ssh; touch /root/.ssh/authorized_keys
    sed -i '/ tor-ct\$/d' /root/.ssh/authorized_keys
    echo 'restrict,from=\"$TOR_IP\",command=\"/usr/local/sbin/tor-route ssh\" $KEY' >> /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
    systemctl daemon-reload; systemctl enable -q tor-route; systemctl restart tor-route"
fi
echo "OK : http://$TOR_IP"
