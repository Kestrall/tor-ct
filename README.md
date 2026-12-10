<div align="center">

<img src="docs/logo.svg" width="96" alt="tor-ct">

# tor-ct

**Tor pour toute la maison, dans un conteneur Proxmox.**<br>
Une page web pour choisir le pays de sortie, changer d'identité d'un clic et voir le circuit en direct.
Un proxy SOCKS pour le réseau local, et un interrupteur pour faire sortir **tout ton WireGuard** par Tor, sans rien laisser fuiter.

[![Licence MIT](https://img.shields.io/badge/licence-MIT-22d3ee)](LICENSE)
[![Tor](https://img.shields.io/badge/Tor-0.4.9-7D4698?logo=torproject&logoColor=white)](https://www.torproject.org)
[![Proxmox](https://img.shields.io/badge/Proxmox-LXC-E57000?logo=proxmox&logoColor=white)](#-installation)
[![Debian](https://img.shields.io/badge/Debian-13-A81D33?logo=debian&logoColor=white)](#-installation)
[![Python](https://img.shields.io/badge/python-stdlib%20·%200%20dépendance-3776AB?logo=python&logoColor=white)](ct/webui.py)
[![nftables](https://img.shields.io/badge/coupe--circuit-nftables-444)](ct/nftables.conf)
[![WireGuard](https://img.shields.io/badge/WireGuard-par%20Tor-88171A?logo=wireguard&logoColor=white)](#-wireguard-via-tor)
[![Étoiles](https://img.shields.io/github/stars/Kestrall/tor-ct?style=social)](https://github.com/Kestrall/tor-ct/stargazers)

<img src="docs/accueil.jpg" width="820" alt="Page d'accueil : pays de sortie, circuit, temps de réponse et débit">

</div>

## ✨ Ce que ça fait

| | |
|---|---|
| 🌍 **Pays de sortie** | 🎲 au hasard (Tor choisit : le plus anonyme) ou un pays précis. La liste vient du consensus Tor : seulement les pays qui ont des relais de sortie **en ce moment**, avec leur nombre. |
| 🧠 **Mode intelligent** | Note /100 par relais de sortie = fiabilité × (60 % débit + 40 % temps de réponse), mesures récentes plus lourdes (demi-vie 14 j). À chaque nouvelle identité : 3 sorties tirées parmi les 8 meilleures, ou 20 % du temps découverte (Tor libre). Sortie fautive écartée 30 min. Tableau « Meilleurs nœuds » sur la page, `GET /api/nodes`. Réduit l'anonymat comme un pays forcé. |
| 🧅 **Nouvelle identité** | Un bouton, ou une rotation toutes les *N* minutes. Les nouvelles connexions partent sur un nouveau circuit. |
| 🔗 **Circuit en direct** | Garde → relais → sortie, avec pseudo, pays et IP de chaque relais. C'est le circuit **réellement** emprunté (suivi par les événements `STREAM` de Tor, Conflux compris). |
| ⏱️ **Mesures** | Une vraie requête par Tor toutes les 15 s (temps de réponse + IP de sortie), débit de Tor en direct, test de vitesse toutes les 30 min. |
| 🤖 **Automatismes** | Requêtes qui échouent ou trop lentes → nouveau circuit tout seul ; si ça ne suffit pas, Tor est relancé. Amorçage bloqué 5 min → relance. |
| 🧠 **Mémoire par pays** | Sorties vues, taux de réussite, temps de réponse et débit médians par pays : on voit vite quels pays sont rapides. |
| 🧦 **Proxy SOCKS** | `socks5h://<ip-du-ct>:9050` pour tout le réseau local (navigateur, `curl`, applis). |
| 🔐 **WireGuard via Tor** | Les clients de ton serveur WireGuard sortent par Tor, **DNS compris**. Les adresses `.onion` marchent même depuis le téléphone. |
| 🛑 **Coupe-circuit** | Le CT ne route rien : seul le TCP (vers Tor) et le DNS (vers Tor) sont acceptés. UDP, QUIC, ICMP : jetés. Tor arrêté = connexions refusées, jamais envoyées en direct. |

<div align="center">
<img src="docs/pays-et-reglages.jpg" width="820" alt="Choix du pays de sortie et automatismes">
<br><br>
<img src="docs/memoire-journal.jpg" width="820" alt="Mémoire par pays de sortie et journal">
</div>

## 🧩 Comment ça marche

```
           réseau local                     CT tor (Debian 13, non privilégié)
 ┌──────────────────────────┐        ┌──────────────────────────────────────────────┐
 │ navigateur / curl ───────┼─SOCKS──▶ :9050 ─┐                                      │
 │                          │        │        │                                     │
 │ CT WireGuard             │        │ nftables (prerouting)                        │
 │  clients wg0 ── ip rule ─┼─route──▶  TCP  → redirect :9040 (TransPort) ─┐        │
 │  (table dédiée)          │        │  DNS  → redirect :5353 (DNSPort)  ──┼─▶ Tor ─┼──▶ Internet
 │                          │        │  reste → jeté (ip_forward = 0)      │        │   (sortie Tor)
 │                          │        │                                     │        │
 │ page web ────────────────┼─HTTP───▶ :80 webui.py ── socket de contrôle ─┘        │
 └──────────────────────────┘        └──────────────────────────────────────────────┘
```

- `ct/webui.py` : page web + surveillance, **Python standard uniquement**. Parle à Tor par son socket de contrôle (cookie).
  Écrit le `torrc` depuis les réglages, applique le pays à chaud (`SETCONF ExitNodes`), sans redémarrer Tor.
- `ct/nftables.conf` : redirection transparente + coupe-circuit.
- `wireguard/tor-route` : sur le CT WireGuard, une règle `ip rule` envoie l'Internet des clients vers le CT Tor
  (le réseau local reste direct) et redirige leur DNS vers Tor. Appelé par le CT Tor via une **clé SSH restreinte**
  à `tor-route on|off|status`.
- Tous les ports d'écoute partagent le même groupe de session : la page affiche la sortie que voient vraiment tes appareils.

## 🚀 Installation

Prérequis : un hôte **Proxmox VE** joignable en `ssh` (root), le modèle de CT `debian-13-standard`.
Optionnel : un serveur WireGuard dans un CT Debian du même hôte.

```bash
git clone https://github.com/Kestrall/tor-ct && cd tor-ct
cp config.env.example config.env      # adresses du CT, réseau local, CT WireGuard (ou WG_ID vide)
./deploy.sh                           # crée le CT s'il n'existe pas, sinon le met à jour (idempotent)
```

Puis ouvre `http://<TOR_IP>`. `config.env` n'est pas versionné : tes adresses restent chez toi.

## 🕹️ Utilisation

```bash
# depuis n'importe quel PC du réseau local
curl --socks5-hostname 192.168.1.236:9050 https://check.torproject.org/api/ip

# dans le CT
torctl status                 # état, sortie, circuit
torctl new                    # nouvelle identité
torctl country de             # sortir en Allemagne (torctl country any = au hasard)
torctl country smart          # 🧠 meilleurs nœuds appris
torctl route on               # WireGuard par Tor
torctl on | off | restart
```

Pour un navigateur : proxy **SOCKS5** `<TOR_IP>:9050` avec « DNS par le proxy » coché (sinon les noms de domaine fuient).

### 🔐 WireGuard via Tor

L'interrupteur de la page fait sortir les clients WireGuard par Tor. Deux modes de coupe-circuit :

- **Entre circuits** (défaut) : bloqué pendant les relances et les pannes de Tor. Si tu coupes Tor **exprès**, le WireGuard repasse en direct par la box, puis revient par Tor une fois Tor prêt.
- **Toujours** : jamais en direct. Tor coupé = plus d'Internet pour les clients WireGuard.

Les règles (`ip rule` 97/98) passent avant une éventuelle autre passerelle VPN en 99/100 : les deux peuvent cohabiter.

### 🏠 Domotique / tableau de bord

`GET /api/status` renvoie tout l'état en JSON (`state`, `info.ip`, `info.cc`, `circuit`, `probes`, `speed`, `route`…),
pratique pour une tuile Home Assistant ou un message Telegram quand Tor démarre ou s'arrête.

## ⚠️ À savoir

- Faire passer un appareil entier par Tor **n'est pas** l'anonymat du Tor Browser : le navigateur, les cookies et les comptes connectés trahissent toujours. C'est fait pour changer d'IP, contourner un blocage géographique ou joindre des `.onion`.
- Forcer un pays (`StrictNodes`) réduit le choix des sorties, donc l'anonymat. Le mode 🎲 est le plus sûr.
- Pas d'UDP par Tor : les applis repassent en TCP (QUIC désactivé de fait), la voix et les jeux en UDP ne marchent pas.
- La page n'a pas de mot de passe : elle est filtrée sur le réseau local (`LAN` dans `config.env`). Ne l'expose pas sur Internet.

## 📄 Licence

[MIT](LICENSE). Tor est un projet du [Tor Project](https://www.torproject.org), sans lien avec ce dépôt.
