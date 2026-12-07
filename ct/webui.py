"""Interface web Tor (LAN uniquement) + surveillance du circuit.

Toutes les commandes passent par le port de contrôle de Tor (socket /run/tor/control, cookie).
Un fil de surveillance :
- mesure chaque seconde le débit de Tor, teste toutes les 15 s une vraie requête par Tor
  (temps de réponse + IP et pays de sortie), lance un test de vitesse toutes les 30 min ;
- retient par pays de sortie : réussite des requêtes, temps de réponse, débit (/var/lib/tor-ct/stats.json) ;
- si c'est mauvais (requêtes qui échouent, trop lent), demande seul un nouveau circuit, puis relance Tor ;
- change d'identité toutes les N minutes si la rotation est réglée ;
- fait sortir (ou non) les clients du WireGuard (CT @WG_ID@) par Tor, avec coupe-circuit.
"""
import json
import os
import re
import socket
import statistics
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).parent
C = Path("/etc/tor-ct")
VAR = Path("/var/lib/tor-ct")
SETTINGS = C / "settings.json"
STATS = VAR / "stats.json"
ROUTE_WANTED = C / "route_wanted"        # souhait : WireGuard du CT @WG_ID@ par Tor (on/off)
TORRC = Path("/etc/tor/torrc")
CTRL, COOKIE = "/run/tor/control", "/run/tor/control.authcookie"
DEFAULTS = {"country": "", "rotate": 0, "auto": True, "max_latency": 4000, "min_mbps": 0.5,
            "killswitch": "between"}
PROBE_EVERY, PROBE_WINDOW = 15, 6         # 6 requêtes = 1 min 30 d'observation
SPEED_EVERY = 30 * 60
GRACE = 30                                # secondes après un nouveau circuit avant de juger
PROBE_URL = "https://one.one.one.one/cdn-cgi/trace"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=10000000"
SOCKS = "127.0.0.1:9050"
WG = ["ssh", "-i", str(C / "wg_key"), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
         "-o", "StrictHostKeyChecking=accept-new", "root@@WG_IP@"]

TORRC_TEMPLATE = """\
# Écrit par l'interface Tor (webui.py --torrc) : ne pas modifier à la main.
# Les valeurs par défaut Debian (/usr/share/tor/tor-service-defaults-torrc) donnent le socket de contrôle.

# Proxy SOCKS pour le réseau local (navigateur, curl --socks5-hostname @TOR_IP@:9050…)
SocksPort 0.0.0.0:9050 SessionGroup=1 NoIsolateClientAddr
SocksPolicy accept @LAN@
SocksPolicy accept 127.0.0.0/8
SocksPolicy reject *

# Passerelle transparente (WireGuard du CT @WG_ID@) : TCP et DNS redirigés ici par nftables
TransPort 0.0.0.0:9040 SessionGroup=1 NoIsolateClientAddr
DNSPort 0.0.0.0:5353 SessionGroup=1 NoIsolateClientAddr
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
ClientUseIPv6 0

{exit}
"""


def read(path, default=""):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return default


def settings():
    try:
        return {**DEFAULTS, **json.loads(SETTINGS.read_text())}
    except (OSError, ValueError):
        return dict(DEFAULTS)


def write_torrc(s=None):
    cc = (s or settings())["country"]
    exit_ = f"ExitNodes {{{cc}}}\nStrictNodes 1" if cc else "# pays de sortie : au hasard (choix de Tor)"
    TORRC.write_text(TORRC_TEMPLATE.replace("{exit}", exit_))


def tor_wanted():
    """Tor est-il voulu en marche ? (activé = allumé ou en train de redémarrer ; désactivé = coupé exprès)"""
    return subprocess.run(["systemctl", "is-enabled", "-q", "tor"]).returncode == 0


def tor_active():
    return subprocess.run(["systemctl", "is-active", "-q", "tor@default"]).returncode == 0


class Control:
    """Client minimal du protocole de contrôle Tor (socket Unix + cookie)."""

    def __init__(self):
        self.sock = None
        self.buf = b""
        self.lock = threading.Lock()

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock, self.buf = None, b""

    def _line(self):
        while b"\r\n" not in self.buf:
            d = self.sock.recv(65536)
            if not d:
                raise OSError("contrôle Tor fermé")
            self.buf += d
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode(errors="replace")

    def _reply(self):
        """Renvoie (code, [lignes]) ; un bloc « 250+clé= » est rendu comme une seule ligne « clé=\\n... »."""
        out = []
        while True:
            line = self._line()
            code, sep, rest = line[:3], line[3:4], line[4:]
            if sep == "+":
                data = []
                while (d := self._line()) != ".":
                    data.append(d[1:] if d.startswith("..") else d)
                out.append(rest + "\n" + "\n".join(data))
            else:
                out.append(rest)
            if sep == " ":
                return code, out

    def _connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(CTRL)
        self.sock, self.buf = s, b""
        cookie = Path(COOKIE).read_bytes().hex()
        self.sock.sendall(f"AUTHENTICATE {cookie}\r\n".encode())
        code, out = self._reply()
        if code != "250":
            raise OSError(f"authentification refusée : {out}")

    def cmd(self, line):
        with self.lock:
            for attempt in (1, 2):
                try:
                    if not self.sock:
                        self._connect()
                    self.sock.sendall(line.encode() + b"\r\n")
                    return self._reply()
                except OSError:
                    self.close()
                    if attempt == 2:
                        raise

    def getinfo(self, *keys):
        code, out = self.cmd("GETINFO " + " ".join(keys))
        if code != "250":
            raise OSError(" ".join(out))
        res = {}
        for o in out:
            if "=" in o:
                k, v = o.split("=", 1)
                res[k] = v.lstrip("\n") if v.startswith("\n") else v
        return res

    def ok(self, line):
        code, out = self.cmd(line)
        return code == "250", " ".join(out)


CTL = Control()


def stream_events(on_probe_circuit):
    """Connexion de contrôle dédiée aux événements : quand la sonde (vers PROBE_HOST) réussit, on note son circuit.
    C'est le circuit réellement utilisé par la maison (même groupe de session pour le SOCKS et la passerelle)."""
    host = urlsplit(PROBE_URL).hostname
    while True:
        ev = Control()
        try:
            ev._connect()
            ev.sock.settimeout(None)
            ev.sock.sendall(b"SETEVENTS STREAM\r\n")
            ev._reply()
            mine = set()                  # flux de la sonde (repérés à NEW : la cible est ensuite remplacée par l'IP)
            while True:
                f = ev._line().split()
                # 650 STREAM <id> <état> <circ> <cible:port> ...
                if len(f) < 6 or f[1] != "STREAM":
                    continue
                if f[3] == "NEW" and f[5].split(":")[0] == host:
                    mine.add(f[2])
                elif f[2] in mine and f[3] == "SUCCEEDED":
                    on_probe_circuit(f[4])
                elif f[3] in ("CLOSED", "FAILED"):
                    mine.discard(f[2])
        except OSError:
            pass
        finally:
            ev.close()
        time.sleep(5)


class Stats:
    """Mémoire par pays de sortie : requêtes réussies/ratées, temps de réponse, débits. Léger (JSON)."""

    def __init__(self):
        try:
            self.d = json.loads(STATS.read_text())
        except (OSError, ValueError):
            self.d = {}
        self.dirty_at = 0

    def c(self, cc):
        return self.d.setdefault(cc or "??", {"ok": 0, "ko": 0, "lat": [], "mbps": [], "exits": 0, "last": 0})

    def probe(self, cc, ms):
        e = self.c(cc)
        if ms is None:
            e["ko"] += 1
        else:
            e["ok"] += 1
            e["lat"] = (e["lat"] + [int(ms)])[-200:]
        e["last"] = int(time.time())
        self.save()

    def speed(self, cc, mbps):
        e = self.c(cc)
        e["mbps"] = (e["mbps"] + [mbps])[-50:]
        self.save(force=True)

    def exit_seen(self, cc):
        self.c(cc)["exits"] += 1
        self.save(force=True)

    def save(self, force=False):
        if force or time.time() - self.dirty_at > 60:
            VAR.mkdir(parents=True, exist_ok=True)
            tmp = STATS.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.d))
            tmp.replace(STATS)
            self.dirty_at = time.time()

    def table(self):
        out = []
        for cc, e in self.d.items():
            n = e["ok"] + e["ko"]
            out.append({"cc": cc, "exits": e["exits"], "probes": n,
                        "reliability": round(100 * e["ok"] / n) if n else None,
                        "latency": int(statistics.median(e["lat"])) if e["lat"] else None,
                        "mbps": round(statistics.median(e["mbps"]), 2) if e["mbps"] else None,
                        "tests": len(e["mbps"]), "last": e["last"]})
        return sorted(out, key=lambda x: -x["probes"])


class Monitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = deque(maxlen=40)
        self.stats = Stats()
        self.route = "off"
        self.route_at = 0
        self.exit_countries = []          # [(cc, nombre de relais de sortie)] tiré du consensus
        self.exits_at = 0
        self.relay_cache = {}             # empreinte -> {nick, ip, cc}
        self.bootstrap = 0
        self.bootstrap_tag = ""
        self.boot_low_since = None
        self.circuit = []
        self.circuit_at = 0
        self.probe_circ = None            # circuit de la dernière sonde réussie (événements STREAM)
        self.history = deque(maxlen=12)   # sorties successives {ip, cc, t}
        self.version = ""
        self.reset(None)

    def reset(self, up):
        self.up = up                      # horodatage où Tor est devenu utilisable
        self.rx = deque(maxlen=120)
        self.tx = deque(maxlen=120)
        self.probes = deque(maxlen=20)    # temps de réponse (ms) ou None
        self.last_bytes = None
        self.first_bytes = None
        self.last_probe = 0
        self.probe_running = False
        self.info = {}                    # {ip, cc} de la sortie vue par la dernière requête réussie
        self.speed = None
        self.speed_running = False
        self.speed_due = time.time() + 20 if up else 0
        self.slow_strikes = 0
        self.fail_streak = 0
        self.newnym_at = time.time()
        self.newnym_fail_streak = 0
        self.rotate_at = time.time()

    def event(self, kind, text):
        with self.lock:
            self.events.appendleft({"t": int(time.time()), "kind": kind, "text": text})

    # --- mesures -----------------------------------------------------------
    def traffic(self):
        try:
            i = CTL.getinfo("traffic/read", "traffic/written")
            return int(i["traffic/read"]), int(i["traffic/written"])
        except (OSError, KeyError, ValueError):
            return None

    def probe(self, up):
        self.probe_running = True
        ms, info = None, None
        try:
            p = subprocess.run(["curl", "-sS", "--max-time", "20", "--socks5-hostname", SOCKS,
                                "-w", "\n%{time_total}", PROBE_URL], capture_output=True, text=True, timeout=25)
            if p.returncode == 0:
                body, _, t = p.stdout.rpartition("\n")
                kv = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
                if kv.get("ip"):
                    ms = round(float(t) * 1000)
                    cc = kv.get("loc", "").upper()
                    if cc in ("T1", "XX", ""):             # Cloudflare marque les sorties Tor « T1 » : base geoip de Tor
                        try:
                            cc = CTL.getinfo(f"ip-to-country/{kv['ip']}").get(f"ip-to-country/{kv['ip']}", "").upper()
                        except OSError:
                            cc = ""
                    info = {"ip": kv["ip"], "cc": "" if cc == "??" else cc}
        except Exception:
            pass
        finally:
            self.probe_running = False
        if self.up != up:
            return
        self.probes.append(ms)
        if info:
            if info["ip"] != self.info.get("ip"):
                self.on_new_exit(info)
            self.info = info
            self.fail_streak = 0
            self.newnym_fail_streak = 0
        else:
            self.fail_streak += 1
        self.stats.probe((info or self.info).get("cc"), ms)
        self.check_quality()

    def on_new_exit(self, info):
        first = not self.info
        self.history.appendleft({**info, "t": int(time.time())})
        self.stats.exit_seen(info["cc"])
        self.circuit_at = 0               # recharger le chemin tout de suite
        self.event("ok" if first else "switch", f"sortie : {info['ip']} ({info['cc'] or '?'})")
        if not first:
            self.speed_due = time.time() + 10       # mesurer le nouveau circuit

    def speedtest(self, up):
        self.speed_running = True
        try:
            out = subprocess.run(["curl", "-sS", "-o", "/dev/null", "--max-time", "40", "--socks5-hostname", SOCKS,
                                  "-w", "%{speed_download}", SPEED_URL], capture_output=True, text=True,
                                 timeout=45).stdout
            mbps = round(float(out or 0) * 8 / 1e6, 2)
        except Exception:
            mbps = 0.0
        finally:
            self.speed_running = False
        if self.up != up:
            return
        self.speed = {"mbps": mbps, "at": int(time.time()), "cc": self.info.get("cc")}
        self.speed_due = time.time() + SPEED_EVERY
        if self.info.get("cc"):
            self.stats.speed(self.info["cc"], mbps)
        s = settings()
        if mbps < s["min_mbps"]:
            self.slow_strikes += 1
            if self.slow_strikes == 1:
                self.speed_due = time.time() + 30
            else:
                self.want_newnym = f"débit {mbps} Mbit/s < {s['min_mbps']}"
        else:
            self.slow_strikes = 0

    def start(self, fn):
        if self.up:
            threading.Thread(target=fn, args=(self.up,), daemon=True).start()

    def relay(self, fp):
        r = self.relay_cache.get(fp)
        if r and time.time() - r["at"] < 3600:
            return r
        r = {"fp": fp, "nick": "?", "ip": "", "cc": "", "at": time.time()}
        try:
            ns = CTL.getinfo(f"ns/id/{fp}").get(f"ns/id/{fp}", "")
            m = re.search(r"^r (\S+) \S+ \S+ \S+ \S+ (\d+\.\d+\.\d+\.\d+)", ns, re.M)
            if m:
                r["nick"], r["ip"] = m.group(1), m.group(2)
                cc = CTL.getinfo(f"ip-to-country/{r['ip']}").get(f"ip-to-country/{r['ip']}", "")
                r["cc"] = "" if cc in ("??", "") else cc.upper()
        except OSError:
            pass
        self.relay_cache[fp] = r
        return r

    def refresh_circuit(self):
        """Chemin du circuit le plus utilisé par les connexions en cours (sinon le plus récent)."""
        if time.time() - self.circuit_at < 20:
            return
        self.circuit_at = time.time()
        try:
            i = CTL.getinfo("circuit-status", "stream-status")
        except OSError:
            return
        circs = {}
        for line in i.get("circuit-status", "").splitlines():
            f = line.split()
            if len(f) >= 3 and f[1] == "BUILT" and re.search(r"PURPOSE=(GENERAL|CONFLUX_LINKED)\b", line) \
                    and "IS_INTERNAL" not in line \
                    and "ONEHOP_TUNNEL" not in line:
                circs[f[0]] = f[2].split(",")
        if not circs:
            self.circuit = []
            return
        use = {}
        for line in i.get("stream-status", "").splitlines():
            f = line.split()
            if len(f) >= 3 and f[2] in circs:
                use[f[2]] = use.get(f[2], 0) + 1
        # le circuit de la dernière sonde (sa sortie = l'IP affichée) ; sinon le plus utilisé, sinon le plus récent
        cid = self.probe_circ if self.probe_circ in circs else \
            max(use, key=use.get) if use else max(circs, key=int)
        path = []
        for hop in circs[cid]:
            fp = hop.split("~")[0].lstrip("$")
            path.append({k: v for k, v in self.relay(fp).items() if k != "at"})
        self.circuit = path

    def on_probe_circuit(self, cid):
        if cid != self.probe_circ:
            self.probe_circ = cid
            self.circuit_at = 0

    def refresh_exit_countries(self):
        """Pays où il existe des relais de sortie (consensus), avec leur nombre. Une fois par heure."""
        if self.exits_at and time.time() - self.exits_at < 3600:
            return
        self.exits_at = time.time() - 3300          # en cas d'échec : nouvel essai dans 5 min
        ns = CTL.getinfo("ns/all").get("ns/all", "")
        ips, ip = [], None
        for line in ns.splitlines():
            if line.startswith("r "):
                f = line.split()
                ip = f[6] if len(f) > 6 else None
            elif line.startswith("s ") and ip:
                flags = line.split()
                if "Exit" in flags and "BadExit" not in flags and "Running" in flags:
                    ips.append(ip)
                ip = None
        counts = {}
        for k in range(0, len(ips), 200):
            batch = ips[k:k + 200]
            res = CTL.getinfo(*[f"ip-to-country/{x}" for x in batch])
            for v in res.values():
                if v and v != "??":
                    counts[v.upper()] = counts.get(v.upper(), 0) + 1
        if counts:
            self.exit_countries = sorted(counts.items(), key=lambda x: -x[1])
            self.exits_at = time.time()

    # --- décisions ----------------------------------------------------------
    def newnym(self, why, kind="switch"):
        ok, msg = CTL.ok("SIGNAL NEWNYM")
        if ok:
            self.newnym_at = time.time()
            self.rotate_at = time.time()
            self.event(kind, f"nouvelle identité : {why}")
            self.last_probe = 0                     # vérifier la nouvelle sortie tout de suite
            self.circuit_at = 0
        return ok, msg

    def restart_tor(self, why):
        self.event("error", f"Tor relancé : {why}")
        subprocess.run(["systemctl", "restart", "tor@default"], timeout=120)
        self.reset(None)

    def check_quality(self):
        s = settings()
        if not s["auto"] or time.time() - self.newnym_at < GRACE:
            return
        if self.fail_streak >= 3:
            self.newnym_fail_streak += 1
            self.fail_streak = 0
            if self.newnym_fail_streak >= 3:
                self.want_restart = "aucune requête ne passe malgré 2 nouveaux circuits"
            else:
                self.want_newnym = "3 requêtes de suite sans réponse"
            return
        recent = [p for p in list(self.probes)[-PROBE_WINDOW:] if p is not None]
        if len(recent) >= PROBE_WINDOW - 1 and statistics.median(recent) > s["max_latency"]:
            self.want_newnym = f"temps de réponse médian {statistics.median(recent) / 1000:.1f} s > {s['max_latency'] / 1000:.1f} s"

    def refresh_route(self, force=False):
        if force or time.time() - self.route_at > 30:
            p = subprocess.run(WG + ["status"], capture_output=True, text=True, timeout=15)
            out = p.stdout.strip()
            self.route = out if p.returncode == 0 and out in ("on", "off") else "?"
            self.route_at = time.time()

    def sync_route(self):
        """Coupe-circuit du WireGuard (passerelle coupée = rien ne fuit) :
        - « toujours » : le WireGuard suit ton souhait, même Tor coupé (alors plus d'Internet pour les clients) ;
        - « entre circuits » : bloqué pendant les relances et les pannes (ici rien ne sort hors de Tor), mais
          Tor coupé exprès → WireGuard en direct par la box, retour par Tor une fois Tor prêt."""
        if self.route == "?":
            return
        wanted = read(ROUTE_WANTED) or self.route
        if not ROUTE_WANTED.exists():
            ROUTE_WANTED.write_text(wanted)
        if settings()["killswitch"] == "always" or wanted == "off":
            target = wanted
        elif not tor_wanted():
            target = "off"
        elif self.route == "on":
            target = "on"
        else:
            target = "on" if self.up else "off"
        if target != self.route:
            p = subprocess.run(WG + [target], capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                self.event("info", "WireGuard : " + ("sortie par Tor" if target == "on"
                                                     else "sortie directe par la box (Tor coupé volontairement)"))
            self.refresh_route(force=True)

    def loop(self):
        self.want_newnym = None
        self.want_restart = None
        while True:
            try:
                self.tick()
            except Exception as e:      # la surveillance ne doit jamais mourir
                self.event("error", f"surveillance : {e}")
                time.sleep(4)
            time.sleep(1)

    def tick(self):
        active = tor_active()
        if self.want_restart:
            why, self.want_restart = self.want_restart, None
            return self.restart_tor(why)
        if self.want_newnym:
            why, self.want_newnym = self.want_newnym, None
            self.newnym(why)

        if active:
            try:
                b = CTL.getinfo("status/bootstrap-phase", "version")
                m = re.search(r"PROGRESS=(\d+)", b.get("status/bootstrap-phase", ""))
                t = re.search(r'SUMMARY="([^"]*)"', b.get("status/bootstrap-phase", ""))
                self.bootstrap = int(m.group(1)) if m else 0
                self.bootstrap_tag = t.group(1) if t else ""
                self.version = b.get("version", "").split()[0]
            except OSError:
                self.bootstrap, self.bootstrap_tag = 0, "démarrage"
        else:
            self.bootstrap, self.bootstrap_tag = 0, ""
            CTL.close()

        # amorçage bloqué : relance (seulement si Tor est voulu en marche)
        if active and self.bootstrap < 100:
            self.boot_low_since = self.boot_low_since or time.time()
            if time.time() - self.boot_low_since > 300 and settings()["auto"]:
                self.boot_low_since = None
                return self.restart_tor("amorçage bloqué depuis 5 min")
        else:
            self.boot_low_since = None

        ready = active and self.bootstrap >= 100
        if ready and not self.up:
            self.reset(int(time.time()))
            self.first_bytes = self.traffic()
            self.event("ok", "Tor est prêt (réseau joint)")
        elif not ready and self.up:
            self.reset(None)
            self.event("warn" if tor_wanted() else "info", "Tor arrêté" if not active else "Tor a perdu le réseau")

        self.refresh_route()
        self.sync_route()
        if not self.up:
            return
        self.refresh_exit_countries()
        b, now = self.traffic(), time.time()
        if b and self.last_bytes:
            dt = now - self.last_bytes[2]
            self.rx.append(round((b[0] - self.last_bytes[0]) * 8 / dt / 1e6, 4))
            self.tx.append(round((b[1] - self.last_bytes[1]) * 8 / dt / 1e6, 4))
        if b:
            self.last_bytes = (*b, now)
        if now - self.last_probe >= PROBE_EVERY and not self.probe_running and not self.speed_running:
            self.last_probe = now
            self.start(self.probe)
        self.refresh_circuit()
        rot = settings()["rotate"]
        if rot and now - self.rotate_at >= rot * 60:
            self.newnym(f"rotation toutes les {rot} min", kind="info")
        if self.speed_due and now >= self.speed_due and not self.speed_running and not self.probe_running:
            self.speed_due = 0
            self.start(self.speedtest)

    def status(self):
        active = tor_active()
        state = "connected" if self.up and self.info else "connecting" if active else "off"
        recent = list(self.probes)[-PROBE_WINDOW:]
        b = self.traffic() if self.up else None
        session_bytes = [b[0] - self.first_bytes[0], b[1] - self.first_bytes[1]] if b and self.first_bytes else None
        with self.lock:
            events = list(self.events)
        return {
            "state": state, "bootstrap": self.bootstrap, "bootstrap_tag": self.bootstrap_tag, "version": self.version,
            "since": self.up, "info": self.info, "circuit": self.circuit, "history": list(self.history),
            "session_bytes": session_bytes, "rx": list(self.rx), "tx": list(self.tx), "probes": list(self.probes),
            "fails": sum(p is None for p in recent), "window": len(recent),
            "speed": self.speed, "speed_running": self.speed_running,
            "next_rotate": int(self.rotate_at + settings()["rotate"] * 60) if settings()["rotate"] and self.up else None,
            "route": self.route, "route_wanted": read(ROUTE_WANTED) or self.route, "settings": settings(),
            "exit_countries": self.exit_countries, "events": events,
        }


MON = Monitor()


def act(a, body):
    """Exécute une action de l'interface ; renvoie (ok, message)."""
    s = settings()
    if a == "newnym":
        if not MON.up:
            return False, "Tor n'est pas prêt"
        ok, msg = MON.newnym("demandée", kind="info")
        return ok, "Nouvelle identité : nouveau circuit pour les prochaines connexions" if ok else msg
    if a == "on":
        subprocess.run(["systemctl", "enable", "-q", "--now", "tor"])
        subprocess.run(["systemctl", "start", "tor@default"])
        MON.event("info", "Tor allumé")
        return True, "Tor démarre…"
    if a == "off":
        subprocess.run(["systemctl", "disable", "-q", "--now", "tor"])
        subprocess.run(["systemctl", "stop", "tor@default"])
        MON.event("info", "Tor coupé")
        return True, "Tor coupé"
    if a == "restart":
        MON.restart_tor("demandé")
        return True, "Tor relancé"
    if a == "country":
        cc = str(body.get("cc", "")).lower()
        if cc and not re.fullmatch(r"[a-z]{2}", cc):
            return False, "pays invalide"
        s["country"] = cc
        SETTINGS.write_text(json.dumps(s))
        write_torrc(s)
        if tor_active():
            ok, msg = CTL.ok(f'SETCONF ExitNodes="{{{cc}}}" StrictNodes=1' if cc else "SETCONF ExitNodes StrictNodes")
            if not ok:
                return False, msg
            MON.newnym(f"pays de sortie {cc.upper() or 'au hasard'}", kind="info")
        return True, f"Sortie : {cc.upper()}" if cc else "Sortie : pays au hasard"
    if a == "route" and body.get("v") in ("on", "off"):
        ROUTE_WANTED.write_text(body["v"])
        MON.refresh_route(force=True)
        MON.sync_route()
        return True, "WireGuard par Tor" if body["v"] == "on" else "WireGuard en direct"
    if a == "speedtest":
        if MON.speed_running or not MON.up:
            return False, "Test déjà en cours ou Tor pas prêt"
        MON.start(MON.speedtest)
        return True, "Test de vitesse lancé (jusqu'à 40 s)"
    if a == "settings":
        try:
            s["auto"] = bool(body.get("auto", s["auto"]))
            s["rotate"] = max(0, min(1440, int(body.get("rotate", s["rotate"]))))
            s["max_latency"] = max(500, min(30000, int(body.get("max_latency", s["max_latency"]))))
            s["min_mbps"] = max(0, min(1000, float(body.get("min_mbps", s["min_mbps"]))))
            if body.get("killswitch") in ("between", "always"):
                s["killswitch"] = body["killswitch"]
        except (TypeError, ValueError):
            return False, "valeurs invalides"
        SETTINGS.write_text(json.dumps(s))
        if s["rotate"]:
            MON.rotate_at = time.time()
        return True, "Réglages enregistrés"
    return False, "requête invalide"


class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self.send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/status":
            self.send(200, json.dumps(MON.status()))
        elif path == "/api/stats":
            self.send(200, json.dumps(MON.stats.table()))
        else:
            self.send(404, '{"error":"introuvable"}')

    def do_POST(self):
        # Anti-CSRF : JSON obligatoire (impossible en formulaire inter-sites sans pré-vol) + même origine.
        origin = self.headers.get("Origin")
        if (origin and urlsplit(origin).netloc != self.headers.get("Host")) \
                or not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self.send(403, '{"error":"refusé"}')
        m = re.fullmatch(r"/api/(\w+)", self.path)
        if not m:
            return self.send(404, '{"error":"introuvable"}')
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            assert isinstance(body, dict)
        except Exception:
            return self.send(400, '{"error":"JSON invalide"}')
        ok, msg = act(m.group(1), body)
        print(f"POST {self.path} de {self.client_address[0]} ({self.headers.get('User-Agent', '?')[:60]}) : {msg}", flush=True)
        self.send(200 if ok else 400, json.dumps({"ok": ok, "msg": msg}))

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    if "--torrc" in sys.argv:
        write_torrc()
        sys.exit(0)
    os.umask(0o077)
    threading.Thread(target=MON.loop, daemon=True).start()
    threading.Thread(target=stream_events, args=(MON.on_probe_circuit,), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
