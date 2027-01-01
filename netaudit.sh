#!/usr/bin/env bash
#
# netaudit.sh — repeatable home-network audit for macOS.
#
# Discovers hosts, identifies them, fingerprints services, maps NAT layers,
# and emits a Mermaid topology diagram. Re-run it whenever devices change;
# it diffs against the previous run so new arrivals stand out.
# Scan only networks you own or have permission to scan.
#
# Usage:
#   ./netaudit.sh                  # full audit of the current LAN
#   ./netaudit.sh --quick          # discovery + identity only, no port scan
#   ./netaudit.sh --cidr 10.0.0.0/24
#   ./netaudit.sh --deep           # adds full 65535-port scan (slow)
#
set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly RUN_TS="$(date +'%Y%m%d-%H%M%S')"
readonly OUT_DIR="${NETAUDIT_OUT:-$SCRIPT_DIR/runs}/$RUN_TS"
readonly LATEST="${NETAUDIT_OUT:-$SCRIPT_DIR/runs}/latest"

QUICK=0
DEEP=0
CIDR=""

log()  { printf '\033[36m[%s]\033[0m %s\n' "$(date +'%H:%M:%S')" "$*" >&2; }
warn() { printf '\033[33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[fail]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '3,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --quick) QUICK=1; shift ;;
    --deep)  DEEP=1; shift ;;
    --cidr)  CIDR="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

# ---------------------------------------------------------------------------
# Phase 0 — preflight
# ---------------------------------------------------------------------------

require() {
  command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1 (brew install ${2:-$1})"
}

preflight() {
  require nmap
  command -v dns-sd >/dev/null || warn "dns-sd absent; mDNS discovery will be skipped"
  sudo -n true 2>/dev/null || warn "no passwordless sudo; ARP scan and OS detection degrade to TCP probes"
  mkdir -p "$OUT_DIR"
  chmod 700 "$OUT_DIR"   # results describe a private network: keep them to yourself
}

# ---------------------------------------------------------------------------
# Phase 1 — context: where am I, what is my gateway, what does DHCP say
# ---------------------------------------------------------------------------

IFACE=""; MY_IP=""; GATEWAY=""; SUBNET=""; DNS_SERVER=""; VPN=0

gather_context() {
  log "phase 1/7 — local context"
  # route(8) occasionally returns nothing on a busy link; give it a few tries.
  local attempt
  for attempt in 1 2 3; do
    IFACE="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}' || true)"
    [[ -n "$IFACE" ]] && break
    sleep 1
  done
  [[ -n "$IFACE" ]] || die "no default route after 3 attempts; are you connected?"

  MY_IP="$(ipconfig getifaddr "$IFACE" 2>/dev/null || true)"
  GATEWAY="$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}' || true)"
  DNS_SERVER="$(scutil --dns 2>/dev/null | awk '/nameserver\[0\]/ && !seen {print $3; seen=1}' || true)"

  # A VPN that carries internet traffic hides the real path from traceroute.
  local wan_iface
  wan_iface="$(route -n get 8.8.8.8 2>/dev/null | awk '/interface:/{print $2}' || true)"
  if [[ "$wan_iface" == utun* || "$wan_iface" == ppp* ]]; then
    VPN=1
    warn "a VPN carries your internet traffic; the map will show its path, not your provider's"
  fi

  if [[ -n "$CIDR" ]]; then
    SUBNET="$CIDR"
  elif [[ "$IFACE" == utun* || "$IFACE" == ppp* || -z "$MY_IP" ]]; then
    die "can't tell which local network to scan; disconnect the VPN or pass --cidr"
  else
    # Derive the /24 from our own address. Widen manually via --cidr if needed.
    SUBNET="${MY_IP%.*}.0/24"
  fi

  # Context capture is diagnostic only — never let it abort the audit.
  { set +e
    echo "interface:  $IFACE"
    echo "address:    $MY_IP"
    echo "gateway:    $GATEWAY"
    echo "dns:        $DNS_SERVER"
    echo "subnet:     $SUBNET"
    echo
    echo "--- dhcp lease ---"
    ipconfig getpacket "$IFACE" 2>/dev/null || echo "(no DHCP lease; static or non-DHCP link)"
    echo
    echo "--- interfaces ---"
    ifconfig 2>/dev/null | grep -E "^[a-z0-9]+:|inet |ether |status:"
    echo
    echo "--- routing table ---"
    netstat -rn -f inet 2>/dev/null
    set -e
  } > "$OUT_DIR/01-context.txt" 2>&1 || true

  log "  on $IFACE as $MY_IP, gateway $GATEWAY, scanning $SUBNET"
}

# ---------------------------------------------------------------------------
# Phase 2 — discovery: who is actually on the wire
#
# ARP (-PR) is the ground truth on a local segment: every IPv4 host must answer
# ARP to communicate at all, so firewalls cannot hide from it the way they hide
# from ICMP or TCP probes. It only works on the local broadcast domain.
# ---------------------------------------------------------------------------

gather_discovery() {
  log "phase 2/7 — host discovery (ARP sweep)"
  if sudo -n true 2>/dev/null; then
    sudo nmap -sn -PR -n --max-retries 2 "$SUBNET" -oG "$OUT_DIR/02-discovery.gnmap" \
      > "$OUT_DIR/02-discovery.txt" 2>&1 || warn "arp sweep returned nonzero"
  else
    nmap -sn "$SUBNET" -oG "$OUT_DIR/02-discovery.gnmap" \
      > "$OUT_DIR/02-discovery.txt" 2>&1 || warn "tcp sweep returned nonzero"
  fi

  awk '/Status: Up/{print $2}' "$OUT_DIR/02-discovery.gnmap" | sort -t. -k4 -n > "$OUT_DIR/hosts.txt"
  log "  $(wc -l < "$OUT_DIR/hosts.txt" | tr -d ' ') hosts up"

  # Seed the ARP cache result too — catches hosts that answered earlier.
  arp -an > "$OUT_DIR/02-arp-cache.txt" 2>&1 || true
}

# ---------------------------------------------------------------------------
# Phase 3 — identity: turn addresses into names
#
# Three independent sources, because each fails differently:
#   PTR via the router's DNS  — best for DHCP clients that sent a hostname
#   mDNS/Bonjour             — best for Apple gear and anything advertising services
#   OUI vendor prefix        — best for IoT; useless against randomized MACs
# ---------------------------------------------------------------------------

# Stop only the browsers this run started.
MDNS_PIDS=""
cleanup() {
  local pid
  for pid in $MDNS_PIDS; do kill "$pid" 2>/dev/null || true; done
  MDNS_PIDS=""
}

gather_identity() {
  log "phase 3/7 — identity resolution"

  : > "$OUT_DIR/03-ptr.txt"
  while read -r ip; do
    name="$(host -W 2 "$ip" "$GATEWAY" 2>/dev/null | awk '/pointer/{print $NF}' | sed 's/\.$//' || true)"
    printf '%s\t%s\n' "$ip" "${name:--}" >> "$OUT_DIR/03-ptr.txt"
  done < "$OUT_DIR/hosts.txt"

  if command -v dns-sd >/dev/null 2>&1; then
    : > "$OUT_DIR/03-mdns.txt"
    for svc in _services._dns-sd._udp _http._tcp _ssh._tcp _airplay._tcp _raop._tcp \
               _companion-link._tcp _googlecast._tcp _hap._tcp _ipp._tcp _smb._tcp \
               _adb-tls-connect._tcp _rfb._tcp _homekit._tcp _mqtt._tcp _workstation._tcp; do
      dns-sd -B "$svc" local. >> "$OUT_DIR/03-mdns.txt" 2>&1 &
      MDNS_PIDS="$MDNS_PIDS $!"
      disown
    done
    sleep 12
    cleanup
  fi

  # Vendor prefixes straight from the ARP-sweep output.
  grep -E "MAC Address" "$OUT_DIR/02-discovery.txt" > "$OUT_DIR/03-oui.txt" 2>/dev/null || true

  # SSDP/UPnP — many media devices and some IoT hubs only answer here.
  python3 - > "$OUT_DIR/03-ssdp.txt" 2>&1 <<'PYEOF' || true
import socket
msg = "\r\n".join(['M-SEARCH * HTTP/1.1', 'HOST: 239.255.255.250:1900',
                   'MAN: "ssdp:discover"', 'MX: 3', 'ST: ssdp:all', '', ''])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(5)
s.sendto(msg.encode(), ('239.255.255.250', 1900))
seen = {}
try:
    while True:
        data, addr = s.recvfrom(65507)
        t = data.decode(errors='ignore')
        get = lambda k: next((l.split(':', 1)[1].strip() for l in t.splitlines()
                              if l.upper().startswith(k)), '')
        seen.setdefault(addr[0], (get('SERVER:'), get('LOCATION:')))
except socket.timeout:
    pass
for ip, (srv, loc) in sorted(seen.items()):
    print(f"{ip}\t{srv}\t{loc}")
print(f"-- {len(seen)} SSDP responders --")
PYEOF
}

# ---------------------------------------------------------------------------
# Phase 4 — services: what each host is running
# ---------------------------------------------------------------------------

gather_services() {
  if [[ $QUICK -eq 1 ]]; then
    log "phase 4/7 — service scan SKIPPED (--quick)"
    return
  fi
  log "phase 4/7 — service + OS fingerprint (this takes a few minutes)"

  local ports="--top-ports 200"
  [[ $DEEP -eq 1 ]] && ports="-p-"

  # shellcheck disable=SC2046
  if sudo -n true 2>/dev/null; then
    sudo nmap -sS -sV -O --osscan-guess -T4 $ports --version-intensity 4 \
      $(tr '\n' ' ' < "$OUT_DIR/hosts.txt") \
      -oN "$OUT_DIR/04-services.txt" -oX "$OUT_DIR/04-services.xml" >/dev/null 2>&1 \
      || warn "service scan returned nonzero"
  else
    nmap -sT -sV -T4 $ports $(tr '\n' ' ' < "$OUT_DIR/hosts.txt") \
      -oN "$OUT_DIR/04-services.txt" -oX "$OUT_DIR/04-services.xml" >/dev/null 2>&1 \
      || warn "service scan returned nonzero"
  fi

  # TLS certificates identify devices that no OUI database knows.
  # This is how TP-Link gear outs itself as O=TPRI.
  : > "$OUT_DIR/04-tls-certs.txt"
  while read -r ip; do
    for port in 443 8443 8080 4443; do
      cert="$(echo | openssl s_client -connect "$ip:$port" -servername "$ip" 2>/dev/null \
              | openssl x509 -noout -subject -issuer 2>/dev/null || true)"
      if [[ -n "$cert" ]]; then printf '=== %s:%s ===\n%s\n' "$ip" "$port" "$cert" >> "$OUT_DIR/04-tls-certs.txt"; fi
    done
  done < "$OUT_DIR/hosts.txt"
}

# ---------------------------------------------------------------------------
# Phase 5 — topology: how many NATs sit between here and the internet
#
# Each private or CGNAT hop in the traceroute is another routing layer.
# RFC1918 = 10/8, 172.16/12, 192.168/16.  CGNAT = 100.64/10 (RFC6598).
# ---------------------------------------------------------------------------

gather_topology() {
  log "phase 5/7 — upstream topology + NAT layers"

  traceroute -n -m 12 -w 2 -q 2 8.8.8.8 > "$OUT_DIR/05-traceroute.txt" 2>&1 || true
  curl -s --max-time 10 https://api.ipify.org > "$OUT_DIR/05-public-ip.txt" 2>/dev/null || true
  echo >> "$OUT_DIR/05-public-ip.txt"

  local pub
  pub="$(tr -d '[:space:]' < "$OUT_DIR/05-public-ip.txt" 2>/dev/null || true)"
  if [[ -n "$pub" ]]; then
    whois "$pub" 2>/dev/null | grep -iE "^(OrgName|NetName|NetRange|CIDR|Country)" \
      > "$OUT_DIR/05-isp.txt" || true
  fi

  {
    echo "--- NAT layer analysis ---"
    awk '
      /^ *[0-9]+ / {
        ip = $2
        if (ip ~ /^10\./ || ip ~ /^192\.168\./ || ip ~ /^172\.(1[6-9]|2[0-9]|3[01])\./)
          printf "hop %-3s %-18s RFC1918 private  -> NAT layer\n", $1, ip
        else if (ip ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./)
          printf "hop %-3s %-18s CGNAT (RFC6598)  -> carrier NAT\n", $1, ip
        else if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)
          printf "hop %-3s %-18s public\n", $1, ip
      }
    ' "$OUT_DIR/05-traceroute.txt"
  } > "$OUT_DIR/05-nat-layers.txt"

  # Overlay networks are part of the real topology even though they are not on the wire.
  local ts
  ts="$(command -v tailscale || echo /Applications/Tailscale.app/Contents/MacOS/Tailscale)"
  [[ -x "$ts" ]] && "$ts" status > "$OUT_DIR/05-tailscale.txt" 2>&1 || true
}

# ---------------------------------------------------------------------------
# Phase 6 — diff against the previous run
# ---------------------------------------------------------------------------

gather_diff() {
  log "phase 6/7 — diff vs previous run"
  local prev
  # The last run that finished; a stopped run has no inventory.
  prev="$(find "$(dirname "$OUT_DIR")" -maxdepth 2 -path '*/20*/inventory.md' | sort | tail -1)"
  prev="${prev%/inventory.md}"
  if [[ -n "$prev" && -f "$prev/hosts.txt" ]]; then
    {
      echo "previous run: $(basename "$prev")"
      echo
      echo "--- NEW since last run ---"
      comm -13 <(sort "$prev/hosts.txt") <(sort "$OUT_DIR/hosts.txt") || true
      echo
      echo "--- GONE since last run ---"
      comm -23 <(sort "$prev/hosts.txt") <(sort "$OUT_DIR/hosts.txt") || true
    } > "$OUT_DIR/06-diff.txt"
    local new_count
    new_count="$(comm -13 <(sort "$prev/hosts.txt") <(sort "$OUT_DIR/hosts.txt") | wc -l | tr -d ' ')"
    if [[ "$new_count" -gt 0 ]]; then log "  $new_count new host(s) since last run"; fi
  else
    echo "no previous run to compare against" > "$OUT_DIR/06-diff.txt"
  fi
}

# ---------------------------------------------------------------------------
# Phase 7 — render: inventory table + Mermaid diagram
# ---------------------------------------------------------------------------

render_report() {
  log "phase 7/7 — rendering report"

  local my_mac prefixes
  my_mac="$(ifconfig "$IFACE" 2>/dev/null | awk '/ether /{print $2}' || true)"
  prefixes="$(dirname "$(command -v nmap)")/../share/nmap/nmap-mac-prefixes"

  python3 - "$OUT_DIR" "$GATEWAY" "$MY_IP" "$my_mac" "$prefixes" "$VPN" <<'PYEOF'
import re, sys, pathlib

out = pathlib.Path(sys.argv[1]); gw, me = sys.argv[2], sys.argv[3]
my_mac, prefix_file, vpn = sys.argv[4], pathlib.Path(sys.argv[5]), sys.argv[6] == "1"

def clean(text):
    """Names come from other devices: keep them from breaking the table or the map."""
    return re.sub(r'[|`"<>\[\]\x00-\x1f]', " ", text).strip()

hosts = [h for h in (out / "hosts.txt").read_text().split() if h]

ptr = {}
p = out / "03-ptr.txt"
if p.exists():
    for line in p.read_text().splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1] != "-":
            ptr[parts[0]] = clean(parts[1].replace(".lan", ""))

# MAC + vendor come from the discovery pass.
mac, vendor = {}, {}
disc = (out / "02-discovery.txt")
if disc.exists():
    cur = None
    for line in disc.read_text().splitlines():
        m = re.match(r"Nmap scan report for (?:\S+ )?\(?([\d.]+)\)?", line)
        if m:
            cur = m.group(1)
        m = re.match(r"MAC Address: ([0-9A-F:]{17}) \((.+)\)", line.strip())
        if m and cur:
            mac[cur], vendor[cur] = m.group(1), m.group(2)

# Without sudo, nmap can't see hardware addresses, but the Mac's own ARP table can.
def full_mac(text):
    parts = text.split(":")
    return ":".join(p.zfill(2) for p in parts).upper() if len(parts) == 6 else ""

arp = out / "02-arp-cache.txt"
if arp.exists():
    for ip, hw in re.findall(r"\(([\d.]+)\) at ([0-9a-fA-F:]+)", arp.read_text()):
        if full_mac(hw):
            mac.setdefault(ip, full_mac(hw))
if full_mac(my_mac):
    mac.setdefault(me, full_mac(my_mac))

makers = {}
if prefix_file.exists():
    for line in prefix_file.read_text(errors="ignore").splitlines():
        if line and not line.startswith("#"):
            key, _, name = line.partition(" ")
            makers[key.upper()] = name.strip()
for ip, hw in mac.items():
    digits = hw.replace(":", "")
    if int(digits[:2], 16) & 2:          # locally assigned: no maker to look up
        vendor.setdefault(ip, "random address")
    else:
        name = next((makers[digits[:n]] for n in (9, 7, 6) if digits[:n] in makers), "")
        if name:
            vendor.setdefault(ip, clean(name))

# Open ports come from the service pass.
ports, osguess = {}, {}
svc = out / "04-services.txt"
if svc.exists():
    cur = None
    for line in svc.read_text().splitlines():
        m = re.match(r"Nmap scan report for (?:(\S+) )?\(?([\d.]+)\)?", line)
        if m:
            cur = m.group(2)
        m = re.match(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", line)
        if m and cur:
            ports.setdefault(cur, []).append((int(m.group(1)), m.group(2), m.group(3).strip()))
        if cur and line.startswith(("OS details:", "Running:")):
            osguess.setdefault(cur, line.split(":", 1)[1].strip()[:60])

# TLS certificate subjects identify devices that no OUI database knows.
certs = {}
cf = out / "04-tls-certs.txt"
if cf.exists():
    cur = None
    for line in cf.read_text().splitlines():
        m = re.match(r"=== ([\d.]+):\d+ ===", line)
        if m:
            cur = m.group(1)
        elif cur and line.startswith("subject="):
            certs[cur] = line[len("subject="):].strip()

def classify(ip):
    """Bucket a host by the strongest signal available, most specific first."""
    name = ptr.get(ip, "").lower()
    v = vendor.get(ip, "").lower()
    cert = certs.get(ip, "").lower()
    pl = [x[0] for x in ports.get(ip, [])]
    # A Mac's AirPlay receiver answers as RTSP on 5000 and 7000; that is not a camera.
    sl = " ".join(x[1] for x in ports.get(ip, []) if x[0] not in (5000, 7000))

    if ip == gw:
        return "router"
    if ip == me:
        return "computer"
    # Home-automation signals: MQTT, Home Assistant, Zigbee/Z-Wave bridges.
    if {1883, 8123, 8080}.intersection(pl) and any(
            k in name for k in ("hass", "homeassistant", "ha", "automation", "zigbee")):
        return "automation"
    if 1883 in pl or 8123 in pl:
        return "automation"
    # RTSP, or a TP-Link device certificate, means camera.
    if 554 in pl or "rtsp" in sl or "tpri" in cert:
        return "camera"
    # Phones and tablets before SBCs: "Pixel" contains "pi".
    if 5555 in pl or any(k in name for k in
                         ("android", "pixel", "watch", "ipad", "iphone", "galaxy")):
        return "mobile"
    if "raspberry" in v or name in ("raspberrypi", "wlanpi") or name.endswith("-pi"):
        return "sbc"
    if "apple" in v or "mac" in name or "macbook" in name:
        return "computer"
    return "unknown"

ICON = {"router": "🛜", "camera": "🎥", "mobile": "📱", "sbc": "🔌",
        "computer": "💻", "automation": "🏠", "unknown": "❓"}

# ---- inventory table -------------------------------------------------------
rows = []
for ip in sorted(hosts, key=lambda x: [int(o) for o in x.split(".")]):
    label = ptr.get(ip) or ("this-machine" if ip == me else "unidentified")
    pstr = ", ".join(f"{p}/{s}" for p, s, _ in sorted(ports.get(ip, []))[:6]) or "—"
    rows.append((ip, label, mac.get(ip, "—"), vendor.get(ip, "—"), classify(ip), pstr))

md = ["# Network inventory", "",
      f"Gateway `{gw}` · {len(hosts)} hosts up", "",
      "| IP | Name | MAC | Vendor | Class | Open ports |",
      "|---|---|---|---|---|---|"]
for r in rows:
    md.append("| `{}` | {} | `{}` | {} | {} | {} |".format(*r))

# ---- what devices announce about themselves --------------------------------
announced = {}
mdns = out / "03-mdns.txt"
if mdns.exists():
    for line in mdns.read_text(errors="ignore").splitlines():
        m = re.match(r"\s*[\d:.]+\s+Add\s+\S+\s+\d+\s+\S+\s+(_\S+?)\._(?:tcp|udp)\.\s+(.+)", line)
        if m:
            # AirPlay audio announces itself as <hardware address>@<name>; keep only the name.
            name = re.sub(r"^[0-9A-Fa-f]{12}@", "", m.group(2))
            announced.setdefault(clean(name), set()).add(m.group(1).lstrip("_"))
if announced:
    md += ["", "## Announced over Bonjour", "", "| Name | Services |", "|---|---|"]
    md += [f"| {n} | {', '.join(sorted(announced[n]))} |" for n in sorted(announced)]

ssdp = out / "03-ssdp.txt"
found = [l.split("\t") for l in ssdp.read_text(errors="ignore").splitlines()] if ssdp.exists() else []
found = [f for f in found if len(f) == 3]
if found:
    md += ["", "## Answered the UPnP search", "", "| IP | Software |", "|---|---|"]
    md += [f"| `{f[0]}` | {clean(f[1]) or '—'} |" for f in found]
if vpn:
    md += ["", "A VPN carried this computer's internet traffic during the run, so the map "
           "shows the VPN's path and provider. Disconnect it and run again for your own."]
inventory = "\n".join(md) + "\n"

# ---- mermaid topology ------------------------------------------------------
nat = (out / "05-nat-layers.txt")
nat_lines = nat.read_text().splitlines() if nat.exists() else []
isp = out / "05-isp.txt"
org = "Internet"
if isp.exists():
    for line in isp.read_text().splitlines():
        if line.lower().startswith("orgname"):
            org = line.split(":", 1)[1].strip()

# Parse hops, then split the path at the first carrier/public hop. Everything
# upstream of that is the ISP's own transit and is collapsed to a single node —
# only the hops below it are NAT layers your traffic actually has to cross.
hops = []
for line in nat_lines:
    m = re.match(r"hop\s+(\d+)\s+(\S+)\s+(.*)", line)
    if m:
        kind = ("cgnat" if "CGNAT" in m.group(3)
                else "public" if "public" in m.group(3) else "private")
        hops.append((int(m.group(1)), m.group(2), kind))

edge = [h for h in hops if h[2] == "private"]
split = next((i for i, h in enumerate(hops) if h[2] != "private"), len(hops))
edge, upstream = hops[:split], hops[split:]
cgnat = next((h for h in upstream if h[2] == "cgnat"), None)

mer = ["graph TD", f'  INET["🌐 {clean(org)}{" (through VPN)" if vpn else ""}"]']
prev = "INET"
if upstream:
    mer.append(f'  ISP["ISP transit<br/><small>{len(upstream)} hops</small>"]')
    mer.append(f"  {prev} --> ISP")
    prev = "ISP"
if cgnat:
    mer.append(f'  CGNAT["{cgnat[1]}<br/><small>carrier-grade NAT</small>"]')
    mer.append(f"  {prev} --> CGNAT")
    prev = "CGNAT"
# Edge routers, walked from the outermost inward; the last one is our gateway.
for i, (_, ip, _) in enumerate(reversed(edge)):
    nid = "GW" if ip == gw else f"RTR{i}"
    role = "your gateway" if ip == gw else "upstream router"
    mer.append(f'  {nid}["{ip}<br/><small>{role}</small>"]')
    mer.append(f"  {prev} --> {nid}")
    prev = nid

# The gateway does not always answer traceroute; draw it anyway.
if prev != "GW":
    mer.append(f'  GW["{gw or "gateway"}<br/><small>your gateway</small>"]')
    mer.append(f"  {prev} --> GW")

for ip, label, _, _, cls, _ in rows:
    if ip == gw:
        continue
    nid = "H" + ip.replace(".", "_")
    mer.append(f'  {nid}["{ICON[cls]} {label}<br/><small>{ip}</small>"]')
    mer.append(f"  GW --- {nid}")

(out / "topology.mmd").write_text("\n".join(mer) + "\n")
(out / "inventory.md").write_text(inventory)   # last: this file marks a finished run
print(f"wrote inventory.md and topology.mmd ({len(rows)} hosts)")
PYEOF
}

# ---------------------------------------------------------------------------

trap cleanup EXIT

main() {
  preflight
  gather_context
  gather_discovery
  gather_identity
  gather_services
  gather_topology
  gather_diff
  render_report
  ln -sfn "$OUT_DIR" "$LATEST"   # only a finished run becomes "latest"
  log "done — results in $OUT_DIR"
  log "      inventory: $OUT_DIR/inventory.md"
  log "      diagram:   $OUT_DIR/topology.mmd"
}

main "$@"
