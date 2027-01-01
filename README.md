# mac-network-audit

Shows what is on your network, from a Mac. It finds devices, names them, lists their open ports, counts the routers
between you and the internet, and draws a map. Run it again later and it tells you what joined or left.

**Scan only networks you own or have permission to scan.**

Tested on one Mac without `sudo`. Running with `sudo` has not been tested on a Mac yet.

## Run

Needs `nmap` (`brew install nmap`) and Python 3 (`xcode-select --install`). Everything else comes with macOS.

    ./netaudit.sh                     # full audit
    ./netaudit.sh --quick             # find and name devices, no port scan
    ./netaudit.sh --deep              # all 65,535 ports, slow
    ./netaudit.sh --cidr 10.0.0.0/24  # a different range

By default it scans the 256 addresses around your own. It works best when `sudo` needs no password prompt: run
`sudo -v` first. Without it, devices with a firewall can be missed and operating systems are not guessed.

Disconnect any VPN first. With one on, the map shows the VPN's path to the internet instead of your own.

## Results

Each run gets a folder in `runs/`, and `runs/latest` points to the newest.

| File | What it holds |
|---|---|
| `inventory.md` | Every device: address, name, maker, type, open ports. Also what devices announce over Bonjour and UPnP |
| `topology.mmd` | The map, as a Mermaid diagram |
| `06-diff.txt` | Addresses that appeared or went away since the last run |

**Keep `runs/` private.** It holds your public address, device names and hardware addresses, and your Tailscale devices
if you use it. `.gitignore` already leaves it out.

## How it finds things

| Step | Source | Good for |
|---|---|---|
| Find | ARP sweep | Every device on your own segment, even behind a firewall |
| Name | The router's DNS, Bonjour, SSDP, hardware address | Phones and computers, Apple gear, media devices |
| Identify | Service scan and TLS certificates | Cameras and other unnamed devices |
| Map | Traceroute and address ranges | Double NAT and carrier NAT |

Device types and operating systems are guesses. Phones often use a random hardware address, so their maker is unknown.
Comparison is by address, so a device that gets a new address shows as one gone and one new.

## What leaves your computer

Three steps use the internet: a traceroute to 8.8.8.8, a request to api.ipify.org for your public address, and a whois
lookup of that address. Nothing else is sent.

MIT licence.
