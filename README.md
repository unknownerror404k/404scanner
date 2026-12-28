# 404 SCANNER v3.5

A smart network scanner for people who don't want to memorise Nmap flags.

Type a target (domain, IP, subnet, range or list) → pick a preset → click **SCAN**.

## Install (one line)

```bash
curl -sSL https://raw.githubusercontent.com/unknownerror404k/404scanner/main/install.sh | bash
```

Open it any time with:

```bash
404scanner
```

## Target formats — all of these work

| You type | What it is |
|---|---|
| `example.com` | domain — resolved to IP automatically |
| `192.168.1.1` | single IPv4 address |
| `2001:db8::1` | IPv6 address |
| `192.168.1.0/24` | whole subnet (CIDR) |
| `192.168.1.1-50` | IP range |
| `10.0.0.1, 10.0.0.2` | several targets (comma or space) |
| `file:/path/targets.txt` | target list file (one per line) |
| **My network** button | auto-fills your local subnet |

Target chips: **Domain · IPv4 · IPv6 · Subnet · Range · Multi · File… · My network**
A live line under the box tells you what it detected ("IPv4 address", "subnet … — 256 addresses", "IP range … — 50 addresses", …).

## Presets

⚡ Quick · 🚀 Fast (top 1000, no version) · 🔍 Full TCP (all 65535) · 🥷 Stealth (SYN) ·
🔥 Aggressive · 🛡 Vuln (NSE) · 📡 UDP · 🌐 Ping Sweep · ⚙ Custom

## Scan types (dropdown)

Auto · TCP SYN `-sS` · TCP connect `-sT` · UDP `-sU` · ACK `-sA` ·
FIN `-sF` · NULL `-sN` · XMAS `-sX` · Ping only `-sn`

## Host discovery (dropdown)

Default · Skip ping `-Pn` · ICMP echo `-PE` · TCP SYN `-PS` · TCP ACK `-PA` ·
UDP `-PU` · ARP `-PR`

## Options

- Service / version `-sV` (with `--version-light` for speed) + version intensity 0–9
- OS detection `-O` (needs root)
- Default scripts `-sC` · Vuln scripts `--script vuln`
- Traceroute · Reason `--reason` · No DNS `-n` · Reverse DNS `-R`
- Fragment `-f` · Randomize hosts
- Ports: Top 100 / Top 1000 / All 65535 / Custom · Timing T0–T5
- Deep info (HTTP probe / TLS cert / banner / DNS / WHOIS)

## Advanced options (button ▸ Advanced options)

Scripts (`--script`), extra nmap args, exclude hosts (`--exclude`),
exclude ports (`--exclude-ports`), min-rate, max-retries, host-timeout,
decoys (`-D`), source port (`-g`), MTU, data length, spoof MAC.

## Speed

- defaults: `-T4 --min-rate 1000 --max-retries 1 --version-light`
- extras (HTTP / TLS / banner / DNS / WHOIS) run **in parallel**
- the UI poll loop sleeps when idle (0% CPU)

## Output

- **Left:** raw Nmap output (live) + Copy button
- **Right:** **Summary** (plain English), **Ports** table (open = green,
  filtered = amber), **Extra** (DNS records, HTTP, TLS cert, banners, WHOIS,
  port explanations), **Vulns** (automatic vulnerability check + how to interact)
- **Export** to JSON or text
- **Lookup** button: DNS + WHOIS only, no scan

## CLI

```bash
404scanner --cli example.com
404scanner --cli 192.168.1.0/24 --preset "Ping Sweep"
404scanner --cli 192.168.1.1-50 --preset "Quick Scan" --json out.json
```

## Notes

- `-sS`, `-O`, `-sU` need root: run `sudo 404scanner`
- Only scan systems you own or are allowed to test.
- Made by ERROR 404 · MIT License

## Vulns tab — automatic vulnerability check

After every scan the tool looks at the open ports and fills the **Vulns** tab:

1. **Findings** — severity (CRITICAL / HIGH / MEDIUM / LOW / INFO), what it means
   in plain English, the exact command to verify it, and how to fix it.
   Confirmed by safe active checks where possible:
   anonymous FTP, Redis/ Memcached / VNC / Docker / Elasticsearch no-auth,
   missing HTTP security headers, directory listing, server version leak.
   Also matches classic versions (vsftpd 2.3.4, ProFTPD 1.3.5, Apache 2.4.49/50,
   IIS 6.0, Samba 3.x, OpenSSL 1.0.1, Tomcat, Jenkins…).
2. **How to interact — per open port** — for every open port it shows:
   what the service is, how to connect, commands to try (curl, nikto, gobuster,
   smbclient, enum4linux, redis-cli, mysql, snmpwalk…), what to look for and
   the common bugs.

The report is **colour-coded**: hosts cyan, HIGH/CRITICAL red, MEDIUM amber,
LOW cyan, open ports green, "how to" lines violet, fixes green.

The 🛡 Vulnerability preset is different: it makes Nmap run its own
`--script vuln` checks (slower). The Vulns tab works on every scan regardless.

## v3.0 — live command strip, progress, staged results

- **NMAP strip**: always shows the exact Nmap command your current options would run
  (updates as you tick boxes / change dropdowns). Has a **Copy** button.
- **PROGRESS button** in the status bar: click it any time during a scan and it
  shows a one-line snapshot — `25% · ⏱ 0:07 · ETA 0:00:03`. Nothing is shown
  continuously; the raw pane stays clean (nmap's stats lines are hidden).
- **Staged results**: raw output streams first → Summary + Ports appear the moment
  the scan ends → Extra tab fills when the probes finish → Vulns tab last.
  You don't wait for everything at once.
- **Look**: accent bars on cards, hover highlights on buttons, zebra rows in the
  Ports table, cleaner header, styled progress bar. Still zero animation, no images.

## Speed defaults

`-T4 --min-rate 1000 --max-retries 1 --version-light` · extras in parallel ·
UI poll loop sleeps when idle (0% CPU) · poll runs only while a scan is active.

## v3.1 — layout cleanup

- target-type chips moved from their own row into the **right side of the NMAP
  command strip** (no more wasted row)
- header is now one compact line (smaller title, version + tagline inline)
- detect + resolved lines merged into a single line
- tighter paddings → more room for the Summary / Ports / Extra / Vulns panels

## v3.2

- live progress bar removed — no timing lines in the raw output any more
  (nmap's `--stats-every` chatter is filtered out, only kept in memory)
- **PROGRESS** button in the status bar shows the % / elapsed / ETA on demand
- speed fields (min-rate, max-retries, host-timeout) are back inside
  Advanced options

## v3.3 — command line + target chips in the options block

- the separate NMAP strip row is gone; the NMAP command line now sits in the
  empty right side of the options card (wraps onto 2 lines, Copy button beside it)
- the target-type chips are back in their original style, placed under the
  command on the right side of the same block
- left side of the options block is compact again (scan type, checkboxes, ports)

## v3.4 — tighter layout

- all paddings/gaps reduced (header, cards, chips, tabs, status bar)
- target box now stretches to fill the whole row (no empty gap before Clear/Lookup/Export)
- more vertical room for the RAW OUTPUT / Summary / Ports / Extra / Vulns panels

## v3.5 — clean NMAP / TARGET TYPE boxes

- NMAP command now sits in its own bordered box, on ONE line (whole command visible), Copy beside it
- TARGET TYPE chips in their own bordered box: uniform 4 x 2 grid, all buttons equal width
- no dead gap: the left controls keep their natural width and the right boxes fill the rest
- labels shortened (DISCOVERY, INTENSITY) to make room for the full command line
