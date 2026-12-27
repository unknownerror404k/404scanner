# 404 SCANNER

A friendly network scanner for people who don't want to memorise Nmap flags.

Type a domain (or IP or subnet) → pick a preset → click **SCAN**.
The tool resolves the address, runs Nmap, and shows the raw output next to
clean, explained results.

```
┌────────────────────────────────────────────────────────────┐
│ 404 SCANNER                              // smart scanner  │
├────────────────────────────────────────────────────────────┤
│ TARGET: [ example.com        ]  PRESET: [⚡ Quick Scan ▼]  │
│ [⚡ SCAN]  [■ STOP]                          [Clear] [Export]│
├────────────────────────────────────────────────────────────┤
│ ☑ Service/version  ☐ OS detection  ☐ Stealth  ☐ Skip ping  │
│ Ports: (•) Top 100 ( ) Top 1000 ( ) All 65535 ( ) Custom   │
├──────────────────────────┬─────────────────────────────────┤
│  RAW NMAP OUTPUT         │  Summary │ Ports │ Extra         │
│  (live)                  │  (clean parsed results)         │
└──────────────────────────┴─────────────────────────────────┘
```

## Install (one line)

```bash
curl -sSL https://raw.githubusercontent.com/unknownerror404k/404scanner/main/install.sh | bash
```

Then open it any time with:

```bash
404scanner
```

## What it does for you automatically

- **Domain → IP**: type `example.com`, it resolves the address itself
- **Blocked ping**: if the host looks down, it retries with `-Pn`
- **Not root?** falls back to a connect scan automatically
- **No Nmap installed?** uses the built-in Python scanner instead
- **Stealth preset**: half-open SYN scan with slow timing (`-sS -T2`)

## Presets

| Preset | What it runs |
|---|---|
| ⚡ Quick Scan | top 100 ports + service/version |
| 🔍 Full TCP Scan | all 65535 ports |
| 🥷 Stealth Scan (SYN) | `-sS -T2`, quiet |
| 🔥 Aggressive | `-sV -sC -O --traceroute` |
| 🛡 Vulnerability (NSE) | `--script vuln` |
| 📡 UDP Scan | `-sU` top UDP ports |
| 🌐 Ping Sweep | `-sn` live hosts in a subnet |

## Extras (beyond Nmap)

- DNS records (A / AAAA / MX / NS / TXT)
- HTTP probe (status, Server header, page title)
- TLS certificate (subject, issuer, expiry, SAN)
- Banner grab
- WHOIS summary
- Plain-English port explanations with risk level
- JSON / text export

## CLI mode

```bash
404scanner --cli example.com
404scanner --cli 192.168.1.0/24 --preset "Ping Sweep"
404scanner --cli example.com --json out.json
```

## Notes

- `-sS`, `-O` and `-sU` need root: run `sudo 404scanner` for those.
- Only scan systems you own or have permission to test.
- Made by ERROR 404 · MIT License
