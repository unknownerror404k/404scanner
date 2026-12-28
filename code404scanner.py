#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
404 SCANNER — smart network scanner for people who don't want to memorise Nmap flags.

- Type a domain, an IP, or a subnet -> it resolves the IP by itself
- Pick a preset (Quick / Stealth / Full / Aggressive / Vuln / UDP / Ping sweep)
- Tick checkboxes for what you want
- Left side: raw Nmap output.  Right side: clean parsed results + plain-English explanations
- Uses Nmap when installed, falls back to a built-in Python TCP scanner
- Extras: DNS records, HTTP probe, TLS certificate, banner grab, WHOIS, port explanations

Created by ERROR 404
For educational / authorised security testing only.
"""

import argparse
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, scrolledtext, messagebox
    HAS_TKINTER = True
except ImportError:
    HAS_TKINTER = False

APP_NAME = "404 SCANNER"
VERSION = "3.5"


# ===========================================================================
# HELPERS
# ===========================================================================

def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _expand_range(t: str):
    """Parse '192.168.1.1-50' or '192.168.1.1-192.168.1.50' -> (first, last, count)."""
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})", t)
    if m:
        try:
            a = ipaddress.IPv4Address(m.group(1))
            b = ipaddress.IPv4Address(m.group(2))
            if int(a) <= int(b):
                return str(a), str(b), int(b) - int(a) + 1
        except Exception:
            return None
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3})", t)
    if m:
        try:
            a = ipaddress.IPv4Address(m.group(1))
            last = str(a).rsplit(".", 1)[0] + "." + m.group(2)
            b = ipaddress.IPv4Address(last)
            if int(a) <= int(b):
                return str(a), str(b), int(b) - int(a) + 1
        except Exception:
            return None
    return None


def classify_target(target: str) -> str:
    """Return one of: empty, ip, cidr, range, multi, file, hostname."""
    t = (target or "").strip()
    if not t:
        return "empty"
    if t.startswith("file:") or (os.path.isfile(t) and "\n" not in t):
        return "file"
    if re.search(r"[,\s]", t):
        parts = [p for p in re.split(r"[,\s]+", t) if p]
        if len(parts) > 1:
            return "multi"
    if "/" in t:
        try:
            ipaddress.ip_network(t, strict=False)
            return "cidr"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if _expand_range(t):
        return "range"
    return "hostname"


def describe_target(target: str) -> str:
    """Short human label for the live 'detected' line."""
    t = (target or "").strip()
    kind = classify_target(t)
    if kind == "empty":
        return "type a domain, IP, subnet, range or list"
    if kind == "ip":
        return f"IPv{6 if ':' in t else 4} address"
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(t, strict=False)
            return f"subnet {net} — {net.num_addresses} addresses"
        except Exception:
            return "subnet"
    if kind == "range":
        r = _expand_range(t)
        if r:
            return f"IP range {r[0]} → {r[1]} — {r[2]} addresses"
        return "IP range"
    if kind == "multi":
        parts = [p for p in re.split(r"[,\s]+", t) if p]
        return f"{len(parts)} targets (comma / space separated)"
    if kind == "file":
        path = t[5:] if t.startswith("file:") else t
        return f"target list file: {os.path.basename(path)}"
    return "hostname — will resolve to IP"


def resolve_target(target: str) -> dict:
    """Resolve any target form (hostname / ip / cidr / range / list / file)."""
    t = (target or "").strip()
    kind = classify_target(t)
    info = {"input": t, "type": kind, "ips": [], "hostname": None,
            "reverse": None, "cidr": None, "error": None, "detail": ""}
    if kind == "empty":
        info["error"] = "Empty target"
        return info

    if kind == "ip":
        info["ips"] = [t]
        try:
            info["reverse"] = socket.gethostbyaddr(t)[0]
        except Exception:
            pass
        info["detail"] = describe_target(t)

    elif kind == "cidr":
        try:
            net = ipaddress.ip_network(t, strict=False)
            info["cidr"] = str(net)
            info["ips"] = [str(net.network_address)]
            info["detail"] = describe_target(t)
        except Exception as e:
            info["error"] = str(e)

    elif kind == "range":
        r = _expand_range(t)
        if r:
            info["ips"] = [r[0]]
            info["detail"] = describe_target(t)
        else:
            info["error"] = "Could not understand the range (use 192.168.1.1-50)"

    elif kind == "multi":
        parts = [p for p in re.split(r"[,\s]+", t) if p]
        resolved = []
        for p in parts:
            sub = resolve_target(p)
            for ip in sub.get("ips", []):
                if ip not in resolved:
                    resolved.append(ip)
        info["ips"] = resolved
        info["detail"] = f"{len(parts)} targets → {len(resolved)} IP(s)"

    elif kind == "file":
        path = t[5:] if t.startswith("file:") else t
        if not os.path.isfile(path):
            info["error"] = f"File not found: {path}"
        else:
            info["detail"] = f"target list file: {path}"

    elif kind == "hostname":
        try:
            infos = socket.getaddrinfo(t, None)
            ips = []
            for family, _, _, _, sockaddr in infos:
                ip = sockaddr[0]
                if ip not in ips:
                    ips.append(ip)
            info["ips"] = ips
            info["hostname"] = t
            info["detail"] = ("hostname → " + ", ".join(ips[:4])) if ips else "hostname"
        except Exception as e:
            info["error"] = f"Could not resolve '{t}': {e}"
    return info


def local_network_info() -> dict:
    """Best effort: my local IP, subnet and gateway (for the 'My network' button)."""
    out = {"ip": None, "cidr": None, "gateway": None}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            out["ip"] = s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        pass
    try:
        r = subprocess.run(["ip", "route"], capture_output=True, text=True,
                           timeout=3).stdout
        for line in r.splitlines():
            if line.startswith("default via"):
                out["gateway"] = line.split()[2]
            parts = line.split()
            if parts and "/" in parts[0] and out["ip"] and \
                    parts[0].startswith(out["ip"].rsplit(".", 1)[0] + "."):
                out["cidr"] = parts[0]
    except Exception:
        pass
    if not out["cidr"] and out["ip"]:
        out["cidr"] = out["ip"].rsplit(".", 1)[0] + ".0/24"
    return out


def nmap_available():
    return shutil.which("nmap")


def nmap_version() -> str:
    p = nmap_available()
    if not p:
        return ""
    try:
        out = subprocess.run([p, "--version"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"Nmap version (\S+)", out)
        return m.group(1) if m else ""
    except Exception:
        return ""


def build_nmap_args(target: str, opts: dict, root=None) -> list:
    """Turn all the GUI controls into nmap arguments (v2)."""
    if root is None:
        root = is_root()
    args = []

    # ── scan type ──
    st = (opts.get("scan_type") or "auto").lower()
    if st == "auto":
        st = "syn" if root else "connect"
    if st == "syn" and not root:
        st = "connect"
    scan_flag = {
        "syn": "-sS", "connect": "-sT", "udp": "-sU", "ack": "-sA",
        "fin": "-sF", "null": "-sN", "xmas": "-sX", "sn": "-sn",
    }.get(st, "-sT")
    args.append(scan_flag)
    is_sn = (scan_flag == "-sn")

    # ── host discovery ──
    disc = (opts.get("discovery") or "default").lower()
    disc_flag = {"pn": "-Pn", "pe": "-PE", "ps": "-PS", "pa": "-PA",
                 "pu": "-PU", "pr": "-PR"}.get(disc)
    if disc_flag:
        args.append(disc_flag)

    # ── probes ──
    if opts.get("sv") and not is_sn:
        args.append("-sV")
        vi = str(opts.get("version_intensity") or "").strip()
        if vi.isdigit():
            args += ["--version-intensity", vi]
        else:
            args.append("--version-light")   # fast default probe set
    if opts.get("sc"):
        args.append("-sC")
    if opts.get("osd") and root:
        args.append("-O")
    if opts.get("vuln"):
        args += ["--script", "vuln"]
    scripts = (opts.get("scripts") or "").strip()
    if scripts:
        args += ["--script", scripts]
    if opts.get("traceroute"):
        args.append("--traceroute")
    if opts.get("reason"):
        args.append("--reason")
    if opts.get("nodns"):
        args.append("-n")
    if opts.get("rdns"):
        args.append("-R")
    if opts.get("fragment"):
        args.append("-f")
    if opts.get("randomize"):
        args.append("--randomize-hosts")

    # ── timing / performance ──
    timing = opts.get("timing") or "T4"
    if re.fullmatch(r"T[0-5]", timing):
        args.append("-" + timing)
    for key, flag in (("min_rate", "--min-rate"),
                      ("max_retries", "--max-retries"),
                      ("host_timeout", "--host-timeout")):
        v = str(opts.get(key) or "").strip()
        if v:
            args += [flag, v]

    # ── evasion / advanced ──
    for key, flag in (("decoys", "-D"), ("source_port", "-g"), ("mtu", "--mtu"),
                      ("data_length", "--data-length"), ("spoof_mac", "--spoof-mac")):
        v = str(opts.get(key) or "").strip()
        if v:
            args += [flag, v]

    # ── ports ──
    if not is_sn:
        mode = opts.get("ports") or "top100"
        if mode == "top100":
            args += ["--top-ports", "100"]
        elif mode == "top1000":
            args += ["--top-ports", "1000"]
        elif mode == "all":
            args.append("-p-")
        elif mode == "custom":
            cp = (opts.get("custom_ports") or "").strip()
            if cp:
                args += ["-p", cp]
        ep = (opts.get("exclude_ports") or "").strip()
        if ep:
            args += ["--exclude-ports", ep]

    # ── exclude hosts ──
    ex = (opts.get("exclude") or "").strip()
    if ex:
        args += ["--exclude", ex]

    # ── target(s) ──
    kind = classify_target(target)
    if kind == "file":
        path = target[5:] if target.startswith("file:") else target
        args += ["-iL", path]
    elif kind == "multi":
        args += [p for p in re.split(r"[,\s]+", target.strip()) if p]
    else:
        args.append(target)

    # ── free-form extra args (advanced users) ──
    extra = (opts.get("extra_args") or "").strip()
    if extra:
        args += extra.split()

    return args


_PROGRESS_RE = re.compile(
    r"About\s+([\d.]+)%\s+done(?:\s*;\s*ETC:\s*\S+\s*\(([^)]+?)\s+remaining\))?")


def is_nmap_stats_line(line: str) -> bool:
    """True for nmap --stats-every chatter (hidden from the raw pane)."""
    s = (line or "").strip()
    return s.startswith("Stats:") or ("% done" in s and "About" in s)


def parse_nmap_progress(line: str):
    """Pull progress out of an nmap --stats-every line → (pct, eta) or None."""
    m = _PROGRESS_RE.search(line or "")
    if not m:
        return None
    try:
        pct = float(m.group(1))
    except Exception:
        return None
    eta = (m.group(2) or "").strip()
    return pct, eta


def run_nmap(target: str, opts: dict, on_line=None, stop_event=None, on_proc=None):
    """Run nmap with XML output to a temp file.

    Returns (raw_text, xml_text, returncode, cmd).
    """
    nmap = nmap_available()
    if not nmap:
        raise RuntimeError("nmap not found")

    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="404scan_")
    os.close(fd)

    cmd = ([nmap] + build_nmap_args(target, opts)
           + ["--stats-every", "1s", "-oX", xml_path])

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)
    if on_proc:
        try:
            on_proc(proc)
        except Exception:
            pass

    raw = []
    try:
        for line in proc.stdout:
            if not is_nmap_stats_line(line):
                raw.append(line)          # stats chatter stays out of the raw text
            if on_line:
                on_line(line)
            if stop_event is not None and stop_event.is_set():
                proc.kill()
                break
        proc.wait()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

    xml_text = ""
    try:
        with open(xml_path, "r", errors="replace") as f:
            xml_text = f.read()
    except Exception:
        pass
    try:
        os.remove(xml_path)
    except Exception:
        pass

    return "".join(raw), xml_text, proc.returncode, cmd


def parse_nmap_xml(xml_text: str) -> list:
    """Parse nmap XML output into a list of host dicts."""
    hosts = []
    if not xml_text:
        return hosts
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return hosts

    for h in root.findall("host"):
        ip = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
                break
        st = h.find("status")
        state = st.get("state") if st is not None else "unknown"

        names = [x.get("name") for x in h.findall("hostnames/hostname") if x.get("name")]

        ports = []
        for p in h.findall("ports/port"):
            st_el = p.find("state")
            svc = p.find("service")
            port = {
                "port": int(p.get("portid") or 0),
                "proto": p.get("protocol") or "tcp",
                "state": st_el.get("state") if st_el is not None else "unknown",
                "service": svc.get("name") if svc is not None else "",
                "product": (svc.get("product") or "") if svc is not None else "",
                "version": (svc.get("version") or "") if svc is not None else "",
                "extrainfo": (svc.get("extrainfo") or "") if svc is not None else "",
                "scripts": [],
            }
            for sc in p.findall("script"):
                port["scripts"].append((sc.get("id") or "", (sc.get("output") or "").strip()))
            ports.append(port)

        osm = []
        for om in h.findall("os/osmatch"):
            nm = om.get("name")
            if nm:
                osm.append(nm)

        hosts.append({"ip": ip, "hostnames": names, "state": state,
                      "ports": ports, "os": osm[:3]})
    return hosts


def parse_nmap_text(text: str) -> list:
    """Fallback text parser (used when XML is missing)."""
    hosts = []
    cur = None
    for line in text.splitlines():
        m = re.match(r"Nmap scan report for (.+?)(?: \(([\d\.a-fA-F:]+)\))?\s*$", line)
        if m:
            name = (m.group(1) or "").strip()
            ip = m.group(2)
            if ip is None and re.fullmatch(r"[\d\.a-fA-F:]+", name):
                ip = name
                name = None
            cur = {"ip": ip or name, "hostnames": [name] if name else [],
                   "state": "unknown", "ports": [], "os": []}
            hosts.append(cur)
            continue
        if cur is None:
            continue
        if "Host is up" in line:
            cur["state"] = "up"
        elif "Host seems down" in line:
            cur["state"] = "down"
        m = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)?\s*(.*)$", line)
        if m:
            cur["ports"].append({
                "port": int(m.group(1)), "proto": m.group(2), "state": m.group(3),
                "service": m.group(4) or "", "product": (m.group(5) or "").strip(),
                "version": "", "extrainfo": "", "scripts": [],
            })
    return hosts


# ===========================================================================
# BUILT-IN PYTHON SCANNER (fallback when nmap is missing)
# ===========================================================================

TOP100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
    3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
]


def ports_from_opts(opts: dict) -> list:
    """Port list for the built-in scanner."""
    mode = opts.get("ports") or "top100"
    if mode == "top100":
        return list(TOP100_PORTS)
    if mode == "top1000":
        return sorted(set(list(range(1, 1025)) + TOP100_PORTS))
    if mode == "all":
        return list(range(1, 65536))
    if mode == "custom":
        return parse_port_spec(opts.get("custom_ports") or "")
    return list(TOP100_PORTS)


def parse_port_spec(spec: str) -> list:
    """Parse '22,80,443,8000-8100' into a list of ports."""
    out = []
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                a, b = int(a), int(b)
                if a > b:
                    a, b = b, a
                out.extend(range(max(1, a), min(65535, b) + 1))
            except ValueError:
                continue
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    out.append(p)
            except ValueError:
                continue
    return sorted(set(out))


def tcp_connect_scan(ip: str, ports: list, timeout: float = 0.6,
                     threads: int = 300, on_line=None, stop_event=None,
                     on_progress=None) -> list:
    """Threaded TCP connect scan. Returns list of open ports."""
    open_ports = []
    lock = threading.Lock()
    it = iter(ports)
    done = [0]
    total = len(ports)

    def worker():
        while True:
            if stop_event is not None and stop_event.is_set():
                return
            try:
                port = next(it)
            except StopIteration:
                return
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                if s.connect_ex((ip, port)) == 0:
                    with lock:
                        open_ports.append(port)
            except Exception:
                pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass
            with lock:
                done[0] += 1
                if on_line and done[0] % 500 == 0:
                    on_line(f"[builtin] {done[0]}/{total} ports checked...\n")
                if on_progress and done[0] % 25 == 0:
                    try:
                        on_progress(done[0], total)
                    except Exception:
                        pass

    workers = [threading.Thread(target=worker, daemon=True)
               for _ in range(max(1, min(threads, total)))]
    for w in workers:
        w.start()
    for w in workers:
        w.join()

    open_ports.sort()
    return open_ports


def guess_service(port: int) -> str:
    info = PORT_INFO.get(port)
    if info:
        return info[0].lower().replace(" ", "-")
    return ""


def python_fallback_scan(target: str, info: dict, opts: dict,
                         on_line=None, stop_event=None, on_progress=None):
    """Built-in scan when nmap is not installed."""
    say = on_line or (lambda s: None)
    hosts = []
    ips = info.get("ips", [])

    if info.get("type") == "cidr":
        try:
            net = ipaddress.ip_network(info["input"], strict=False)
            ips = [str(h) for h in list(net.hosts())[:1024]]
        except Exception:
            ips = []

    if (opts.get("scan_type") or "").lower() == "sn":
        # ping sweep: TCP touch on a few common ports
        probe_ports = [80, 443, 22, 445, 53, 8080]
        n_ips = max(1, len(ips))
        for i, ip in enumerate(ips):
            if stop_event is not None and stop_event.is_set():
                break
            say(f"[builtin] checking {ip} ...\n")
            found = tcp_connect_scan(ip, probe_ports, timeout=0.5,
                                     threads=min(6, len(probe_ports)),
                                     stop_event=stop_event)
            if on_progress:
                try:
                    on_progress(int((i + 1) * 100 / n_ips), "")
                except Exception:
                    pass
            if found:
                hosts.append({"ip": ip, "hostnames": [], "state": "up",
                              "ports": [], "os": []})
        return hosts

    ports = ports_from_opts(opts)
    say(f"[builtin] scanning {len(ips)} host(s) x {len(ports)} ports\n")
    n_ips = max(1, len(ips))
    for idx, ip in enumerate(ips):
        if stop_event is not None and stop_event.is_set():
            break
        say(f"[builtin] scanning {ip} ...\n")

        def _prog(d, t, _idx=idx):
            if on_progress:
                try:
                    on_progress(int((_idx * len(ports) + d) /
                                    (n_ips * len(ports)) * 100), "")
                except Exception:
                    pass

        openp = tcp_connect_scan(ip, ports, on_line=say, stop_event=stop_event,
                                 on_progress=_prog)
        port_objs = []
        for p in openp:
            port_objs.append({"port": p, "proto": "tcp", "state": "open",
                              "service": guess_service(p), "product": "",
                              "version": "", "extrainfo": "", "scripts": []})
        hosts.append({"ip": ip, "hostnames": [info.get("hostname")] if info.get("hostname") else [],
                      "state": "up" if port_objs else "unknown",
                      "ports": port_objs, "os": []})
    return hosts


# ===========================================================================
# EXTRA PROBES (beyond nmap)
# ===========================================================================

HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 9000}
TLS_PORTS = {443, 8443, 9443, 465, 993, 995}


def dns_lookup(host: str) -> dict:
    """A / AAAA via socket, MX / NS / TXT via dig when available."""
    res = {}
    try:
        res["A"] = sorted({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET)})
    except Exception:
        pass
    try:
        res["AAAA"] = sorted({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET6)})
    except Exception:
        pass
    dig = shutil.which("dig")
    if dig:
        for rtype in ("MX", "NS", "TXT"):
            try:
                out = subprocess.run([dig, "+short", rtype, host],
                                     capture_output=True, text=True, timeout=3).stdout.strip()
                if out:
                    res[rtype] = [l for l in out.splitlines() if l][:10]
            except Exception:
                pass
    return res


def http_probe(ip: str, port: int, timeout: float = 4.0):
    """GET / and return status / server / title (None on failure)."""
    use_ssl = port in (443, 8443, 9443)
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=ip)
        req = (f"GET / HTTP/1.0\r\nHost: {ip}\r\n"
               f"User-Agent: 404scanner/{VERSION}\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode("utf-8", "replace"))
        data = b""
        sock.settimeout(timeout)
        try:
            while len(data) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        try:
            sock.close()
        except Exception:
            pass

        text = data.decode("utf-8", "replace")
        if not text:
            return None
        head, _, body = text.partition("\r\n\r\n")
        lines = head.splitlines()
        status = lines[0].strip() if lines else ""
        server = ""
        for l in lines[1:]:
            if l.lower().startswith("server:"):
                server = l.split(":", 1)[1].strip()
                break
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
        return {"status": status, "server": server, "title": title}
    except Exception:
        return None


def tls_cert_info(ip: str, port: int, timeout: float = 4.0):
    """Certificate subject / issuer / expiry."""
    try:
        try:
            pem = ssl.get_server_certificate((ip, port), timeout=timeout)
        except TypeError:
            pem = ssl.get_server_certificate((ip, port))
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            path = f.name
        try:
            info = ssl._ssl._test_decode_cert(path)
        finally:
            try:
                os.unlink(path)
            except Exception:
                pass

        def _cn(d):
            out = []
            for part in d:
                for k, v in part:
                    if k in ("commonName", "organizationName"):
                        out.append(f"{k}={v}")
            return ", ".join(out[:2]) or str(d)[:80]

        return {
            "subject": _cn(info.get("subject", ())),
            "issuer": _cn(info.get("issuer", ())),
            "expires": info.get("notAfter", ""),
            "san": ", ".join(info.get("subjectAltName", ())[:4])[:120] if info.get("subjectAltName") else "",
        }
    except Exception:
        return None


def banner_grab(ip: str, port: int, timeout: float = 2.5) -> str:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            data = s.recv(512)
        except socket.timeout:
            data = b""
        try:
            s.close()
        except Exception:
            pass
        return data.decode("utf-8", "replace").strip()[:300]
    except Exception:
        return ""


def whois_lookup(domain: str) -> str:
    w = shutil.which("whois")
    if not w:
        return ""
    try:
        out = subprocess.run([w, domain], capture_output=True, text=True, timeout=6).stdout
        keep = []
        for line in out.splitlines():
            if re.match(r"^(Domain Name|Registrar|Creation Date|Registry Expiry|Updated Date|"
                        r"Name Server|Registrant Organization|Country|OrgName|RegDate|Expiration)", line, re.I):
                keep.append(line.strip())
        return "\n".join(keep[:15]) if keep else out.strip()[:800]
    except Exception:
        return ""


# ===========================================================================
# PORT EXPLANATIONS (plain English)
# ===========================================================================

PORT_INFO = {
    21: ("FTP", "medium", "File transfer. Often allows anonymous login; passwords sent in plain text."),
    22: ("SSH", "low", "Encrypted remote login. Normal on servers; a brute-force target if unexpected."),
    23: ("Telnet", "high", "Unencrypted remote login — everything is plain text. Should never be exposed."),
    25: ("SMTP", "low", "Mail server (sending mail)."),
    53: ("DNS", "low", "Name resolution service."),
    80: ("HTTP", "medium", "Web server without encryption — traffic can be read."),
    110: ("POP3", "medium", "Mail retrieval (unencrypted)."),
    111: ("rpcbind", "medium", "RPC service — often abused for amplification attacks."),
    135: ("MS RPC", "medium", "Windows RPC endpoint mapper."),
    139: ("NetBIOS", "medium", "Windows file sharing (legacy)."),
    143: ("IMAP", "medium", "Mail retrieval (unencrypted)."),
    161: ("SNMP", "medium", "Device management over UDP. Default community strings are a classic issue."),
    389: ("LDAP", "medium", "Directory service. Often allows anonymous reads."),
    443: ("HTTPS", "low", "Encrypted web server."),
    445: ("SMB", "high", "Windows file sharing — big attack surface (EternalBlue etc.)."),
    465: ("SMTPS", "low", "Encrypted mail sending."),
    514: ("Syslog", "medium", "Logging service (UDP)."),
    587: ("Submission", "low", "Mail submission (often with TLS)."),
    631: ("IPP/CUPS", "medium", "Printing service."),
    993: ("IMAPS", "low", "Encrypted IMAP."),
    995: ("POP3S", "low", "Encrypted POP3."),
    1433: ("MSSQL", "high", "Microsoft SQL Server — database. Should not be public."),
    1521: ("Oracle DB", "high", "Oracle database listener."),
    2049: ("NFS", "high", "Network file system — often misconfigured."),
    2375: ("Docker API", "high", "Docker daemon without TLS — full host control!"),
    3306: ("MySQL", "high", "MySQL/MariaDB database."),
    3389: ("RDP", "high", "Windows Remote Desktop — brute-force and BlueKeep target."),
    5432: ("PostgreSQL", "high", "PostgreSQL database."),
    5900: ("VNC", "high", "Remote desktop, often weak or no authentication."),
    6379: ("Redis", "high", "Redis database — often no auth, can lead to RCE."),
    8080: ("HTTP alt", "medium", "Alternate web server / proxy."),
    8443: ("HTTPS alt", "low", "Alternate HTTPS port."),
    9200: ("Elasticsearch", "high", "Elasticsearch — often open with no auth."),
    11211: ("Memcached", "high", "Memcached — UDP amplification abuse."),
    27017: ("MongoDB", "high", "MongoDB database — often no auth."),
}


def explain_port(port: int, service: str = ""):
    """Return (name, risk, description)."""
    info = PORT_INFO.get(port)
    if info:
        return info
    return (service or "unknown", "unknown", "No special notes for this port.")


# ===========================================================================
# SUMMARY / REPORT BUILDERS
# ===========================================================================

def build_summary(result: dict) -> str:
    info = result.get("info", {})
    hosts = result.get("hosts", [])
    lines = []
    lines.append(f"TARGET  : {result.get('target', '')}")
    if info.get("ips"):
        lines.append(f"IP(s)   : {', '.join(info['ips'])}")
    if info.get("cidr"):
        lines.append(f"SUBNET  : {info['cidr']}")
    if info.get("reverse"):
        lines.append(f"PTR     : {info['reverse']}")
    lines.append("")

    up = [h for h in hosts if h.get("state") == "up"]
    total_open = sum(1 for h in hosts for p in h.get("ports", [])
                     if p.get("state") == "open")
    lines.append(f"Hosts up    : {len(up)} / {len(hosts)}")
    lines.append(f"Open ports  : {total_open}")
    lines.append("")

    if not hosts:
        lines.append("No hosts were reported. The host may be down or blocking probes.")
        lines.append("Try ticking 'Skip ping (-Pn)' and scanning again.")
        return "\n".join(lines)

    for h in hosts:
        state = h.get("state", "?")
        name = " ".join(h.get("hostnames") or [])
        head = f"── {h.get('ip')}  [{state}]"
        if name:
            head += f"  ({name})"
        lines.append(head)
        if h.get("os"):
            lines.append(f"   OS guess: {', '.join(h['os'])}")
        ports = h.get("ports", [])
        if not ports:
            lines.append("   no open ports reported")
        for p in ports:
            if p.get("state") != "open":
                continue
            ver = " ".join(x for x in (p.get("product"), p.get("version"),
                                       p.get("extrainfo")) if x)
            svc = p.get("service") or ""
            line = f"   {p['port']:>5}/{p.get('proto', 'tcp'):<4} {svc:<12} {ver}".rstrip()
            lines.append(line)
        lines.append("")

    # Risk highlights
    risky = []
    for h in hosts:
        for p in h.get("ports", []):
            if p.get("state") == "open":
                nm, risk, desc = explain_port(p["port"], p.get("service", ""))
                if risk == "high":
                    risky.append(f"  ! {h.get('ip')}:{p['port']} {nm} — {desc}")
    if risky:
        lines.append("HIGH-RISK PORTS:")
        lines += risky
        lines.append("")

    return "\n".join(lines)


def build_extra_text(result: dict) -> str:
    ex = result.get("extras") or {}
    lines = []

    if ex.get("dns"):
        lines.append("── DNS RECORDS ──")
        for k, v in ex["dns"].items():
            if isinstance(v, list):
                lines.append(f"  {k:<5}: {', '.join(map(str, v))}")
            else:
                lines.append(f"  {k:<5}: {v}")
        lines.append("")

    if ex.get("http"):
        lines.append("── HTTP PROBE ──")
        for r in ex["http"]:
            lines.append(f"  {r['ip']}:{r['port']}  {r.get('status', '')}")
            if r.get("server"):
                lines.append(f"      server: {r['server']}")
            if r.get("title"):
                lines.append(f"      title : {r['title']}")
        lines.append("")

    if ex.get("tls"):
        lines.append("── TLS CERTIFICATES ──")
        for r in ex["tls"]:
            lines.append(f"  {r['ip']}:{r['port']}")
            lines.append(f"      subject : {r.get('subject', '')}")
            lines.append(f"      issuer  : {r.get('issuer', '')}")
            lines.append(f"      expires : {r.get('expires', '')}")
            if r.get("san"):
                lines.append(f"      SAN     : {r['san']}")
        lines.append("")

    if ex.get("banners"):
        lines.append("── BANNERS ──")
        for b in ex["banners"]:
            lines.append(f"  {b['ip']}:{b['port']} -> {b['banner'][:200]}")
        lines.append("")

    if ex.get("ports"):
        lines.append("── PORT EXPLANATIONS ──")
        seen = set()
        for p in ex["ports"]:
            key = p["port"]
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"  {p['port']}/{p.get('proto', 'tcp')} {p.get('name', '')}  "
                         f"[risk: {p.get('risk', '?')}]")
            lines.append(f"      {p.get('desc', '')}")
        lines.append("")

    if ex.get("whois"):
        lines.append("── WHOIS ──")
        lines.append("  " + ex["whois"].replace("\n", "\n  "))
        lines.append("")

    if not lines:
        lines.append("No extra info collected (enable 'Deep info' checkbox).")
    return "\n".join(lines)


# ===========================================================================
# VULNERABILITY CHECKS (v2.1) — automatic, from the scan result
# ===========================================================================

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _finding(severity, title, host, port, what, how="", fix="", confirmed=False):
    return {"severity": severity, "title": title, "host": host, "port": port,
            "what": what, "how": how, "fix": fix, "confirmed": confirmed}


# Port-based hints: (severity, title, what it means, how to check, how to fix)
PORT_VULN_HINTS = {
    21: ("medium", "FTP is open — plain-text login",
         "FTP sends usernames, passwords and files without encryption. "
         "Many FTP servers also allow anonymous login.",
         "Try anonymous login:\n     ftp <ip>      (user: anonymous, password: anything)\n"
         "Or with Nmap:\n     nmap -p21 --script ftp-anon <ip>",
         "Turn FTP off, or use SFTP/FTPS and strong passwords."),
    23: ("high", "Telnet is open — unencrypted remote login",
         "Telnet sends everything, including the password, in clear text. "
         "Anyone on the network can read it.",
         "Connect and look at the login prompt:\n     telnet <ip>",
         "Disable Telnet — use SSH instead."),
    25: ("low", "SMTP (mail) is open",
         "A mail server is reachable. Some allow open relaying.",
         "Read the banner:\n     nc <ip> 25\n"
         "Or with Nmap:\n     nmap -p25 --script smtp-open-relay <ip>",
         "Restrict SMTP to trusted hosts."),
    80: ("info", "HTTP web server (no encryption)",
         "Web traffic on this port is not encrypted.",
         "Open it in a browser, or:\n     curl -I http://<ip>/",
         "Use HTTPS (port 443) where possible."),
    110: ("medium", "POP3 is open — unencrypted mail",
         "Mail is downloaded without encryption.",
         "Connect:\n     nc <ip> 110",
         "Use POP3S (port 995) instead."),
    139: ("medium", "NetBIOS is open (Windows sharing)",
         "Legacy Windows file sharing — leaks computer names and shares.",
         "Nmap:\n     nmap -p139 --script smb-os-discovery <ip>",
         "Block NetBIOS from untrusted networks."),
    143: ("medium", "IMAP is open — unencrypted mail",
         "Mail is read without encryption.",
         "Connect:\n     nc <ip> 143",
         "Use IMAPS (port 993) instead."),
    161: ("medium", "SNMP is open (UDP)",
         "SNMP often uses the default community string 'public' and leaks a lot "
         "of device information (users, interfaces, sometimes passwords).",
         "Try the default community:\n     snmpwalk -v1 -c public <ip>\n"
         "Nmap:\n     nmap -sU -p161 --script snmp-info <ip>",
         "Change the community string / disable SNMP v1-v2."),
    389: ("medium", "LDAP is open",
         "LDAP often allows anonymous reads — a lot of user information.",
         "Nmap:\n     nmap -p389 --script ldap-search <ip>",
         "Disable anonymous LDAP binds."),
    445: ("high", "SMB (Windows file sharing) is open",
         "SMB is the service behind EternalBlue (MS17-010) and many ransomware attacks.",
         "Check for MS17-010:\n     nmap -p445 --script smb-vuln-ms17-010 <ip>\n"
         "List shares:\n     smbclient -L //<ip> -N",
         "Patch the system and block SMB from the internet."),
    1433: ("high", "Microsoft SQL Server is exposed",
         "A database is reachable from the network — a common brute-force target.",
         "Nmap:\n     nmap -p1433 --script ms-sql-info <ip>",
         "Firewall the database to trusted hosts only."),
    1521: ("high", "Oracle database listener is exposed",
         "Oracle's listener is reachable — old versions have known flaws.",
         "Nmap:\n     nmap -p1521 --script oracle-tns-version <ip>",
         "Firewall the database to trusted hosts only."),
    2049: ("high", "NFS (network file system) is open",
         "NFS exports are often readable (or writable) by anyone.",
         "List the exports:\n     showmount -e <ip>",
         "Restrict exports to trusted hosts."),
    2375: ("critical", "Docker API is exposed without TLS",
         "Anyone who can reach this port can start containers and take over the host.",
         "Check:\n     curl http://<ip>:2375/version",
         "Bind Docker to a socket or turn on TLS with authentication."),
    3306: ("high", "MySQL is exposed",
         "A database is reachable — a common brute-force target.",
         "Nmap:\n     nmap -p3306 --script mysql-info <ip>",
         "Firewall the database to trusted hosts only."),
    3389: ("high", "Remote Desktop (RDP) is exposed",
         "RDP is a favourite target for brute-force and BlueKeep (CVE-2019-0708).",
         "Nmap:\n     nmap -p3389 --script rdp-vuln-ms12-020 <ip>",
         "Limit RDP to VPN / trusted IPs and enable NLA."),
    5432: ("high", "PostgreSQL is exposed",
         "A database is reachable from the network.",
         "Nmap:\n     nmap -p5432 --script pgsql-brute <ip>",
         "Firewall the database to trusted hosts only."),
    5900: ("high", "VNC is exposed",
         "VNC remote desktops often have no password or a weak one.",
         "Connect with a VNC viewer, or:\n     nmap -p5900 --script vnc-info <ip>",
         "Put VNC behind SSH and set a strong password."),
    6379: ("high", "Redis is exposed",
         "Redis usually has no password by default — anyone can read or write data "
         "(and sometimes run commands).",
         "Check:\n     redis-cli -h <ip> -p 6379 ping\n"
         "Nmap:\n     nmap -p6379 --script redis-info <ip>",
         "Set a password (requirepass) and bind to localhost."),
    8080: ("low", "Alternate HTTP port is open",
         "Another web server / proxy is reachable.",
         "Open in a browser, or:\n     curl -I http://<ip>:8080/",
         "Check what the application is and keep it patched."),
    9200: ("high", "Elasticsearch is exposed",
         "Elasticsearch is often open with no authentication — all the data is readable.",
         "Check:\n     curl http://<ip>:9200/",
         "Enable authentication / put it behind a firewall."),
    11211: ("high", "Memcached is exposed",
         "Memcached has no authentication — it is also abused for amplification attacks.",
         "Check:\n     echo stats | nc <ip> 11211",
         "Bind Memcached to localhost / firewall it."),
    27017: ("high", "MongoDB is exposed",
         "MongoDB is often open with no authentication — all the data is readable.",
         "Check:\n     nmap -p27017 --script mongodb-info <ip>",
         "Enable authentication and bind to localhost."),
}


# Version-based classic exploits: (regex on "product version", severity, title, what, how, fix)
VULN_VERSION_PATTERNS = [
    (r"vsftpd\s*2\.3\.4", "critical", "vsftpd 2.3.4 — backdoor (CVE-2011-2523)",
     "This exact version of vsftpd has a backdoor: a username ending in ':)' "
     "opens a root shell on port 6200.",
     "nmap -p21 --script ftp-vsftpd-backdoor <ip>",
     "Upgrade vsftpd."),
    (r"proftpd\s*1\.3\.5", "critical", "ProFTPD 1.3.5 — mod_copy RCE (CVE-2015-3306)",
     "The mod_copy module lets an attacker copy any file — often leads to a webshell.",
     "nmap -p21 --script ftp-proftpd-backdoor <ip>",
     "Upgrade ProFTPD."),
    (r"unrealircd\s*3\.2\.8\.1", "critical", "UnrealIRCd 3.2.8.1 — backdoor",
     "This version contains a backdoor that runs any command.",
     "nmap -p6667 --script unrealircd-backdoor <ip>",
     "Upgrade UnrealIRCd."),
    (r"apache.*2\.4\.(49|50)", "critical",
     "Apache 2.4.49 / 2.4.50 — path traversal / RCE (CVE-2021-41773)",
     "A path-traversal bug can read files outside the web root (and run code with mod_cgi).",
     "nmap -p80 --script http-path-traversal <ip>\n"
     "curl 'http://<ip>/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd'",
     "Upgrade Apache to 2.4.51 or newer."),
    (r"iis\s*6\.0", "high", "Microsoft IIS 6.0 — WebDAV RCE (CVE-2017-7269)",
     "WebDAV on IIS 6.0 allows remote code execution.",
     "nmap -p80 --script http-webdav-scan <ip>",
     "Upgrade IIS / disable WebDAV."),
    (r"samba\s*3\.[0-5]\.", "critical",
     "Samba 3.0–3.5 — username map script RCE (CVE-2007-2447)",
     "The 'username map script' option allows remote command execution.",
     "nmap -p139,445 --script smb-vuln-* <ip>",
     "Upgrade Samba."),
    (r"openssl\s*1\.0\.1", "high", "OpenSSL 1.0.1 — Heartbleed (CVE-2014-0160)",
     "Heartbleed leaks memory — including passwords and private keys.",
     "nmap -p443 --script ssl-heartbleed <ip>",
     "Upgrade OpenSSL."),
    (r"tomcat", "medium", "Apache Tomcat — check the manager login",
     "Tomcat's /manager app often keeps the default password (tomcat / tomcat).",
     "curl http://<ip>:8080/manager/html",
     "Change the manager password or remove the app."),
    (r"jenkins", "high", "Jenkins — check the script console",
     "Jenkins often allows the script console without login — that gives remote code execution.",
     "Open http://<ip>:8080/script",
     "Enable authentication."),
]


def http_get(ip: str, port: int, path: str = "/", timeout: float = 3.0):
    """Small HTTP GET → (status_line, headers dict, body text). Raises on failure."""
    use_ssl = port in (443, 8443, 9443)
    sock = socket.create_connection((ip, port), timeout=timeout)
    if use_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=ip)
    try:
        req = (f"GET {path} HTTP/1.0\r\nHost: {ip}\r\n"
               f"User-Agent: 404scanner/{VERSION}\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode("utf-8", "replace"))
        data = b""
        sock.settimeout(timeout)
        try:
            while len(data) < 32768:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    text = data.decode("utf-8", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.splitlines()
    status = lines[0].strip() if lines else ""
    headers = {}
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


# ── safe active checks (only run on open ports) ──

def ftp_anonymous_check(ip: str, port: int = 21, timeout: float = 4.0) -> bool:
    try:
        from ftplib import FTP
        ftp = FTP()
        ftp.connect(ip, port, timeout=timeout)
        ftp.login("anonymous", "anonymous@")
        try:
            ftp.quit()
        except Exception:
            pass
        return True
    except Exception:
        return False


def redis_noauth_check(ip: str, port: int = 6379, timeout: float = 3.0) -> bool:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        try:
            s.sendall(b"PING\r\n")
            data = s.recv(256)
        finally:
            s.close()
        return b"+PONG" in data
    except Exception:
        return False


def memcached_check(ip: str, port: int = 11211, timeout: float = 3.0) -> bool:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        try:
            s.sendall(b"stats\r\n")
            data = s.recv(512)
        finally:
            s.close()
        return data.startswith(b"STAT")
    except Exception:
        return False


def vnc_noauth_check(ip: str, port: int = 5900, timeout: float = 3.0) -> bool:
    """RFB handshake — security type 1 means 'no authentication'."""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        try:
            s.settimeout(timeout)
            banner = s.recv(12)
            if not banner.startswith(b"RFB"):
                return False
            s.sendall(b"RFB 003.008\n")
            data = s.recv(2)
            if len(data) < 1:
                return False
            n = data[0]
            types = s.recv(n) if n > 0 else b""
            return 1 in types
        finally:
            s.close()
    except Exception:
        return False


def docker_api_check(ip: str, port: int = 2375, timeout: float = 3.0) -> bool:
    try:
        status, headers, body = http_get(ip, port, "/version", timeout)
        return "200" in status and "version" in body.lower()
    except Exception:
        return False


def elasticsearch_check(ip: str, port: int = 9200, timeout: float = 3.0) -> bool:
    try:
        status, headers, body = http_get(ip, port, "/", timeout)
        return "200" in status and "cluster" in body.lower()
    except Exception:
        return False


def http_headers_check(ip: str, port: int, timeout: float = 3.0):
    """Return (missing_headers list, server header, body preview) or None."""
    try:
        status, headers, body = http_get(ip, port, "/", timeout)
    except Exception:
        return None
    if not status.upper().startswith("HTTP/"):
        return None          # not a web server — skip
    missing = []
    if "x-frame-options" not in headers:
        missing.append("X-Frame-Options (clickjacking protection)")
    if "x-content-type-options" not in headers:
        missing.append("X-Content-Type-Options (MIME sniffing protection)")
    if "content-security-policy" not in headers:
        missing.append("Content-Security-Policy (XSS protection)")
    if port in (443, 8443) and "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security (HSTS)")
    return missing, headers.get("server", ""), body[:2000]


# ── analysis ──

def analyze_static_vulns(hosts: list) -> list:
    """Port-based hints + version-based classic exploit matches."""
    findings = []
    seen = set()
    for h in hosts:
        if h.get("state") != "up":
            continue
        ip = h.get("ip") or "?"
        for p in h.get("ports", []):
            if p.get("state") != "open":
                continue
            port = p.get("port")
            hint = PORT_VULN_HINTS.get(port)
            if hint:
                sev, title, what, how, fix = hint
                key = (ip, port, title)
                if key not in seen:
                    seen.add(key)
                    findings.append(_finding(sev, title, ip, port, what, how, fix))
            text = " ".join(x for x in (p.get("product"), p.get("version"),
                                        p.get("extrainfo"), p.get("service")) if x)
            if text:
                for pat, sev, title, what, how, fix in VULN_VERSION_PATTERNS:
                    if re.search(pat, text, re.IGNORECASE):
                        key = (ip, port, title)
                        if key not in seen:
                            seen.add(key)
                            findings.append(_finding(sev, title, ip, port, what, how, fix))
    return findings


def run_active_vuln_checks(hosts: list, stop_event=None) -> list:
    """Safe checks on open ports: anonymous FTP, Redis no-auth, HTTP headers…"""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    findings = []
    jobs_spec = []
    for h in hosts:
        if h.get("state") != "up":
            continue
        ip = h.get("ip")
        if not ip:
            continue
        for p in h.get("ports", []):
            if p.get("state") != "open":
                continue
            port = p["port"]
            svc = (p.get("service") or "").lower()
            if port == 21:
                jobs_spec.append(("ftp", ip, port))
            elif port == 6379:
                jobs_spec.append(("redis", ip, port))
            elif port == 11211:
                jobs_spec.append(("memcached", ip, port))
            elif port == 5900:
                jobs_spec.append(("vnc", ip, port))
            elif port == 2375:
                jobs_spec.append(("docker", ip, port))
            elif port == 9200:
                jobs_spec.append(("elastic", ip, port))
            elif port in HTTP_PORTS or svc in ("http", "https", "http-alt"):
                jobs_spec.append(("http_headers", ip, port))
            else:
                jobs_spec.append(("http_any", ip, port))   # try HTTP on unknown ports

    def run_one(kind, ip, port):
        if kind == "ftp":
            ok = ftp_anonymous_check(ip, port)
            if ok:
                return _finding("high", "FTP allows anonymous login", ip, port,
                                "The FTP server accepted the username 'anonymous' without a real password. "
                                "Anyone can log in and read (sometimes upload) files.",
                                "ftp <ip>    (user: anonymous, password: anything)",
                                "Disable anonymous FTP access.", confirmed=True)
        elif kind == "redis":
            ok = redis_noauth_check(ip, port)
            if ok:
                return _finding("high", "Redis has NO password", ip, port,
                                "Redis answered PING without asking for a password. "
                                "Anyone can read/write the data, and in many setups run commands.",
                                "redis-cli -h <ip> -p <port> ping     →  +PONG",
                                "Set 'requirepass' in redis.conf and bind to localhost.", confirmed=True)
        elif kind == "memcached":
            ok = memcached_check(ip, port)
            if ok:
                return _finding("high", "Memcached has NO authentication", ip, port,
                                "Memcached answered 'stats' without a password. "
                                "Anyone can read its cached data.",
                                "echo stats | nc <ip> <port>",
                                "Bind Memcached to localhost / firewall it.", confirmed=True)
        elif kind == "vnc":
            ok = vnc_noauth_check(ip, port)
            if ok:
                return _finding("high", "VNC has NO authentication", ip, port,
                                "The VNC server offers the 'None' security type — "
                                "anyone can open the desktop without a password.",
                                "Connect with a VNC viewer (e.g. vncviewer <ip>:<port-5900>)",
                                "Set a VNC password or put it behind SSH.", confirmed=True)
        elif kind == "docker":
            ok = docker_api_check(ip, port)
            if ok:
                return _finding("critical", "Docker API is open — no authentication", ip, port,
                                "The Docker API answered without a password. "
                                "Anyone can start a container and take over the host.",
                                "curl http://<ip>:<port>/version",
                                "Enable TLS with client certs, or bind to a local socket.",
                                confirmed=True)
        elif kind == "elastic":
            ok = elasticsearch_check(ip, port)
            if ok:
                return _finding("high", "Elasticsearch is open — no authentication", ip, port,
                                "Elasticsearch answered with its cluster info. "
                                "All indexes (data) can be read by anyone.",
                                "curl http://<ip>:<port>/",
                                "Enable authentication or firewall it.", confirmed=True)
        elif kind in ("http_headers", "http_any"):
            res = http_headers_check(ip, port)
            if res:
                missing, server, body = res
                out = []
                if missing:
                    out.append(_finding("medium", "Missing HTTP security headers", ip, port,
                                        "The web page does not send: " + ", ".join(missing) + ".",
                                        f"curl -I http://<ip>:{port}/",
                                        "Add the missing headers in the web server config.",
                                        confirmed=True))
                if "Index of /" in body:
                    out.append(_finding("medium", "Web server shows a directory listing", ip, port,
                                        "The page shows a list of files (directory listing is on). "
                                        "That can reveal backups, configs and private files.",
                                        f"curl http://<ip>:{port}/",
                                        "Turn off directory listing in the web server.",
                                        confirmed=True))
                if server and any(ch.isdigit() for ch in server):
                    out.append(_finding("low", "Server version is revealed", ip, port,
                                        f"The Server header says: {server}. It tells an attacker exactly "
                                        "which software and version to look up.",
                                        f"curl -I http://<ip>:{port}/",
                                        "Hide the version in the Server header.",
                                        confirmed=True))
                return out
        return None

    if not jobs_spec:
        return findings

    http_any_ok = set()
    try:
        with ThreadPoolExecutor(max_workers=12) as ex:
            futs = {}
            for kind, ip, port in jobs_spec:
                if stop_event is not None and stop_event.is_set():
                    break
                futs[ex.submit(run_one, kind, ip, port)] = (kind, ip, port)
            for fut in as_completed(futs):
                try:
                    r = fut.result()
                except Exception:
                    continue
                kind, ip, port = futs[fut]
                if r and kind == "http_any":
                    http_any_ok.add((ip, port))
                if not r:
                    continue
                if isinstance(r, list):
                    findings.extend(r)
                else:
                    findings.append(r)
    except Exception:
        pass

    # name unknown ports that turned out to speak HTTP (so the playbook fits)
    for h in hosts:
        if h.get("state") != "up":
            continue
        for p in h.get("ports", []):
            if p.get("state") == "open" and not p.get("service") and \
                    (h.get("ip"), p.get("port")) in http_any_ok:
                p["service"] = "http"

    return findings


def analyze_vulnerabilities(hosts: list, stop_event=None) -> list:
    """Full vulnerability pass: static hints + safe active checks."""
    findings = analyze_static_vulns(hosts)
    try:
        findings += run_active_vuln_checks(hosts, stop_event=stop_event)
    except Exception:
        pass
    # de-duplicate on (host, port, title)
    seen = set()
    uniq = []
    for f in findings:
        key = (f.get("host"), f.get("port"), f.get("title"))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    uniq.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 9),
                             str(f.get("host") or ""), f.get("port") or 0))
    return uniq


def build_vuln_text(findings: list) -> str:
    """Plain-English vulnerability report."""
    if not findings:
        return (
            "VULNERABILITY CHECK\n"
            "────────────────────────────────────────────────────────\n"
            "No vulnerability hints found for the open ports in this scan.\n\n"
            "Tips:\n"
            "  • tick 'Vuln scripts' (or pick the 🛡 Vulnerability preset) for Nmap's\n"
            "    own NSE vulnerability scripts — slower, but deeper.\n"
            "  • try the 'Deep info' checkbox so HTTP/TLS/banner data is collected.\n"
        )

    counts = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    head = "   ".join(f"{k.upper()}: {counts[k]}"
                      for k in ("critical", "high", "medium", "low", "info")
                      if k in counts)

    lines = ["VULNERABILITY CHECK", "═" * 62,
             f"{len(findings)} finding(s)   —   {head}", ""]

    for f in findings:
        mark = "confirmed" if f.get("confirmed") else "hint"
        lines.append(f"[{f.get('severity', 'info').upper()}]  {f.get('title')}")
        lines.append(f"    {f.get('host')}:{f.get('port')}   ({mark})")
        lines.append(f"    What : {f.get('what', '')}")
        how = (f.get("how") or "").strip()
        if how:
            lines.append("    How to check:")
            for l in how.splitlines():
                lines.append("        " + l)
        if f.get("fix"):
            lines.append(f"    Fix  : {f['fix']}")
        lines.append("")

    lines.append("─" * 62)
    lines.append("Only test systems you own or are allowed to test.")
    return "\n".join(lines)



# ===========================================================================
# REPORT COLOURING (GUI tags) — makes the important parts stand out
# ===========================================================================

_PORT_LINE_RE = re.compile(r"^\s+\d+/(tcp|udp)\s+(open|filtered|closed|open\|filtered)",
                           re.IGNORECASE)


def report_line_tag(line: str):
    """Return a colour-tag name for a report line, or None (default text)."""
    s = line.strip()
    if not s:
        return None
    if s.startswith("── "):
        return "r_host"
    if s.startswith("═") or s.startswith("─"):
        return "r_rule"
    if "[CRITICAL]" in s:
        return "r_critical"
    if "[HIGH]" in s:
        return "r_high"
    if "[MEDIUM]" in s:
        return "r_medium"
    if "[LOW]" in s:
        return "r_low"
    if "[INFO]" in s:
        return "r_info"
    if s.startswith(("TARGET", "IP(s)", "SUBNET", "PTR")):
        return "r_key"
    if s.startswith("Hosts up") or s.startswith("Open ports"):
        return "r_key"
    if s.startswith("VULNERABILITY CHECK") or s.startswith("404 SCANNER"):
        return "r_key"
    if "HIGH-RISK PORTS:" in s:
        return "r_high"
    if s.startswith("!"):
        return "r_high"
    m = _PORT_LINE_RE.match(line)
    if m:
        state = m.group(2).lower()
        if state == "open":
            return "r_open"
        if "filtered" in state:
            return "r_filtered"
        return "r_closed"
    if re.match(r"^\s+\d+/(tcp|udp)\s+\S+", line):
        return "r_open"        # summary port line: "  22/tcp  ssh  OpenSSH"
    if s.startswith("HOW TO INTERACT"):
        return "r_key"
    if s.startswith("What it is"):
        return "r_what"
    if s.startswith("Connect"):
        return "r_how"
    if s.startswith("Try this"):
        return "r_how"
    if s.startswith("Look for"):
        return "r_how"
    if s.startswith("Common bugs"):
        return "r_high"
    if s.startswith("•"):
        return "r_info"
    if s.startswith("What :"):
        return "r_what"
    if s.startswith("How to check:"):
        return "r_how"
    if s.startswith("Fix  :"):
        return "r_fix"
    if "(confirmed)" in s:
        return "r_confirmed"
    if "(hint)" in s:
        return "r_info"
    return None


# ===========================================================================
# HOW TO INTERACT — per-port playbook (plain English + commands)
# ===========================================================================

_HTTP_GUIDE = {
    "name": "Web server (HTTP/HTTPS)",
    "connect": "curl -I http://<ip>:<port>/\n"
               "open http://<ip>:<port>/ in a browser",
    "try": [
        "curl -I http://<ip>:<port>/            (headers + server version)",
        "curl http://<ip>:<port>/robots.txt     (hidden paths)",
        "whatweb http://<ip>:<port>            (what software is it?)",
        "nikto -h http://<ip>:<port>           (web vulnerability scan)",
        "gobuster dir -u http://<ip>:<port> -w /usr/share/wordlists/dirb/common.txt",
        "nmap -p<port> --script http-enum,http-headers,http-title <ip>",
        "curl -X OPTIONS http://<ip>:<port>/   (allowed methods)",
        "Try /admin, /login, /backup, /.git/ , /server-status",
    ],
    "look": "Page title, server header + version, login pages, directory listing, "
            "backup files, old software versions, error messages",
    "bugs": "Default admin passwords, missing security headers, directory listing, "
            "path traversal, outdated server (search 'server version + CVE')",
}

INTERACT_GUIDE = {
    21: {
        "name": "FTP — file transfer",
        "connect": "ftp <ip>",
        "try": [
            "ftp <ip>   then user: anonymous  password: anything",
            "nmap -p21 --script ftp-anon <ip>",
            "wget -r ftp://anonymous:anonymous@<ip>/   (download everything)",
            "put test.txt   (checks if upload is allowed)",
        ],
        "look": "Anonymous login, readable/uploadable files, server version",
        "bugs": "Anonymous login, plain-text password, vsftpd 2.3.4 backdoor",
    },
    22: {
        "name": "SSH — encrypted remote login",
        "connect": "ssh user@<ip>",
        "try": [
            "ssh user@<ip>              (try common usernames: root, admin, kali)",
            "ssh-keyscan <ip>           (host key / banner)",
            "nmap -p22 --script ssh-hostkey,ssh2-enum-algos <ip>",
            "hydra -l root -P rockyou.txt ssh://<ip>   (only on your own lab)",
        ],
        "look": "Banner version (OpenSSH x.y), weak algorithms, default accounts",
        "bugs": "Weak/blank passwords, old OpenSSH, password login allowed",
    },
    23: {
        "name": "Telnet — unencrypted remote login",
        "connect": "telnet <ip>",
        "try": [
            "telnet <ip>            (see the login prompt)",
            "Try router/device defaults: admin/admin, root/root, guest/guest",
            "nmap -p23 --script telnet-ntlm-info <ip>",
        ],
        "look": "Login prompt text, device model, default credentials",
        "bugs": "Default passwords, plain-text credentials on the wire",
    },
    25: {
        "name": "SMTP — mail server",
        "connect": "nc <ip> 25",
        "try": [
            "nc <ip> 25   then type: EHLO test",
            "VRFY root        (does this user exist?)",
            "nmap -p25 --script smtp-open-relay,smtp-enum-users <ip>",
        ],
        "look": "Banner software/version, user enumeration, open relay",
        "bugs": "Open relay, user enumeration, old Exim/Postfix",
    },
    53: {
        "name": "DNS — name server",
        "connect": "dig @<ip> example.com",
        "try": [
            "dig @<ip> example.com",
            "dig @<ip> axfr example.com     (zone transfer — dumps all records)",
            "dnsrecon -d example.com -n <ip>",
        ],
        "look": "Zone transfer allowed, internal hostnames, TXT records",
        "bugs": "Open zone transfer, cache poisoning, outdated BIND",
    },
    80: _HTTP_GUIDE,
    443: _HTTP_GUIDE,
    8080: _HTTP_GUIDE,
    8443: _HTTP_GUIDE,
    110: {
        "name": "POP3 — mail download",
        "connect": "nc <ip> 110",
        "try": ["nc <ip> 110   then: USER test / PASS test",
                "nmap -p110 --script pop3-brute <ip>"],
        "look": "Banner version, accepted usernames",
        "bugs": "Plain-text login, weak mail passwords",
    },
    111: {
        "name": "rpcbind — RPC service list",
        "connect": "rpcinfo -p <ip>",
        "try": ["rpcinfo -p <ip>", "showmount -e <ip>   (NFS exports)"],
        "look": "Which RPC services are registered (NFS, mountd…)",
        "bugs": "Exposed NFS exports, old rpc services",
    },
    135: {
        "name": "MS RPC — Windows endpoint mapper",
        "connect": "rpcdump.py <ip>",
        "try": ["rpcdump.py @<ip> | grep -i 'proto: NCACN_IP_TCP'",
                "nmap -p135 --script msrpc-enum <ip>"],
        "look": "Exposed Windows services and interface names",
        "bugs": "Unpatched Windows services",
    },
    139: {
        "name": "NetBIOS — Windows sharing",
        "connect": "nbtscan <ip>",
        "try": ["nbtscan <ip>", "smbclient -L //<ip> -N   (list shares)",
                "enum4linux -a <ip>"],
        "look": "Computer name, users, shares, OS version",
        "bugs": "Anonymous shares, weak SMB config, old Windows",
    },
    143: {
        "name": "IMAP — mail reading",
        "connect": "nc <ip> 143",
        "try": ["nc <ip> 143   then: a1 LOGIN user pass",
                "nmap -p143 --script imap-capabilities <ip>"],
        "look": "Banner version, capabilities",
        "bugs": "Plain-text login, weak mail passwords",
    },
    161: {
        "name": "SNMP — device management (UDP)",
        "connect": "snmpwalk -v1 -c public <ip>",
        "try": [
            "snmpwalk -v1 -c public <ip>",
            "snmpwalk -v2c -c public <ip>",
            "nmap -sU -p161 --script snmp-info,snmp-enum-users <ip>",
        ],
        "look": "System info, user accounts, interfaces, running software",
        "bugs": "Default community string 'public', SNMP v1/v2",
    },
    389: {
        "name": "LDAP — directory service",
        "connect": "ldapsearch -x -H ldap://<ip> -s base",
        "try": ["ldapsearch -x -H ldap://<ip> -s base",
                "nmap -p389 --script ldap-search <ip>"],
        "look": "Anonymous bind allowed? User names, groups, emails",
        "bugs": "Anonymous LDAP read, weak bind passwords",
    },
    445: {
        "name": "SMB — Windows file sharing",
        "connect": "smbclient -L //<ip> -N",
        "try": [
            "smbclient -L //<ip> -N            (list shares, no password)",
            "smbclient //<ip>/share -N         (open a share)",
            "enum4linux -a <ip>",
            "nmap -p445 --script smb-vuln-ms17-010 <ip>   (EternalBlue check)",
            "smbmap -H <ip>",
        ],
        "look": "Share names, permissions, Windows version, users",
        "bugs": "Anonymous shares, MS17-010 EternalBlue, SMB signing off",
    },
    1433: {
        "name": "Microsoft SQL Server",
        "connect": "nmap -p1433 --script ms-sql-info <ip>",
        "try": ["nmap -p1433 --script ms-sql-info,ms-sql-brute <ip>",
                "sqsh -S <ip> -U sa -P ''   (blank sa password)"],
        "look": "Instance name, version, login mode",
        "bugs": "Blank/weak sa password, old MSSQL",
    },
    1521: {
        "name": "Oracle database listener",
        "connect": "nmap -p1521 --script oracle-tns-version <ip>",
        "try": ["nmap -p1521 --script oracle-tns-version <ip>",
                "tnscmd10g version -h <ip>"],
        "look": "TNS version, SID names",
        "bugs": "Default SIDs (ORCL, XE), old listener",
    },
    2049: {
        "name": "NFS — network file system",
        "connect": "showmount -e <ip>",
        "try": ["showmount -e <ip>",
                "mkdir /mnt/x && sudo mount -t nfs <ip>:/export /mnt/x",
                "ls -la /mnt/x"],
        "look": "Exported paths, permissions (read-only or write)",
        "bugs": "Exports visible to everyone, root squash off",
    },
    2375: {
        "name": "Docker API (no TLS)",
        "connect": "curl http://<ip>:2375/version",
        "try": ["curl http://<ip>:2375/version",
                "curl http://<ip>:2375/containers/json",
                "docker -H tcp://<ip>:2375 ps"],
        "look": "Running containers, images, volumes",
        "bugs": "No authentication → start a container → full host control",
    },
    3306: {
        "name": "MySQL / MariaDB",
        "connect": "mysql -h <ip> -u root -p",
        "try": ["nmap -p3306 --script mysql-info,mysql-empty-password <ip>",
                "mysql -h <ip> -u root -p        (try an empty password)",
                "mysql -h <ip> -u root -p --skip-ssl"],
        "look": "Version, allowed users, databases",
        "bugs": "Blank root password, remote root login, old MySQL",
    },
    3389: {
        "name": "Remote Desktop (RDP)",
        "connect": "xfreerdp /v:<ip>",
        "try": ["nmap -p3389 --script rdp-ntlm-info <ip>",
                "xfreerdp /v:<ip> /u:user",
                "nmap -p3389 --script rdp-vuln-ms12-020 <ip>"],
        "look": "Windows name, domain, NLA required?",
        "bugs": "BlueKeep (CVE-2019-0708), weak passwords, no NLA",
    },
    5432: {
        "name": "PostgreSQL",
        "connect": "psql -h <ip> -U postgres",
        "try": ["nmap -p5432 --script pgsql-brute <ip>",
                "psql -h <ip> -U postgres   (try no password)"],
        "look": "Version, databases, users",
        "bugs": "Weak/blank postgres password, exposed to the internet",
    },
    5900: {
        "name": "VNC — remote desktop",
        "connect": "vncviewer <ip>:0",
        "try": ["nmap -p5900 --script vnc-info <ip>",
                "vncviewer <ip>:0        (try no password)"],
        "look": "Security type (None = no password)",
        "bugs": "No authentication, weak VNC password",
    },
    6379: {
        "name": "Redis — in-memory database",
        "connect": "redis-cli -h <ip> -p 6379",
        "try": [
            "redis-cli -h <ip> -p 6379 ping",
            "redis-cli -h <ip> -p 6379 info",
            "redis-cli -h <ip> -p 6379 keys '*'",
            "redis-cli -h <ip> -p 6379 config get dir",
        ],
        "look": "PONG without a password, keys, config",
        "bugs": "No password → read/write data → often leads to command execution",
    },
    9200: {
        "name": "Elasticsearch",
        "connect": "curl http://<ip>:9200/",
        "try": ["curl http://<ip>:9200/",
                "curl http://<ip>:9200/_cat/indices?v",
                "curl http://<ip>:9200/_cat/nodes?v"],
        "look": "Cluster name, index names, documents",
        "bugs": "No authentication — all data readable",
    },
    11211: {
        "name": "Memcached",
        "connect": "echo stats | nc <ip> 11211",
        "try": ["echo stats | nc <ip> 11211",
                "echo 'stats items' | nc <ip> 11211",
                "nmap -p11211 --script memcached-info <ip>"],
        "look": "Cached data, keys, memory stats",
        "bugs": "No authentication, exposed to the internet",
    },
    27017: {
        "name": "MongoDB",
        "connect": "mongosh --host <ip>",
        "try": ["nmap -p27017 --script mongodb-info <ip>",
                "mongosh --host <ip>   (try without credentials)",
                "curl http://<ip>:27017/   (HTTP status page)"],
        "look": "Databases, collections, documents",
        "bugs": "No authentication — all data readable",
    },
}

GENERIC_GUIDE = {
    "name": "Unknown service",
    "connect": "nc -v <ip> <port>",
    "try": [
        "nc -v <ip> <port>                     (read the banner)",
        "nmap -sV -p<port> <ip>                (identify the service)",
        "curl -I http://<ip>:<port>/           (if it looks like a web service)",
        "Search: '<service name> <version> CVE'",
    ],
    "look": "Banner text, version numbers, error messages",
    "bugs": "Look up the service + version for known CVEs",
}


def build_interact_text(hosts: list) -> str:
    """Per open port: what it is, how to connect, what to try, what to look for."""
    lines = ["HOW TO INTERACT — per open port", "═" * 62, ""]
    any_port = False

    for h in hosts:
        if h.get("state") != "up":
            continue
        ip = h.get("ip") or "?"
        for p in h.get("ports", []):
            if p.get("state") != "open":
                continue
            any_port = True
            port = p.get("port")
            svc = (p.get("service") or "").lower()
            guide = INTERACT_GUIDE.get(port)
            if guide is None and svc in ("http", "https", "http-alt", "http-proxy"):
                guide = _HTTP_GUIDE
            if guide is None:
                guide = GENERIC_GUIDE

            ver = " ".join(x for x in (p.get("product"), p.get("version")) if x)
            title = f"── {ip} : {port}/{p.get('proto', 'tcp')}  {svc or 'unknown'}"
            if ver:
                title += f"  ({ver})"
            lines.append(title)

            def sub(text):
                return (text.replace("<ip>", str(ip))
                            .replace("<port>", str(port)))

            lines.append(f"   What it is : {guide['name']}")
            conn = sub(guide.get("connect", ""))
            first = True
            for l in conn.splitlines():
                lines.append(("   Connect    : " if first else "                ") + l)
                first = False
            lines.append("   Try this   :")
            for t in guide.get("try", []):
                lines.append("      • " + sub(t))
            lines.append(f"   Look for   : {guide.get('look', '')}")
            lines.append(f"   Common bugs: {guide.get('bugs', '')}")
            lines.append("")

    if not any_port:
        lines.append("No open ports — nothing to interact with yet.")
        lines.append("")
    else:
        lines.append("─" * 62)
        lines.append("These commands are for labs and systems you own / are allowed to test.")
    return "\n".join(lines)


def build_vulns_tab(result: dict) -> str:
    """The whole Vulns tab: findings + per-port interaction playbook."""
    return (build_vuln_text(result.get("vulns") or [])
            + "\n\n" + build_interact_text(result.get("hosts") or []))


WELCOME_TEXT = (
    "404 SCANNER — quick start\n"
    "────────────────────────────────────────────────────────\n"
    "1. Type a target — ANY of these work:\n"
    "     example.com            domain (resolves to IP automatically)\n"
    "     192.168.1.1            single IPv4 address\n"
    "     2001:db8::1            IPv6 address\n"
    "     192.168.1.0/24         whole subnet (CIDR)\n"
    "     192.168.1.1-50         IP range\n"
    "     10.0.0.1, 10.0.0.2     several targets (comma or space)\n"
    "     file:/path/targets.txt target list file\n"
    "2. Or click a target chip (Domain / IPv4 / IPv6 / Subnet / Range / Multi / File / My network)\n"
    "3. Pick a preset chip, or set the controls yourself\n"
    "4. Click  ⚡ SCAN\n"
    "\n"
    "Left panel  = raw Nmap output (live)\n"
    "Right panel = Summary · Ports · Extra · Vulns (auto vulnerability check)\n"
    "\n"
    "Advanced (button ▸ Advanced options): scripts, extra nmap args, exclude hosts,\n"
    "   exclude ports, min-rate, max-retries, host-timeout, decoys, source port,\n"
    "   MTU, data length, spoof MAC.\n"
    "\n"
    "Smart: resolves domains · auto -Pn retry · connect fallback without root ·\n"
    "   built-in scanner when Nmap is missing · DNS/HTTP/TLS/banner/WHOIS extras\n"
)


def default_opts() -> dict:
    """All option defaults (also the shape used by presets)."""
    return {
        "scan_type": "auto", "discovery": "default",
        "ports": "top100", "custom_ports": "", "exclude_ports": "",
        "timing": "T4",
        "sv": True, "osd": False, "sc": False, "vuln": False,
        "traceroute": False, "nodns": False, "rdns": False,
        "fragment": False, "randomize": False, "reason": False,
        "deep": True,
        "version_intensity": "", "min_rate": "1000", "max_retries": "1",
        "host_timeout": "", "scripts": "", "extra_args": "",
        "decoys": "", "source_port": "", "mtu": "", "data_length": "",
        "spoof_mac": "", "exclude": "",
    }


PRESETS = {
    "⚡ Quick Scan": {
        "desc": "Top 100 ports + service/version detection. Best first look.",
        "ports": "top100", "timing": "T4", "sv": True, "deep": True,
    },
    "🚀 Fast Scan (top 1000, no version)": {
        "desc": "No version detection — just ports, very fast.",
        "ports": "top1000", "timing": "T4", "sv": False, "deep": False,
    },
    "🔍 Full TCP Scan (all 65535)": {
        "desc": "Every TCP port. Slower, but nothing is missed.",
        "ports": "all", "timing": "T4", "sv": True, "discovery": "pn", "deep": True,
    },
    "🥷 Stealth Scan (SYN)": {
        "desc": "Half-open SYN scan, slow and quiet. Needs root for true SYN.",
        "scan_type": "syn", "ports": "top1000", "timing": "T2",
        "discovery": "pn", "nodns": True, "sv": False, "deep": False,
    },
    "🔥 Aggressive": {
        "desc": "Service + scripts + OS detection, fast timing.",
        "ports": "top1000", "timing": "T4", "sv": True, "sc": True,
        "osd": True, "traceroute": True, "deep": True,
    },
    "🛡 Vulnerability (NSE)": {
        "desc": "Nmap's own vuln scripts (slow). The Vulns tab checks automatically too.",
        "ports": "top1000", "timing": "T4", "sv": True, "vuln": True,
        "discovery": "pn", "deep": True,
    },
    "📡 UDP Scan (top 100)": {
        "desc": "UDP ports — slow. Common UDP services (DNS, SNMP, NTP...).",
        "scan_type": "udp", "ports": "top100", "timing": "T4", "sv": True,
        "discovery": "pn", "deep": False,
    },
    "🌐 Ping Sweep (subnet)": {
        "desc": "Find live hosts in a subnet. No port scan.",
        "scan_type": "sn", "sv": False, "nodns": True, "deep": False,
    },
    "⚙ Custom": {
        "desc": "Use the controls exactly as you set them.",
    },
}


# ===========================================================================
# THEME  (v2.0 "OBSIDIAN" — neon orange + cyan on carbon black, no animation)
# ===========================================================================

BG        = "#07090d"   # carbon black
BG_CARD   = "#0e131b"   # card / panel
BG_INPUT  = "#0a0f16"   # input / text area
BG_HOVER  = "#182231"   # hover / selected
BORDER    = "#1e2a3a"   # hairline border

ORANGE    = "#ff8a3d"   # primary accent
ORANGE_HI = "#ffb072"
CYAN      = "#3fe0ff"   # secondary accent
VIOLET    = "#a78bfa"
GREEN     = "#3ddc97"
AMBER     = "#ffc857"
RED       = "#ff4d6d"
TEXT      = "#e9f1fa"
MUTED     = "#7d8da3"
DIM       = "#42526a"

# Short chip labels for the preset bar
PRESET_SHORT = {
    "⚡ Quick Scan": "⚡ Quick",
    "🚀 Fast Scan (top 1000, no version)": "🚀 Fast",
    "🔍 Full TCP Scan (all 65535)": "🔍 Full",
    "🥷 Stealth Scan (SYN)": "🥷 Stealth",
    "🔥 Aggressive": "🔥 Aggressive",
    "🛡 Vulnerability (NSE)": "🛡 Vuln",
    "📡 UDP Scan (top 100)": "📡 UDP",
    "🌐 Ping Sweep (subnet)": "🌐 Sweep",
    "⚙ Custom": "⚙ Custom",
}

# Target-type chips: (label, example text or None for special actions)
TARGET_CHIPS = [
    ("🌐 Domain", "example.com"),
    ("🔢 IPv4", "192.168.1.1"),
    ("🛰 IPv6", "2001:db8::1"),
    ("📡 Subnet", "192.168.1.0/24"),
    ("📶 Range", "192.168.1.1-50"),
    ("📋 Multi", "192.168.1.1, 192.168.1.2, example.com"),
    ("📄 File…", None),
    ("🏠 My network", None),
]

SCAN_TYPES = ["Auto", "TCP SYN -sS", "TCP connect -sT", "UDP -sU", "ACK -sA",
              "FIN -sF", "NULL -sN", "XMAS -sX", "Ping only -sn"]
SCAN_TYPE_KEYS = ["auto", "syn", "connect", "udp", "ack", "fin", "null", "xmas", "sn"]

DISCOVERY_TYPES = ["Default", "Skip ping -Pn", "ICMP echo -PE", "TCP SYN -PS",
                   "TCP ACK -PA", "UDP -PU", "ARP -PR"]
DISCOVERY_KEYS = ["default", "pn", "pe", "ps", "pa", "pu", "pr"]


def _pick_family(candidates):
    """Pick the first font family that exists on this system (one-time cost)."""
    try:
        import tkinter.font as tkfont
        fams = set(tkfont.families())
        for f in candidates:
            if f in fams:
                return f
    except Exception:
        pass
    return candidates[-1]


# ===========================================================================
# GUI
# ===========================================================================

class Scanner404GUI:
    def __init__(self, root):
        self.root = root
        root.title(f"{APP_NAME} v{VERSION}")
        root.geometry("1280x900")
        root.minsize(1120, 700)
        root.configure(bg=BG)

        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.proc = None
        self.running = False
        self.last_result = None
        self.preset_buttons = {}
        self.adv_vars = {}
        self._advanced_visible = False
        self._polling = False
        self._scan_start = 0.0
        self._last_progress = None

        self._fonts()
        self._style()
        self._build_header()
        self._build_target_card()
        self._build_preset_chips()
        self._build_options()
        self._build_output()
        self._build_status()

        self._apply_preset(self.preset_var.get())
        self._set_report(self.summary_text, WELCOME_TEXT)
        self._update_cmd_preview()
        self.root.bind("<Escape>", lambda e: self._stop_scan())

    # ── fonts (picked once; fall back to whatever the system has) ──
    def _fonts(self):
        mono = _pick_family(["JetBrains Mono", "Cascadia Mono", "Consolas",
                             "DejaVu Sans Mono", "Liberation Mono", "Courier New"])
        ui = _pick_family(["Segoe UI", "Noto Sans", "DejaVu Sans",
                           "Liberation Sans", "Helvetica"])
        self.F_TITLE = (ui, 16, "bold")
        self.F_SUB = (ui, 9)
        self.F_LABEL = (ui, 9, "bold")
        self.F_BODY = (ui, 10)
        self.F_BTN = (ui, 10, "bold")
        self.F_BTN_BIG = (ui, 11, "bold")
        self.F_MONO = (mono, 10)
        self.F_MONO_S = (mono, 9)

    # ── ttk styling ──
    def _style(self):
        try:
            st = ttk.Style()
            try:
                st.theme_use("clam")
            except Exception:
                pass
            st.configure("TNotebook", background=BG_CARD, borderwidth=0)
            st.configure("TNotebook.Tab", background=BG_CARD, foreground=MUTED,
                         padding=[12, 5], font=self.F_LABEL, borderwidth=0)
            st.map("TNotebook.Tab",
                   background=[("selected", BG_HOVER)],
                   foreground=[("selected", ORANGE)])
            st.configure("Treeview", background=BG_INPUT, fieldbackground=BG_INPUT,
                         foreground=TEXT, rowheight=24, font=self.F_MONO_S,
                         borderwidth=0)
            st.configure("Treeview.Heading", background=BG_CARD, foreground=ORANGE,
                         font=self.F_LABEL, relief="flat")
            st.map("Treeview", background=[("selected", BG_HOVER)],
                   foreground=[("selected", CYAN)])
            st.configure("TCombobox", fieldbackground=BG_INPUT, background=BG_CARD,
                         foreground=TEXT, arrowcolor=ORANGE)
            st.map("TCombobox",
                   fieldbackground=[("readonly", BG_INPUT)],
                   foreground=[("readonly", TEXT)])
            st.configure("TScrollbar", background=BG_HOVER, troughcolor=BG_INPUT,
                         arrowcolor=MUTED, bordercolor=BG_CARD)
            self.root.option_add("*TCombobox*Listbox.background", BG_CARD)
            self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
            self.root.option_add("*TCombobox*Listbox.selectBackground", ORANGE)
            self.root.option_add("*TCombobox*Listbox.selectForeground", "#140a00")
        except Exception:
            pass

    # ── visual helpers ──
    def _card(self, parent, accent=None):
        """Card frame with a thin accent bar on the left → (outer, body)."""
        outer = tk.Frame(parent, bg=BG_CARD, highlightbackground=BORDER,
                         highlightthickness=1)
        if accent:
            tk.Frame(outer, bg=accent, width=3).pack(side=tk.LEFT, fill=tk.Y)
        body = tk.Frame(outer, bg=BG_CARD)
        body.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        return outer, body

    def _hover(self, widget, normal, hover):
        """Change a button's background while the mouse is over it."""
        try:
            widget.bind("<Enter>", lambda e: widget.config(bg=hover))
            widget.bind("<Leave>", lambda e: widget.config(bg=normal))
        except Exception:
            pass
        return widget

    # ── header ──
    def _build_header(self):
        h = tk.Frame(self.root, bg=BG)
        h.pack(fill=tk.X, padx=16, pady=(4, 0))

        left = tk.Frame(h, bg=BG)
        left.pack(side=tk.LEFT)
        tk.Label(left, text="404", font=self.F_TITLE, bg=BG, fg=ORANGE).pack(side=tk.LEFT)
        tk.Label(left, text="SCANNER", font=self.F_TITLE, bg=BG, fg=TEXT).pack(
            side=tk.LEFT, padx=(4, 0))
        tk.Label(left, text="v" + VERSION, font=self.F_SUB, bg=BG, fg=DIM).pack(
            side=tk.LEFT, padx=(8, 0), anchor=tk.S)
        tk.Label(left, text="network intelligence console · zero-animation UI · low RAM",
                 font=self.F_SUB, bg=BG, fg=MUTED).pack(side=tk.LEFT, padx=(12, 0),
                                                         anchor=tk.S)

        right = tk.Frame(h, bg=BG)
        right.pack(side=tk.RIGHT)
        eng = ("● NMAP " + nmap_version()) if nmap_available() else "● BUILT-IN ENGINE"
        tk.Label(right, text=eng, font=self.F_LABEL, bg=BG_CARD, fg=CYAN,
                 padx=8, pady=2, highlightthickness=1,
                 highlightbackground=BORDER).pack(side=tk.RIGHT)

        tk.Frame(self.root, bg=ORANGE, height=2).pack(fill=tk.X, padx=16, pady=(2, 0))
        tk.Frame(self.root, bg=BG_HOVER, height=1).pack(fill=tk.X, padx=16)

    # ── target card ──
    def _build_target_card(self):
        card, inner = self._card(self.root, ORANGE)
        card.pack(fill=tk.X, padx=16, pady=(4, 2))
        inner.pack_configure(padx=12, pady=(6, 0))

        tk.Label(inner, text="TARGET", font=self.F_LABEL, bg=BG_CARD, fg=MUTED).pack(
            side=tk.LEFT, padx=(0, 8))

        self.target_entry = tk.Entry(inner, font=self.F_MONO, bg=BG_INPUT, fg=CYAN,
                                     insertbackground=CYAN, relief=tk.FLAT, width=44,
                                     highlightthickness=1, highlightbackground=BORDER,
                                     highlightcolor=ORANGE)
        self.target_entry.insert(0, "example.com")
        self.target_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=4, padx=(0, 10))
        self.target_entry.bind("<Return>", lambda e: self._start_scan())
        self.target_entry.bind("<KeyRelease>", lambda e: self._update_detect())

        self.scan_btn = tk.Button(inner, text="⚡  SCAN", font=self.F_BTN_BIG, bg=ORANGE,
                                  fg="#140a00", relief=tk.FLAT, padx=20, pady=4,
                                  activebackground=ORANGE_HI, activeforeground="#140a00",
                                  cursor="hand2", command=self._start_scan)
        self.scan_btn.pack(side=tk.LEFT, padx=(0, 6))
        self._hover(self.scan_btn, ORANGE, ORANGE_HI)

        self.stop_btn = tk.Button(inner, text="■ STOP", font=self.F_BTN, bg=BG_HOVER,
                                  fg=RED, relief=tk.FLAT, padx=14, pady=4,
                                  activebackground="#2a1620", activeforeground=RED,
                                  cursor="hand2", command=self._stop_scan,
                                  state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 6))
        self._hover(self.stop_btn, BG_HOVER, "#2a1620")

        b_export = tk.Button(inner, text="Export", font=self.F_BTN, bg=BG_HOVER, fg=CYAN,
                             relief=tk.FLAT, padx=14, pady=4, activebackground="#203040",
                             cursor="hand2", command=self._export)
        b_export.pack(side=tk.RIGHT, padx=(6, 0))
        self._hover(b_export, BG_HOVER, "#203040")

        b_lookup = tk.Button(inner, text="Lookup", font=self.F_BTN, bg=BG_HOVER, fg=VIOLET,
                             relief=tk.FLAT, padx=14, pady=4, activebackground="#203040",
                             cursor="hand2", command=self._lookup)
        b_lookup.pack(side=tk.RIGHT, padx=(6, 0))
        self._hover(b_lookup, BG_HOVER, "#203040")

        b_clear = tk.Button(inner, text="Clear", font=self.F_BTN, bg=BG_HOVER, fg=MUTED,
                            relief=tk.FLAT, padx=14, pady=4, activebackground="#203040",
                            cursor="hand2", command=self._clear)
        b_clear.pack(side=tk.RIGHT)
        self._hover(b_clear, BG_HOVER, "#203040")

        # ── live detection + resolved — one compact line ──
        info_row = tk.Frame(inner, bg=BG_CARD)
        info_row.pack(fill=tk.X, padx=14, pady=(0, 2))
        self.detect_label = tk.Label(
            info_row, text="◈ type a domain, IP, subnet, range or list",
            font=self.F_MONO_S, bg=BG_CARD, fg=MUTED, anchor=tk.W)
        self.detect_label.pack(side=tk.LEFT)
        self.resolved_label = tk.Label(info_row, text="◈ resolved: —",
                                       font=self.F_MONO_S, bg=BG_CARD, fg=MUTED,
                                       anchor=tk.W)
        self.resolved_label.pack(side=tk.LEFT, padx=(18, 0))

    def _update_detect(self):
        t = self.target_entry.get().strip()
        try:
            d = describe_target(t)
        except Exception:
            d = ""
        self.detect_label.config(text="◈ " + d)
        self._update_cmd_preview()

    def _target_chip(self, label, example):
        if label.startswith("📄"):
            path = filedialog.askopenfilename(
                title="Choose a target list file (one target per line)",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
            if path:
                self.target_entry.delete(0, tk.END)
                self.target_entry.insert(0, "file:" + path)
                self._update_detect()
            return
        if label.startswith("🏠"):
            net = local_network_info()
            if net.get("cidr"):
                self.target_entry.delete(0, tk.END)
                self.target_entry.insert(0, net["cidr"])
                self._update_detect()
                self._set_status(
                    f"my network: {net.get('ip')}  subnet {net['cidr']}  gateway {net.get('gateway')}")
            else:
                messagebox.showinfo("Network", "Could not detect your local subnet.")
            return
        if example is not None:
            self.target_entry.delete(0, tk.END)
            self.target_entry.insert(0, example)
            self._update_detect()

    # ── preset chips ──
    def _build_preset_chips(self):
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill=tk.X, padx=16, pady=(0, 2))

        tk.Label(bar, text="PRESET", font=self.F_LABEL, bg=BG, fg=MUTED).pack(
            side=tk.LEFT, padx=(0, 8))

        self.preset_var = tk.StringVar(value=list(PRESETS.keys())[0])
        for name in PRESETS:
            b = tk.Button(bar, text=PRESET_SHORT.get(name, name), font=self.F_BTN,
                          bg=BG_CARD, fg=MUTED, relief=tk.FLAT, padx=10, pady=2,
                          cursor="hand2", activebackground=BG_HOVER,
                          activeforeground=TEXT,
                          command=lambda n=name: self._select_preset(n))
            b.pack(side=tk.LEFT, padx=(0, 4))
            self.preset_buttons[name] = b
        self._highlight_preset(self.preset_var.get())

    def _highlight_preset(self, name):
        for n, b in self.preset_buttons.items():
            if n == name:
                b.config(bg=ORANGE, fg="#140a00")
            else:
                b.config(bg=BG_CARD, fg=MUTED)

    def _select_preset(self, name):
        self.preset_var.set(name)
        self._highlight_preset(name)
        if name == "⚙ Custom":
            self._set_status("Custom — set the controls however you want")
            return
        self._apply_preset(name)

    def _apply_preset(self, name):
        p = PRESETS.get(name, {})
        opts = default_opts()
        for k, v in p.items():
            if k != "desc":
                opts[k] = v
        try:
            self.scan_type_var.set(SCAN_TYPES[SCAN_TYPE_KEYS.index(opts["scan_type"])])
        except ValueError:
            self.scan_type_var.set("Auto")
        try:
            self.discovery_var.set(DISCOVERY_TYPES[DISCOVERY_KEYS.index(opts["discovery"])])
        except ValueError:
            self.discovery_var.set("Default")
        self.timing_var.set(opts["timing"])
        self.ports_var.set(opts["ports"])
        self.intensity_var.set(opts["version_intensity"] or "default")
        self.var_sv.set(bool(opts["sv"]))
        self.var_osd.set(bool(opts["osd"]))
        self.var_sc.set(bool(opts["sc"]))
        self.var_vuln.set(bool(opts["vuln"]))
        self.var_traceroute.set(bool(opts["traceroute"]))
        self.var_nodns.set(bool(opts["nodns"]))
        self.var_rdns.set(bool(opts["rdns"]))
        self.var_fragment.set(bool(opts["fragment"]))
        self.var_randomize.set(bool(opts["randomize"]))
        self.var_reason.set(bool(opts["reason"]))
        self.var_deep.set(bool(opts["deep"]))
        for k, var in self.adv_vars.items():
            var.set(str(opts.get(k, "") or ""))
        if "desc" in p:
            self._set_status(p["desc"])
        self._update_cmd_preview()

    # ── options card ──
    def _build_options(self):
        card, inner = self._card(self.root, CYAN)
        card.pack(fill=tk.X, padx=16, pady=(0, 2))
        inner.pack_configure(padx=12, pady=4)

        # two columns: controls on the left, command + chips on the right
        body = inner
        left_col = tk.Frame(body, bg=BG_CARD)
        left_col.pack(side=tk.LEFT)
        inner = left_col

        # ── row 1: scan type · host discovery · timing · version intensity ──
        r1 = tk.Frame(inner, bg=BG_CARD)
        r1.pack(fill=tk.X, pady=(0, 2))

        tk.Label(r1, text="SCAN TYPE", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.scan_type_var = tk.StringVar(value="Auto")
        cb = ttk.Combobox(r1, textvariable=self.scan_type_var, state="readonly",
                          width=15, font=self.F_MONO_S, values=SCAN_TYPES)
        cb.pack(side=tk.LEFT, padx=(0, 14))
        cb.bind("<<ComboboxSelected>>", lambda e: self._update_cmd_preview())

        tk.Label(r1, text="DISCOVERY", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.discovery_var = tk.StringVar(value="Default")
        cb = ttk.Combobox(r1, textvariable=self.discovery_var, state="readonly",
                          width=15, font=self.F_MONO_S, values=DISCOVERY_TYPES)
        cb.pack(side=tk.LEFT, padx=(0, 14))
        cb.bind("<<ComboboxSelected>>", lambda e: self._update_cmd_preview())

        tk.Label(r1, text="TIMING", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.timing_var = tk.StringVar(value="T4")
        cb = ttk.Combobox(r1, textvariable=self.timing_var, state="readonly", width=4,
                          font=self.F_MONO_S, values=["T0", "T1", "T2", "T3", "T4", "T5"])
        cb.pack(side=tk.LEFT, padx=(0, 14))
        cb.bind("<<ComboboxSelected>>", lambda e: self._update_cmd_preview())

        tk.Label(r1, text="INTENSITY", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.intensity_var = tk.StringVar(value="default")
        cb = ttk.Combobox(r1, textvariable=self.intensity_var, state="readonly", width=8,
                          font=self.F_MONO_S,
                          values=["default", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"])
        cb.pack(side=tk.LEFT)
        cb.bind("<<ComboboxSelected>>", lambda e: self._update_cmd_preview())

        # ── rows 2-3: checkboxes ──
        self.var_sv = tk.BooleanVar(value=True)
        self.var_osd = tk.BooleanVar(value=False)
        self.var_sc = tk.BooleanVar(value=False)
        self.var_vuln = tk.BooleanVar(value=False)
        self.var_traceroute = tk.BooleanVar(value=False)
        self.var_nodns = tk.BooleanVar(value=False)
        self.var_rdns = tk.BooleanVar(value=False)
        self.var_fragment = tk.BooleanVar(value=False)
        self.var_randomize = tk.BooleanVar(value=False)
        self.var_reason = tk.BooleanVar(value=False)
        self.var_deep = tk.BooleanVar(value=True)

        boxes = [
            ("Service / version  -sV", self.var_sv),
            ("OS detection  -O", self.var_osd),
            ("Default scripts  -sC", self.var_sc),
            ("Vuln scripts", self.var_vuln),
            ("Traceroute", self.var_traceroute),
            ("No DNS  -n", self.var_nodns),
            ("Reverse DNS  -R", self.var_rdns),
            ("Fragment  -f", self.var_fragment),
            ("Randomize hosts", self.var_randomize),
            ("Reason  --reason", self.var_reason),
            ("Deep info (HTTP/TLS/DNS)", self.var_deep),
        ]
        row1 = tk.Frame(inner, bg=BG_CARD)
        row1.pack(fill=tk.X, pady=(0, 1))
        row2 = tk.Frame(inner, bg=BG_CARD)
        row2.pack(fill=tk.X, pady=(0, 3))
        for i, (label, var) in enumerate(boxes):
            parent = row1 if i < 6 else row2
            tk.Checkbutton(parent, text=label, variable=var, font=self.F_SUB,
                           bg=BG_CARD, fg=TEXT, selectcolor="#1f2f45",
                           activebackground=BG_CARD, activeforeground=CYAN,
                           highlightthickness=0, bd=0, cursor="hand2",
                           command=self._update_cmd_preview).pack(
                side=tk.LEFT, padx=(0, 14))

        # ── ports row ──
        prow = tk.Frame(inner, bg=BG_CARD)
        prow.pack(fill=tk.X)
        tk.Label(prow, text="PORTS", font=self.F_LABEL, bg=BG_CARD, fg=MUTED).pack(
            side=tk.LEFT, padx=(0, 8))
        self.ports_var = tk.StringVar(value="top100")
        for val, label in [("top100", "Top 100"), ("top1000", "Top 1000"),
                           ("all", "All 65535"), ("custom", "Custom")]:
            tk.Radiobutton(prow, text=label, variable=self.ports_var, value=val,
                           font=self.F_SUB, bg=BG_CARD, fg=TEXT,
                           selectcolor="#1f2f45", activebackground=BG_CARD,
                           activeforeground=CYAN, highlightthickness=0, bd=0,
                           cursor="hand2", command=self._update_cmd_preview).pack(
                side=tk.LEFT, padx=(0, 10))

        self.custom_ports_entry = tk.Entry(prow, font=self.F_MONO_S, bg=BG_INPUT,
                                           fg=CYAN, insertbackground=CYAN,
                                           relief=tk.FLAT, width=22,
                                           highlightthickness=1,
                                           highlightbackground=BORDER,
                                           highlightcolor=ORANGE)
        self.custom_ports_entry.insert(0, "22,80,443,8000-8100")
        self.custom_ports_entry.pack(side=tk.LEFT, ipady=3, padx=(4, 14))
        self.custom_ports_entry.bind("<KeyRelease>", lambda e: self._update_cmd_preview())

        # ── advanced toggle ──
        adv_bar = tk.Frame(inner, bg=BG_CARD)
        adv_bar.pack(fill=tk.X, pady=(2, 0))
        self.adv_btn = tk.Button(adv_bar, text="▸ Advanced options", font=self.F_BTN,
                                 bg=BG_HOVER, fg=CYAN, relief=tk.FLAT, padx=10, pady=3,
                                 cursor="hand2", activebackground=BG_HOVER,
                                 activeforeground=CYAN, command=self._toggle_advanced)
        self.adv_btn.pack(side=tk.LEFT)

        self.adv_frame = tk.Frame(inner, bg=BG_CARD)
        fields = [
            ("Scripts (--script)", "scripts", "default,vuln"),
            ("Extra nmap args", "extra_args", "-v --reason"),
            ("Exclude hosts", "exclude", "192.168.1.5, 192.168.1.10"),
            ("Exclude ports", "exclude_ports", "80,443"),
            ("Min rate (--min-rate)", "min_rate", "1000"),
            ("Max retries", "max_retries", "2"),
            ("Host timeout", "host_timeout", "60s"),
            ("Decoys (-D)", "decoys", "RND:5"),
            ("Source port (-g)", "source_port", "53"),
            ("MTU (--mtu)", "mtu", "16"),
            ("Data length", "data_length", "32"),
            ("Spoof MAC", "spoof_mac", "0"),
        ]
        for i, (label, key, hint) in enumerate(fields):
            cell = tk.Frame(self.adv_frame, bg=BG_CARD)
            cell.grid(row=i // 4, column=i % 4, sticky="w", padx=(0, 12), pady=2)
            tk.Label(cell, text=label, font=self.F_SUB, bg=BG_CARD,
                     fg=MUTED).pack(anchor=tk.W)
            var = tk.StringVar()
            ent = tk.Entry(cell, textvariable=var, font=self.F_MONO_S, bg=BG_INPUT,
                           fg=CYAN, insertbackground=CYAN, relief=tk.FLAT, width=20,
                           highlightthickness=1, highlightbackground=BORDER,
                           highlightcolor=ORANGE)
            ent.pack(ipady=2)
            ent.bind("<KeyRelease>", lambda e: self._update_cmd_preview())
            self.adv_vars[key] = var

        # ── right side of the options card (was empty): NMAP command + target chips ──
        right_col = tk.Frame(body, bg=BG_CARD)
        right_col.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(16, 0))
        self._build_cmd_block(right_col)
        self._build_target_chips(right_col)

    def _toggle_advanced(self):
        if self._advanced_visible:
            self.adv_frame.pack_forget()
            self.adv_btn.config(text="▸ Advanced options")
            self._advanced_visible = False
        else:
            self.adv_frame.pack(fill=tk.X, pady=(6, 0))
            self.adv_btn.config(text="▾ Advanced options")
            self._advanced_visible = True

    # ── NMAP command line + target-type chips (right side of the options card) ──
    def _build_cmd_block(self, parent):
        """Bordered NMAP box — the whole command on ONE straight line."""
        box = tk.Frame(parent, bg=BG_INPUT, highlightbackground=BORDER,
                       highlightthickness=1)
        box.pack(fill=tk.X)

        tk.Label(box, text="NMAP", font=self.F_LABEL, bg=ORANGE, fg="#140a00",
                 padx=8, pady=1).pack(side=tk.LEFT, padx=(6, 8), pady=5)

        self.cmd_var = tk.StringVar(value="")
        self.cmd_text = tk.Text(box, height=1, width=20, wrap="none",
                                font=self.F_MONO_S, bg=BG_INPUT, fg=CYAN,
                                relief=tk.FLAT, highlightthickness=0, bd=0,
                                state=tk.DISABLED, cursor="xterm", padx=0, pady=0)
        self.cmd_text.pack(side=tk.LEFT, fill=tk.X, expand=True, pady=6)

        b_copy = tk.Button(box, text="Copy", font=self.F_SUB, bg=BG_HOVER, fg=CYAN,
                           relief=tk.FLAT, padx=8, pady=1, cursor="hand2",
                           command=self._copy_cmd)
        b_copy.pack(side=tk.RIGHT, padx=(6, 6), pady=4)
        self._hover(b_copy, BG_HOVER, "#203040")

    def _build_target_chips(self, parent):
        """Bordered TARGET TYPE box — 4 x 2 grid of equal-width buttons."""
        box = tk.Frame(parent, bg=BG_INPUT, highlightbackground=BORDER,
                       highlightthickness=1)
        box.pack(fill=tk.X, pady=(4, 0))

        tk.Label(box, text="TARGET TYPE", font=self.F_LABEL, bg=BG_INPUT,
                 fg=MUTED).grid(row=0, column=0, columnspan=4, sticky="w",
                                padx=8, pady=(4, 0))

        for i, (label, example) in enumerate(TARGET_CHIPS):
            b = tk.Button(box, text=label, font=self.F_SUB, bg=BG_HOVER, fg=TEXT,
                          relief=tk.FLAT, padx=8, pady=2, cursor="hand2",
                          activebackground=BG_HOVER, activeforeground=CYAN,
                          command=lambda ex=example, lb=label: self._target_chip(lb, ex))
            b.grid(row=1 + i // 4, column=i % 4, sticky="ew", padx=4, pady=3)

        for c in range(4):
            box.grid_columnconfigure(c, weight=1, uniform="chips")

    def _update_cmd_preview(self):
        """Show the exact nmap command the current options would run."""
        try:
            target = self.target_entry.get().strip() or "<target>"
            args = build_nmap_args(target, self._collect_opts())
            if nmap_available():
                cmd = "nmap " + " ".join(args)
            else:
                cmd = "(built-in scanner — nmap not installed)  " + " ".join(args)
            self.cmd_var.set(cmd)
            try:
                self.cmd_text.configure(state=tk.NORMAL)
                self.cmd_text.delete("1.0", tk.END)
                self.cmd_text.insert("1.0", cmd)
                self.cmd_text.configure(state=tk.DISABLED)
            except Exception:
                pass
        except Exception:
            pass

    def _copy_cmd(self):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.cmd_var.get())
            self._set_status("nmap command copied")
        except Exception:
            pass

    # ── output area ──
    def _build_output(self):
        paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, bg=BG, sashwidth=5,
                               sashrelief=tk.FLAT, sashpad=0, handlesize=0, bd=0)
        paned.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 2))

        # LEFT — raw output card
        left, lbody = self._card(paned, ORANGE)
        hdr = tk.Frame(lbody, bg=BG_CARD)
        hdr.pack(fill=tk.X, padx=10, pady=(4, 0))
        tk.Label(hdr, text="RAW OUTPUT", font=self.F_LABEL, bg=BG_CARD,
                 fg=ORANGE).pack(side=tk.LEFT)
        tk.Label(hdr, text="● live", font=self.F_SUB, bg=BG_CARD,
                 fg=DIM).pack(side=tk.RIGHT)
        tk.Button(hdr, text="Copy", font=self.F_SUB, bg=BG_HOVER, fg=CYAN,
                  relief=tk.FLAT, padx=6, pady=1, cursor="hand2",
                  command=self._copy_raw).pack(side=tk.RIGHT, padx=(0, 6))

        self.raw_text = scrolledtext.ScrolledText(
            lbody, font=self.F_MONO, bg=BG_INPUT, fg="#cfe3f5",
            insertbackground=CYAN, relief=tk.FLAT, wrap=tk.NONE,
            padx=8, pady=6, state=tk.DISABLED, highlightthickness=0, bd=0)
        self.raw_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=(2, 4))
        paned.add(left, minsize=300)

        # RIGHT — notebook
        right, rbody = self._card(paned, CYAN)
        self.nb = ttk.Notebook(rbody)
        self.nb.pack(fill=tk.BOTH, expand=True, padx=3, pady=2)

        f_sum = tk.Frame(self.nb, bg=BG_CARD)
        self.summary_text = scrolledtext.ScrolledText(
            f_sum, font=self.F_MONO, bg=BG_INPUT, fg=TEXT, insertbackground=CYAN,
            relief=tk.FLAT, wrap=tk.WORD, padx=8, pady=6, state=tk.DISABLED,
            highlightthickness=0, bd=0)
        self.summary_text.pack(fill=tk.BOTH, expand=True)
        self.nb.add(f_sum, text="  Summary  ")

        f_ports = tk.Frame(self.nb, bg=BG_CARD)
        cols = ("host", "port", "proto", "state", "service", "version")
        self.ports_tree = ttk.Treeview(f_ports, columns=cols, show="headings")
        for c, w in zip(cols, (140, 60, 55, 80, 110, 260)):
            self.ports_tree.heading(c, text=c.upper())
            self.ports_tree.column(c, width=w, anchor=tk.W)
        vsb = ttk.Scrollbar(f_ports, orient="vertical", command=self.ports_tree.yview)
        self.ports_tree.configure(yscrollcommand=vsb.set)
        self.ports_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.ports_tree.tag_configure("open", foreground=GREEN)
        self.ports_tree.tag_configure("filtered", foreground=AMBER)
        self.ports_tree.tag_configure("closed", foreground=DIM)
        self.ports_tree.tag_configure("odd", background="#0d141d")
        self.ports_tree.tag_configure("even", background=BG_INPUT)
        self.nb.add(f_ports, text="  Ports  ")

        f_extra = tk.Frame(self.nb, bg=BG_CARD)
        self.extra_text = scrolledtext.ScrolledText(
            f_extra, font=self.F_MONO, bg=BG_INPUT, fg=TEXT, insertbackground=CYAN,
            relief=tk.FLAT, wrap=tk.WORD, padx=8, pady=6, state=tk.DISABLED,
            highlightthickness=0, bd=0)
        self.extra_text.pack(fill=tk.BOTH, expand=True)
        self.nb.add(f_extra, text="  Extra  ")

        f_vuln = tk.Frame(self.nb, bg=BG_CARD)
        self.vuln_text = scrolledtext.ScrolledText(
            f_vuln, font=self.F_MONO, bg=BG_INPUT, fg=TEXT, insertbackground=CYAN,
            relief=tk.FLAT, wrap=tk.WORD, padx=8, pady=6, state=tk.DISABLED,
            highlightthickness=0, bd=0)
        self.vuln_text.pack(fill=tk.BOTH, expand=True)
        self.nb.add(f_vuln, text="  Vulns  ")

        for w in (self.summary_text, self.extra_text, self.vuln_text):
            self._init_report_tags(w)

        paned.add(right, minsize=380)

    # ── status bar ──
    def _build_status(self):
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill=tk.X, padx=16, pady=(0, 4))
        self.status_label = tk.Label(bar, text="● ready", font=self.F_MONO_S,
                                     bg=BG, fg=GREEN)
        self.status_label.pack(side=tk.LEFT)

        # snapshot label (filled only when the PROGRESS button is clicked)
        self.progress_label = tk.Label(bar, text="", font=self.F_MONO_S,
                                       bg=BG, fg=CYAN)
        self.progress_label.pack(side=tk.RIGHT)

        self.progress_btn = tk.Button(bar, text="PROGRESS", font=self.F_SUB,
                                      bg=BG_HOVER, fg=CYAN, relief=tk.FLAT,
                                      padx=8, pady=1, cursor="hand2",
                                      command=self._show_progress)
        self.progress_btn.pack(side=tk.RIGHT, padx=(0, 8))
        self._hover(self.progress_btn, BG_HOVER, "#203040")

        tk.Label(bar, text="Enter = scan   ·   Esc = stop",
                 font=self.F_SUB, bg=BG, fg=DIM).pack(side=tk.RIGHT, padx=(0, 10))

    def _show_progress(self):
        """Show a snapshot of the scan progress — only when the button is clicked."""
        if not self.running:
            self.progress_label.config(text="no scan running")
            return
        el = int(time.time() - (self._scan_start or time.time()))
        txt = f"⏱ {el // 60}:{el % 60:02d}"
        if self._last_progress:
            pct, eta = self._last_progress
            txt = f"{pct:.0f}% · " + txt
            if eta:
                txt += f" · ETA {eta}"
        else:
            txt = "… " + txt
        self.progress_label.config(text=txt)

    # ── helpers ──
    def _set_status(self, text):
        self.status_label.config(text="● " + text)

    def _set_text(self, widget, text):
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert("1.0", text)
        widget.configure(state=tk.DISABLED)

    # ── coloured report (tags) — important parts stand out ──
    REPORT_TAGS = {
        "r_rule": (DIM, False),
        "r_key": (ORANGE, True),
        "r_host": (CYAN, True),
        "r_high": (RED, True),
        "r_critical": (RED, True),
        "r_medium": (AMBER, True),
        "r_low": (CYAN, False),
        "r_info": (MUTED, False),
        "r_open": (GREEN, False),
        "r_filtered": (AMBER, False),
        "r_closed": (DIM, False),
        "r_confirmed": (GREEN, False),
        "r_what": (TEXT, False),
        "r_how": (VIOLET, False),
        "r_fix": (GREEN, False),
    }

    def _init_report_tags(self, widget):
        """Configure the colour tags used by _set_report."""
        try:
            for name, (colour, bold) in self.REPORT_TAGS.items():
                font = (self.F_MONO[0], self.F_MONO[1], "bold") if bold else self.F_MONO
                widget.tag_configure(name, foreground=colour, font=font)
        except Exception:
            pass

    def _set_report(self, widget, text):
        """Insert text with colours — hosts, severities, ports stand out."""
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        for line in text.splitlines(True):
            tag = report_line_tag(line.rstrip("\n"))
            if tag:
                widget.insert(tk.END, line, tag)
            else:
                widget.insert(tk.END, line)
        widget.configure(state=tk.DISABLED)

    def _append_raw(self, text):
        self.raw_text.configure(state=tk.NORMAL)
        self.raw_text.insert(tk.END, text)
        self.raw_text.see(tk.END)
        self.raw_text.configure(state=tk.DISABLED)

    def _copy_raw(self):
        content = self.raw_text.get("1.0", tk.END)
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        self._set_status("raw output copied")

    # ── collect options ──
    def _scan_type_value(self):
        try:
            return SCAN_TYPE_KEYS[SCAN_TYPES.index(self.scan_type_var.get())]
        except ValueError:
            return "auto"

    def _discovery_value(self):
        try:
            return DISCOVERY_KEYS[DISCOVERY_TYPES.index(self.discovery_var.get())]
        except ValueError:
            return "default"

    def _collect_opts(self):
        o = {
            "scan_type": self._scan_type_value(),
            "discovery": self._discovery_value(),
            "ports": self.ports_var.get(),
            "custom_ports": self.custom_ports_entry.get().strip(),
            "timing": self.timing_var.get(),
            "sv": self.var_sv.get(), "osd": self.var_osd.get(), "sc": self.var_sc.get(),
            "vuln": self.var_vuln.get(), "traceroute": self.var_traceroute.get(),
            "nodns": self.var_nodns.get(), "rdns": self.var_rdns.get(),
            "fragment": self.var_fragment.get(), "randomize": self.var_randomize.get(),
            "reason": self.var_reason.get(), "deep": self.var_deep.get(),
            "version_intensity": ("" if self.intensity_var.get() == "default"
                                  else self.intensity_var.get()),
        }
        for k, var in self.adv_vars.items():
            o[k] = var.get().strip()
        return o

    # ── scan control ──
    def _start_scan(self):
        if self.running:
            return
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning(
                "No target",
                "Enter a domain, IP, subnet, range or list.\n"
                "e.g. example.com · 192.168.1.1 · 192.168.1.0/24 · 192.168.1.1-50")
            return
        kind = classify_target(target)
        if kind == "file":
            path = target[5:] if target.startswith("file:") else target
            if not os.path.isfile(path):
                messagebox.showwarning("Target problem", f"File not found: {path}")
                return
        elif kind == "range" and not _expand_range(target):
            messagebox.showwarning("Target problem",
                                   "Could not understand the range (use 192.168.1.1-50)")
            return
        opts = self._collect_opts()
        self.running = True
        self.stop_event.clear()
        self.scan_btn.config(state=tk.DISABLED, text="…  SCANNING")
        self.stop_btn.config(state=tk.NORMAL)
        self._set_text(self.summary_text, "")
        self._set_text(self.extra_text, "")
        self._set_text(self.vuln_text, "")
        self.raw_text.configure(state=tk.NORMAL)
        self.raw_text.delete("1.0", tk.END)
        self.raw_text.configure(state=tk.DISABLED)
        try:
            self.ports_tree.delete(*self.ports_tree.get_children())
        except Exception:
            pass
        self._set_status("starting...")
        self._scan_start = time.time()
        self._last_progress = None
        self.progress_label.config(text="")
        if not self._polling:
            self._polling = True
            self.root.after(60, self._poll)
        t = threading.Thread(target=self._worker, args=(target, opts), daemon=True)
        t.start()

    def _stop_scan(self):
        self.stop_event.set()
        try:
            if self.proc is not None:
                self.proc.kill()
        except Exception:
            pass
        self._set_status("stopping...")

    def _lookup(self):
        """DNS / WHOIS lookup only — no port scan."""
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning("No target", "Type a domain or IP first.")
            return
        self._set_status("looking up DNS / WHOIS ...")

        def worker():
            info = resolve_target(target)
            extras = {"dns": {}, "http": [], "tls": [], "banners": [],
                      "whois": "", "ports": []}
            try:
                if info.get("type") == "hostname":
                    extras["dns"] = dns_lookup(target)
                    extras["whois"] = whois_lookup(target)
                elif info.get("type") == "ip" and info.get("reverse"):
                    extras["dns"] = {"PTR": [info["reverse"]]}
            except Exception:
                pass
            self.q.put(("lookup_done", extras))

        if not self._polling:
            self._polling = True
            self.root.after(60, self._poll)
        threading.Thread(target=worker, daemon=True).start()

    def _clear(self):
        self.target_entry.delete(0, tk.END)
        self.raw_text.configure(state=tk.NORMAL)
        self.raw_text.delete("1.0", tk.END)
        self.raw_text.configure(state=tk.DISABLED)
        self._set_report(self.summary_text, WELCOME_TEXT)
        self._set_text(self.extra_text, "")
        self._set_text(self.vuln_text, "")
        try:
            self.ports_tree.delete(*self.ports_tree.get_children())
        except Exception:
            pass
        self.resolved_label.config(text="◈ resolved: —")
        self._update_detect()
        self.last_result = None
        try:
            self.progress_label.config(text="")
        except Exception:
            pass
        self._set_status("ready")

    # ── worker ──
    def _worker(self, target, opts):
        try:
            self.q.put(("status", "resolving target..."))
            info = resolve_target(target)
            if info.get("error"):
                self.q.put(("error", info["error"]))
                return
            self.q.put(("resolved", info))

            def _line_cb(l):
                pr = parse_nmap_progress(l)
                if pr:
                    self.q.put(("progress", pr))
                    return                    # don't fill the raw pane with timings
                if is_nmap_stats_line(l):
                    return
                self.q.put(("line", l))

            if nmap_available():
                self.q.put(("status", "running nmap..."))
                raw, xml, rc, cmd = run_nmap(
                    target, opts,
                    on_line=_line_cb,
                    stop_event=self.stop_event,
                    on_proc=self._set_proc)
                hosts = parse_nmap_xml(xml) if (xml or "").strip() else []
                if not hosts:
                    hosts = parse_nmap_text(raw)

                # Auto retry with -Pn if the host looks down (ping blocked)
                if (not hosts or all(h.get("state") == "down" for h in hosts)) \
                        and (opts.get("discovery") or "default") != "pn" \
                        and not self.stop_event.is_set():
                    self.q.put(("status", "host looks down — retrying with -Pn (skip ping)..."))
                    opts2 = dict(opts)
                    opts2["discovery"] = "pn"
                    raw2, xml2, rc2, cmd2 = run_nmap(
                        target, opts2,
                        on_line=_line_cb,
                        stop_event=self.stop_event,
                        on_proc=self._set_proc)
                    raw += "\n--- auto-retry with -Pn ---\n" + raw2
                    hosts = parse_nmap_xml(xml2) if (xml2 or "").strip() else []
                    if not hosts:
                        hosts = parse_nmap_text(raw2)
            else:
                self.q.put(("status", "nmap not found — using built-in scanner..."))
                hosts = python_fallback_scan(
                    target, info, opts,
                    on_line=lambda l: self.q.put(("line", l)),
                    stop_event=self.stop_event,
                    on_progress=lambda pct, eta="": self.q.put(("progress", (pct, eta))))
                raw = "(built-in scanner — nmap is not installed)\n"

            # ── stage 1: raw output + parsed result → show immediately ──
            self.q.put(("parsed", {"target": target, "info": info, "hosts": hosts,
                                    "extras": {}, "vulns": [], "raw": raw}))

            if self.stop_event.is_set():
                self.q.put(("status", "stopped"))
                self.q.put(("done", {"target": target, "info": info, "hosts": hosts,
                                     "extras": {}, "vulns": [], "raw": raw}))
                return

            # ── stage 2: extra probes → Extra tab updates when ready ──
            extras = {}
            if opts.get("deep"):
                self.q.put(("status", "extra info (HTTP / TLS / banner / DNS)..."))
                extras = collect_extras(target, info, hosts, stop_event=self.stop_event)
                self.q.put(("extras", extras))

            # ── stage 3: vulnerability check → Vulns tab ──
            self.q.put(("status", "checking vulnerabilities..."))
            vulns = analyze_vulnerabilities(hosts, stop_event=self.stop_event)

            self.q.put(("done", {"target": target, "info": info, "hosts": hosts,
                                 "extras": extras, "vulns": vulns, "raw": raw}))
        except Exception as e:
            self.q.put(("error", f"{type(e).__name__}: {e}"))

    def _set_proc(self, proc):
        self.proc = proc

    # ── queue poll (runs only while a scan is active — idle = 0% CPU) ──
    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "line":
                    self._append_raw(payload)
                elif kind == "progress":
                    try:
                        self._last_progress = payload
                    except Exception:
                        pass
                elif kind == "parsed":
                    self._on_parsed(payload)
                elif kind == "extras":
                    self._on_extras(payload)
                elif kind == "resolved":
                    txt = "◈ " + (payload.get("detail") or "target")
                    ips = payload.get("ips") or []
                    if ips:
                        txt += "  →  " + ", ".join(ips[:6])
                        if len(ips) > 6:
                            txt += " …"
                    if payload.get("reverse"):
                        txt += f"   (PTR: {payload['reverse']})"
                    self.resolved_label.config(text=txt)
                elif kind == "status":
                    self._set_status(payload)
                elif kind == "lookup_done":
                    self._set_report(self.extra_text, build_extra_text({"extras": payload}))
                    self._set_status("lookup done — see the Extra tab")
                    if not self.running:
                        self._polling = False
                    try:
                        self.nb.select(2)
                    except Exception:
                        pass
                elif kind == "error":
                    self._on_error(payload)
                elif kind == "done":
                    self._on_done(payload)
        except queue.Empty:
            pass
        if self._polling:
            self.root.after(120, self._poll)

    def _on_error(self, msg):
        self.running = False
        self._polling = False
        self.scan_btn.config(state=tk.NORMAL, text="⚡  SCAN")
        self.stop_btn.config(state=tk.DISABLED)
        self._set_status("error: " + msg)
        self._append_raw("\n[ERROR] " + msg + "\n")

    def _fill_ports_tree(self, result):
        """Fill the Ports table (zebra rows + state colours). Returns open count."""
        try:
            self.ports_tree.delete(*self.ports_tree.get_children())
        except Exception:
            pass
        open_count = 0
        row = 0
        for h in result.get("hosts", []):
            for p in h.get("ports", []):
                st = (p.get("state") or "").lower()
                if st in ("open", "open|filtered", "filtered"):
                    if st == "open":
                        open_count += 1
                        tag = "open"
                    elif "filtered" in st:
                        tag = "filtered"
                    else:
                        tag = "closed"
                    ver = " ".join(x for x in (p.get("product"), p.get("version"),
                                               p.get("extrainfo")) if x)
                    tags = (tag, "odd" if row % 2 else "even")
                    self.ports_tree.insert("", tk.END, values=(
                        h.get("ip"), p.get("port"), p.get("proto"), p.get("state"),
                        p.get("service"), ver), tags=tags)
                    row += 1
        return open_count

    # ── staged results: summary first → extras → vulns ──
    def _on_parsed(self, result):
        """Stage 1 — raw output + summary + ports table are ready."""
        self.last_result = result
        self._set_report(self.summary_text, build_summary(result))
        self._fill_ports_tree(result)
        self._set_report(self.extra_text, "")
        self._set_report(self.vuln_text, "")
        self._set_status("summary ready — collecting extra info / vulnerabilities...")

    def _on_extras(self, extras):
        """Stage 2 — extra probes finished."""
        if self.last_result is not None:
            self.last_result["extras"] = extras
        self._set_report(self.extra_text, build_extra_text({"extras": extras}))
        self._set_status("extra info ready — checking vulnerabilities...")

    def _on_done(self, result):
        self.running = False
        self._polling = False
        self.scan_btn.config(state=tk.NORMAL, text="⚡  SCAN")
        self.stop_btn.config(state=tk.DISABLED)
        self.last_result = result

        self._set_report(self.summary_text, build_summary(result))
        open_count = self._fill_ports_tree(result)
        self._set_report(self.extra_text, build_extra_text(result))

        vulns = result.get("vulns") or []
        self._set_report(self.vuln_text, build_vulns_tab(result))

        try:
            self.nb.select(0)
        except Exception:
            pass
        extra_txt = f" · {len(vulns)} vuln finding(s)" if vulns else ""
        high = sum(1 for f in vulns if f.get("severity") in ("critical", "high"))
        if high:
            extra_txt += f" ({high} HIGH)"
        self._set_status(f"done — {len(result.get('hosts', []))} host(s), "
                         f"{open_count} open port(s){extra_txt}")

    # ── export ──
    def _export(self):
        if not self.last_result:
            messagebox.showinfo("Nothing to export", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(
            title="Export scan results", defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("Text", "*.txt")])
        if not path:
            return
        try:
            if path.lower().endswith(".json"):
                data = {
                    "tool": APP_NAME, "version": VERSION,
                    "target": self.last_result.get("target"),
                    "info": self.last_result.get("info"),
                    "hosts": self.last_result.get("hosts"),
                    "extras": self.last_result.get("extras"),
                    "vulns": self.last_result.get("vulns") or [],
                }
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(build_summary(self.last_result))
                    f.write("\n\n" + build_extra_text(self.last_result))
                    f.write("\n\n" + build_vuln_text(self.last_result.get("vulns") or []))
                    f.write("\n\n=== RAW ===\n" + (self.last_result.get("raw") or ""))
            self._set_status("saved: " + os.path.basename(path))
        except Exception as e:
            messagebox.showerror("Export error", str(e))


# ===========================================================================
# COLLECT EXTRAS
# ===========================================================================

def collect_extras(target: str, info: dict, hosts: list, stop_event=None) -> dict:
    """Gather everything nmap doesn't give: DNS, HTTP, TLS, banners, whois, notes.

    All probes run in parallel (thread pool) with short timeouts so this
    stays fast even when many ports are open.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    extras = {"dns": {}, "http": [], "tls": [], "banners": [], "whois": "", "ports": []}

    tasks = []
    for h in hosts:
        if h.get("state") != "up":
            continue
        ip = h.get("ip")
        if not ip:
            continue
        for p in h.get("ports", []):
            if p.get("state") != "open":
                continue
            port = p["port"]
            svc_name = (p.get("service") or "").lower()
            is_http = port in HTTP_PORTS or svc_name in ("http", "https",
                                                         "http-alt", "http-proxy")
            is_tls = port in TLS_PORTS or svc_name in ("https", "ssl/http", "https-alt")
            tasks.append((ip, port, is_http, is_tls))
            nm, risk, desc = explain_port(port, p.get("service", ""))
            extras["ports"].append({"ip": ip, "port": port,
                                    "proto": p.get("proto", "tcp"),
                                    "name": nm, "risk": risk, "desc": desc})

    def do_http(ip, port):
        return ("http", ip, port, http_probe(ip, port, timeout=2.5))

    def do_tls(ip, port):
        return ("tls", ip, port, tls_cert_info(ip, port, timeout=2.5))

    def do_banner(ip, port):
        return ("banner", ip, port, banner_grab(ip, port, timeout=1.2))

    def do_dns():
        return ("dns", None, None, dns_lookup(target))

    def do_whois():
        return ("whois", None, None, whois_lookup(target))

    jobs = []
    try:
        with ThreadPoolExecutor(max_workers=16) as ex:
            if info.get("type") == "hostname":
                jobs.append(ex.submit(do_dns))
                jobs.append(ex.submit(do_whois))
            for ip, port, is_http, is_tls in tasks:
                if stop_event is not None and stop_event.is_set():
                    break
                if is_http:
                    jobs.append(ex.submit(do_http, ip, port))
                if is_tls:
                    jobs.append(ex.submit(do_tls, ip, port))
                if not is_http:      # HTTP probe already gives a banner-like answer
                    jobs.append(ex.submit(do_banner, ip, port))

            for fut in as_completed(jobs):
                try:
                    kind, ip, port, res = fut.result()
                except Exception:
                    continue
                if not res:
                    continue
                if kind == "http":
                    extras["http"].append({"ip": ip, "port": port, **res})
                elif kind == "tls":
                    extras["tls"].append({"ip": ip, "port": port, **res})
                elif kind == "banner":
                    extras["banners"].append({"ip": ip, "port": port, "banner": res})
                elif kind == "dns":
                    extras["dns"] = res
                elif kind == "whois":
                    extras["whois"] = res
    except Exception:
        pass

    return extras


# ===========================================================================
# CLI
# ===========================================================================

def preset_to_opts(name: str) -> dict:
    p = PRESETS.get(name)
    if not p:
        for k in PRESETS:
            if name.lower() in k.lower():
                p = PRESETS[k]
                break
    opts = default_opts()
    if p:
        for k, v in p.items():
            if k != "desc":
                opts[k] = v
    return opts


def run_cli(target: str, preset: str = "⚡ Quick Scan", json_out: str = None):
    print(f"{APP_NAME} v{VERSION}")
    print("=" * 60)
    info = resolve_target(target)
    if info.get("error"):
        print("ERROR:", info["error"])
        return
    print(f"Target : {target}")
    print(f"IP(s)  : {', '.join(info.get('ips', []))}")
    if info.get("detail"):
        print(f"Detail : {info['detail']}")
    if info.get("reverse"):
        print(f"PTR    : {info['reverse']}")
    print("=" * 60)

    opts = preset_to_opts(preset)
    if nmap_available():
        raw, xml, rc, cmd = run_nmap(target, opts, on_line=lambda l: print(l, end=""))
        hosts = parse_nmap_xml(xml) if xml.strip() else []
        if not hosts:
            hosts = parse_nmap_text(raw)
        if (not hosts or all(h.get("state") == "down" for h in hosts)) \
                and (opts.get("discovery") or "default") != "pn":
            print("\n[auto] host looks down — retrying with -Pn ...")
            opts["discovery"] = "pn"
            raw, xml, rc, cmd = run_nmap(target, opts, on_line=lambda l: print(l, end=""))
            hosts = parse_nmap_xml(xml) if xml.strip() else parse_nmap_text(raw)
    else:
        print("[builtin] nmap not found — using built-in scanner")
        hosts = python_fallback_scan(target, info, opts, on_line=lambda l: print(l, end=""))
        raw = ""

    extras = collect_extras(target, info, hosts) if opts.get("deep") else {}
    vulns = analyze_vulnerabilities(hosts)
    result = {"target": target, "info": info, "hosts": hosts, "extras": extras,
              "vulns": vulns, "raw": raw}
    print("\n" + "=" * 60)
    print(build_summary(result))
    print("=" * 60)
    print(build_extra_text(result))
    print("=" * 60)
    print(build_vulns_tab(result))

    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump({"target": target, "info": info, "hosts": hosts,
                       "extras": extras, "vulns": vulns}, f, indent=2)
        print(f"\nSaved JSON to {json_out}")


def launch_gui():
    root = tk.Tk()
    Scanner404GUI(root)
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(
        prog="404scanner",
        description="404 SCANNER — smart network scanner (Nmap front-end + extras)")
    parser.add_argument("target", nargs="?", help="domain, IP or subnet to scan")
    parser.add_argument("--cli", action="store_true", help="run in terminal mode (no GUI)")
    parser.add_argument("--preset", default="⚡ Quick Scan", help="preset name (e.g. 'Quick Scan')")
    parser.add_argument("--json", dest="json_out", default=None, help="write JSON results to file")
    parser.add_argument("--version", action="store_true", help="show version")

    args = parser.parse_args()

    if args.version:
        print(f"{APP_NAME} v{VERSION}")
        return

    if args.cli and args.target:
        run_cli(args.target, args.preset, args.json_out)
        return

    if not HAS_TKINTER:
        print("tkinter is not available. Use: 404scanner --cli <target>")
        return

    launch_gui()


if __name__ == "__main__":
    main()
