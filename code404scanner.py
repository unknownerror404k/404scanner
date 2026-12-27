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
VERSION = "2.0"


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


def run_nmap(target: str, opts: dict, on_line=None, stop_event=None, on_proc=None):
    """Run nmap with XML output to a temp file.

    Returns (raw_text, xml_text, returncode, cmd).
    """
    nmap = nmap_available()
    if not nmap:
        raise RuntimeError("nmap not found")

    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="404scan_")
    os.close(fd)

    cmd = [nmap] + build_nmap_args(target, opts) + ["-oX", xml_path]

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
            raw.append(line)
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
                     threads: int = 300, on_line=None, stop_event=None) -> list:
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
                         on_line=None, stop_event=None):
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
        for ip in ips:
            if stop_event is not None and stop_event.is_set():
                break
            say(f"[builtin] checking {ip} ...\n")
            found = tcp_connect_scan(ip, probe_ports, timeout=0.5,
                                     threads=min(6, len(probe_ports)),
                                     stop_event=stop_event)
            if found:
                hosts.append({"ip": ip, "hostnames": [], "state": "up",
                              "ports": [], "os": []})
        return hosts

    ports = ports_from_opts(opts)
    say(f"[builtin] scanning {len(ips)} host(s) x {len(ports)} ports\n")
    for ip in ips:
        if stop_event is not None and stop_event.is_set():
            break
        say(f"[builtin] scanning {ip} ...\n")
        openp = tcp_connect_scan(ip, ports, on_line=say, stop_event=stop_event)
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
    "Right panel = Summary · Ports · Extra\n"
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
        "desc": "Runs Nmap's vuln scripts. Slow and noisy.",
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
        root.minsize(1040, 720)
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

        self._fonts()
        self._style()
        self._build_header()
        self._build_target_card()
        self._build_preset_chips()
        self._build_options()
        self._build_output()
        self._build_status()

        self._apply_preset(self.preset_var.get())
        self._set_text(self.summary_text, WELCOME_TEXT)
        self.root.bind("<Escape>", lambda e: self._stop_scan())

    # ── fonts (picked once; fall back to whatever the system has) ──
    def _fonts(self):
        mono = _pick_family(["JetBrains Mono", "Cascadia Mono", "Consolas",
                             "DejaVu Sans Mono", "Liberation Mono", "Courier New"])
        ui = _pick_family(["Segoe UI", "Noto Sans", "DejaVu Sans",
                           "Liberation Sans", "Helvetica"])
        self.F_TITLE = (ui, 22, "bold")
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

    # ── header ──
    def _build_header(self):
        h = tk.Frame(self.root, bg=BG)
        h.pack(fill=tk.X, padx=16, pady=(10, 4))

        left = tk.Frame(h, bg=BG)
        left.pack(side=tk.LEFT)
        row = tk.Frame(left, bg=BG)
        row.pack(anchor=tk.W)
        tk.Label(row, text="404", font=self.F_TITLE, bg=BG, fg=ORANGE).pack(side=tk.LEFT)
        tk.Label(row, text="SCANNER", font=self.F_TITLE, bg=BG, fg=TEXT).pack(
            side=tk.LEFT, padx=(6, 0))
        tk.Label(left, text="network intelligence console", font=self.F_SUB,
                 bg=BG, fg=MUTED).pack(anchor=tk.W)

        right = tk.Frame(h, bg=BG)
        right.pack(side=tk.RIGHT)
        eng = ("NMAP " + nmap_version()) if nmap_available() else "BUILT-IN ENGINE"
        tk.Label(right, text="● " + eng, font=self.F_LABEL, bg=BG_CARD, fg=CYAN,
                 padx=10, pady=4).pack(anchor=tk.E)
        tk.Label(right, text=f"v{VERSION} · zero-animation UI", font=self.F_SUB,
                 bg=BG, fg=DIM).pack(anchor=tk.E)

        tk.Frame(self.root, bg=ORANGE, height=2).pack(fill=tk.X, padx=16, pady=(6, 0))

    # ── target card ──
    def _build_target_card(self):
        card = tk.Frame(self.root, bg=BG_CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        card.pack(fill=tk.X, padx=16, pady=(10, 6))

        inner = tk.Frame(card, bg=BG_CARD)
        inner.pack(fill=tk.X, padx=12, pady=(10, 4))

        tk.Label(inner, text="TARGET", font=self.F_LABEL, bg=BG_CARD, fg=MUTED).pack(
            side=tk.LEFT, padx=(0, 8))

        self.target_entry = tk.Entry(inner, font=self.F_MONO, bg=BG_INPUT, fg=CYAN,
                                     insertbackground=CYAN, relief=tk.FLAT, width=44,
                                     highlightthickness=1, highlightbackground=BORDER,
                                     highlightcolor=ORANGE)
        self.target_entry.insert(0, "example.com")
        self.target_entry.pack(side=tk.LEFT, ipady=6, padx=(0, 10))
        self.target_entry.bind("<Return>", lambda e: self._start_scan())
        self.target_entry.bind("<KeyRelease>", lambda e: self._update_detect())

        self.scan_btn = tk.Button(inner, text="⚡  SCAN", font=self.F_BTN_BIG, bg=ORANGE,
                                  fg="#140a00", relief=tk.FLAT, padx=20, pady=6,
                                  activebackground=ORANGE_HI, activeforeground="#140a00",
                                  cursor="hand2", command=self._start_scan)
        self.scan_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.stop_btn = tk.Button(inner, text="■ STOP", font=self.F_BTN, bg=BG_HOVER,
                                  fg=RED, relief=tk.FLAT, padx=14, pady=6,
                                  activebackground="#2a1620", activeforeground=RED,
                                  cursor="hand2", command=self._stop_scan,
                                  state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(inner, text="Export", font=self.F_BTN, bg=BG_HOVER, fg=CYAN,
                  relief=tk.FLAT, padx=14, pady=6, activebackground="#203040",
                  cursor="hand2", command=self._export).pack(side=tk.RIGHT, padx=(6, 0))

        tk.Button(inner, text="Lookup", font=self.F_BTN, bg=BG_HOVER, fg=VIOLET,
                  relief=tk.FLAT, padx=14, pady=6, activebackground="#203040",
                  cursor="hand2", command=self._lookup).pack(side=tk.RIGHT, padx=(6, 0))

        tk.Button(inner, text="Clear", font=self.F_BTN, bg=BG_HOVER, fg=MUTED,
                  relief=tk.FLAT, padx=14, pady=6, activebackground="#203040",
                  cursor="hand2", command=self._clear).pack(side=tk.RIGHT)

        # ── target-type chips ──
        chips = tk.Frame(card, bg=BG_CARD)
        chips.pack(fill=tk.X, padx=12, pady=(0, 4))
        tk.Label(chips, text="TARGET TYPE", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 8))
        for label, example in TARGET_CHIPS:
            tk.Button(chips, text=label, font=self.F_SUB, bg=BG_HOVER, fg=TEXT,
                      relief=tk.FLAT, padx=8, pady=2, cursor="hand2",
                      activebackground=BG_HOVER, activeforeground=CYAN,
                      command=lambda ex=example, lb=label: self._target_chip(lb, ex)
                      ).pack(side=tk.LEFT, padx=(0, 4))

        # ── live detection line ──
        self.detect_label = tk.Label(
            card, text="◈ type a domain, IP, subnet, range or list",
            font=self.F_MONO_S, bg=BG_CARD, fg=MUTED, anchor=tk.W)
        self.detect_label.pack(fill=tk.X, padx=14, pady=(0, 2))

        self.resolved_label = tk.Label(card, text="◈ resolved: —", font=self.F_MONO_S,
                                       bg=BG_CARD, fg=MUTED, anchor=tk.W)
        self.resolved_label.pack(fill=tk.X, padx=14, pady=(0, 8))

    def _update_detect(self):
        t = self.target_entry.get().strip()
        try:
            d = describe_target(t)
        except Exception:
            d = ""
        self.detect_label.config(text="◈ " + d)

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
        bar.pack(fill=tk.X, padx=16, pady=(0, 4))

        tk.Label(bar, text="PRESET", font=self.F_LABEL, bg=BG, fg=MUTED).pack(
            side=tk.LEFT, padx=(0, 8))

        self.preset_var = tk.StringVar(value=list(PRESETS.keys())[0])
        for name in PRESETS:
            b = tk.Button(bar, text=PRESET_SHORT.get(name, name), font=self.F_BTN,
                          bg=BG_CARD, fg=MUTED, relief=tk.FLAT, padx=10, pady=4,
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

    # ── options card ──
    def _build_options(self):
        card = tk.Frame(self.root, bg=BG_CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        card.pack(fill=tk.X, padx=16, pady=(0, 6))
        inner = tk.Frame(card, bg=BG_CARD)
        inner.pack(fill=tk.X, padx=12, pady=8)

        # ── row 1: scan type · host discovery · timing · version intensity ──
        r1 = tk.Frame(inner, bg=BG_CARD)
        r1.pack(fill=tk.X, pady=(0, 4))

        tk.Label(r1, text="SCAN TYPE", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.scan_type_var = tk.StringVar(value="Auto")
        ttk.Combobox(r1, textvariable=self.scan_type_var, state="readonly", width=15,
                     font=self.F_MONO_S, values=SCAN_TYPES).pack(side=tk.LEFT, padx=(0, 14))

        tk.Label(r1, text="HOST DISCOVERY", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.discovery_var = tk.StringVar(value="Default")
        ttk.Combobox(r1, textvariable=self.discovery_var, state="readonly", width=15,
                     font=self.F_MONO_S, values=DISCOVERY_TYPES).pack(side=tk.LEFT, padx=(0, 14))

        tk.Label(r1, text="TIMING", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.timing_var = tk.StringVar(value="T4")
        ttk.Combobox(r1, textvariable=self.timing_var, state="readonly", width=4,
                     font=self.F_MONO_S,
                     values=["T0", "T1", "T2", "T3", "T4", "T5"]).pack(side=tk.LEFT, padx=(0, 14))

        tk.Label(r1, text="VERSION INTENSITY", font=self.F_LABEL, bg=BG_CARD,
                 fg=MUTED).pack(side=tk.LEFT, padx=(0, 6))
        self.intensity_var = tk.StringVar(value="default")
        ttk.Combobox(r1, textvariable=self.intensity_var, state="readonly", width=8,
                     font=self.F_MONO_S,
                     values=["default", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]
                     ).pack(side=tk.LEFT)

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
        row1.pack(fill=tk.X, pady=(0, 2))
        row2 = tk.Frame(inner, bg=BG_CARD)
        row2.pack(fill=tk.X, pady=(0, 6))
        for i, (label, var) in enumerate(boxes):
            parent = row1 if i < 6 else row2
            tk.Checkbutton(parent, text=label, variable=var, font=self.F_SUB,
                           bg=BG_CARD, fg=TEXT, selectcolor="#1f2f45",
                           activebackground=BG_CARD, activeforeground=CYAN,
                           highlightthickness=0, bd=0, cursor="hand2").pack(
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
                           cursor="hand2").pack(side=tk.LEFT, padx=(0, 10))

        self.custom_ports_entry = tk.Entry(prow, font=self.F_MONO_S, bg=BG_INPUT,
                                           fg=CYAN, insertbackground=CYAN,
                                           relief=tk.FLAT, width=22,
                                           highlightthickness=1,
                                           highlightbackground=BORDER,
                                           highlightcolor=ORANGE)
        self.custom_ports_entry.insert(0, "22,80,443,8000-8100")
        self.custom_ports_entry.pack(side=tk.LEFT, ipady=3, padx=(4, 14))

        # ── advanced toggle ──
        adv_bar = tk.Frame(inner, bg=BG_CARD)
        adv_bar.pack(fill=tk.X, pady=(4, 0))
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
            tk.Entry(cell, textvariable=var, font=self.F_MONO_S, bg=BG_INPUT,
                     fg=CYAN, insertbackground=CYAN, relief=tk.FLAT, width=20,
                     highlightthickness=1, highlightbackground=BORDER,
                     highlightcolor=ORANGE).pack(ipady=2)
            self.adv_vars[key] = var

    def _toggle_advanced(self):
        if self._advanced_visible:
            self.adv_frame.pack_forget()
            self.adv_btn.config(text="▸ Advanced options")
            self._advanced_visible = False
        else:
            self.adv_frame.pack(fill=tk.X, pady=(6, 0))
            self.adv_btn.config(text="▾ Advanced options")
            self._advanced_visible = True

    # ── output area ──
    def _build_output(self):
        paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, bg=BG, sashwidth=5,
                               sashrelief=tk.FLAT, sashpad=0, handlesize=0, bd=0)
        paned.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 6))

        # LEFT — raw output card
        left = tk.Frame(paned, bg=BG_CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        hdr = tk.Frame(left, bg=BG_CARD)
        hdr.pack(fill=tk.X, padx=10, pady=(6, 0))
        tk.Label(hdr, text="RAW OUTPUT", font=self.F_LABEL, bg=BG_CARD,
                 fg=ORANGE).pack(side=tk.LEFT)
        tk.Label(hdr, text="● live", font=self.F_SUB, bg=BG_CARD,
                 fg=DIM).pack(side=tk.RIGHT)
        tk.Button(hdr, text="Copy", font=self.F_SUB, bg=BG_HOVER, fg=CYAN,
                  relief=tk.FLAT, padx=6, pady=1, cursor="hand2",
                  command=self._copy_raw).pack(side=tk.RIGHT, padx=(0, 6))

        self.raw_text = scrolledtext.ScrolledText(
            left, font=self.F_MONO, bg=BG_INPUT, fg="#cfe3f5",
            insertbackground=CYAN, relief=tk.FLAT, wrap=tk.NONE,
            padx=10, pady=8, state=tk.DISABLED, highlightthickness=0, bd=0)
        self.raw_text.pack(fill=tk.BOTH, expand=True, padx=8, pady=(4, 8))
        paned.add(left, minsize=300)

        # RIGHT — notebook
        right = tk.Frame(paned, bg=BG_CARD, highlightbackground=BORDER,
                         highlightthickness=1)
        self.nb = ttk.Notebook(right)
        self.nb.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        f_sum = tk.Frame(self.nb, bg=BG_CARD)
        self.summary_text = scrolledtext.ScrolledText(
            f_sum, font=self.F_MONO, bg=BG_INPUT, fg=TEXT, insertbackground=CYAN,
            relief=tk.FLAT, wrap=tk.WORD, padx=10, pady=10, state=tk.DISABLED,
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
        self.nb.add(f_ports, text="  Ports  ")

        f_extra = tk.Frame(self.nb, bg=BG_CARD)
        self.extra_text = scrolledtext.ScrolledText(
            f_extra, font=self.F_MONO, bg=BG_INPUT, fg=TEXT, insertbackground=CYAN,
            relief=tk.FLAT, wrap=tk.WORD, padx=10, pady=10, state=tk.DISABLED,
            highlightthickness=0, bd=0)
        self.extra_text.pack(fill=tk.BOTH, expand=True)
        self.nb.add(f_extra, text="  Extra  ")

        paned.add(right, minsize=380)

    # ── status bar ──
    def _build_status(self):
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill=tk.X, padx=16, pady=(0, 8))
        self.status_label = tk.Label(bar, text="● ready", font=self.F_MONO_S,
                                     bg=BG, fg=GREEN)
        self.status_label.pack(side=tk.LEFT)
        tk.Label(bar, text="Enter = scan   ·   Esc = stop   ·   no animations, low RAM",
                 font=self.F_SUB, bg=BG, fg=DIM).pack(side=tk.RIGHT)

    # ── helpers ──
    def _set_status(self, text):
        self.status_label.config(text="● " + text)

    def _set_text(self, widget, text):
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert("1.0", text)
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
        info = resolve_target(target)
        if info.get("error"):
            messagebox.showwarning("Target problem", info["error"])
            return
        opts = self._collect_opts()
        self.running = True
        self.stop_event.clear()
        self.scan_btn.config(state=tk.DISABLED, text="…  SCANNING")
        self.stop_btn.config(state=tk.NORMAL)
        self._set_text(self.summary_text, "")
        self._set_text(self.extra_text, "")
        self.raw_text.configure(state=tk.NORMAL)
        self.raw_text.delete("1.0", tk.END)
        self.raw_text.configure(state=tk.DISABLED)
        try:
            self.ports_tree.delete(*self.ports_tree.get_children())
        except Exception:
            pass
        self._set_status("starting...")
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
        self._set_text(self.summary_text, WELCOME_TEXT)
        self._set_text(self.extra_text, "")
        try:
            self.ports_tree.delete(*self.ports_tree.get_children())
        except Exception:
            pass
        self.resolved_label.config(text="◈ resolved: —")
        self._update_detect()
        self.last_result = None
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

            if nmap_available():
                self.q.put(("status", "running nmap..."))
                raw, xml, rc, cmd = run_nmap(
                    target, opts,
                    on_line=lambda l: self.q.put(("line", l)),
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
                        on_line=lambda l: self.q.put(("line", l)),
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
                    stop_event=self.stop_event)
                raw = "(built-in scanner — nmap is not installed)\n"

            if self.stop_event.is_set():
                self.q.put(("status", "stopped"))
                self.q.put(("done", {"target": target, "info": info, "hosts": hosts,
                                     "extras": {}, "raw": raw}))
                return

            extras = {}
            if opts.get("deep"):
                self.q.put(("status", "collecting extra info (HTTP / TLS / banner / DNS)..."))
                extras = collect_extras(target, info, hosts, stop_event=self.stop_event)

            self.q.put(("done", {"target": target, "info": info, "hosts": hosts,
                                 "extras": extras, "raw": raw}))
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
                    self._set_text(self.extra_text, build_extra_text({"extras": payload}))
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

    def _on_done(self, result):
        self.running = False
        self._polling = False
        self.scan_btn.config(state=tk.NORMAL, text="⚡  SCAN")
        self.stop_btn.config(state=tk.DISABLED)
        self.last_result = result

        self._set_text(self.summary_text, build_summary(result))

        try:
            self.ports_tree.delete(*self.ports_tree.get_children())
        except Exception:
            pass
        open_count = 0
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
                    self.ports_tree.insert("", tk.END, values=(
                        h.get("ip"), p.get("port"), p.get("proto"), p.get("state"),
                        p.get("service"), ver), tags=(tag,))

        self._set_text(self.extra_text, build_extra_text(result))
        try:
            self.nb.select(0)
        except Exception:
            pass
        self._set_status(f"done — {len(result.get('hosts', []))} host(s), "
                         f"{open_count} open port(s)")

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
                }
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(build_summary(self.last_result))
                    f.write("\n\n" + build_extra_text(self.last_result))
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
    result = {"target": target, "info": info, "hosts": hosts, "extras": extras, "raw": raw}
    print("\n" + "=" * 60)
    print(build_summary(result))
    print("=" * 60)
    print(build_extra_text(result))

    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump({"target": target, "info": info, "hosts": hosts,
                       "extras": extras}, f, indent=2)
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
