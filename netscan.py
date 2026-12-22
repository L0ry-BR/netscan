import argparse
import csv
import ipaddress
import json
import platform
import re
import socket
import ssl
import statistics
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from scapy.all import (
    ARP,
    Ether,
    ICMP,
    ICMPv6ND_NS,
    ICMPv6NDOptSrcLLAddr,
    IP,
    IPv6,
    TCP,
    conf,
    sr,
    sr1,
    srp,
)

VERSION = "2.1.0"
console = Console()

BASE_DIR = Path.home() / ".cache" / "netscan"
PROFILES_DIR = BASE_DIR / "profiles"
OUI_CACHE_FILE = BASE_DIR / "oui_cache.json"
TAGS_FILE = BASE_DIR / "tags.json"

BANNER = r"""
 ███╗   ██╗███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
 ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██╔██╗ ██║█████╗     ██║   ███████╗██║     ███████║██╔██╗ ██║
 ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
 ██║ ╚████║███████╗   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
"""

# Palette sobria e moderna (ispirata a Tokyo Night / Catppuccin)
BANNER_COLORS = ["#7aa2f7", "#7aa2f7", "#7dcfff", "#bb9af7", "#7dcfff", "#565f89"]

RISK_STYLES = {
    "CRITICAL": "bold #f7768e",
    "HIGH": "#e0af68",
    "MEDIUM": "#7aa2f7",
    "CLEAN": "#9ece6a",
    "LOW": "#565f89",
}

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    554, 631, 993, 995, 1723, 3306, 3389, 5000, 5432, 5900, 6379,
    8000, 8080, 8443, 9000, 9100,
]

RISKY_PORTS = {
    21: ("HIGH", "Cleartext FTP"),
    23: ("CRITICAL", "Cleartext Telnet"),
    445: ("HIGH", "SMB exposed"),
    3389: ("HIGH", "RDP exposed"),
    5900: ("MEDIUM", "VNC exposed"),
    6379: ("CRITICAL", "Redis unauth risk"),
    3306: ("MEDIUM", "MySQL exposed"),
    5432: ("MEDIUM", "PostgreSQL exposed"),
}

BUILTIN_OUI = {
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "f4:f5:e8": "Google",
    "3c:5a:b4": "Google",
    "a4:c1:38": "Espressif",
    "24:62:ab": "Espressif",
    "ac:84:c6": "TP-Link",
    "50:c7:bf": "TP-Link",
    "18:e8:29": "Ubiquiti",
    "74:83:c2": "Ubiquiti",
    "f0:9f:c2": "Ubiquiti",
}


def gradient_banner():
    lines = BANNER.strip("\n").splitlines()
    out = Text()
    for i, line in enumerate(lines):
        color = BANNER_COLORS[i % len(BANNER_COLORS)]
        out.append(f"{line}\n", style=f"bold {color}")
    return out


def print_header(interface, local_ip, gateway_ip, mode_label, profile="default"):
    meta = Table.grid(padding=(0, 3))
    meta.add_column(style="#565f89")
    meta.add_column(style="#c0caf5")
    meta.add_column(style="#565f89")
    meta.add_column(style="#7dcfff")
    meta.add_column(style="#565f89")
    meta.add_column(style="#bb9af7")
    meta.add_row("iface", interface, "ip", local_ip, "gateway", gateway_ip)
    meta.add_row("mode", mode_label, "profile", profile, "version", f"v{VERSION}")

    console.print(
        Panel(
            Group(
                Align.center(gradient_banner()),
                Rule(style="#3b4261"),
                Align.center(meta),
            ),
            border_style="#3b4261",
            box=box.ROUNDED,
            padding=(1, 2),
        )
    )


def get_network_info():
    route = conf.route.route("0.0.0.0")
    return route[0], route[1], route[2]


def build_subnet(local_ip):
    parts = local_ip.split(".")
    return f"{'.'.join(parts[:3])}.0/24" if len(parts) == 4 else f"{local_ip}/24"


def load_json_dict(path):
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_json_dict(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_tags():
    return {k.lower(): v for k, v in load_json_dict(TAGS_FILE).items()}


def set_tag(mac, label):
    tags = load_tags()
    tags[mac.lower().replace("-", ":")] = label
    save_json_dict(TAGS_FILE, tags)


def snapshot_path(profile):
    safe = re.sub(r"[^a-zA-Z0-9_-]", "_", profile or "default")
    return PROFILES_DIR / f"{safe}.json"


def load_snapshot(profile):
    p = snapshot_path(profile)
    return load_json_dict(p) if p.exists() else None


def save_snapshot(profile, payload):
    save_json_dict(snapshot_path(profile), payload)


def send_alert(title, message, webhook=None):
    if platform.system() == "Linux":
        try:
            subprocess.run(
                ["notify-send", title, message],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
        except Exception:
            pass
    if webhook:
        try:
            body = json.dumps({"content": f"**{title}**: {message}", "text": f"{title}: {message}"}).encode("utf-8")
            req = urllib.request.Request(
                webhook,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "NetScan/2.1"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0):
                pass
        except Exception:
            pass


def lookup_vendor_fast(mac, cache, allow_online=True):
    prefix = mac.lower().replace("-", ":")[:8]
    if prefix in cache:
        return cache[prefix]
    if not allow_online:
        return "Unknown"
    try:
        req = urllib.request.Request(
            f"https://api.macvendors.com/{prefix}",
            headers={"User-Agent": "NetScan/2.1"},
        )
        with urllib.request.urlopen(req, timeout=1.1) as resp:
            vendor = resp.read().decode("utf-8", errors="ignore").strip()
            if vendor and "errors" not in vendor.lower():
                cache[prefix] = vendor
                return vendor
    except Exception:
        pass
    cache[prefix] = "Unknown"
    return "Unknown"


def resolve_name_fast(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    for cmd in (["avahi-resolve-address", ip], ["nmblookup", "-A", ip]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=0.9)
            if proc.returncode == 0 and proc.stdout.strip():
                parts = proc.stdout.strip().split()
                if len(parts) >= 2:
                    return parts[-1]
        except Exception:
            continue
    return "-"


def guess_role(ip, gateway_ip, vendor, hostname):
    if ip == gateway_ip:
        return "gateway"
    blob = f"{vendor} {hostname}".lower()
    if any(k in blob for k in ("raspberry", "espressif", "shelly", "tuya", "sonoff")):
        return "iot"
    if any(k in blob for k in ("ubiquiti", "tp-link", "cisco", "mikrotik", "netgear", "fritz")):
        return "network"
    if any(k in blob for k in ("vmware", "virtualbox", "qemu", "kvm", "proxmox")):
        return "vm"
    if any(k in blob for k in ("apple", "samsung", "xiaomi", "google", "oneplus")):
        return "mobile"
    return "host"


def enrich_host(ip, mac, gateway_ip, cache, tags, allow_online):
    vendor = lookup_vendor_fast(mac, cache, allow_online=allow_online)
    hostname = resolve_name_fast(ip)
    return {
        "ip": ip,
        "mac": mac,
        "tag": tags.get(mac, "-"),
        "vendor": vendor,
        "hostname": hostname,
        "role": guess_role(ip, gateway_ip, vendor, hostname),
    }


def discover_hosts(subnet, interface, gateway_ip, timeout=1.5, offline_oui=False):
    conf.verb = 0
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
    answered, _ = srp(pkt, timeout=timeout, iface=interface, inter=0.002, verbose=False)

    raw = {}
    for _, rcv in answered:
        ip = rcv.psrc
        mac = rcv.hwsrc.lower()
        if ip not in raw:
            raw[ip] = mac

    cache = dict(BUILTIN_OUI)
    cache.update(load_json_dict(OUI_CACHE_FILE))
    tags = load_tags()

    hosts = []
    with ThreadPoolExecutor(max_workers=24) as pool:
        futs = [
            pool.submit(enrich_host, ip, mac, gateway_ip, cache, tags, not offline_oui)
            for ip, mac in raw.items()
        ]
        for fut in as_completed(futs):
            hosts.append(fut.result())

    if not offline_oui:
        save_json_dict(OUI_CACHE_FILE, cache)

    return sorted(hosts, key=lambda x: ipaddress.IPv4Address(x["ip"]))


def get_if_mac_safe():
    try:
        return conf.iface.mac or "00:00:00:00:00:00"
    except Exception:
        return "00:00:00:00:00:00"


def discover_ndp_ipv6(interface, timeout=1.8):
    try:
        pkt = IPv6(dst="ff02::1") / ICMPv6ND_NS(tgt="::") / ICMPv6NDOptSrcLLAddr(lladdr=get_if_mac_safe())
        ans, _ = srp(Ether(dst="33:33:00:00:00:01") / pkt, timeout=timeout, iface=interface, verbose=False)
        rows = {}
        for _, rcv in ans:
            if IPv6 in rcv:
                rows[rcv[IPv6].src] = rcv[Ether].src.lower()
        return [{"ip": ip, "mac": mac} for ip, mac in sorted(rows.items())]
    except Exception:
        return []


def parse_ports(spec, all_ports=False):
    if all_ports or spec == "all":
        return list(range(1, 65536))
    if not spec or spec == "top":
        return COMMON_PORTS
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, b = map(int, chunk.split("-", 1))
            if not (0 <= a <= b <= 65535):
                raise ValueError(f"Invalid range: {chunk}")
            ports.update(range(a, b + 1))
        else:
            p = int(chunk)
            if not (0 <= p <= 65535):
                raise ValueError(f"Invalid port: {chunk}")
            ports.add(p)
    return sorted(ports)


def probe_service_smart(target, port, timeout=0.9):
    if port in (443, 8443, 993, 995):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((target, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=target) as s:
                    cert = s.getpeercert()
                    if cert:
                        subj = dict(x[0] for x in cert.get("subject", ()))
                        cn = subj.get("commonName", "cert")
                        exp = cert.get("notAfter", "")
                        return f"TLS {cn} (exp {exp[:11]})"[:85]
        except Exception:
            pass

    if port in (80, 8000, 8080, 8888):
        try:
            with socket.create_connection((target, port), timeout=timeout) as s:
                s.sendall(b"GET / HTTP/1.0\r\nHost: target\r\n\r\n")
                data = s.recv(1024).decode("utf-8", errors="replace")
                server = re.search(r"(?im)^server:\s*(.+)$", data)
                title = re.search(r"(?is)<title>(.*?)</title>", data)
                parts = []
                if server:
                    parts.append(server.group(1).strip())
                if title:
                    parts.append(f"'{re.sub(r'\\s+', ' ', title.group(1)).strip()}'")
                if parts:
                    return " · ".join(parts)[:85]
        except Exception:
            pass

    try:
        with socket.create_connection((target, port), timeout=timeout) as s:
            data = s.recv(256).decode("utf-8", errors="replace").strip()
            clean = re.sub(r"\s+", " ", data)
            return clean[:85] if clean else "-"
    except Exception:
        return "-"


def syn_scan_ports(target, ports, timeout=0.6):
    open_ports = []
    batch_size = 256
    for i in range(0, len(ports), batch_size):
        batch = ports[i : i + batch_size]
        pkt = IP(dst=target) / TCP(dport=batch, flags="S")
        ans, _ = sr(pkt, timeout=timeout, inter=0.001, verbose=False)
        for _, rcv in ans:
            if rcv.haslayer(TCP) and rcv[TCP].flags == 0x12:
                open_ports.append(int(rcv[TCP].sport))
    return sorted(set(open_ports))


def check_port_connect(target, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((target, port)) == 0:
                return port
    except OSError:
        return None
    return None


def scan_ports(target, ports, syn=False, banners=True, threads=250, timeout=0.45):
    open_nums = []
    if syn:
        try:
            open_nums = syn_scan_ports(target, ports, timeout=max(timeout, 0.5))
        except PermissionError:
            syn = False

    if not syn:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futs = [pool.submit(check_port_connect, target, p, timeout) for p in ports]
            for fut in as_completed(futs):
                p = fut.result()
                if p is not None:
                    open_nums.append(p)
        open_nums.sort()

    def build_entry(port):
        try:
            svc = socket.getservbyport(port, "tcp")
        except OSError:
            svc = "unknown"
        risk, note = RISKY_PORTS.get(port, ("LOW", "Standard"))
        banner = probe_service_smart(target, port) if banners else "-"
        return {"port": port, "state": "open", "service": svc, "risk": risk, "note": note, "banner": banner}

    results = []
    with ThreadPoolExecutor(max_workers=32) as pool:
        futs = [pool.submit(build_entry, p) for p in open_nums]
        for fut in as_completed(futs):
            results.append(fut.result())
    return sorted(results, key=lambda x: x["port"])


def os_guess_icmp(target, timeout=1.0):
    try:
        reply = sr1(IP(dst=target) / ICMP(), timeout=timeout, verbose=False)
        if not reply:
            return "Filtered / No ICMP"
        ttl = reply.ttl
        fam = "Linux/macOS/IoT" if ttl <= 64 else ("Windows" if ttl <= 128 else "Appliance/BSD")
        return f"{fam} (TTL={ttl})"
    except PermissionError:
        return "Need sudo"
    except Exception:
        return "Unknown"


def compute_diff(prev_hosts, curr_hosts):
    p_ip = {h["ip"]: h for h in prev_hosts}
    c_ip = {h["ip"]: h for h in curr_hosts}
    p_mac = {h["mac"] for h in prev_hosts}
    events = []

    for ip in sorted(set(c_ip) - set(p_ip), key=ipaddress.IPv4Address):
        h = c_ip[ip]
        events.append(("NEW", "#9ece6a", f"{h['ip']} · {h['mac']} ({h['vendor']})"))
    for ip in sorted(set(p_ip) - set(c_ip), key=ipaddress.IPv4Address):
        h = p_ip[ip]
        events.append(("GONE", "#565f89", f"{h['ip']} · {h['mac']}"))
    for ip in sorted(set(p_ip) & set(c_ip), key=ipaddress.IPv4Address):
        if p_ip[ip]["mac"] != c_ip[ip]["mac"]:
            events.append(("MAC-CHG", "#e0af68", f"{ip} ({p_ip[ip]['mac']} -> {c_ip[ip]['mac']})"))
    for h in curr_hosts:
        if h["mac"] not in p_mac and not any(e[0] == "NEW" and h["mac"] in e[2] for e in events):
            events.append(("NEW-MAC", "#7dcfff", f"{h['mac']} at {h['ip']}"))
    return events


def print_devices(devices, title="Discovered Hosts"):
    t = Table(
        title=f"[#c0caf5]{title}[/#c0caf5] [dim]({len(devices)})[/dim]",
        box=box.SIMPLE_HEAVY,
        header_style="bold #7aa2f7",
        border_style="#3b4261",
        row_styles=["none", "on #1a1b26"],
        expand=True,
    )
    t.add_column("Role", style="#bb9af7", width=9, no_wrap=True)
    t.add_column("IP", style="#7dcfff", width=15, no_wrap=True)
    t.add_column("MAC", style="#9ece6a", width=17, no_wrap=True)
    t.add_column("Label", style="#c0caf5", width=15, overflow="ellipsis")
    t.add_column("Vendor", style="#a9b1d6", overflow="ellipsis")
    t.add_column("Hostname", style="#565f89", overflow="ellipsis")

    for d in devices:
        role = d["role"]
        role_fmt = "[bold #7aa2f7]gateway[/bold #7aa2f7]" if role == "gateway" else role
        tag = d.get("tag", "-")
        tag_fmt = tag if tag != "-" else "[dim]—[/dim]"
        t.add_row(role_fmt, d["ip"], d["mac"], tag_fmt, d["vendor"], d["hostname"])
    console.print(t)


def sparkline(values):
    if not values:
        return ""
    blocks = "▁▂▃▄▅▆▇█"
    lo, hi = min(values), max(values)
    if hi == lo:
        return blocks[4] * len(values)
    return "".join(blocks[min(7, int((v - lo) / (hi - lo) * 7.999))] for v in values)


def run_ping(target, count=10):
    rtts, lost = [], 0
    with Progress(SpinnerColumn(), TextColumn("[#7dcfff]Pinging..."), BarColumn(), TextColumn("{task.completed}/{task.total}"), console=console) as prog:
        task = prog.add_task("p", total=count)
        for _ in range(count):
            t0 = time.perf_counter()
            proc = subprocess.run(["ping", "-c", "1", "-W", "1", target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            dt = (time.perf_counter() - t0) * 1000.0
            if proc.returncode == 0:
                rtts.append(round(dt, 2))
            else:
                lost += 1
            prog.advance(task)
            time.sleep(0.2)

    t = Table(title=f"Latency · {target}", box=box.ROUNDED, border_style="#3b4261")
    t.add_column("Metric", style="#7aa2f7")
    t.add_column("Value", style="#c0caf5")
    t.add_row("Packet Loss", f"{(lost / count) * 100:.1f}% ({lost}/{count})")
    if rtts:
        jitter = statistics.pstdev(rtts) if len(rtts) > 1 else 0.0
        t.add_row("Min / Avg / Max", f"{min(rtts):.1f} / {statistics.mean(rtts):.1f} / {max(rtts):.1f} ms")
        t.add_row("Jitter", f"{jitter:.2f} ms")
        t.add_row("Sparkline", f"[#9ece6a]{sparkline(rtts)}[/#9ece6a]")
    console.print(t)


def export_report(payload, out_path):
    if not out_path:
        return
    p = Path(out_path)
    ext = p.suffix.lower()
    if ext == ".csv":
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if payload.get("hosts"):
                w.writerow(["role", "ip", "mac", "tag", "vendor", "hostname"])
                for h in payload["hosts"]:
                    w.writerow([h["role"], h["ip"], h["mac"], h.get("tag", "-"), h["vendor"], h["hostname"]])
            elif payload.get("ports"):
                w.writerow(["port", "state", "service", "risk", "banner"])
                for r in payload["ports"]:
                    w.writerow([r["port"], r["state"], r["service"], r["risk"], r["banner"]])
    elif ext == ".md":
        lines = [f"# NETSCAN Report ({payload.get('timestamp', '')})"]
        if payload.get("hosts"):
            lines += ["", "| Role | IP | MAC | Tag | Vendor | Hostname |", "| --- | --- | --- | --- | --- | --- |"]
            for h in payload["hosts"]:
                lines.append(f"| {h['role']} | {h['ip']} | {h['mac']} | {h.get('tag','-')} | {h['vendor']} | {h['hostname']} |")
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    console.print(f"[#9ece6a]Saved:[/#9ece6a] {p}")


def run_watch(interface, local_ip, gateway_ip, interval, profile, offline, webhook):
    subnet = build_subnet(local_ip)
    prev = load_snapshot(profile)
    prev_hosts = prev.get("hosts", []) if prev else []
    gateway_mac = next((h["mac"] for h in prev_hosts if h["ip"] == gateway_ip), None)
    alerts = []

    def render(hosts, cycle):
        layout = Layout()
        layout.split_column(Layout(name="top", size=4), Layout(name="body"), Layout(name="alerts", size=7))
        layout["top"].update(
            Panel(
                f"[bold #7aa2f7]netscan watch[/bold #7aa2f7] · cycle #{cycle} · profile [bold #7dcfff]{profile}[/bold #7dcfff] · {interface} · gw {gateway_ip}",
                box=box.ROUNDED,
                border_style="#3b4261",
            )
        )
        tbl = Table(box=box.SIMPLE, expand=True, row_styles=["none", "on #1a1b26"])
        tbl.add_column("Role", style="#bb9af7", width=9, no_wrap=True)
        tbl.add_column("IP", style="#7dcfff", width=15, no_wrap=True)
        tbl.add_column("MAC", style="#9ece6a", width=17, no_wrap=True)
        tbl.add_column("Label", style="#c0caf5", width=15, overflow="ellipsis")
        tbl.add_column("Vendor", style="#a9b1d6", overflow="ellipsis")
        for h in hosts:
            tbl.add_row(h["role"], h["ip"], h["mac"], h.get("tag", "-"), h["vendor"])
        layout["body"].update(Panel(tbl, title="Active Hosts", border_style="#3b4261"))
        layout["alerts"].update(Panel("\n".join(alerts[-4:]) or "[dim]No events yet.[/dim]", title="Events", border_style="#3b4261"))
        return layout

    cycle = 0
    with Live(console=console, refresh_per_second=2, screen=True) as live:
        while True:
            cycle += 1
            hosts = discover_hosts(subnet, interface, gateway_ip, timeout=1.5, offline_oui=offline)
            gw_now = next((h["mac"] for h in hosts if h["ip"] == gateway_ip), None)
            if gateway_mac and gw_now and gw_now != gateway_mac:
                msg = f"Gateway MAC changed {gateway_mac} -> {gw_now}"
                alerts.append(f"[bold #f7768e]ARP-ALERT:[/bold #f7768e] {msg}")
                send_alert("NETSCAN ARP-ALERT", msg, webhook)
            if gw_now:
                gateway_mac = gw_now

            for kind, style, desc in compute_diff(prev_hosts, hosts):
                ts = datetime.now().strftime("%H:%M:%S")
                alerts.append(f"[{style}][{ts}] {kind}:[/{style}] {desc}")
                if kind in ("NEW", "MAC-CHG"):
                    send_alert(f"NETSCAN {kind}", desc, webhook)

            prev_hosts = hosts
            save_snapshot(profile, {"timestamp": datetime.now(timezone.utc).isoformat(), "mode": "scan", "hosts": hosts})
            live.update(render(hosts, cycle))
            time.sleep(interval)


def build_parser():
    p = argparse.ArgumentParser(prog="nt", description="NETSCAN v2.1 - Network Inventory & Audit CLI")
    p.add_argument("--version", action="version", version=f"nt {VERSION}")
    p.add_argument("--profile", default="default", help="Named network profile (home, office, lab)")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="LAN inventory")
    s.add_argument("subnet", nargs="?")
    s.add_argument("--offline", action="store_true")
    s.add_argument("-o", "--out")

    d = sub.add_parser("diff", help="Only changes vs profile snapshot")
    d.add_argument("subnet", nargs="?")
    d.add_argument("--all", action="store_true")
    d.add_argument("--offline", action="store_true")
    d.add_argument("-o", "--out")

    w = sub.add_parser("watch", help="Live monitor")
    w.add_argument("interval", nargs="?", type=int, default=12)
    w.add_argument("--offline", action="store_true")
    w.add_argument("--webhook")

    pt = sub.add_parser("ports", help="TCP/SYN scan + smart service/TLS probe")
    pt.add_argument("target")
    pt.add_argument("-p", "--ports", default="top")
    pt.add_argument("--all", action="store_true")
    pt.add_argument("--syn", action="store_true")
    pt.add_argument("--no-probe", action="store_true")
    pt.add_argument("--os", action="store_true")
    pt.add_argument("-o", "--out")

    au = sub.add_parser("audit", help="Risky ports audit on LAN")
    au.add_argument("subnet", nargs="?")
    au.add_argument("-o", "--out")

    tg = sub.add_parser("tag", help="Label a MAC address")
    tg.add_argument("mac")
    tg.add_argument("label")

    pg = sub.add_parser("ping", help="Latency & sparkline")
    pg.add_argument("target")
    pg.add_argument("-c", "--count", type=int, default=10)

    sub.add_parser("ndp", help="IPv6 neighbor discovery")
    sub.add_parser("info", help="Interface, gateway & public IP")

    wh = sub.add_parser("whois", help="RDAP IP lookup")
    wh.add_argument("ip")
    return p


def main():
    args = build_parser().parse_args()
    cmd = args.cmd or "scan"

    try:
        interface, local_ip, gateway_ip = get_network_info()
    except Exception as exc:
        console.print(f"[#f7768e]Network error:[/#f7768e] {exc}")
        sys.exit(1)

    try:
        if cmd == "tag":
            set_tag(args.mac, args.label)
            console.print(f"[#9ece6a]Tagged[/#9ece6a] {args.mac.lower()} -> {args.label}")
            return

        if cmd == "info":
            print_header(interface, local_ip, gateway_ip, "info", args.profile)
            pub_ip = "Unavailable"
            for u in ("https://api.ipify.org", "https://ifconfig.me/ip"):
                try:
                    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "NetScan/2.1"}), timeout=1.5) as r:
                        pub_ip = r.read().decode("utf-8", errors="ignore").strip()
                        break
                except Exception:
                    pass
            t = Table(box=box.ROUNDED, border_style="#3b4261")
            t.add_column("Key", style="#7aa2f7")
            t.add_column("Value", style="#c0caf5")
            for k, v in [("Interface", interface), ("Local IP", local_ip), ("Gateway", gateway_ip), ("Subnet", build_subnet(local_ip)), ("Public IP", pub_ip)]:
                t.add_row(k, v)
            console.print(t)
            return

        if cmd == "whois":
            print_header(interface, local_ip, gateway_ip, f"rdap {args.ip}", args.profile)
            with urllib.request.urlopen(urllib.request.Request(f"https://rdap.arin.net/registry/ip/{args.ip}", headers={"User-Agent": "NetScan/2.1"}), timeout=3.5) as r:
                data = json.loads(r.read().decode("utf-8", errors="ignore"))
            t = Table(box=box.ROUNDED, border_style="#3b4261")
            t.add_column("Field", style="#7aa2f7")
            t.add_column("Value", style="#c0caf5")
            for k in ("name", "handle", "country", "startAddress", "endAddress"):
                t.add_row(k, str(data.get(k, "-")))
            console.print(t)
            return

        if cmd == "ping":
            print_header(interface, local_ip, gateway_ip, f"ping {args.target}", args.profile)
            run_ping(args.target, args.count)
            return

        if cmd == "ndp":
            print_header(interface, local_ip, gateway_ip, "ndp", args.profile)
            rows = discover_ndp_ipv6(interface)
            t = Table(title="IPv6 Neighbors", box=box.ROUNDED, border_style="#3b4261")
            t.add_column("IPv6", style="#7dcfff", no_wrap=True)
            t.add_column("MAC", style="#9ece6a", no_wrap=True)
            for r in rows:
                t.add_row(r["ip"], r["mac"])
            if rows:
                console.print(t)
            else:
                console.print("[#e0af68]No IPv6 NDP replies.[/#e0af68]")
            return

        if cmd == "ports":
            ports = parse_ports(args.ports, all_ports=args.all)
            print_header(interface, local_ip, gateway_ip, f"ports {args.target}", args.profile)
            with console.status(f"[#7dcfff]Scanning {len(ports)} ports...[/#7dcfff]"):
                open_ports = scan_ports(args.target, ports, syn=args.syn, banners=not args.no_probe)
            if args.os:
                console.print(f"[#bb9af7]OS hint:[/#bb9af7] {os_guess_icmp(args.target)}")
            t = Table(title=f"Open Ports · {args.target}", box=box.SIMPLE_HEAVY, border_style="#3b4261", expand=True)
            t.add_column("Port", style="#7dcfff", width=7, no_wrap=True)
            t.add_column("Service", style="#c0caf5", width=12, no_wrap=True)
            t.add_column("Risk", width=10, no_wrap=True)
            t.add_column("Probe / Banner", style="#a9b1d6", overflow="ellipsis")
            for p in open_ports:
                style = RISK_STYLES.get(p["risk"], "dim")
                t.add_row(str(p["port"]), p["service"], f"[{style}]{p['risk']}[/{style}]", p["banner"])
            console.print(t)
            export_report({"timestamp": datetime.now(timezone.utc).isoformat(), "mode": "ports", "target": args.target, "ports": open_ports}, args.out)
            return

        if cmd == "audit":
            net = ipaddress.ip_network(args.subnet or build_subnet(local_ip), strict=False)
            print_header(interface, local_ip, gateway_ip, f"audit {net}", args.profile)
            with console.status("[#7dcfff]Auditing LAN hosts...[/#7dcfff]"):
                hosts = discover_hosts(str(net), interface, gateway_ip)
                rows = []
                for h in hosts:
                    found = scan_ports(h["ip"], list(RISKY_PORTS.keys()), banners=False, threads=32, timeout=0.35)
                    risk = "CRITICAL" if any(x["risk"] == "CRITICAL" for x in found) else ("HIGH" if any(x["risk"] == "HIGH" for x in found) else ("MEDIUM" if found else "CLEAN"))
                    rows.append((risk, h, ", ".join(f"{x['port']}/{x['note']}" for x in found) or "Clean"))
            t = Table(title="LAN Audit", box=box.SIMPLE_HEAVY, border_style="#3b4261", expand=True)
            t.add_column("Risk", width=10, no_wrap=True)
            t.add_column("IP", style="#7dcfff", width=15, no_wrap=True)
            t.add_column("MAC", style="#9ece6a", width=17, no_wrap=True)
            t.add_column("Findings", style="#a9b1d6")
            for risk, h, fnd in rows:
                style = RISK_STYLES[risk]
                t.add_row(f"[{style}]{risk}[/{style}]", h["ip"], h["mac"], fnd)
            console.print(t)
            return

        if cmd == "watch":
            run_watch(interface, local_ip, gateway_ip, args.interval, args.profile, args.offline, args.webhook)
            return

        net = ipaddress.ip_network(getattr(args, "subnet", None) or build_subnet(local_ip), strict=False)
        print_header(interface, local_ip, gateway_ip, f"{cmd} {net}", args.profile)
        with console.status("[#7dcfff]Scanning LAN...[/#7dcfff]"):
            hosts = discover_hosts(str(net), interface, gateway_ip, offline_oui=getattr(args, "offline", False))

        prev = load_snapshot(args.profile)
        events = compute_diff(prev.get("hosts", []) if prev else [], hosts)

        if cmd == "diff":
            if not prev:
                console.print("[#e0af68]Baseline saved. Run `nt diff` again after changes.[/#e0af68]")
            elif not events:
                console.print("[#9ece6a]No changes since last scan.[/#9ece6a]")
            else:
                et = Table(title="Deltas", box=box.ROUNDED, border_style="#3b4261")
                et.add_column("Event", width=10, no_wrap=True)
                et.add_column("Details", style="#c0caf5")
                for kind, style, desc in events:
                    et.add_row(f"[{style}]{kind}[/{style}]", desc)
                console.print(et)
            if getattr(args, "all", False):
                print_devices(hosts)
        else:
            print_devices(hosts)

        payload = {"timestamp": datetime.now(timezone.utc).isoformat(), "mode": "scan", "subnet": str(net), "hosts": hosts}
        save_snapshot(args.profile, payload)
        export_report(payload, getattr(args, "out", None))

    except KeyboardInterrupt:
        console.print("\n[dim]Stopped.[/dim]")
    except PermissionError:
        console.print("[#f7768e]Need sudo:[/#f7768e] run [bold]sudo nt scan[/bold]")
        sys.exit(1)


if __name__ == "__main__":
    main()