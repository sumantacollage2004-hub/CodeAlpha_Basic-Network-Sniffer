#!/usr/bin/env python3
"""
Network Sniffer Backend
Captures packets using scapy/socket and serves data via Flask WebSocket
Run: python sniffer_backend.py
"""

import threading
import json
import time
import socket
import struct
import sys
import os
from datetime import datetime
from collections import defaultdict

# Try Flask + Flask-SocketIO
try:
    from flask import Flask, render_template_string, jsonify
    from flask_socketio import SocketIO, emit
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False
    print("[!] Flask/Flask-SocketIO not found. Install with: pip install flask flask-socketio")

# Try scapy first, fallback to raw socket
SCAPY_AVAILABLE = False
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, Raw, Ether
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
    print("[+] Scapy loaded successfully")
except ImportError:
    print("[!] Scapy not found. Falling back to raw socket. Install scapy: pip install scapy")

# ─────────────────────────────────────────────
# Global State
# ─────────────────────────────────────────────
app = Flask(__name__) if FLASK_AVAILABLE else None
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading') if FLASK_AVAILABLE else None

captured_packets = []
stats = {
    "total": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "arp": 0,
    "dns": 0,
    "http": 0,
    "other": 0,
    "bytes_total": 0,
    "start_time": None,
}
ip_counter = defaultdict(int)
sniffing = False
sniff_thread = None
MAX_PACKETS = 500  # Keep last N packets in memory

# ─────────────────────────────────────────────
# Packet Parsing - Scapy Path
# ─────────────────────────────────────────────
def parse_packet_scapy(pkt):
    """Parse a scapy packet into a dict."""
    record = {
        "id": stats["total"] + 1,
        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "protocol": "OTHER",
        "src_ip": "—",
        "dst_ip": "—",
        "src_port": "—",
        "dst_port": "—",
        "length": len(pkt),
        "ttl": "—",
        "flags": "—",
        "payload": "",
        "info": "",
        "color": "other",
    }

    # Ethernet
    if pkt.haslayer(Ether):
        record["src_mac"] = pkt[Ether].src
        record["dst_mac"] = pkt[Ether].dst

    # IP layer
    if pkt.haslayer(IP):
        record["src_ip"] = pkt[IP].src
        record["dst_ip"] = pkt[IP].dst
        record["ttl"] = pkt[IP].ttl
        ip_counter[pkt[IP].src] += 1

    # ARP
    if pkt.haslayer(ARP):
        record["protocol"] = "ARP"
        record["color"] = "arp"
        record["src_ip"] = pkt[ARP].psrc
        record["dst_ip"] = pkt[ARP].pdst
        record["info"] = f"Who has {pkt[ARP].pdst}? Tell {pkt[ARP].psrc}"
        stats["arp"] += 1

    # ICMP
    elif pkt.haslayer(ICMP):
        record["protocol"] = "ICMP"
        record["color"] = "icmp"
        icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable", 11: "TTL Exceeded"}
        t = pkt[ICMP].type
        record["info"] = icmp_types.get(t, f"Type {t}")
        stats["icmp"] += 1

    # TCP
    elif pkt.haslayer(TCP):
        record["protocol"] = "TCP"
        record["color"] = "tcp"
        record["src_port"] = pkt[TCP].sport
        record["dst_port"] = pkt[TCP].dport
        flags = pkt[TCP].flags
        flag_str = ""
        if flags & 0x02: flag_str += "SYN "
        if flags & 0x10: flag_str += "ACK "
        if flags & 0x01: flag_str += "FIN "
        if flags & 0x04: flag_str += "RST "
        if flags & 0x08: flag_str += "PSH "
        record["flags"] = flag_str.strip()
        record["info"] = f"{pkt[TCP].sport} → {pkt[TCP].dport} [{flag_str.strip()}]"
        stats["tcp"] += 1

        # HTTP Detection
        if pkt.haslayer(HTTPRequest):
            record["protocol"] = "HTTP"
            record["color"] = "http"
            try:
                method = pkt[HTTPRequest].Method.decode()
                path = pkt[HTTPRequest].Path.decode()
                host = pkt[HTTPRequest].Host.decode() if pkt[HTTPRequest].Host else ""
                record["info"] = f"{method} {host}{path}"
            except:
                record["info"] = "HTTP Request"
            stats["http"] += 1
            stats["tcp"] -= 1
        elif pkt.haslayer(HTTPResponse):
            record["protocol"] = "HTTP"
            record["color"] = "http"
            try:
                status = pkt[HTTPResponse].Status_Code.decode()
                record["info"] = f"HTTP {status}"
            except:
                record["info"] = "HTTP Response"
            stats["http"] += 1
            stats["tcp"] -= 1

    # UDP
    elif pkt.haslayer(UDP):
        record["protocol"] = "UDP"
        record["color"] = "udp"
        record["src_port"] = pkt[UDP].sport
        record["dst_port"] = pkt[UDP].dport
        record["info"] = f"{pkt[UDP].sport} → {pkt[UDP].dport}"
        stats["udp"] += 1

        # DNS
        if pkt.haslayer(DNS):
            record["protocol"] = "DNS"
            record["color"] = "dns"
            try:
                if pkt[DNS].qr == 0 and pkt[DNS].qdcount > 0:
                    qname = pkt[DNS].qd.qname.decode().rstrip(".")
                    record["info"] = f"Query: {qname}"
                else:
                    record["info"] = "DNS Response"
            except:
                record["info"] = "DNS"
            stats["dns"] += 1
            stats["udp"] -= 1

    else:
        stats["other"] += 1

    # Payload (first 80 chars, printable)
    if pkt.haslayer(Raw):
        try:
            raw = pkt[Raw].load
            printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw[:80])
            record["payload"] = printable
        except:
            pass

    stats["total"] += 1
    stats["bytes_total"] += len(pkt)
    return record

# ─────────────────────────────────────────────
# Packet Parsing - Raw Socket Fallback
# ─────────────────────────────────────────────
PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}

def parse_raw_packet(data):
    """Parse raw IP packet bytes."""
    record = {
        "id": stats["total"] + 1,
        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "protocol": "OTHER",
        "src_ip": "—",
        "dst_ip": "—",
        "src_port": "—",
        "dst_port": "—",
        "length": len(data),
        "ttl": "—",
        "flags": "—",
        "payload": "",
        "info": "",
        "color": "other",
    }
    try:
        # IP header is first 20 bytes (without options)
        ip_header = data[:20]
        iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
        version_ihl = iph[0]
        ihl = (version_ihl & 0xF) * 4
        proto_num = iph[6]
        record["ttl"] = iph[5]
        record["src_ip"] = socket.inet_ntoa(iph[8])
        record["dst_ip"] = socket.inet_ntoa(iph[9])
        record["protocol"] = PROTO_MAP.get(proto_num, f"PROTO-{proto_num}")
        record["color"] = record["protocol"].lower() if record["protocol"] in PROTO_MAP.values() else "other"

        ip_counter[record["src_ip"]] += 1

        if proto_num == 6:  # TCP
            tcp_header = data[ihl:ihl+20]
            tcph = struct.unpack('!HHLLBBHHH', tcp_header)
            record["src_port"] = tcph[0]
            record["dst_port"] = tcph[1]
            flags_raw = tcph[5]
            flag_str = ""
            if flags_raw & 0x02: flag_str += "SYN "
            if flags_raw & 0x10: flag_str += "ACK "
            if flags_raw & 0x01: flag_str += "FIN "
            if flags_raw & 0x04: flag_str += "RST "
            record["flags"] = flag_str.strip()
            record["info"] = f"{tcph[0]} → {tcph[1]} [{flag_str.strip()}]"
            stats["tcp"] += 1
            # payload
            tcp_ihl = ((tcph[4] >> 4) & 0xF) * 4
            payload = data[ihl + tcp_ihl:]
            record["payload"] = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:80])

        elif proto_num == 17:  # UDP
            udp_header = data[ihl:ihl+8]
            udph = struct.unpack('!HHHH', udp_header)
            record["src_port"] = udph[0]
            record["dst_port"] = udph[1]
            record["info"] = f"{udph[0]} → {udph[1]}"
            stats["udp"] += 1

        elif proto_num == 1:  # ICMP
            icmp_header = data[ihl:ihl+4]
            icmph = struct.unpack('!BBH', icmp_header)
            icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable", 11: "TTL Exceeded"}
            record["info"] = icmp_types.get(icmph[0], f"Type {icmph[0]}")
            stats["icmp"] += 1
        else:
            stats["other"] += 1

        stats["total"] += 1
        stats["bytes_total"] += len(data)
    except Exception as e:
        pass
    return record

# ─────────────────────────────────────────────
# Sniffer Thread
# ─────────────────────────────────────────────
def packet_callback(pkt):
    """Called for each captured packet (scapy mode)."""
    global sniffing
    if not sniffing:
        return
    try:
        record = parse_packet_scapy(pkt)
        captured_packets.append(record)
        if len(captured_packets) > MAX_PACKETS:
            captured_packets.pop(0)
        if socketio:
            socketio.emit('packet', record)
            if stats["total"] % 10 == 0:
                socketio.emit('stats', get_stats())
    except Exception as e:
        pass

def raw_socket_sniff():
    """Raw socket capture loop (Linux only)."""
    global sniffing
    try:
        if sys.platform == "win32":
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            s.bind((local_ip, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        else:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))

        s.settimeout(1.0)
        while sniffing:
            try:
                data, _ = s.recvfrom(65535)
                # On Linux AF_PACKET we get full Ethernet frame, skip 14 bytes
                if sys.platform != "win32":
                    data = data[14:]
                record = parse_raw_packet(data)
                captured_packets.append(record)
                if len(captured_packets) > MAX_PACKETS:
                    captured_packets.pop(0)
                if socketio:
                    socketio.emit('packet', record)
                    if stats["total"] % 10 == 0:
                        socketio.emit('stats', get_stats())
            except socket.timeout:
                continue
        if sys.platform == "win32":
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        s.close()
    except PermissionError:
        print("[!] Permission denied. Run as Administrator/root.")
        if socketio:
            socketio.emit('error', {'message': 'Permission denied. Run as Administrator/root/sudo.'})
    except Exception as e:
        print(f"[!] Raw socket error: {e}")
        if socketio:
            socketio.emit('error', {'message': str(e)})

def start_scapy_sniff(iface=None, bpf_filter=""):
    """Start scapy sniffer in thread."""
    global sniffing
    kwargs = {"prn": packet_callback, "store": False}
    if iface:
        kwargs["iface"] = iface
    if bpf_filter:
        kwargs["filter"] = bpf_filter
    try:
        sniff(**kwargs)
    except Exception as e:
        print(f"[!] Scapy sniff error: {e}")
        if socketio:
            socketio.emit('error', {'message': str(e)})

# ─────────────────────────────────────────────
# Stats Helper
# ─────────────────────────────────────────────
def get_stats():
    elapsed = 0
    if stats["start_time"]:
        elapsed = round(time.time() - stats["start_time"], 1)
    pps = round(stats["total"] / elapsed, 1) if elapsed > 0 else 0
    top_ips = sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:5]
    return {
        **stats,
        "elapsed": elapsed,
        "pps": pps,
        "top_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
        "bytes_kb": round(stats["bytes_total"] / 1024, 2),
        "start_time": stats["start_time"],
    }

# ─────────────────────────────────────────────
# Flask Routes
# ─────────────────────────────────────────────
HTML_PAGE = open(os.path.join(os.path.dirname(__file__), "index.html")).read() if os.path.exists(os.path.join(os.path.dirname(__file__), "index.html")) else "<h1>index.html not found</h1>"

@app.route("/")
def index():
    return HTML_PAGE

@app.route("/api/packets")
def api_packets():
    return jsonify(captured_packets[-100:])

@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())

@socketio.on("start_sniff")
def handle_start(data):
    global sniffing, sniff_thread, stats, captured_packets, ip_counter
    if sniffing:
        emit("error", {"message": "Already sniffing."})
        return

    # Reset
    captured_packets.clear()
    ip_counter.clear()
    for k in ["total","tcp","udp","icmp","arp","dns","http","other","bytes_total"]:
        stats[k] = 0
    stats["start_time"] = time.time()
    sniffing = True

    iface = data.get("iface", None)
    bpf = data.get("filter", "")

    if SCAPY_AVAILABLE:
        sniff_thread = threading.Thread(target=start_scapy_sniff, args=(iface, bpf), daemon=True)
    else:
        sniff_thread = threading.Thread(target=raw_socket_sniff, daemon=True)
    sniff_thread.start()
    emit("started", {"message": "Sniffing started", "engine": "scapy" if SCAPY_AVAILABLE else "raw_socket"})
    print(f"[+] Sniffing started | engine={'scapy' if SCAPY_AVAILABLE else 'raw_socket'}")

@socketio.on("stop_sniff")
def handle_stop():
    global sniffing
    sniffing = False
    emit("stopped", {"message": "Sniffing stopped", "stats": get_stats()})
    print("[+] Sniffing stopped")

@socketio.on("clear")
def handle_clear():
    global captured_packets, ip_counter, stats
    captured_packets.clear()
    ip_counter.clear()
    for k in ["total","tcp","udp","icmp","arp","dns","http","other","bytes_total"]:
        stats[k] = 0
    stats["start_time"] = None
    emit("cleared", {})

@socketio.on("get_stats")
def handle_get_stats():
    emit("stats", get_stats())

# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
if __name__ == "__main__":
    if not FLASK_AVAILABLE:
        print("Install dependencies: pip install flask flask-socketio scapy")
        sys.exit(1)
    print("=" * 55)
    print("  🔍  Network Sniffer — http://localhost:5000")
    print("=" * 55)
    print(f"  Engine : {'Scapy' if SCAPY_AVAILABLE else 'Raw Socket (fallback)'}")
    print(f"  Note   : Requires root/Administrator privileges")
    print("=" * 55)
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
