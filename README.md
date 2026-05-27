# 🔍 NetSniffer — Python Network Packet Analyzer

A beautiful real-time network packet sniffer with a dark hacker-aesthetic web dashboard.

---

## 📁 Files
```
network_sniffer/
├── sniffer_backend.py   ← Python Flask + Scapy backend
├── index.html           ← Web dashboard (served by backend)
├── requirements.txt     ← Python dependencies
└── README.md
```

---

## ⚙️ Setup (one time)

```bash
pip install -r requirements.txt
```

> On some systems use `pip3` instead of `pip`.

---

## ▶️ Run

### Linux / macOS (requires root for raw socket access):
```bash
sudo python sniffer_backend.py
```

### Windows (run terminal as Administrator):
```bash
python sniffer_backend.py
```

Then open your browser at:  
**http://localhost:5000**

---

## 🎛️ Features

| Feature | Description |
|--------|-------------|
| **Live capture** | Real-time packet stream via WebSocket |
| **Protocol detection** | TCP, UDP, ICMP, ARP, DNS, HTTP |
| **BPF Filters** | e.g. `tcp port 80`, `udp`, `icmp`, `host 8.8.8.8` |
| **Interface select** | Specify `eth0`, `wlan0`, etc. or leave blank for auto |
| **Click for details** | Full packet detail panel with payload preview |
| **Protocol filters** | Toggle TCP/UDP/ICMP/DNS/ARP/HTTP buttons |
| **Search** | Filter by IP, port, protocol, or info |
| **Stats sidebar** | Packets/sec, protocol breakdown bars, top source IPs |
| **Auto-scroll** | Pauses on manual scroll, resumes at bottom |

---

## 🔬 Protocol Colors

- 🔵 **TCP** — Transmission Control Protocol
- 🟢 **UDP** — User Datagram Protocol  
- 🟡 **ICMP** — Internet Control Message Protocol (ping)
- 🟣 **ARP** — Address Resolution Protocol
- 🟠 **DNS** — Domain Name System
- 🩵 **HTTP** — HyperText Transfer Protocol

---

## ⚠️ Notes

- **Scapy** is preferred for richer parsing. Falls back to raw socket if unavailable.
- On **Linux**, raw socket requires `root` or `CAP_NET_RAW`.
- On **Windows**, run terminal as **Administrator**.
- HTTP layer detection only works with unencrypted traffic (not HTTPS).

---

## 🛠️ VSCode Tips

1. Open the `network_sniffer/` folder in VSCode
2. Open integrated terminal: `` Ctrl+` ``
3. Run `sudo python sniffer_backend.py`
4. Browse to `http://localhost:5000`

For auto-restart on save, install the VSCode extension **Python** and use the Run button.
