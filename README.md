## Safe-Sure Firewall (starter)

Rule-based traffic monitor + IDS-style alerts + dashboard.

### What you get
- **Traffic ingestion**: replay from a `.pcap` file (works on any OS) and optional live capture (needs admin + capture drivers).
- **Detection**: simple, explainable rules (rate spikes, suspicious ports, port-scan style fanout).
- **Actions**: log + alert; optional blocking (best-effort, OS-dependent).
- **Storage**: MongoDB Atlas collections (`packet_logs`, `alerts`, `blocked_ips`).
- **Dashboard**: Streamlit UI for recent traffic, alerts, blocked IPs.

### Quick start (recommended: PCAP replay)
1) Create a venv and install deps:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

2) Run the monitor (replay mode):

```bash
python -m safesure_firewall.monitor --pcap sample.pcap --mongo-uri "YOUR_ATLAS_URI" --mongo-db safesure
```

3) Run the dashboard:

```bash
streamlit run dashboard/app.py
```

### Live capture (optional)
Live capture on Windows typically requires **Npcap** and admin privileges. If you have capture working, you can try:

```bash
python -m safesure_firewall.monitor --live --iface "Wi-Fi" --mongo-uri "YOUR_ATLAS_URI" --mongo-db safesure
```

### Notes
- This is **educational** IDS/firewall logic. A real firewall uses kernel hooks/drivers and careful safe-listing.
- Encrypted traffic: we mostly use headers/metadata; payload inspection is intentionally not required.

