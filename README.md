[mini_ids-readme.md](https://github.com/user-attachments/files/37069635/mini_ids-readme.md)



# mini_IDS

A lightweight, offline **Network Intrusion Detection System (NIDS)** engineered in **C++17** with a decoupled **PySide6** dark-theme Security Operations Console (SOC) desktop dashboard.

Developed as a Data Structures & Algorithms project at **NUST — Military College of Signals (MCS), BEIS-6B**.

---

## Overview

`mini_IDS` reads raw binary `libpcap` v2.4 capture files (`.pcap`), decodes protocol headers directly from raw bytes, scans packet payloads against attack signatures in a single linear pass, tracks concurrent network flows with automatic idle expiry, and detects sliding-window port-scanning behavior in real time.

### Key Highlights

* **Zero Capture-Driver Dependencies:** Custom binary `.pcap` file reader using standard C++ `std::ifstream` (no Npcap/WinPcap/libpcap required).
* **Custom Data Structures from Scratch:** Hand-built separate-chaining hash tables (with polynomial hashing and dynamic rehashing) and a lazy-deletion min-heap (`std::priority_queue`).
* **Single-Pass Multi-Pattern Matching:** Aho-Corasick automaton (trie + BFS failure links) matches all signatures simultaneously in $O(L + z)$ time per packet.
* **Decoupled SOC Dashboard:** Native C++17 engine streams pipe-delimited telemetry (`--gui`) to a PySide6 desktop console with charts, filtering, CSV export, and live engine internals.

---

## System Architecture

The backend is organized as a **five-module sequential C++17 pipeline**:

```text
[ .pcap file ] + [ rules.txt ]
        │
        ▼
1. Packet Ingester    ── Reads libpcap v2.4 global (24 B) & packet (16 B) headers + raw frame bytes
        │
        ▼
2. Protocol Parser    ── Decodes Ethernet II / 802.1Q VLAN -> IPv4 -> TCP/UDP payload slice
        │
        ├─────────────────────────────────────────────┐
        ▼                                             ▼
3. Signature Engine                           4. Flow Tracker & Port-Scan Detector
   Aho-Corasick automaton                        • Custom hash table + lazy-deletion min-heap
   (single-pass scan vs. rules.txt)              • 5s sliding window (≥ 20 distinct ports)
        │                                             │
        └──────────────────────┬──────────────────────┘
                               ▼
5. Alert Manager      ── Assigns severity, bins 1s timeline, ranks top IPs, emits CLI / --gui output
                               │
                               ▼
PySide6 SOC Dashboard ── Overview · Alerts · Port Scans · Rules · Engine Internals
```

### Module Breakdown

1. **Packet Ingester (`packet_ingester`):** Opens `.pcap` files in binary mode, parses the 24-byte global header and 16-byte per-packet headers with EOF/truncation checks, and preserves microsecond timestamps and link type.
2. **Protocol Parser (`protocolParser`):** Strips Ethernet II (including optional 4-byte 802.1Q VLAN tags `0x8100`), validates non-fragmented IPv4 headers (`IHL >= 20` bytes), extracts TCP/UDP ports and flags using endian-safe bit-shifting, and safely bounds payload slices.
3. **Signature Engine (Aho-Corasick):** Loads literal attack signatures from `rules.txt`, builds a prefix trie and BFS failure links, and scans every payload in one left-to-right pass while catching overlapping matches and reporting exact byte offsets.
4. **State Tracker & Port-Scan Detector (`tracker` & `detector`):**
   * **Flow Tracker:** Tracks unidirectional 5-tuple flows `(srcIP, dstIP, srcPort, dstPort, protocol)` in a custom hash table that doubles buckets at a `0.75` load factor, paired with a min-heap using lazy deletion to expire flows idle for over `30 s`.
   * **Port-Scan Detector:** Maintains a per-source-IP `5 s` sliding window (FIFO queue + reference-counted port table) and triggers an alert once when `20` distinct destination ports are hit within the window (using an `alerted` edge-trigger to prevent alert spam).
5. **Alert Manager (`alertManager`):** Logs alerts with timestamps, severities, and details; aggregates packets and alerts into 1-second timeline bins; ranks top alerting source IPs; and streams structured output to the PySide6 dashboard.

---

## Data Structures & Complexity

| Component | Data Structure / Algorithm | Time Complexity |
| :--- | :--- | :--- |
| **Signature Matching** | Aho-Corasick automaton (trie + BFS failure links) | $O(L + z)$ per packet ($L$ = payload length, $z$ = matches) |
| **Flow Tracking** | Custom hash table (separate chaining, prime `131` hash, rehash at `0.75`) | $O(1)$ amortized lookup / insert |
| **Idle Flow Expiry** | Min-heap with lazy deletion (`30 s` timeout) | $O(\log F)$ push / pop |
| **Port-Scan Detection** | Per-IP FIFO sliding window queue + frequency-counted port table | $O(1)$ amortized per packet |
| **Alert Ranking** | Priority queue (max-heap on severity, min-heap on timestamp) | $O(\log A)$ push / pop |

---

## Dashboard

<img width="1919" height="1033" alt="mini_IDS SOC Dashboard" src="https://github.com/user-attachments/assets/62ad2fd8-c707-4847-bc6a-9ca57cc0fbc8" />

### Verified Test Results (`demo_attack.pcap` + `rules.txt`)

* **Packets Processed:** `1,446` valid IPv4 TCP/UDP packets in `0.05 s`
* **Total Alerts:** `21` (`19` `CRITICAL` signature matches, `2` `HIGH` port scans)
* **Engine Internals:** `2,048` hash buckets (dynamically rehashed from `1,024`), `1,023` expired flows, `179` active flows, `423` heap entries (including `244` stale lazy-deletion entries), `25` rules loaded

---

## Repository Structure

```text
mini_IDS/
├── include/          # C++17 headers (ingester, parser, tracker, detector, alertManager)
├── src/              # C++17 implementations & main pipeline
├── gui/              # PySide6 SOC desktop dashboard
├── data/             # Sample captures (demo_attack.pcap, demo_benign.pcap)
├── rules.txt         # Literal attack signature rules (one pattern per line)
└── CMakeLists.txt    # Build configuration
```

---

## Build & Run

### 1. Build the C++17 Engine

```bash
cmake -S . -B build
cmake --build build
```

### 2. Run in CLI Mode

```bash
./build/mini_ids data/demo_attack.pcap rules.txt
```

### 3. Launch the PySide6 Dashboard

```bash
pip install PySide6
python gui/app.py
```

---

## Limitations & Future Work

* **Offline Analysis Only:** Inspects saved `.pcap` v2.4 files rather than live network interface capture.
* **Protocol Scope:** Parses **Ethernet II** (with optional 802.1Q VLAN), **IPv4**, and **TCP/UDP** headers only; other link types, IPv6, ARP, and fragmented IPv4 packets are skipped.
* **Plaintext Literal Matching:** Operates per packet without TCP stream reassembly or regex support, so encrypted **HTTPS/TLS** payloads cannot be inspected (though flow tracking and port-scan detection still operate on TLS headers).
* **Two Severity Levels Active:** Currently emits `CRITICAL` (signature matches) and `HIGH` (port scans); `MEDIUM` and `LOW` tiers are reserved for future multi-threshold expansion.
* **Automaton Telemetry:** Exposing a state-count getter on the Aho-Corasick class will populate the `Aho-Corasick States` field on the Engine Internals tab.

---
