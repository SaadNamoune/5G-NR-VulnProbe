# Architecture — 5G-NR-VulnProbe

## System Overview

5G-NR-VulnProbe operates as a rogue 5G NR gNB (base station) that broadcasts protocol-aware malformed PDUs to trigger implementation bugs in commercial UE modem firmware.

```
┌───────────────────────────────────────────────────────────────┐
│                    Researcher Workstation                      │
│                                                               │
│  ┌──────────────┐   ┌─────────────────────────────────────┐  │
│  │  Analysis    │   │     5G-NR-VulnProbe Core (C++17)     │  │
│  │  Pipeline    │   │                                     │  │
│  │ (Python)     │   │  ┌──────────┐  ┌────────────────┐  │  │
│  │              │   │  │  Fuzzer  │  │ Attack Modules │  │  │
│  │ crash_       │◄──┤  │ Engine   │  │ rrc_reconfig   │  │  │
│  │ analyzer.py  │   │  │          │  │ nas_auth       │  │  │
│  │ cve_repro-   │   │  │ Mutation │  │ pdcp_seq       │  │  │
│  │ ducer.py     │   │  │ Strategy │  └──────┬─────────┘  │  │
│  │ session_     │   │  └────┬─────┘         │            │  │
│  │ stats.py     │   │       └───────────────┘            │  │
│  └──────────────┘   │              │                     │  │
│                     │   ┌──────────▼──────────┐          │  │
│                     │   │  OpenAirInterface    │          │  │
│                     │   │  5G NR gNB Stack     │          │  │
│                     │   └──────────┬──────────┘          │  │
│                     └─────────────┼─────────────────────┘  │
└─────────────────────────────────┬─┼─────────────────────────┘
                                  │ │ USB 3.0
                          ┌───────▼─▼──────┐
                          │  USRP B210     │
                          │  SDR Hardware  │
                          │  (10 MHz BW)   │
                          └───────┬────────┘
                                  │ RF (Sub-6 GHz)
                          ┌───────▼────────┐
                          │  Target UE     │
                          │  (5G Device)   │
                          │  Qualcomm X55  │
                          │  MediaTek M80  │
                          └────────────────┘
```

## Component Details

### Fuzzer Engine
- **Mutation Strategies:** bit-flip, field boundary, type confusion, length extension
- **Protocol Awareness:** respects ASN.1 structure of 3GPP TS 38.331 (RRC), 38.413 (NAS)
- **Coverage Feedback:** monitors ADB crash log for new crash types to guide mutation

### Attack Modules (C++ shared libs loaded at runtime)
| Module | Target Layer | 3GPP Reference | CVEs Triggered |
|---|---|---|---|
| `rrc_reconfig_drop` | RRC | TS 38.331 §5.3.5 | CVE-2023-33042, CVE-2023-33044 |
| `pdcp_count_assertion` | PDCP | TS 38.323 §5.2 | CVE-2023-33043 |
| `nas_auth_oob` | NAS | TS 24.501 §5.4.1 | CVE-2023-32842 |
| `rlc_mac_crash` | RLC/MAC | TS 38.322/323 | CVE-2023-32843 |

### Analysis Pipeline
1. **Crash Collection:** ADB `bugreport` or QCDM serial diagnostic
2. **Classification:** `crash_analyzer.py` → crash type + severity
3. **CVE Matching:** `cve_reproducer.py` → signature matching against known CVE patterns
4. **Aggregation:** `session_stats.py` → multi-session statistics

## Physical Setup

```
Workstation ─USB3─► USRP B210 ─RF─► Target Phone
     │                                    │
     └────────ADB (USB/WiFi)──────────────┘
```

Required hardware:
- USRP B210 (or USRP N210 with daughterboard)
- UHD 4.x driver
- Ubuntu 22.04 host (OAI 5G NR requirement)
- Target device with USB debugging enabled
