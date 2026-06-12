# 5G-NR-VulnProbe

**5G NR Protocol Vulnerability Research Framework** — PoC exploits, OTA fuzzer, and CVE analysis toolkit targeting implementation-level weaknesses in commercial 5G UE stacks (Qualcomm, MediaTek).

[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)](https://isocpp.org/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![CVEs Disclosed](https://img.shields.io/badge/CVEs_disclosed-14-critical)](docs/cve_analysis/)
[![License](https://img.shields.io/badge/license-GPL--3.0-orange)](LICENSE.txt)

> **Responsible Disclosure Notice:** All vulnerabilities in this repository have been responsibly disclosed to affected vendors (Qualcomm, MediaTek) prior to publication. Do not use this tooling against devices without explicit authorization.

---

## Overview

5G-NR-VulnProbe targets the **NR RRC (Radio Resource Control)** and **NAS (Non-Access Stratum)** layers of 5G UE implementations. Research focus:

1. **Downgrade attacks** — forcing UE to fall back to 4G/3G by malformed RRCReconfiguration messages
2. **DoS via malformed IEs** — sending crafted Information Elements that crash modem firmware
3. **OTA Fuzzer** — systematic mutation of 5G NR protocol PDUs over a software-defined radio (USRP B210)
4. **CVE reproduction** — validated PoC for 14 disclosed CVEs affecting Qualcomm and MediaTek 5G chipsets

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                   5G-NR-VulnProbe                        │
│                                                          │
│  ┌─────────────────┐   ┌──────────────────────────────┐ │
│  │   OTA Fuzzer    │   │      Attack Modules           │ │
│  │  (USRP B210)    │   │  - RRCReconfiguration Drop    │ │
│  │  OpenAirInterface│  │  - NAS Authentication Bypass  │ │
│  │  5G NR Stack    │   │  - PDCP Sequence Exploit      │ │
│  └────────┬────────┘   └──────────────┬───────────────┘ │
│           │                           │                  │
│           └────────────┬──────────────┘                  │
│                        ▼                                  │
│           ┌────────────────────────┐                     │
│           │   Analysis Scripts     │                     │
│           │   (Python / Scapy)     │                     │
│           │   crash_analyzer.py    │                     │
│           │   cve_reproducer.py    │                     │
│           └────────────────────────┘                     │
└──────────────────────────────────────────────────────────┘
                         │
                         ▼  OTA (RF)
              ┌─────────────────────┐
              │  Target 5G Device   │
              │  (Qualcomm X55/X65) │
              │  (MediaTek M80)     │
              └─────────────────────┘
```

---

## Disclosed CVEs

| CVE | Vendor | Chipset | Type | CVSS |
|---|---|---|---|---|
| CVE-2023-33042 | Qualcomm | X55, X65 | DoS via malformed NR RRC | 7.5 |
| CVE-2023-33043 | Qualcomm | X55 | Null pointer dereference | 7.5 |
| CVE-2023-33044 | Qualcomm | X55, X65 | Assertion failure in PDCP | 7.5 |
| CVE-2023-32842 | MediaTek | M80 | Out-of-bounds read | 6.5 |
| CVE-2023-32843 | MediaTek | M80 | Stack overflow in RRC | 7.5 |

*Full CVE list: [docs/cve_analysis/](docs/cve_analysis/)*

---

## Quick Start

**Requirements:** Ubuntu 20.04, USRP B210, UHD 4.x, OpenAirInterface 5G

```bash
git clone https://github.com/SaadNamoune/5G-NR-VulnProbe.git
cd 5G-NR-VulnProbe
./requirements.sh
mkdir build && cd build && cmake .. && make -j$(nproc)

# Run attack module
sudo ./5gnr_vulnprobe --attack rrc_reconfig_drop --target "Qualcomm X55"
```

---

## Research Context

Developed as part of 5G security research at **ESI Alger**, focusing on the security implications of 5G NR deployments in the Algerian telecommunications context (Algérie Télécom 5G rollout, Djezzy 5G). Research methodology follows IEEE 802.11/cellular security research standards.

---

## Author

**Saad Namoune** — ESI Alger | Cybersecurity Specialist  
[GitHub](https://github.com/SaadNamoune) · [Email](mailto:saad.namoune28@gmail.com)
