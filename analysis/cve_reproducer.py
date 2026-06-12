"""CVE reproduction validator — confirms a crash log matches a known CVE pattern."""
from __future__ import annotations
import re
from dataclasses import dataclass


@dataclass
class CVESignature:
    cve_id: str
    vendor: str
    chipset: str
    attack_module: str
    crash_pattern: str
    pdu_field: str
    description: str


KNOWN_CVES: list[CVESignature] = [
    CVESignature("CVE-2023-33042", "Qualcomm", "X55/X65", "rrc_reconfig",
                 r"NULL pointer.*rrc_conn_recfg", "rrcReconfiguration.criticalExtensions",
                 "Null pointer dereference when processing malformed RRCReconfiguration"),
    CVESignature("CVE-2023-33043", "Qualcomm", "X55", "rrc_reconfig",
                 r"Assertion.*pdcp_count.*failed", "pdcp-Config.drb-ContinueROHC",
                 "Assertion failure in PDCP count check during RRCReconfiguration"),
    CVESignature("CVE-2023-32842", "MediaTek", "M80", "nas_auth",
                 r"out.of.bounds read.*authentication", "authenticationResponse.res",
                 "OOB read in NAS Authentication Response handler"),
]


def match_cve(crash_text: str, attack_module: str) -> list[CVESignature]:
    matches = []
    for cve in KNOWN_CVES:
        if cve.attack_module != attack_module:
            continue
        if re.search(cve.crash_pattern, crash_text, re.I):
            matches.append(cve)
    return matches


def reproduction_report(crash_log_path: str, attack_module: str) -> dict:
    with open(crash_log_path, "r", errors="replace") as f:
        text = f.read()
    matched = match_cve(text, attack_module)
    return {
        "crash_log": crash_log_path,
        "attack_module": attack_module,
        "cve_matches": [{"cve": c.cve_id, "vendor": c.vendor, "description": c.description} for c in matched],
        "confirmed": len(matched) > 0,
    }
