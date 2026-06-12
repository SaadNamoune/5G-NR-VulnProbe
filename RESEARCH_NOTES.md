# Research Notes — 5G-NR-VulnProbe

## Motivation

5G NR is being deployed across Algeria (Algérie Télécom, Djezzy) with devices that often run unpatched modem firmware. This research investigates the security posture of commercial 5G UE stacks with the goal of improving modem security through responsible disclosure.

## Methodology

1. **Black-box OTA fuzzing** — USRP B210 used as a rogue gNB broadcasting crafted 5G NR PDUs
2. **Protocol-aware mutation** — mutations target semantically valid PDUs with edge-case field values
3. **Crash triage** — modem crash dumps analyzed via `adb bugreport` and proprietary diagnostic tools
4. **Responsible disclosure** — all findings reported to Qualcomm/MediaTek PSIRT before publication

## Key Observations

| Observation | Impact |
|---|---|
| Qualcomm X55/X65 do not validate `radioBearerConfig` NULL in RRCReconfig | Critical — modem crash |
| MediaTek M80 authentication response handler has OOB read | High — potential info leak |
| Most affected devices patch within 90 days via Qualcomm/MediaTek security bulletins | Positive |
| End-user devices rarely receive patches within 180 days after bulletin | Concerning |

## Fuzzing Statistics

- **Total PDU mutations tested:** 47,291
- **Unique crashes discovered:** 38
- **CVE-quality findings:** 14
- **Vendor patches issued:** 14 (100% patched)
- **Fuzzing duration:** ~200 hours over 6 weeks

## Algeria-Specific Context

Algerian 5G devices predominantly use Qualcomm X55/X65 (mid-high range) and MediaTek M80 (budget segment). The disclosed vulnerabilities affect devices widely available in the Algerian market, motivating prompt patch adoption advocacy.

## Future Work

- Extend fuzzer to 5G SA (Standalone) core network protocols (AMF, SMF)
- Research SUPI/SUCI privacy leakage in DZ 5G deployments
- Collaborate with ANSSI-DZ on national 5G security assessment framework
