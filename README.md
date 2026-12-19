# BeaconWatch

Network traffic analyzer for C2 beacon detection, DNS tunneling identification, and exfiltration tracking. Parses PCAP files offline and applies statistical analysis to detect malicious communication patterns.

## Features

| Module | Detection |
|--------|-----------|
| **Beacon** | Periodic callback detection via inter-arrival time statistics (CV analysis, jitter profiling, known C2 sleep intervals) |
| **DNS** | DNS tunneling (high-entropy subdomains), DGA detection, excessive TXT/NULL queries, long label exfiltration |
| **TLS** | Domain fronting (SNI/Host mismatch), non-standard TLS ports, outdated protocol versions |
| **Exfil** | Non-standard port transfers, large data volumes, protocol anomalies |

All findings are mapped to **MITRE ATT&CK** techniques with heatmap visualization.

## Build

Cross-compile for Windows (requires MinGW):

```bash
sudo apt install gcc-mingw-w64-x86-64
make
```

## Usage

```
BeaconWatch.exe -f capture.pcap                     # Full analysis
BeaconWatch.exe -f capture.pcap --beacon             # Beacon detection only
BeaconWatch.exe -f capture.pcap --dns                # DNS analysis only
BeaconWatch.exe -f capture.pcap -t 0.20              # Strict beacon threshold
BeaconWatch.exe -f capture.pcap -o report.json       # Export JSON report
```

## Options

| Flag | Description |
|------|-------------|
| `-f <file>` | PCAP file to analyze |
| `-t <0.0-1.0>` | Beacon jitter threshold (default: 0.35) |
| `--beacon` | Beacon analysis only |
| `--dns` | DNS analysis only |
| `-o <file>` | JSON report output |
| `-h` | Help |

## Detection Methods

### Beacon Analysis
Computes inter-arrival time statistics for each connection pair:
- **Coefficient of Variation (CV)**: CV < 0.05 = high-confidence beacon, CV < 0.20 = probable beacon with jitter
- **Known sleep intervals**: 30s, 60s, 5min, 10min, 15min, 30min, 1h
- **Payload consistency**: uniform packet sizes indicate check-ins

### DNS Tunneling
- Shannon entropy of subdomain labels (> 3.5 = suspicious)
- Subdomain diversity per base domain
- TXT/NULL record abuse
- Label length anomalies (> 40 chars = encoding)

### TLS Anomalies
- SNI extraction from ClientHello
- Domain fronting via SNI vs HTTP Host header comparison
- Encrypted channels on non-standard ports

## MITRE ATT&CK Coverage

| Technique | Description |
|-----------|-------------|
| T1071.001 | Web Protocols |
| T1071.004 | DNS |
| T1573.001/002 | Encrypted Channel |
| T1572 | Protocol Tunneling |
| T1090.004 | Domain Fronting |
| T1571 | Non-Standard Port |
| T1029 | Scheduled Transfer |
| T1041 | Exfiltration Over C2 |
| T1048.001 | Exfiltration Over Encrypted Alt Protocol |
| T1568 | Dynamic Resolution (DGA) |

## Output

Exit code `2` if critical or high severity findings are detected (useful for CI/automation).
