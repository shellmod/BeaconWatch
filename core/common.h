#ifndef BW_COMMON_H
#define BW_COMMON_H

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <time.h>

// ============================================================================
//  BeaconWatch - common types, macros, MITRE mappings
// ============================================================================

#define BW_ZERO(p, sz)  memset((p), 0, (sz))

// ANSI color output (green theme for network monitoring)
#define BW_OK(fmt, ...)    printf("  [\033[38;5;82m+\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_ERR(fmt, ...)   printf("  [\033[38;5;196m!\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_INFO(fmt, ...)  printf("  [\033[38;5;245m*\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_WARN(fmt, ...)  printf("  [\033[38;5;220m~\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_PHASE(fmt, ...) printf("\n  [\033[38;5;82m>\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_HIT(fmt, ...)   printf("  [\033[38;5;196mHIT\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_CLEAN(fmt, ...) printf("  [\033[38;5;82mOK\033[0m] " fmt "\n", ##__VA_ARGS__)
#define BW_MITRE(fmt, ...) printf("        \033[38;5;245mMITRE: " fmt "\033[0m\n", ##__VA_ARGS__)

// Severity levels
typedef enum {
    BW_SEV_INFO     = 0,
    BW_SEV_LOW      = 1,
    BW_SEV_MEDIUM   = 2,
    BW_SEV_HIGH     = 3,
    BW_SEV_CRITICAL = 4
} BW_SEVERITY;

// MITRE ATT&CK technique IDs (C2 / Exfiltration)
typedef enum {
    BW_MITRE_NONE           = 0,
    BW_MITRE_T1071_001,     // Application Layer Protocol: Web
    BW_MITRE_T1071_004,     // Application Layer Protocol: DNS
    BW_MITRE_T1573_001,     // Encrypted Channel: Symmetric Crypto
    BW_MITRE_T1573_002,     // Encrypted Channel: Asymmetric Crypto
    BW_MITRE_T1572,         // Protocol Tunneling
    BW_MITRE_T1090_004,     // Proxy: Domain Fronting
    BW_MITRE_T1095,         // Non-Application Layer Protocol
    BW_MITRE_T1571,         // Non-Standard Port
    BW_MITRE_T1029,         // Scheduled Transfer
    BW_MITRE_T1041,         // Exfiltration Over C2 Channel
    BW_MITRE_T1048_001,     // Exfiltration Over Alternative Protocol: Symmetric Encrypted
    BW_MITRE_T1132_001,     // Data Encoding: Standard Encoding
    BW_MITRE_T1001_003,     // Data Obfuscation: Protocol Impersonation
    BW_MITRE_T1568,         // Dynamic Resolution (DGA)
} BW_MITRE_ID;

static inline const char *Bw_MitreStr(BW_MITRE_ID id) {
    switch (id) {
        case BW_MITRE_T1071_001: return "T1071.001 - Web Protocols";
        case BW_MITRE_T1071_004: return "T1071.004 - DNS";
        case BW_MITRE_T1573_001: return "T1573.001 - Symmetric Encrypted Channel";
        case BW_MITRE_T1573_002: return "T1573.002 - Asymmetric Encrypted Channel";
        case BW_MITRE_T1572:     return "T1572 - Protocol Tunneling";
        case BW_MITRE_T1090_004: return "T1090.004 - Domain Fronting";
        case BW_MITRE_T1095:     return "T1095 - Non-Application Layer Protocol";
        case BW_MITRE_T1571:     return "T1571 - Non-Standard Port";
        case BW_MITRE_T1029:     return "T1029 - Scheduled Transfer";
        case BW_MITRE_T1041:     return "T1041 - Exfiltration Over C2";
        case BW_MITRE_T1048_001: return "T1048.001 - Exfil Over Encrypted Alt Protocol";
        case BW_MITRE_T1132_001: return "T1132.001 - Data Encoding";
        case BW_MITRE_T1001_003: return "T1001.003 - Protocol Impersonation";
        case BW_MITRE_T1568:     return "T1568 - Dynamic Resolution (DGA)";
        default: return "N/A";
    }
}

// Connection record (aggregated per src:dst pair)
typedef struct _BW_CONN {
    char     szSrcIp[48];
    char     szDstIp[48];
    uint16_t wSrcPort;
    uint16_t wDstPort;
    uint8_t  bProto;          // IPPROTO_TCP / IPPROTO_UDP
    uint64_t uTotalBytes;
    uint32_t dwPacketCount;
    double   dTimestamps[4096]; // seconds since epoch
    uint32_t dwTsCount;
    char     szHostHeader[256]; // HTTP Host header if seen
    char     szSni[256];       // TLS SNI if seen
    uint8_t  bTlsVersion;     // 0=none, 1=TLS1.0, 2=1.1, 3=1.2, 4=1.3
    char     szJa3[64];       // JA3 hash if computed
} BW_CONN;

#define BW_MAX_CONNS 8192

// DNS query record
typedef struct _BW_DNS_QUERY {
    char     szDomain[256];
    uint16_t wType;            // A, AAAA, TXT, MX, NULL, CNAME
    uint32_t dwCount;
    double   dFirstSeen;
    double   dLastSeen;
    uint32_t dwSubdomainCount;
    double   dAvgLabelEntropy;
    uint32_t dwAvgLabelLen;
} BW_DNS_QUERY;

#define BW_MAX_DNS 4096

// Finding entry
typedef struct _BW_FINDING {
    BW_SEVERITY  Severity;
    BW_MITRE_ID  MitreId;
    char         szCategory[48];
    char         szDescription[512];
    char         szEvidence[512];
    char         szEndpoint[128];
} BW_FINDING;

#define BW_MAX_FINDINGS 512

// Results container
typedef struct _BW_RESULTS {
    BW_FINDING   Findings[BW_MAX_FINDINGS];
    uint32_t     dwCount;
    uint32_t     dwCritical;
    uint32_t     dwHigh;
    uint32_t     dwMedium;
    uint32_t     dwLow;
    uint32_t     dwPacketsAnalyzed;
    uint32_t     dwConnectionsTracked;
    uint32_t     dwDnsQueries;
} BW_RESULTS;

static inline void Bw_AddFinding(BW_RESULTS *pRes, BW_SEVERITY sev,
                                   BW_MITRE_ID mitre, const char *szCat,
                                   const char *szDesc, const char *szEvidence,
                                   const char *szEndpoint) {
    if (pRes->dwCount >= BW_MAX_FINDINGS) return;
    BW_FINDING *f = &pRes->Findings[pRes->dwCount++];
    f->Severity = sev;
    f->MitreId  = mitre;
    strncpy(f->szCategory, szCat, sizeof(f->szCategory) - 1);
    strncpy(f->szDescription, szDesc, sizeof(f->szDescription) - 1);
    if (szEvidence)
        strncpy(f->szEvidence, szEvidence, sizeof(f->szEvidence) - 1);
    if (szEndpoint)
        strncpy(f->szEndpoint, szEndpoint, sizeof(f->szEndpoint) - 1);
    switch (sev) {
        case BW_SEV_CRITICAL: pRes->dwCritical++; break;
        case BW_SEV_HIGH:     pRes->dwHigh++; break;
        case BW_SEV_MEDIUM:   pRes->dwMedium++; break;
        case BW_SEV_LOW:      pRes->dwLow++; break;
        default: break;
    }
}

// Scan options
typedef struct _BW_OPTIONS {
    char     szPcapFile[MAX_PATH];  // Offline PCAP file
    int      bLiveCapture;          // Live capture mode
    int      bDnsOnly;              // DNS analysis only
    int      bBeaconOnly;           // Beacon analysis only
    uint32_t dwDuration;            // Live capture duration (seconds)
    double   dBeaconThreshold;      // Jitter threshold for beacon detection (0.0-1.0)
} BW_OPTIONS;

// Shannon entropy of a byte buffer
static inline double Bw_Entropy(const uint8_t *pBuf, size_t nLen) {
    if (nLen == 0) return 0.0;
    uint32_t freq[256] = {0};
    for (size_t i = 0; i < nLen; i++) freq[pBuf[i]]++;
    double ent = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / (double)nLen;
        ent -= p * log2(p);
    }
    return ent;
}

// Shannon entropy of a string (for domain labels)
static inline double Bw_StringEntropy(const char *sz) {
    return Bw_Entropy((const uint8_t *)sz, strlen(sz));
}

#endif // BW_COMMON_H
