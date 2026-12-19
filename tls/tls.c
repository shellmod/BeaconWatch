#include "tls.h"

// ============================================================================
//  Extract SNI from TLS ClientHello
// ============================================================================

static int ExtractSni(const uint8_t *pPayload, uint32_t dwLen,
                       char *szSni, size_t nSniLen) {
    szSni[0] = '\0';

    // TLS record header: type(1) + version(2) + length(2)
    if (dwLen < 5) return 0;
    if (pPayload[0] != 0x16) return 0; // Not handshake

    // Handshake header: type(1) + length(3) + version(2)
    uint32_t off = 5;
    if (off >= dwLen) return 0;
    if (pPayload[off] != 0x01) return 0; // Not ClientHello
    off += 4; // Skip type + length

    // Client version (2) + Random (32) = 34 bytes
    off += 34;
    if (off >= dwLen) return 0;

    // Session ID length + session ID
    uint8_t bSessLen = pPayload[off];
    off += 1 + bSessLen;
    if (off + 2 >= dwLen) return 0;

    // Cipher suites length + cipher suites
    uint16_t wCipherLen = (pPayload[off] << 8) | pPayload[off + 1];
    off += 2 + wCipherLen;
    if (off >= dwLen) return 0;

    // Compression methods length + methods
    uint8_t bCompLen = pPayload[off];
    off += 1 + bCompLen;
    if (off + 2 >= dwLen) return 0;

    // Extensions length
    uint16_t wExtLen = (pPayload[off] << 8) | pPayload[off + 1];
    off += 2;

    uint32_t dwExtEnd = off + wExtLen;
    if (dwExtEnd > dwLen) dwExtEnd = dwLen;

    // Walk extensions looking for SNI (type 0x0000)
    while (off + 4 < dwExtEnd) {
        uint16_t wExtType = (pPayload[off] << 8) | pPayload[off + 1];
        uint16_t wExtDataLen = (pPayload[off + 2] << 8) | pPayload[off + 3];
        off += 4;

        if (wExtType == 0x0000 && wExtDataLen > 5) {
            // SNI list length (2) + type (1) + name length (2) + name
            uint32_t sniOff = off + 3; // Skip list length + type
            if (sniOff + 2 >= dwExtEnd) break;

            uint16_t wNameLen = (pPayload[sniOff] << 8) | pPayload[sniOff + 1];
            sniOff += 2;

            if (sniOff + wNameLen <= dwExtEnd && wNameLen < nSniLen) {
                memcpy(szSni, pPayload + sniOff, wNameLen);
                szSni[wNameLen] = '\0';
                return 1;
            }
        }

        off += wExtDataLen;
    }

    return 0;
}

// ============================================================================
//  Process a packet for TLS metadata
// ============================================================================

void Tls_ProcessPacket(BW_PACKET *pPkt, BW_CONN *pConns, uint32_t *pConnCount) {
    if (!pPkt->pPayload || pPkt->dwPayloadLen < 6) return;
    if (pPkt->bProto != IPPROTO_TCP) return;

    // Check for TLS ClientHello (content type 0x16, handshake type 0x01)
    if (pPkt->pPayload[0] != 0x16) return;
    if (pPkt->dwPayloadLen < 6) return;
    if (pPkt->pPayload[5] != 0x01) return;

    char szSni[256] = {0};
    if (!ExtractSni(pPkt->pPayload, pPkt->dwPayloadLen, szSni, sizeof(szSni)))
        return;

    // Find the connection and store SNI
    BW_CONN *c = Capture_FindOrCreateConn(pConns, pConnCount,
                                            pPkt->szSrcIp, pPkt->wSrcPort,
                                            pPkt->szDstIp, pPkt->wDstPort,
                                            pPkt->bProto);
    if (c && szSni[0]) {
        strncpy(c->szSni, szSni, sizeof(c->szSni) - 1);

        // Extract TLS version from ClientHello
        if (pPkt->dwPayloadLen >= 3) {
            uint8_t maj = pPkt->pPayload[1];
            uint8_t min = pPkt->pPayload[2];
            if (maj == 3) {
                if (min == 1) c->bTlsVersion = 1;      // TLS 1.0
                else if (min == 2) c->bTlsVersion = 2;  // TLS 1.1
                else if (min == 3) c->bTlsVersion = 3;  // TLS 1.2
                else if (min == 4) c->bTlsVersion = 4;  // TLS 1.3
            }
        }
    }
}

// ============================================================================
//  Analyze TLS connections for anomalies
// ============================================================================

void Tls_Analyze(BW_CONN *pConns, uint32_t dwCount, BW_RESULTS *pRes) {

    BW_PHASE("TLS Anomaly Analysis");

    int nHits = 0;

    for (uint32_t i = 0; i < dwCount; i++) {
        BW_CONN *c = &pConns[i];

        if (!c->szSni[0]) continue;

        char szEndpoint[128];
        snprintf(szEndpoint, sizeof(szEndpoint), "%s:%u -> %s:%u [SNI: %s]",
                 c->szSrcIp, c->wSrcPort, c->szDstIp, c->wDstPort, c->szSni);

        // --- Domain fronting: SNI vs Host mismatch ---
        if (c->szHostHeader[0] && c->szSni[0]) {
            if (_stricmp(c->szSni, c->szHostHeader) != 0) {
                nHits++;
                BW_HIT("Domain fronting: SNI=%s but Host=%s", c->szSni, c->szHostHeader);
                BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1090_004));

                char szDesc[512], szEv[512];
                snprintf(szDesc, sizeof(szDesc),
                         "Domain fronting detected: SNI '%s' != Host '%s' (%s:%u)",
                         c->szSni, c->szHostHeader, c->szDstIp, c->wDstPort);
                snprintf(szEv, sizeof(szEv),
                         "SNI: %s | Host: %s | IP: %s",
                         c->szSni, c->szHostHeader, c->szDstIp);

                Bw_AddFinding(pRes, BW_SEV_CRITICAL, BW_MITRE_T1090_004,
                              "domain-fronting", szDesc, szEv, szEndpoint);
            }
        }

        // --- TLS on non-standard port ---
        if (c->wDstPort != 443 && c->wDstPort != 8443 && c->wDstPort != 993 &&
            c->wDstPort != 995 && c->wDstPort != 636 && c->wDstPort != 465) {

            nHits++;
            BW_HIT("TLS on non-standard port: %s (port %u)", c->szSni, c->wDstPort);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1571));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "TLS connection to %s on port %u (non-standard)",
                     c->szSni, c->wDstPort);

            BW_SEVERITY sev = BW_SEV_MEDIUM;
            // High ports are more suspicious
            if (c->wDstPort > 10000) sev = BW_SEV_HIGH;

            Bw_AddFinding(pRes, sev, BW_MITRE_T1571,
                          "tls-nonstandard-port", szDesc, NULL, szEndpoint);
        }

        // --- Outdated TLS version ---
        if (c->bTlsVersion > 0 && c->bTlsVersion < 3) {
            const char *szVer = c->bTlsVersion == 1 ? "1.0" : "1.1";
            BW_WARN("Outdated TLS %s: %s", szVer, c->szSni);

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Outdated TLS %s to %s (may indicate old C2 framework)",
                     szVer, c->szSni);

            Bw_AddFinding(pRes, BW_SEV_LOW, BW_MITRE_T1573_002,
                          "tls-outdated", szDesc, NULL, szEndpoint);
        }
    }

    if (nHits == 0)
        BW_CLEAN("No TLS anomalies detected");
    else
        BW_WARN("Found %d TLS anomaly(ies)", nHits);
}
