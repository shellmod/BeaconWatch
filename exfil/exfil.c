#include "exfil.h"

// ============================================================================
//  Known standard ports (not suspicious for outbound traffic)
// ============================================================================

static int IsStandardPort(uint16_t wPort) {
    switch (wPort) {
        case 80: case 443: case 8080: case 8443:  // HTTP/HTTPS
        case 53:                                    // DNS
        case 25: case 587: case 993: case 995:     // Email
        case 22: case 3389:                        // SSH/RDP
        case 445: case 139: case 135:              // SMB/RPC
        case 123:                                  // NTP
        case 389: case 636: case 88: case 464:     // LDAP/Kerberos
            return 1;
        default:
            return 0;
    }
}

// ============================================================================
//  Analyze connections for exfiltration indicators
// ============================================================================

void Exfil_Analyze(BW_CONN *pConns, uint32_t dwCount, BW_RESULTS *pRes) {

    BW_PHASE("Exfiltration Analysis");

    int nHits = 0;

    for (uint32_t i = 0; i < dwCount; i++) {
        BW_CONN *c = &pConns[i];

        if (c->dwPacketCount < 3) continue;

        char szEndpoint[128];
        snprintf(szEndpoint, sizeof(szEndpoint), "%s:%u -> %s:%u",
                 c->szSrcIp, c->wSrcPort, c->szDstIp, c->wDstPort);

        // --- Non-standard port with significant data ---
        if (!IsStandardPort(c->wDstPort) && !IsStandardPort(c->wSrcPort) &&
            c->uTotalBytes > 10240) {

            nHits++;
            BW_HIT("Non-standard port transfer: %s (%llu bytes, %u packets)",
                   szEndpoint, (unsigned long long)c->uTotalBytes, c->dwPacketCount);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1571));

            char szDesc[512], szEv[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Data transfer on non-standard port: %s (%llu bytes)",
                     szEndpoint, (unsigned long long)c->uTotalBytes);
            snprintf(szEv, sizeof(szEv),
                     "Bytes: %llu | Packets: %u | Proto: %s",
                     (unsigned long long)c->uTotalBytes, c->dwPacketCount,
                     c->bProto == IPPROTO_TCP ? "TCP" : "UDP");

            BW_SEVERITY sev = BW_SEV_MEDIUM;
            if (c->uTotalBytes > 1024 * 1024) sev = BW_SEV_HIGH;

            Bw_AddFinding(pRes, sev, BW_MITRE_T1571,
                          "nonstandard-port", szDesc, szEv, szEndpoint);
        }

        // --- Large outbound transfer (potential exfil) ---
        if (c->uTotalBytes > 50 * 1024 * 1024) { // > 50MB
            nHits++;
            double dMB = (double)c->uTotalBytes / (1024.0 * 1024.0);

            BW_HIT("Large transfer: %s (%.1f MB)", szEndpoint, dMB);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1041));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Large data transfer: %s (%.1f MB over %u packets)",
                     szEndpoint, dMB, c->dwPacketCount);

            Bw_AddFinding(pRes, BW_SEV_MEDIUM, BW_MITRE_T1041,
                          "large-transfer", szDesc, NULL, szEndpoint);
        }
    }

    if (nHits == 0)
        BW_CLEAN("No exfiltration indicators detected");
    else
        BW_WARN("Found %d potential exfiltration indicator(s)", nHits);
}
