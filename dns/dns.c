#include "dns.h"

// ============================================================================
//  Parse DNS query name from packet payload
// ============================================================================

static int ParseDnsName(const uint8_t *pDns, uint32_t dwDnsLen,
                         uint32_t dwOffset, char *szOut, size_t nOutLen) {
    szOut[0] = '\0';
    size_t pos = 0;
    uint32_t off = dwOffset;
    int nLabels = 0;

    while (off < dwDnsLen && nLabels < 128) {
        uint8_t bLen = pDns[off];

        if (bLen == 0) break;

        // Compression pointer
        if ((bLen & 0xC0) == 0xC0) {
            if (off + 1 >= dwDnsLen) break;
            uint16_t ptr = ((bLen & 0x3F) << 8) | pDns[off + 1];
            off = ptr;
            continue;
        }

        off++;
        if (off + bLen > dwDnsLen) break;

        if (pos > 0 && pos < nOutLen - 1)
            szOut[pos++] = '.';

        for (uint8_t i = 0; i < bLen && pos < nOutLen - 1; i++)
            szOut[pos++] = (char)pDns[off + i];

        off += bLen;
        nLabels++;
    }

    szOut[pos] = '\0';
    return nLabels;
}

// ============================================================================
//  Extract the base domain (last 2 labels) from a FQDN
// ============================================================================

static void ExtractBaseDomain(const char *szFqdn, char *szBase, size_t nLen) {
    const char *p = szFqdn;
    const char *dots[64];
    int nDots = 0;

    while (*p) {
        if (*p == '.' && nDots < 64)
            dots[nDots++] = p;
        p++;
    }

    if (nDots >= 2) {
        strncpy(szBase, dots[nDots - 2] + 1, nLen - 1);
    } else {
        strncpy(szBase, szFqdn, nLen - 1);
    }
    szBase[nLen - 1] = '\0';
}

// ============================================================================
//  Process a DNS packet
// ============================================================================

void Dns_ProcessPacket(BW_PACKET *pPkt, BW_DNS_QUERY *pQueries,
                       uint32_t *pCount) {

    if (!pPkt->pPayload || pPkt->dwPayloadLen < sizeof(DNS_HEADER))
        return;

    // Only DNS (port 53)
    if (pPkt->wDstPort != 53 && pPkt->wSrcPort != 53)
        return;

    // Only queries (QR=0)
    DNS_HEADER *pDns = (DNS_HEADER *)pPkt->pPayload;
    uint16_t wFlags = _byteswap_ushort(pDns->wFlags);
    if (wFlags & 0x8000) return; // Response, skip

    uint16_t wQdCount = _byteswap_ushort(pDns->wQdCount);
    if (wQdCount == 0) return;

    // Parse the query name
    char szDomain[256] = {0};
    uint32_t dwOff = sizeof(DNS_HEADER);
    ParseDnsName(pPkt->pPayload, pPkt->dwPayloadLen, dwOff, szDomain, sizeof(szDomain));

    if (!szDomain[0]) return;

    // Parse query type
    // Skip past the name in the packet to get QTYPE
    uint32_t off = sizeof(DNS_HEADER);
    while (off < pPkt->dwPayloadLen) {
        uint8_t bLen = pPkt->pPayload[off];
        if (bLen == 0) { off++; break; }
        if ((bLen & 0xC0) == 0xC0) { off += 2; break; }
        off += bLen + 1;
    }

    uint16_t wQtype = 0;
    if (off + 2 <= pPkt->dwPayloadLen)
        wQtype = _byteswap_ushort(*(uint16_t *)(pPkt->pPayload + off));

    // Extract base domain for grouping
    char szBase[256] = {0};
    ExtractBaseDomain(szDomain, szBase, sizeof(szBase));

    // Find or create query record (grouped by base domain)
    BW_DNS_QUERY *pQ = NULL;
    for (uint32_t i = 0; i < *pCount; i++) {
        if (_stricmp(pQueries[i].szDomain, szBase) == 0) {
            pQ = &pQueries[i];
            break;
        }
    }

    if (!pQ && *pCount < BW_MAX_DNS) {
        pQ = &pQueries[*pCount];
        BW_ZERO(pQ, sizeof(BW_DNS_QUERY));
        strncpy(pQ->szDomain, szBase, sizeof(pQ->szDomain) - 1);
        pQ->dFirstSeen = pPkt->dTimestamp;
        pQ->wType = wQtype;
        (*pCount)++;
    }

    if (!pQ) return;

    pQ->dwCount++;
    pQ->dLastSeen = pPkt->dTimestamp;
    if (wQtype == 16 || wQtype == 10 || wQtype == 0) // TXT, NULL, reserved
        pQ->wType = wQtype;

    // Track subdomain diversity and entropy
    if (strcmp(szDomain, szBase) != 0) {
        pQ->dwSubdomainCount++;

        // Compute label entropy (the subdomain part)
        size_t nBaseLen = strlen(szBase);
        size_t nFqdnLen = strlen(szDomain);
        if (nFqdnLen > nBaseLen + 1) {
            char szSub[256] = {0};
            size_t nSubLen = nFqdnLen - nBaseLen - 1;
            if (nSubLen < sizeof(szSub)) {
                strncpy(szSub, szDomain, nSubLen);
                double ent = Bw_StringEntropy(szSub);
                // Running average
                double n = (double)pQ->dwSubdomainCount;
                pQ->dAvgLabelEntropy = pQ->dAvgLabelEntropy * ((n - 1) / n) + ent / n;
                pQ->dwAvgLabelLen = (uint32_t)(pQ->dwAvgLabelLen * ((n - 1) / n) + nSubLen / n);
            }
        }
    }
}

// ============================================================================
//  Analyze aggregated DNS queries for anomalies
// ============================================================================

void Dns_Analyze(BW_DNS_QUERY *pQueries, uint32_t dwCount,
                 BW_RESULTS *pRes) {

    BW_PHASE("DNS Anomaly Analysis");

    int nHits = 0;

    for (uint32_t i = 0; i < dwCount; i++) {
        BW_DNS_QUERY *q = &pQueries[i];
        int bFlagged = 0;

        // --- DNS Tunneling: high entropy subdomains + high volume ---
        if (q->dAvgLabelEntropy > 3.5 && q->dwSubdomainCount > 20) {
            nHits++;
            bFlagged = 1;

            BW_SEVERITY sev = BW_SEV_HIGH;
            if (q->dAvgLabelEntropy > 4.0 && q->dwSubdomainCount > 100)
                sev = BW_SEV_CRITICAL;

            BW_HIT("DNS tunneling: %s (entropy=%.2f, %u unique subdomains)",
                   q->szDomain, q->dAvgLabelEntropy, q->dwSubdomainCount);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1572));

            char szDesc[512], szEv[512];
            snprintf(szDesc, sizeof(szDesc),
                     "DNS tunneling suspect: %s (%u queries, %u subdomains, "
                     "avg entropy=%.2f, avg label len=%u)",
                     q->szDomain, q->dwCount, q->dwSubdomainCount,
                     q->dAvgLabelEntropy, q->dwAvgLabelLen);
            snprintf(szEv, sizeof(szEv),
                     "Duration: %.0fs | Type: %u | Volume: %u queries",
                     q->dLastSeen - q->dFirstSeen, q->wType, q->dwCount);

            Bw_AddFinding(pRes, sev, BW_MITRE_T1572,
                          "dns-tunnel", szDesc, szEv, q->szDomain);
        }

        // --- DGA detection: many unique subdomains with consistent length ---
        if (!bFlagged && q->dwSubdomainCount > 50 &&
            q->dAvgLabelEntropy > 3.0 &&
            q->dwAvgLabelLen >= 10 && q->dwAvgLabelLen <= 30) {

            nHits++;
            bFlagged = 1;

            BW_HIT("Possible DGA: %s (%u subdomains, avg len=%u, entropy=%.2f)",
                   q->szDomain, q->dwSubdomainCount, q->dwAvgLabelLen,
                   q->dAvgLabelEntropy);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1568));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "DGA suspect: %s (%u subdomains, avg label len=%u, entropy=%.2f)",
                     q->szDomain, q->dwSubdomainCount, q->dwAvgLabelLen,
                     q->dAvgLabelEntropy);

            Bw_AddFinding(pRes, BW_SEV_HIGH, BW_MITRE_T1568,
                          "dga", szDesc, NULL, q->szDomain);
        }

        // --- Excessive TXT/NULL queries (C2 data channel) ---
        if (!bFlagged && (q->wType == 16 || q->wType == 10) && q->dwCount > 30) {
            nHits++;
            bFlagged = 1;

            const char *szType = (q->wType == 16) ? "TXT" : "NULL";
            BW_HIT("Excessive %s queries: %s (%u queries)", szType, q->szDomain, q->dwCount);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1071_004));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Excessive %s queries to %s (%u queries over %.0fs)",
                     szType, q->szDomain, q->dwCount,
                     q->dLastSeen - q->dFirstSeen);

            Bw_AddFinding(pRes, BW_SEV_HIGH, BW_MITRE_T1071_004,
                          "dns-txt-abuse", szDesc, NULL, q->szDomain);
        }

        // --- Long subdomain labels (data exfiltration encoding) ---
        if (!bFlagged && q->dwAvgLabelLen > 40 && q->dwSubdomainCount > 5) {
            nHits++;

            BW_HIT("Long DNS labels: %s (avg len=%u, %u subdomains)",
                   q->szDomain, q->dwAvgLabelLen, q->dwSubdomainCount);
            BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1048_001));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Long DNS labels (exfiltration?): %s (avg label=%u chars, %u subdomains)",
                     q->szDomain, q->dwAvgLabelLen, q->dwSubdomainCount);

            Bw_AddFinding(pRes, BW_SEV_MEDIUM, BW_MITRE_T1048_001,
                          "dns-exfil", szDesc, NULL, q->szDomain);
        }
    }

    pRes->dwDnsQueries = dwCount;

    if (nHits == 0)
        BW_CLEAN("No DNS anomalies detected (%u domains analyzed)", dwCount);
    else
        BW_WARN("Found %d DNS anomalies across %u domains", nHits, dwCount);
}
