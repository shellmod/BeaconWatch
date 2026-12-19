#ifndef BW_DNS_H
#define BW_DNS_H

#include "../core/common.h"
#include "../capture/capture.h"

// ============================================================================
//  DNS Anomaly Detector
//
//  Covers:
//    - DNS tunneling (high-entropy subdomains, excessive TXT/NULL queries)
//    - DGA detection (domain generation algorithm patterns)
//    - Long domain labels (exfiltration encoding)
//    - High query volume to single domain
//    - Unusual record types (NULL, MX abuse, CNAME chains)
// ============================================================================

void Dns_ProcessPacket(BW_PACKET *pPkt, BW_DNS_QUERY *pQueries,
                       uint32_t *pCount);
void Dns_Analyze(BW_DNS_QUERY *pQueries, uint32_t dwCount,
                 BW_RESULTS *pRes);

#endif // BW_DNS_H
