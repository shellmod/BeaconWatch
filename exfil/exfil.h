#ifndef BW_EXFIL_H
#define BW_EXFIL_H

#include "../core/common.h"
#include "../capture/capture.h"

// ============================================================================
//  Data Exfiltration Detector
//
//  Covers:
//    - Outbound volume anomalies (more data out than in)
//    - High-entropy payloads (encrypted/encoded exfiltration)
//    - Base64/hex encoded data in HTTP/DNS
//    - Non-standard ports with large transfers
//    - Unusual protocols carrying data (ICMP tunneling)
// ============================================================================

void Exfil_Analyze(BW_CONN *pConns, uint32_t dwCount, BW_RESULTS *pRes);

#endif // BW_EXFIL_H
