#ifndef BW_TLS_H
#define BW_TLS_H

#include "../core/common.h"
#include "../capture/capture.h"

// ============================================================================
//  TLS/SSL Anomaly Detector
//
//  Covers:
//    - Domain fronting (SNI vs Host header mismatch)
//    - Self-signed or unusual certificate indicators
//    - JA3 fingerprint extraction (client TLS fingerprinting)
//    - Non-standard TLS ports
//    - TLS over non-443 ports (C2 encrypted channel)
// ============================================================================

void Tls_ProcessPacket(BW_PACKET *pPkt, BW_CONN *pConns, uint32_t *pConnCount);
void Tls_Analyze(BW_CONN *pConns, uint32_t dwCount, BW_RESULTS *pRes);

#endif // BW_TLS_H
