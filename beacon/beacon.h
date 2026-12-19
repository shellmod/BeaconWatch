#ifndef BW_BEACON_H
#define BW_BEACON_H

#include "../core/common.h"
#include "../capture/capture.h"

// ============================================================================
//  Beacon / C2 Callback Detector
//
//  Statistical analysis of connection timing to detect periodic beaconing:
//    - Inter-arrival time analysis (mean, stddev, coefficient of variation)
//    - Jitter detection (consistent timing with controlled variance)
//    - Sleep pattern detection (fixed intervals: 30s, 60s, 300s, etc.)
//    - Burst detection (rapid sequences followed by silence)
//    - Payload size consistency (C2 check-ins have uniform size)
// ============================================================================

void Beacon_Analyze(BW_CONN *pConns, uint32_t dwCount,
                    BW_RESULTS *pRes, BW_OPTIONS *pOpts);

#endif // BW_BEACON_H
