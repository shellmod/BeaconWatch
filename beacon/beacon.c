#include "beacon.h"

// ============================================================================
//  Compute inter-arrival time statistics
// ============================================================================

typedef struct _TIMING_STATS {
    double dMean;
    double dStddev;
    double dCv;         // coefficient of variation (stddev/mean)
    double dMedian;
    double dMinInterval;
    double dMaxInterval;
    int    nIntervals;
} TIMING_STATS;

static int CompareDouble(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static int ComputeTimingStats(BW_CONN *pConn, TIMING_STATS *pStats) {
    BW_ZERO(pStats, sizeof(TIMING_STATS));

    if (pConn->dwTsCount < 4) return 0; // Need at least 4 packets

    // Sort timestamps
    qsort(pConn->dTimestamps, pConn->dwTsCount, sizeof(double), CompareDouble);

    // Compute inter-arrival times
    int nIntervals = pConn->dwTsCount - 1;
    double *intervals = (double *)calloc(nIntervals, sizeof(double));
    if (!intervals) return 0;

    double dSum = 0;
    for (int i = 0; i < nIntervals; i++) {
        intervals[i] = pConn->dTimestamps[i + 1] - pConn->dTimestamps[i];
        dSum += intervals[i];
    }

    pStats->dMean = dSum / nIntervals;
    pStats->nIntervals = nIntervals;

    // Stddev
    double dSumSq = 0;
    for (int i = 0; i < nIntervals; i++) {
        double d = intervals[i] - pStats->dMean;
        dSumSq += d * d;
    }
    pStats->dStddev = sqrt(dSumSq / nIntervals);

    // CV (coefficient of variation)
    if (pStats->dMean > 0.001)
        pStats->dCv = pStats->dStddev / pStats->dMean;

    // Median
    qsort(intervals, nIntervals, sizeof(double), CompareDouble);
    pStats->dMedian = intervals[nIntervals / 2];
    pStats->dMinInterval = intervals[0];
    pStats->dMaxInterval = intervals[nIntervals - 1];

    free(intervals);
    return 1;
}

// ============================================================================
//  Classify beacon behavior
// ============================================================================

static const char *ClassifyBeacon(TIMING_STATS *pStats, BW_SEVERITY *pSev) {
    // Very low CV = very consistent timing = strong beacon signal
    if (pStats->dCv < 0.05 && pStats->nIntervals >= 10) {
        *pSev = BW_SEV_CRITICAL;
        return "high-confidence beacon (CV < 0.05, very consistent timing)";
    }

    // Low CV with jitter = typical C2 beacon with jitter
    if (pStats->dCv < 0.20 && pStats->nIntervals >= 5) {
        *pSev = BW_SEV_HIGH;
        return "probable beacon with jitter (CV < 0.20)";
    }

    // Moderate CV but many packets = possible slow beacon
    if (pStats->dCv < 0.35 && pStats->nIntervals >= 20) {
        *pSev = BW_SEV_MEDIUM;
        return "possible beacon pattern (CV < 0.35, many intervals)";
    }

    // Known C2 sleep intervals
    double dMean = pStats->dMean;
    if ((dMean > 28 && dMean < 32) ||     // 30s
        (dMean > 55 && dMean < 65) ||     // 60s
        (dMean > 280 && dMean < 320) ||   // 5min
        (dMean > 580 && dMean < 620) ||   // 10min
        (dMean > 880 && dMean < 920) ||   // 15min
        (dMean > 1780 && dMean < 1820) || // 30min
        (dMean > 3580 && dMean < 3620)) { // 60min
        if (pStats->dCv < 0.30) {
            *pSev = BW_SEV_HIGH;
            return "matches common C2 sleep interval";
        }
    }

    return NULL;
}

// ============================================================================
//  Analyze all connections for beaconing
// ============================================================================

void Beacon_Analyze(BW_CONN *pConns, uint32_t dwCount,
                    BW_RESULTS *pRes, BW_OPTIONS *pOpts) {

    BW_PHASE("Beacon Analysis (timing statistics)");

    double dThreshold = pOpts->dBeaconThreshold;
    if (dThreshold <= 0.0) dThreshold = 0.35;

    int nBeacons = 0;

    for (uint32_t i = 0; i < dwCount; i++) {
        BW_CONN *c = &pConns[i];

        if (c->dwTsCount < 4) continue;

        TIMING_STATS stats;
        if (!ComputeTimingStats(c, &stats)) continue;

        BW_SEVERITY sev = BW_SEV_INFO;
        const char *szReason = ClassifyBeacon(&stats, &sev);

        if (!szReason) continue;
        nBeacons++;

        char szEndpoint[128];
        snprintf(szEndpoint, sizeof(szEndpoint), "%s:%u -> %s:%u",
                 c->szSrcIp, c->wSrcPort, c->szDstIp, c->wDstPort);

        BW_HIT("%s: %s", szEndpoint, szReason);
        BW_MITRE("%s", Bw_MitreStr(BW_MITRE_T1029));

        char szDesc[512], szEvidence[512];
        snprintf(szDesc, sizeof(szDesc),
                 "Beacon detected: %s (%s, %u packets)",
                 szEndpoint, szReason, c->dwPacketCount);
        snprintf(szEvidence, sizeof(szEvidence),
                 "Mean=%.1fs Stddev=%.1fs CV=%.3f Median=%.1fs "
                 "Min=%.1fs Max=%.1fs Intervals=%d",
                 stats.dMean, stats.dStddev, stats.dCv, stats.dMedian,
                 stats.dMinInterval, stats.dMaxInterval, stats.nIntervals);

        Bw_AddFinding(pRes, sev, BW_MITRE_T1029,
                      "beacon", szDesc, szEvidence, szEndpoint);
    }

    if (nBeacons == 0)
        BW_CLEAN("No beacon patterns detected");
    else
        BW_WARN("Detected %d potential beacon(s)", nBeacons);
}
