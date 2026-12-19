#include "core/common.h"
#include "capture/capture.h"
#include "beacon/beacon.h"
#include "dns/dns.h"
#include "exfil/exfil.h"
#include "tls/tls.h"
#include "report/report.h"

// ============================================================================
//  BeaconWatch - Network Traffic Analyzer for C2 Detection
// ============================================================================

static void PrintBanner(void) {
    printf("\n");
    printf("  \033[38;5;82m ____                              __        __    _       _     \033[0m\n");
    printf("  \033[38;5;82m| __ )  ___  __ _  ___ ___  _ __  \\ \\      / /_ _| |_ ___| |__  \033[0m\n");
    printf("  \033[38;5;82m|  _ \\ / _ \\/ _` |/ __/ _ \\| '_ \\  \\ \\ /\\ / / _` | __/ __| '_ \\ \033[0m\n");
    printf("  \033[38;5;82m| |_) |  __/ (_| | (_| (_) | | | |  \\ V  V / (_| | || (__| | | |\033[0m\n");
    printf("  \033[38;5;82m|____/ \\___|\\__,_|\\___\\___/|_| |_|   \\_/\\_/ \\__,_|\\__\\___|_| |_|\033[0m\n");
    printf("\n");
    printf("  \033[38;5;245m  Network Traffic Analyzer for C2 Beacon Detection\033[0m\n");
    printf("  \033[38;5;245m  v1.0 | PCAP Analysis | MITRE ATT&CK Mapped\033[0m\n\n");
}

static void PrintUsage(const char *szExe) {
    printf("  Usage: %s [options]\n\n", szExe);
    printf("  Options:\n");
    printf("    -f <file>     PCAP file to analyze\n");
    printf("    -t <0.0-1.0>  Beacon jitter threshold (default: 0.35)\n");
    printf("    --dns         DNS analysis only\n");
    printf("    --beacon      Beacon analysis only\n");
    printf("    -o <file>     JSON report output path\n");
    printf("    -h            Show this help\n\n");
    printf("  Examples:\n");
    printf("    %s -f capture.pcap\n", szExe);
    printf("    %s -f capture.pcap --dns -o report.json\n", szExe);
    printf("    %s -f capture.pcap -t 0.20 --beacon\n\n", szExe);
}

// Context passed through the packet callback
typedef struct _SCAN_CTX {
    BW_CONN      *pConns;
    uint32_t     dwConnCount;
    BW_DNS_QUERY *pDnsQueries;
    uint32_t     dwDnsCount;
    BW_RESULTS   *pRes;
    BW_OPTIONS   *pOpts;
} SCAN_CTX;

static void OnPacket(BW_PACKET *pPkt, void *pCtx) {
    SCAN_CTX *ctx = (SCAN_CTX *)pCtx;

    // Track connection
    BW_CONN *c = Capture_FindOrCreateConn(ctx->pConns, &ctx->dwConnCount,
                                            pPkt->szSrcIp, pPkt->wSrcPort,
                                            pPkt->szDstIp, pPkt->wDstPort,
                                            pPkt->bProto);
    if (c) {
        c->dwPacketCount++;
        c->uTotalBytes += pPkt->dwPayloadLen;
        if (c->dwTsCount < 4096)
            c->dTimestamps[c->dwTsCount++] = pPkt->dTimestamp;
    }

    // DNS processing
    if (pPkt->wDstPort == 53 || pPkt->wSrcPort == 53)
        Dns_ProcessPacket(pPkt, ctx->pDnsQueries, &ctx->dwDnsCount);

    // TLS processing
    Tls_ProcessPacket(pPkt, ctx->pConns, &ctx->dwConnCount);
}

int main(int argc, char *argv[]) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    PrintBanner();

    BW_OPTIONS opts;
    BW_ZERO(&opts, sizeof(opts));
    opts.dBeaconThreshold = 0.35;

    char szJsonPath[MAX_PATH] = {0};

    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-f") == 0 && i + 1 < argc)
            strncpy(opts.szPcapFile, argv[++i], MAX_PATH - 1);
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
            opts.dBeaconThreshold = atof(argv[++i]);
        else if (strcmp(argv[i], "--dns") == 0)
            opts.bDnsOnly = 1;
        else if (strcmp(argv[i], "--beacon") == 0)
            opts.bBeaconOnly = 1;
        else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc)
            strncpy(szJsonPath, argv[++i], MAX_PATH - 1);
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            PrintUsage(argv[0]);
            return 0;
        }
    }

    if (!opts.szPcapFile[0]) {
        BW_ERR("No PCAP file specified. Use -f <file>");
        PrintUsage(argv[0]);
        return 1;
    }

    // Allocate tracking arrays
    BW_CONN *pConns = (BW_CONN *)calloc(BW_MAX_CONNS, sizeof(BW_CONN));
    BW_DNS_QUERY *pDns = (BW_DNS_QUERY *)calloc(BW_MAX_DNS, sizeof(BW_DNS_QUERY));
    BW_RESULTS *pRes = (BW_RESULTS *)calloc(1, sizeof(BW_RESULTS));

    if (!pConns || !pDns || !pRes) {
        BW_ERR("Memory allocation failed");
        return 1;
    }

    SCAN_CTX ctx;
    BW_ZERO(&ctx, sizeof(ctx));
    ctx.pConns = pConns;
    ctx.pDnsQueries = pDns;
    ctx.pRes = pRes;
    ctx.pOpts = &opts;

    // Parse PCAP
    BW_PHASE("Loading PCAP: %s", opts.szPcapFile);
    int nPackets = Capture_ParsePcap(opts.szPcapFile, OnPacket, &ctx);

    if (nPackets == 0) {
        BW_ERR("No packets parsed from PCAP file");
        free(pConns); free(pDns); free(pRes);
        return 1;
    }

    pRes->dwPacketsAnalyzed = nPackets;
    pRes->dwConnectionsTracked = ctx.dwConnCount;

    BW_OK("Parsed %d packets, %u unique connections", nPackets, ctx.dwConnCount);

    // Run analysis modules
    if (!opts.bDnsOnly) {
        Beacon_Analyze(pConns, ctx.dwConnCount, pRes, &opts);
        Tls_Analyze(pConns, ctx.dwConnCount, pRes);
        Exfil_Analyze(pConns, ctx.dwConnCount, pRes);
    }

    if (!opts.bBeaconOnly)
        Dns_Analyze(pDns, ctx.dwDnsCount, pRes);

    // Report
    Report_PrintSummary(pRes);
    Report_PrintMitreHeatmap(pRes);

    if (szJsonPath[0])
        Report_ExportJson(pRes, szJsonPath);

    int nRet = (pRes->dwCritical > 0 || pRes->dwHigh > 0) ? 2 : 0;

    free(pConns);
    free(pDns);
    free(pRes);
    WSACleanup();

    return nRet;
}
