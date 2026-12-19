#include "report.h"

// ============================================================================
//  Console summary
// ============================================================================

static const char *SevStr(BW_SEVERITY sev) {
    switch (sev) {
        case BW_SEV_CRITICAL: return "\033[38;5;196mCRITICAL\033[0m";
        case BW_SEV_HIGH:     return "\033[38;5;208mHIGH\033[0m";
        case BW_SEV_MEDIUM:   return "\033[38;5;220mMEDIUM\033[0m";
        case BW_SEV_LOW:      return "\033[38;5;245mLOW\033[0m";
        default:              return "\033[38;5;245mINFO\033[0m";
    }
}

void Report_PrintSummary(BW_RESULTS *pRes) {

    printf("\n  \033[38;5;82m=== Scan Summary ===\033[0m\n\n");
    printf("  Packets analyzed:     %u\n", pRes->dwPacketsAnalyzed);
    printf("  Connections tracked:  %u\n", pRes->dwConnectionsTracked);
    printf("  DNS domains:          %u\n", pRes->dwDnsQueries);
    printf("  Total findings:       %u\n", pRes->dwCount);
    printf("    Critical: %u | High: %u | Medium: %u | Low: %u\n\n",
           pRes->dwCritical, pRes->dwHigh, pRes->dwMedium, pRes->dwLow);

    if (pRes->dwCount == 0) return;

    printf("  \033[38;5;82m--- Findings ---\033[0m\n\n");

    for (uint32_t i = 0; i < pRes->dwCount; i++) {
        BW_FINDING *f = &pRes->Findings[i];
        printf("  [%s] %s\n", SevStr(f->Severity), f->szDescription);
        printf("        MITRE: %s\n", Bw_MitreStr(f->MitreId));
        if (f->szEvidence[0])
            printf("        Evidence: %s\n", f->szEvidence);
        if (f->szEndpoint[0])
            printf("        Endpoint: %s\n", f->szEndpoint);
        printf("\n");
    }
}

// ============================================================================
//  MITRE ATT&CK Heatmap
// ============================================================================

void Report_PrintMitreHeatmap(BW_RESULTS *pRes) {
    if (pRes->dwCount == 0) return;

    printf("  \033[38;5;82m--- MITRE ATT&CK Heatmap ---\033[0m\n\n");

    uint32_t counts[16] = {0};
    for (uint32_t i = 0; i < pRes->dwCount; i++)
        counts[pRes->Findings[i].MitreId]++;

    for (int t = 1; t < 16; t++) {
        if (counts[t] == 0) continue;
        const char *szName = Bw_MitreStr((BW_MITRE_ID)t);

        const char *szColor = "\033[38;5;245m";
        if (counts[t] >= 5) szColor = "\033[38;5;196m";
        else if (counts[t] >= 3) szColor = "\033[38;5;208m";
        else if (counts[t] >= 1) szColor = "\033[38;5;220m";

        printf("  %s%-45s %s", szColor, szName, "");
        for (uint32_t b = 0; b < counts[t] && b < 20; b++) printf("\xe2\x96\x88");
        printf(" (%u)\033[0m\n", counts[t]);
    }
    printf("\n");
}

// ============================================================================
//  JSON export
// ============================================================================

static void WriteEscaped(FILE *fp, const char *sz) {
    while (*sz) {
        switch (*sz) {
            case '"':  fprintf(fp, "\\\""); break;
            case '\\': fprintf(fp, "\\\\"); break;
            case '\n': fprintf(fp, "\\n");  break;
            case '\r': fprintf(fp, "\\r");  break;
            case '\t': fprintf(fp, "\\t");  break;
            default:   fputc(*sz, fp);      break;
        }
        sz++;
    }
}

int Report_ExportJson(BW_RESULTS *pRes, const char *szPath) {

    FILE *fp = fopen(szPath, "w");
    if (!fp) {
        BW_ERR("Cannot write report: %s", szPath);
        return 0;
    }

    fprintf(fp, "{\n");
    fprintf(fp, "  \"tool\": \"BeaconWatch\",\n");
    fprintf(fp, "  \"version\": \"1.0\",\n");

    // Timestamp
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    char szTime[64];
    strftime(szTime, sizeof(szTime), "%Y-%m-%dT%H:%M:%S", tm);
    fprintf(fp, "  \"scan_time\": \"%s\",\n", szTime);

    fprintf(fp, "  \"stats\": {\n");
    fprintf(fp, "    \"packets\": %u,\n", pRes->dwPacketsAnalyzed);
    fprintf(fp, "    \"connections\": %u,\n", pRes->dwConnectionsTracked);
    fprintf(fp, "    \"dns_domains\": %u,\n", pRes->dwDnsQueries);
    fprintf(fp, "    \"critical\": %u,\n", pRes->dwCritical);
    fprintf(fp, "    \"high\": %u,\n", pRes->dwHigh);
    fprintf(fp, "    \"medium\": %u,\n", pRes->dwMedium);
    fprintf(fp, "    \"low\": %u\n", pRes->dwLow);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"findings\": [\n");
    for (uint32_t i = 0; i < pRes->dwCount; i++) {
        BW_FINDING *f = &pRes->Findings[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"severity\": \"%s\",\n",
                f->Severity == BW_SEV_CRITICAL ? "CRITICAL" :
                f->Severity == BW_SEV_HIGH ? "HIGH" :
                f->Severity == BW_SEV_MEDIUM ? "MEDIUM" :
                f->Severity == BW_SEV_LOW ? "LOW" : "INFO");
        fprintf(fp, "      \"mitre\": \"");
        WriteEscaped(fp, Bw_MitreStr(f->MitreId));
        fprintf(fp, "\",\n");
        fprintf(fp, "      \"category\": \"");
        WriteEscaped(fp, f->szCategory);
        fprintf(fp, "\",\n");
        fprintf(fp, "      \"description\": \"");
        WriteEscaped(fp, f->szDescription);
        fprintf(fp, "\",\n");
        fprintf(fp, "      \"evidence\": \"");
        WriteEscaped(fp, f->szEvidence);
        fprintf(fp, "\",\n");
        fprintf(fp, "      \"endpoint\": \"");
        WriteEscaped(fp, f->szEndpoint);
        fprintf(fp, "\"\n");
        fprintf(fp, "    }%s\n", i < pRes->dwCount - 1 ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");

    fclose(fp);
    BW_OK("Report saved: %s", szPath);
    return 1;
}
