#ifndef BW_REPORT_H
#define BW_REPORT_H

#include "../core/common.h"

void Report_PrintSummary(BW_RESULTS *pRes);
void Report_PrintMitreHeatmap(BW_RESULTS *pRes);
int  Report_ExportJson(BW_RESULTS *pRes, const char *szPath);

#endif // BW_REPORT_H
