#include "capture.h"

// ============================================================================
//  Parse PCAP file and invoke callback per packet
// ============================================================================

int Capture_ParsePcap(const char *szPath, BW_PACKET_CALLBACK cb, void *pCtx) {

    HANDLE hFile = CreateFileA(szPath, GENERIC_READ, FILE_SHARE_READ,
                                NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        BW_ERR("Cannot open PCAP: %s", szPath);
        return 0;
    }

    DWORD dwFileSize = GetFileSize(hFile, NULL);
    if (dwFileSize < sizeof(PCAP_HEADER)) {
        CloseHandle(hFile);
        return 0;
    }

    // Memory-map the file
    HANDLE hMap = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    CloseHandle(hFile);
    if (!hMap) return 0;

    uint8_t *pData = (uint8_t *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(hMap);
    if (!pData) return 0;

    PCAP_HEADER *pHdr = (PCAP_HEADER *)pData;

    // Validate PCAP magic
    int bSwap = 0;
    if (pHdr->dwMagic == 0xa1b2c3d4) {
        bSwap = 0;
    } else if (pHdr->dwMagic == 0xd4c3b2a1) {
        bSwap = 1;
    } else {
        BW_ERR("Invalid PCAP magic: 0x%08X", pHdr->dwMagic);
        UnmapViewOfFile(pData);
        return 0;
    }

    uint32_t dwLinkType = bSwap ? _byteswap_ulong(pHdr->dwNetwork) : pHdr->dwNetwork;
    if (dwLinkType != 1) { // Not Ethernet
        BW_ERR("Unsupported link type: %u (need Ethernet)", dwLinkType);
        UnmapViewOfFile(pData);
        return 0;
    }

    uint32_t dwOffset = sizeof(PCAP_HEADER);
    int nPackets = 0;

    while (dwOffset + sizeof(PCAP_PACKET) < dwFileSize) {
        PCAP_PACKET *pPkt = (PCAP_PACKET *)(pData + dwOffset);

        uint32_t dwTsSec  = bSwap ? _byteswap_ulong(pPkt->dwTsSec)  : pPkt->dwTsSec;
        uint32_t dwTsUsec = bSwap ? _byteswap_ulong(pPkt->dwTsUsec) : pPkt->dwTsUsec;
        uint32_t dwInclLen = bSwap ? _byteswap_ulong(pPkt->dwInclLen) : pPkt->dwInclLen;

        dwOffset += sizeof(PCAP_PACKET);

        if (dwOffset + dwInclLen > dwFileSize) break;
        if (dwInclLen < sizeof(ETH_HEADER) + sizeof(IPV4_HEADER)) {
            dwOffset += dwInclLen;
            continue;
        }

        uint8_t *pFrame = pData + dwOffset;
        dwOffset += dwInclLen;

        // Parse Ethernet
        ETH_HEADER *pEth = (ETH_HEADER *)pFrame;
        uint16_t wEthType = _byteswap_ushort(pEth->wType);
        if (wEthType != 0x0800) continue; // IPv4 only

        // Parse IPv4
        IPV4_HEADER *pIp = (IPV4_HEADER *)(pFrame + sizeof(ETH_HEADER));
        uint8_t bIhl = (pIp->bVerIhl & 0x0F) * 4;
        uint16_t wTotalLen = _byteswap_ushort(pIp->wTotalLen);

        BW_PACKET pkt;
        BW_ZERO(&pkt, sizeof(pkt));
        pkt.dTimestamp = (double)dwTsSec + (double)dwTsUsec / 1000000.0;
        pkt.bProto = pIp->bProto;

        // Convert IP addresses
        struct in_addr sa, da;
        sa.S_un.S_addr = pIp->dwSrcAddr;
        da.S_un.S_addr = pIp->dwDstAddr;
        strncpy(pkt.szSrcIp, inet_ntoa(sa), sizeof(pkt.szSrcIp) - 1);
        strncpy(pkt.szDstIp, inet_ntoa(da), sizeof(pkt.szDstIp) - 1);

        uint8_t *pTransport = (uint8_t *)pIp + bIhl;
        uint32_t dwTransportLen = wTotalLen - bIhl;

        if (pIp->bProto == IPPROTO_TCP && dwTransportLen >= sizeof(TCP_HEADER)) {
            TCP_HEADER *pTcp = (TCP_HEADER *)pTransport;
            pkt.wSrcPort = _byteswap_ushort(pTcp->wSrcPort);
            pkt.wDstPort = _byteswap_ushort(pTcp->wDstPort);

            uint8_t bTcpHdrLen = ((pTcp->bOffset >> 4) & 0x0F) * 4;
            if (bTcpHdrLen < dwTransportLen) {
                pkt.pPayload = pTransport + bTcpHdrLen;
                pkt.dwPayloadLen = dwTransportLen - bTcpHdrLen;
            }
        } else if (pIp->bProto == IPPROTO_UDP && dwTransportLen >= sizeof(UDP_HEADER)) {
            UDP_HEADER *pUdp = (UDP_HEADER *)pTransport;
            pkt.wSrcPort = _byteswap_ushort(pUdp->wSrcPort);
            pkt.wDstPort = _byteswap_ushort(pUdp->wDstPort);

            pkt.pPayload = pTransport + sizeof(UDP_HEADER);
            pkt.dwPayloadLen = dwTransportLen - sizeof(UDP_HEADER);
        }

        nPackets++;
        cb(&pkt, pCtx);
    }

    UnmapViewOfFile(pData);
    return nPackets;
}

// ============================================================================
//  Connection tracker: find or create connection record
// ============================================================================

BW_CONN *Capture_FindOrCreateConn(BW_CONN *pConns, uint32_t *pCount,
                                    const char *szSrc, uint16_t wSrcPort,
                                    const char *szDst, uint16_t wDstPort,
                                    uint8_t bProto) {

    // Normalize direction: smaller IP first
    const char *szA = szSrc, *szB = szDst;
    uint16_t wA = wSrcPort, wB = wDstPort;
    if (strcmp(szSrc, szDst) > 0) {
        szA = szDst; szB = szSrc;
        wA = wDstPort; wB = wSrcPort;
    }

    for (uint32_t i = 0; i < *pCount; i++) {
        if (pConns[i].bProto == bProto &&
            pConns[i].wSrcPort == wA && pConns[i].wDstPort == wB &&
            strcmp(pConns[i].szSrcIp, szA) == 0 &&
            strcmp(pConns[i].szDstIp, szB) == 0) {
            return &pConns[i];
        }
    }

    if (*pCount >= BW_MAX_CONNS) return NULL;

    BW_CONN *c = &pConns[*pCount];
    BW_ZERO(c, sizeof(BW_CONN));
    strncpy(c->szSrcIp, szA, sizeof(c->szSrcIp) - 1);
    strncpy(c->szDstIp, szB, sizeof(c->szDstIp) - 1);
    c->wSrcPort = wA;
    c->wDstPort = wB;
    c->bProto = bProto;
    (*pCount)++;

    return c;
}
