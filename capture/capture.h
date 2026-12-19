#ifndef BW_CAPTURE_H
#define BW_CAPTURE_H

#include "../core/common.h"

// ============================================================================
//  PCAP Parser & Network Connection Tracker
//
//  Handles:
//    - Offline PCAP file parsing (libpcap format)
//    - Raw socket live capture (Windows raw sockets)
//    - Connection aggregation (src:dst pair tracking)
//    - Protocol identification (TCP/UDP/ICMP)
//    - Payload extraction for higher-level analyzers
// ============================================================================

// PCAP file header
#pragma pack(push, 1)
typedef struct _PCAP_HEADER {
    uint32_t dwMagic;
    uint16_t wVersionMajor;
    uint16_t wVersionMinor;
    int32_t  iThisZone;
    uint32_t dwSigFigs;
    uint32_t dwSnapLen;
    uint32_t dwNetwork;     // 1 = Ethernet
} PCAP_HEADER;

typedef struct _PCAP_PACKET {
    uint32_t dwTsSec;
    uint32_t dwTsUsec;
    uint32_t dwInclLen;
    uint32_t dwOrigLen;
} PCAP_PACKET;

// Ethernet header
typedef struct _ETH_HEADER {
    uint8_t  bDstMac[6];
    uint8_t  bSrcMac[6];
    uint16_t wType;         // 0x0800 = IPv4
} ETH_HEADER;

// IPv4 header
typedef struct _IPV4_HEADER {
    uint8_t  bVerIhl;
    uint8_t  bTos;
    uint16_t wTotalLen;
    uint16_t wId;
    uint16_t wFlagsOffset;
    uint8_t  bTtl;
    uint8_t  bProto;
    uint16_t wChecksum;
    uint32_t dwSrcAddr;
    uint32_t dwDstAddr;
} IPV4_HEADER;

// TCP header
typedef struct _TCP_HEADER {
    uint16_t wSrcPort;
    uint16_t wDstPort;
    uint32_t dwSeqNum;
    uint32_t dwAckNum;
    uint8_t  bOffset;
    uint8_t  bFlags;
    uint16_t wWindow;
    uint16_t wChecksum;
    uint16_t wUrgent;
} TCP_HEADER;

// UDP header
typedef struct _UDP_HEADER {
    uint16_t wSrcPort;
    uint16_t wDstPort;
    uint16_t wLength;
    uint16_t wChecksum;
} UDP_HEADER;

// DNS header
typedef struct _DNS_HEADER {
    uint16_t wId;
    uint16_t wFlags;
    uint16_t wQdCount;
    uint16_t wAnCount;
    uint16_t wNsCount;
    uint16_t wArCount;
} DNS_HEADER;
#pragma pack(pop)

// Parsed packet
typedef struct _BW_PACKET {
    double   dTimestamp;
    char     szSrcIp[48];
    char     szDstIp[48];
    uint16_t wSrcPort;
    uint16_t wDstPort;
    uint8_t  bProto;
    uint8_t  *pPayload;
    uint32_t dwPayloadLen;
} BW_PACKET;

// Callback for each parsed packet
typedef void (*BW_PACKET_CALLBACK)(BW_PACKET *pPkt, void *pCtx);

int  Capture_ParsePcap(const char *szPath, BW_PACKET_CALLBACK cb, void *pCtx);
BW_CONN *Capture_FindOrCreateConn(BW_CONN *pConns, uint32_t *pCount,
                                    const char *szSrc, uint16_t wSrcPort,
                                    const char *szDst, uint16_t wDstPort,
                                    uint8_t bProto);

#endif // BW_CAPTURE_H
