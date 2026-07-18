//=========================================================================
// WiFi Inject - NDIS Packet Filter Payload
//=========================================================================
// This C code compiles to a payload that gets injected into a WiFi driver.
// It hooks the NDIS send/receive path to filter/modify WiFi packets.
//
// Compile (MSVC):
//   cl.exe /nologo /O1 /GS- /c packet_filter.c /Fopacket_filter.obj
//   link.exe /NOLOGO /NODEFAULTLIB /NOENTRY /SECTION:.text,ER
//         /SUBSYSTEM:NATIVE packet_filter.obj /OUT:packet_filter.bin
//
// Then inject:
//   python wifi_inject.py --inject-driver --payload packet_filter.bin
//==========================================================================

//==========================================================================
// NDIS structure definitions (minimal)
//==========================================================================

// NET_BUFFER_LIST (NBL)
typedef struct _NET_BUFFER_LIST {
    struct _NET_BUFFER_LIST* Next;           // +0x00
    struct _NET_BUFFER* FirstNetBuffer;      // +0x08 (x86) / +0x10 (x64)
    // ... (many fields follow)
} NET_BUFFER_LIST;

// NET_BUFFER (NB)  
typedef struct _NET_BUFFER {
    struct _NET_BUFFER* Next;                // +0x00
    struct _MDL* CurrentMdl;                 // +0x08 (x86) / +0x10 (x64)
    // ...
} NET_BUFFER;

// MDL (Memory Descriptor List)
typedef struct _MDL {
    struct _MDL* Next;                       // +0x00
    short Size;                              // +0x08
    short MdlFlags;                          // +0x0A
    struct _EPROCESS* Process;               // +0x0C
    void* MappedSystemVa;                    // +0x10 (x86) / +0x18 (x64)
    void* StartVa;                           // +0x14 (x86) / +0x20 (x64)
    unsigned long ByteCount;                 // +0x1C (x86) / +0x28 (x64)
    unsigned long ByteOffset;                // +0x20 (x86) / +0x2C (x64)
} MDL;

// Ethernet header (14 bytes)
typedef struct _ETHERNET_HEADER {
    unsigned char DestAddr[6];
    unsigned char SrcAddr[6];
    unsigned short EtherType;
} ETHERNET_HEADER;

//==========================================================================
// Configuration - change these to modify filter behavior
//==========================================================================

// Filter mode: 0=monitor, 1=block, 2=modify
#define FILTER_MODE_MONITOR 0
#define FILTER_MODE_BLOCK   1
#define FILTER_MODE_MODIFY  2

#define CURRENT_FILTER_MODE FILTER_MODE_MONITOR

// Blocked EtherTypes (big-endian)
#define ETHERTYPE_IP   0x0800
#define ETHERTYPE_ARP  0x0806
#define ETHERTYPE_IPV6 0x86DD

//==========================================================================
// Packet filtering logic
// Called for every packet the driver processes
//==========================================================================
void FilterPacket(void* PacketData, unsigned long PacketLength)
{
    ETHERNET_HEADER* Eth = (ETHERNET_HEADER*)PacketData;

    if (PacketLength < sizeof(ETHERNET_HEADER))
        return;

    // Example 1: Block ARP packets
    if (Eth->EtherType == 0x0608)  // ETHERTYPE_ARP in network byte order
    {
        // ARP packet detected
        // In BLOCK mode, zero out the packet
        if (CURRENT_FILTER_MODE == FILTER_MODE_BLOCK)
        {
            unsigned char* p = (unsigned char*)PacketData;
            for (unsigned long i = 0; i < PacketLength && i < 64; i++)
                p[i] = 0;
        }
    }

    // Example 2: Log IP packets (modify first byte as marker)
    if (Eth->EtherType == 0x0008)  // ETHERTYPE_IP in network byte order
    {
        unsigned char* ip_hdr = (unsigned char*)PacketData + sizeof(ETHERNET_HEADER);
        // IP header: first nibble = version, second = IHL
        
        // In MODIFY mode, change TTL to 0
        if (CURRENT_FILTER_MODE == FILTER_MODE_MODIFY)
        {
            if (PacketLength >= sizeof(ETHERNET_HEADER) + 9)
                ip_hdr[8] = 0;  // TTL = 0
        }
    }
}

//==========================================================================
// Main entry - called by the injector's trampoline
// Replaces the driver's NDIS send/receive handler
//==========================================================================
void __stdcall PacketFilterEntry(
    void* MiniportAdapterContext,
    NET_BUFFER_LIST* NetBufferLists,
    unsigned long PortNumber,
    unsigned long Flags
)
{
    // Walk the NBL chain
    while (NetBufferLists)
    {
        NET_BUFFER* Nb = NetBufferLists->FirstNetBuffer;
        while (Nb)
        {
            MDL* Mdl = Nb->CurrentMdl;
            while (Mdl)
            {
                void* PacketData = Mdl->MappedSystemVa;
                unsigned long PacketLen = Mdl->ByteCount;

                if (PacketData && PacketLen > 0)
                {
                    // Filter the packet
                    FilterPacket(PacketData, PacketLen);
                }

                Mdl = Mdl->Next;
            }
            Nb = Nb->Next;
        }
        NetBufferLists = NetBufferLists->Next;
    }

    // Return to original handler (the JMP trampoline does this)
}
