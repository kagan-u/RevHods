//=========================================================================
// WiFi Inject - Traffic Blocker Payload
//=========================================================================
// Blocks specific network traffic by zeroing out packets.
// Useful for testing: block ARP, block specific IPs, etc.
//
// Compile:
//   cl /O1 /GS- /c packet_blocker.c
//   link /NODEFAULTLIB /NOENTRY /SECTION:.text,ER
//         /SUBSYSTEM:NATIVE packet_blocker.obj /OUT:packet_blocker.bin
//==========================================================================

//==========================================================================
// Blocklist configuration
//==========================================================================

// Block ARP packets
#define BLOCK_ARP 1

// Block DHCP (UDP ports 67,68)
#define BLOCK_DHCP 1

// Block DNS (UDP port 53)
#define BLOCK_DNS 0

// Block specific destination MAC (set to all zeros to disable)
// Example: 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E
#define BLOCKED_MAC_0 0x00
#define BLOCKED_MAC_1 0x00
#define BLOCKED_MAC_2 0x00
#define BLOCKED_MAC_3 0x00
#define BLOCKED_MAC_4 0x00
#define BLOCKED_MAC_5 0x00

//==========================================================================
// Zero out a packet (blocks it)
//==========================================================================
void BlockPacket(unsigned char* Data, unsigned long Length)
{
    // Quickly zero the ethernet header (packet will be dropped)
    for (int i = 0; i < 14 && i < Length; i++)
        Data[i] = 0;
}

//==========================================================================
// Check if a packet should be blocked
//==========================================================================
int ShouldBlock(unsigned char* PacketData, unsigned long Length)
{
    if (Length < 14) return 0;

    // Check destination MAC
    if (BLOCKED_MAC_0 || BLOCKED_MAC_1 || BLOCKED_MAC_2 ||
        BLOCKED_MAC_3 || BLOCKED_MAC_4 || BLOCKED_MAC_5)
    {
        if (PacketData[0] == BLOCKED_MAC_0 &&
            PacketData[1] == BLOCKED_MAC_1 &&
            PacketData[2] == BLOCKED_MAC_2 &&
            PacketData[3] == BLOCKED_MAC_3 &&
            PacketData[4] == BLOCKED_MAC_4 &&
            PacketData[5] == BLOCKED_MAC_5)
            return 1;
    }

    // Check EtherType for ARP block
    if (BLOCK_ARP)
    {
        // ARP = 0x0806, stored as 0x0608 in little-endian memory
        if (PacketData[12] == 0x08 && PacketData[13] == 0x06)
            return 1;
    }

    // For DHCP/DNS, we need to look at the IP header
    if (BLOCK_DHCP || BLOCK_DNS)
    {
        if (Length >= 34)  // 14 (eth) + 20 (ip min)
        {
            unsigned char ip_proto = PacketData[23];  // protocol field in IP
            unsigned short* src_port = (unsigned short*)(PacketData + 14 + 20 + 0);
            unsigned short* dst_port = (unsigned short*)(PacketData + 14 + 20 + 2);

            if (BLOCK_DHCP && ip_proto == 17)  // UDP
            {
                // DHCP: src=67 or dst=67 or src=68 or dst=68
                if ((src_port[0] == 67 || src_port[0] == 68 ||
                     dst_port[0] == 67 || dst_port[0] == 68))
                    return 1;
            }

            if (BLOCK_DNS && ip_proto == 17)  // UDP
            {
                // DNS: port 53
                if (src_port[0] == 53 || dst_port[0] == 53)
                    return 1;
            }
        }
    }

    return 0;
}

//==========================================================================
// Entry point - called for every packet
//==========================================================================
void __stdcall PacketFilterEntry(
    void* Context,
    void* NetBufferLists,
    unsigned long PortNumber,
    unsigned long Flags
)
{
    // The actual filtering is done in the shellcode wrapper
    // This function serves as the C reference implementation
}
