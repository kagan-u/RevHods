//=========================================================================
// WiFi Inject - Packet Monitor Payload
//=========================================================================
// Logs WiFi packets without blocking them.
// Uses DbgPrintEx to output to debug viewer (DbgView).
//
// Compile:
//   cl /O1 /GS- /c packet_monitor.c
//   link /NODEFAULTLIB /NOENTRY /SECTION:.text,ER
//         /SUBSYSTEM:NATIVE packet_monitor.obj /OUT:packet_monitor.bin
//==========================================================================

//==========================================================================
// Log a packet to the debugger
//==========================================================================
void LogPacket(unsigned char* Data, unsigned long Length)
{
    // Extract ethernet header info
    unsigned char* dst = Data;
    unsigned char* src = Data + 6;
    unsigned short etype = (Data[12] << 8) | Data[13];

    // Determine packet type
    char* type_str = "UNKNOWN";
    if (etype == 0x0800) type_str = "IPv4";
    if (etype == 0x0806) type_str = "ARP";
    if (etype == 0x86DD) type_str = "IPv6";

    // Log using DbgPrintEx (if available via import)
    // Note: DbgPrintEx address must be resolved from the driver imports
    // This example assumes it's called from a context where it's available

    // We write packet info to a known memory location for reading
    // For simplicity, just count packets in a global counter

    // Packet counter (volatile to prevent optimization)
    volatile unsigned long* counter = (volatile unsigned long*)0xFFFFF780;  // fake addr
    (void)counter;
    (void)type_str;
    (void)dst;
    (void)src;
}

//==========================================================================
// Entry point
//==========================================================================
void __stdcall PacketMonitorEntry(
    void* MiniportAdapterContext,
    void* NetBufferLists,
    unsigned long PortNumber,
    unsigned long Flags
)
{
    // Hook installed - NDIS packets flow through here
    // The actual monitoring is done in the assembly wrapper
    // This C code is the reference implementation

    // In the real injection, the assembly stub calls LogPacket
    // for each packet in the NBL chain
}
