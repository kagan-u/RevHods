//=========================================================================
// Windows Driver Inject - IAT Hook Payload Example
//=========================================================================
// This payload intercepts calls to a specific function.
// When the hooked import is called, this code runs instead.
//
// Compile:
//   cl /O1 /GS- /c payload_iat.c
//   link /NOLOGO /NODEFAULTLIB /NOENTRY /SECTION:.text,ER
//         /SUBSYSTEM:NATIVE payload_iat.obj /OUT:payload_iat.bin
//   python driver_inject.py target.sys payload_iat.bin --method iat
//         --iat-hook ntoskrnl!IoCreateDevice
//=========================================================================

#define STATUS_SUCCESS 0x00000000
#define STATUS_ACCESS_DENIED 0xC0000022

//=========================================================================
// IAT Hook Interceptor
// When the hooked function is called, this runs.
// It can:
//   a) Log the call and chain to original
//   b) Modify parameters
//   c) Block the call
//=========================================================================
int __stdcall IoCreateDeviceHook(
    void* DriverObject,
    unsigned long DeviceExtensionSize,
    unsigned short* DeviceName,
    unsigned long DeviceType,
    unsigned long DeviceCharacteristics,
    int Exclusive,
    void** DeviceObject
)
{
    // Intercept: log the call
    // (DbgPrintEx would be called via original import or manual resolve)

    // Chain to original function
    // The injector sets up a trampoline with the original address.
    // This function should NOT chain - the IAT already redirects,
    // so the caller thinks they called the original.
    // We call the original from our trampoline storage.

    // For now, just return success
    // To actually chain, we need the original address stored somewhere

    return STATUS_SUCCESS;
}

//=========================================================================
// Filter driver create handler
//=========================================================================
int __stdcall DriverEntry(void* DriverObject, void* RegistryPath)
{
    return STATUS_SUCCESS;
}
