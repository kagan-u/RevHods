//=========================================================================
// Windows Driver Inject - File System Filter Payload
//=========================================================================
// A more advanced example that filters IRPs.
// After injection, the driver intercepts IRP_MJ_CREATE calls.
//
// Compile same as other examples.
//=========================================================================

#define STATUS_SUCCESS 0x00000000
#define STATUS_UNSUCCESSFUL 0xC0000001

// IRP major codes
#define IRP_MJ_CREATE 0x00
#define IRP_MJ_CLOSE 0x02
#define IRP_MJ_READ 0x03
#define IRP_MJ_WRITE 0x04
#define IRP_MJ_DEVICE_CONTROL 0x0E

//=========================================================================
// Placeholder for the original dispatch function
//=========================================================================
void* OriginalCreateHandler = 0;

//=========================================================================
// Intercept IRP_MJ_CREATE
// Runs every time a process opens a handle to the device
//=========================================================================
int __stdcall FilterCreate(
    void* DeviceObject,
    void* Irp
)
{
    // Log the operation
    // Check process name
    // Allow/deny based on criteria

    // Chain to original handler
    typedef int (*ORIGINAL_CREATE)(void*, void*);
    if (OriginalCreateHandler)
    {
        return ((ORIGINAL_CREATE)OriginalCreateHandler)(DeviceObject, Irp);
    }

    return STATUS_SUCCESS;
}

//=========================================================================
// Entry point - sets up the filter
//=========================================================================
int __stdcall DriverEntry(void* DriverObject, void* RegistryPath)
{
    // The real work is done by the injector setting up the IAT hook.
    // This payload's DriverEntry is called first by the hook injection.

    return STATUS_SUCCESS;
}
