//=========================================================================
// Windows Driver Inject - Entry Point Payload Example
//=========================================================================
// This code gets injected into a .sys driver and runs at DriverEntry time.
//
// Compile (MSVC):
//   cl.exe /nologo /O1 /GS- /c payload_entry.c /Fopayload_entry.obj
//   link.exe /NOLOGO /NODEFAULTLIB /NOENTRY /SECTION:.text,ER /ALIGN:16
//         /SUBSYSTEM:NATIVE payload_entry.obj /OUT:payload_entry.bin
//
// Or compile as shellcode:
//   cl.exe /nologo /O1 /GS- /c /Fa payload_entry.c
//   Use driver_inject.py to inject the .obj or .bin
//=========================================================================

// Kernel-mode functions are resolved via the host driver's imports.
// The injector patches the entry point to call this function first,
// then jumps to the original DriverEntry.

// NTSTATUS values
#define STATUS_SUCCESS 0x00000000

// DbgPrintEx level
#define DPFLTR_IHVDRIVER_ID 0x0080

// UNICODE_STRING helper (minimal)
typedef struct {
    unsigned short Length;
    unsigned short MaximumLength;
    wchar_t* Buffer;
} UNICODE_STRING;

// Function pointers - resolved from imports by the injector
// or manually resolved at runtime
typedef int (*DBGPRINTEX)(int, int, const char*, ...);
typedef void* (*EXALLOCATEPOOL)(unsigned long long, int);

//=========================================================================
// PayloadEntry - called before original DriverEntry
//=========================================================================
int PayloadEntry(void* DriverObject, void* RegistryPath)
{
    // Declare function pointer
    DBGPRINTEX DbgPrintEx = 0;

    // Do something visible:
    // DbgPrintEx can be resolved from the driver's import table
    // For now, just return success and let the original entry run

    return STATUS_SUCCESS;
}

//=========================================================================
// Minimal stub: just returns and lets trampoline continue
//=========================================================================
int __stdcall StubEntry(void* DriverObject, void* RegistryPath)
{
    return STATUS_SUCCESS;
}
