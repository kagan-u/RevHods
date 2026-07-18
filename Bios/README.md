# BIOS Foundation

**BIOS ROM patching tool + BIOS-level foundation code for OS and VM development**

## Overview

This toolkit allows you to:
- **Inject custom code into BIOS ROM** images (Legacy BIOS: AMI, Award, Phoenix)
- **Run code during POST/boot** before the OS loads
- **Hook BIOS interrupts** (INT 10h, 13h, 15h, 16h) to extend BIOS functionality
- **Explore BIOS internals** - scan ACPI tables, detect memory layout, CPU features

### Use Cases

| Use Case | Description |
|----------|-------------|
| **OS Development** | Add custom BIOS routines, hook interrupts, test boot code without flashing |
| **VM Manager Dev** | Emulate or extend BIOS functionality, intercept guest BIOS calls |
| **BIOS Modding** | Inject custom splash screens, hardware init code, diagnostic routines |
| **Security Research** | Analyze BIOS behavior, insert monitoring hooks |

## Quick Start

```
# Inspect a BIOS image
python biospatch.py bios.bin --info

# Inject built-in test payload
python biospatch.py bios.bin --test-payload -o patched.bin

# Inject custom payload
python biospatch.py bios.bin payload.bin -o patched.bin

# Inject boot sector payload
python biospatch.py bios.bin --bootsector -o patched.bin
```

## Directory Structure

```
Bios/
├── biospatch.py              # Main patching tool
├── README.md                 # This file
├── examples/                 # Example payloads
│   ├── payload_basic.asm     # Basic payload (NASM source)
│   ├── payload_minimal.asm   # Minimal payload
│   ├── payload_advanced.asm  # Advanced: ACPI, CPUID, E820, hooks
│   ├── payload_test.bin      # Pre-compiled test payload
│   ├── payload_bootsector.bin# Pre-compiled boot sector payload
│   └── payload_int13hook.bin # INT 13h hook demo
├── scripts/                  # Windows batch scripts
│   ├── build_payload.bat     # Build ASM payloads with NASM
│   ├── patch_bios.bat        # Run biospatch.py easily
│   ├── test_with_qemu.bat    # Test patched BIOS in QEMU
│   ├── dump_bios.bat         # Dump your system's BIOS
│   └── generate_builtin_payloads.py
└── build/                    # Output directory for compiled payloads
```

## How It Works

### BIOS ROM Structure

A legacy BIOS ROM (128KB-1MB) is mapped at the top of the 1MB address space (F000:0000 - FFFF:FFFF). The CPU starts execution at F000:FFF0 after reset.

### Patching Strategy

1. **Analyze** the BIOS ROM image to detect vendor and find unused space
2. **Inject** payload binary into unused space (0xFF-filled regions)
3. **Patch** execution vector to jump to payload:
   - **POST Vector hook**: Redirect F000:FFF0 -> payload
   - **Bootblock hook**: Patch Award/AMI bootblock entry
4. **Fix checksum** so BIOS considers the image valid

### Payload Execution

The payload receives control in **16-bit real mode** with:
- CS = 0xF000 (BIOS segment)
- DL = boot drive number
- A20 gate may be disabled
- Interrupts active

After execution, **retf** returns control to the normal BIOS boot sequence.

## Requirements

- **Python 3.6+** (for the patcher tool)
- **NASM** (optional, for compiling assembly payloads)
- **QEMU** (optional, for testing patched BIOS in emulator)

## Testing in QEMU

Always test patched BIOS images in QEMU before flashing:

```
qemu-system-x86_64 -L . -bios patched_bios.bin -m 256 -vga std
```

Or use the provided batch script:
```
test_with_qemu.bat patched_bios.bin
```

## Flashing (Windows - Advanced Users Only)

**WARNING: Flashing a modified BIOS can brick your motherboard!**

Once tested in QEMU, flash using:
- **flashrom**: `flashrom -p internal -w patched_bios.bin`
- **AFUWIN** (AMI boards): `afuwinx64.exe patched_bios.rom /P /B /N`
- **WinFlash** (Award/Phoenix): Use the vendor tool

## Writing Custom Payloads

See the example ASM files in `examples/`. Key points:

```asm
[bits 16]
entry:
    pushf             ; Save state
    pusha
    push ds, es

    ; Your code here (16-bit real mode)
    ; Video output: int 10h
    ; Disk access:  int 13h
    ; etc.

    pop es, ds        ; Restore state
    popa
    popf
    retf              ; Return to BIOS
```

## License

MIT
