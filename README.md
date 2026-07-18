# Revhods

**Kernel-level code injection toolkits** — BIOS firmware patching, Windows driver injection, and WiFi chipset firmware filtering.

## Modules

| Module | Description |
|--------|-------------|
| `Revhods.Bios` | BIOS ROM patcher — Legacy (AMI, Award, Phoenix) and UEFI firmware injection |
| `Revhods.Windows` | Windows PE driver injector — Section injection and IAT hook engine |
| `Revhods.WiFi` | WiFi chipset firmware patcher — Packet filter injection for Intel, Broadcom, Realtek, Atheros, MediaTek |

## Structure

```
Revhods/
├── Bios/
│   ├── bios_constants.py     # BIOS signature database & safe regions
│   ├── analyzer.py           # ROM detection & analysis
│   ├── patcher.py            # Patch engine (POST, bootblock, far-jump)
│   ├── payloads.py           # Payload generators
│   ├── biospatch.py          # Re-export facade
│   ├── examples/             # ASM payloads and pre-compiled binaries
│   └── scripts/              # Build/test scripts
├── Windows/
│   ├── pe_constants.py       # PE format constants
│   ├── pefile.py             # PE parser (sections, imports, exports, relocs)
│   ├── driver_inject.py      # Driver injection engine
│   ├── examples/             # Payload C/ASM examples
├── WiFi/
│   ├── chipset_db.py         # Chipset architecture database
│   ├── firmware_parsers.py   # Firmware blob parsers (iwlwifi, BCM, RTL, etc.)
│   ├── firmware_patchers.py  # Firmware patching engine
│   ├── firmware_payloads.py  # Payload generators (ARM, MIPS, 8051)
│   ├── utils.py              # Shared utilities
│   └── examples/             # Packet filter examples
├── pyproject.toml
└── README.md
```

## Usage

```python
from Revhods.Bios import analyze_bios, BIOSPatcher

with open('bios.bin', 'rb') as f:
    data = bytearray(f.read())
patcher = BIOSPatcher(data)
info = patcher.analyze()
print(f"Vendor: {info.vendor}, type: {info.bios_type}")

payload = b'\x90' * 512  # custom 16-bit code
patcher.inject_payload(payload)
patcher.auto_patch()
patcher.fix_checksum()
patcher.save('patched.bin')
```

```python
from Revhods.Windows import PEFile, DriverInjector

with open('driver.sys', 'rb') as f:
    pe = PEFile(bytearray(f.read()))
injector = DriverInjector(pe)
injector.inject_payload_section(b'...')
injector.hook_entry_point()
injector.fix_checksum()
injector.handle_signature()
```

```python
from Revhods.WiFi import (
    parse_iwlwifi_firmware, patch_iwlwifi_packet_filter,
    make_arm_packet_filter,
)

with open('iwlwifi.ucode', 'rb') as f:
    fw = bytearray(f.read())
payload = make_arm_packet_filter('arm_cortex_r4')
result = patch_iwlwifi_packet_filter(fw, payload)
print(result)
```

## Installation

```bash
pip install -e .
```

## Requirements

- Python 3.10+
- NASM (optional, for building ASM payloads)
- QEMU (optional, for testing BIOS images)

## License

MIT
