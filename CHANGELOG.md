# Changelog

## [3.0.0] - 2026-07-18

### Bug Fixes

- **driver_inject.py**: Fixed `hook_entry_point` rel32 calculation — the JMP
  offset did not account for the payload size, causing jumps to the wrong
  address. (`#829`)
- **driver_inject.py**: Cleaned up walrus operator misuse in rel32 calculation.
- **wifi_inject.py**: Fixed `word` variable referenced before assignment in
  `parse_iwlwifi_firmware` loop. (`#190`)
- **wifi_inject.py**: Fixed `find_firmware_hole` incorrectly keeping `free =
  True` when scanning past the buffer boundary. Range corrected to `len -
  min_size + 1` and bounds check now sets `free = False`. (`#758`)
- **biospatch.py**: Fixed `make_payload_stub` and `make_payload_bootsector`
  hardcoded offset `0x0E` (14) that patched the wrong byte — now uses dynamic
  `msg_off` tracking to correctly set the message pointer after `BE`.
- **pyproject.toml**: Fixed package discovery pattern — `Methods*` did not
  match the `Revhods` directory. Changed to `Revhods*` and added `*.bin` /
  `*.asm` to package data.

### Refactor

- **Windows** module split into:
  - `pe_constants.py` — PE format constants
  - `pefile.py` — PEFile parser (sections, imports, exports, relocs)
  - `driver_inject.py` — DriverInjector engine
- **Bios** module split into:
  - `bios_constants.py` — BIOS signatures and safe regions
  - `analyzer.py` — ROM detection and analysis
  - `patcher.py` — BIOSPatcher engine
  - `payloads.py` — Payload generators
- **WiFi** module split into:
  - `chipset_db.py` — Chipset architecture database
  - `firmware_parsers.py` — Firmware blob parsers
  - `firmware_patchers.py` — Firmware patching engine
  - `firmware_payloads.py` — Payload generators
  - `utils.py` — Shared utilities

### Added

- `README.md` — Top-level documentation with module overview and examples
- `LICENSE.md` — MIT License with explicit liability disclaimer
- `CONTRIBUTING.md` — Contribution guidelines
- `CODE_OF_CONDUCT.md` — Contributor Covenant Code of Conduct
- `CHANGELOG.md` — This file
