"""
WiFi Inject v3.0 — Chipset-Level Firmware Packet Filter.
Re-exports from modular subpackages.
"""

from .chipset_db import CHIPSET_DB, FW_PATCHERS
from .firmware_parsers import (
    parse_iwlwifi_firmware, parse_bcm_firmware,
    parse_realtek_firmware, parse_atheros_firmware, parse_mediatek_firmware,
)
from .firmware_patchers import (
    patch_iwlwifi_packet_filter, patch_bcm_packet_filter,
    patch_realtek_packet_filter, patch_atheros_packet_filter,
    patch_mediatek_packet_filter, patch_generic_firmware,
)
from .firmware_payloads import (
    make_arm_packet_filter, make_broadcom_packet_filter,
    make_8051_packet_filter, make_mips_packet_filter,
)
from .utils import (
    find_firmware_hole, detect_system_chipset,
    get_chipset_patcher, find_firmware_files,
)
