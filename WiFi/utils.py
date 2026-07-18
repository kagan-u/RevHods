"""
WiFi Utilities — Shared helper functions for firmware analysis and patching.
"""

import os
import re
from typing import Optional, List, Dict, Any

from .chipset_db import CHIPSET_DB, FW_PATCHERS


def find_firmware_hole(fw_data: bytearray, min_size: int) -> Optional[int]:
    for i in range(0, len(fw_data) - min_size + 1, 4):
        free = True
        for j in range(min_size):
            if i + j >= len(fw_data):
                free = False
                break
            byte_val = fw_data[i + j]
            if byte_val not in (0x00, 0xFF):
                free = False
                break
        if free:
            return i
    return None


def detect_system_chipset() -> Optional[Dict]:
    for chip in CHIPSET_DB:
        for pattern in chip['patterns']:
            for drv in chip['drivers']:
                drv_paths = [
                    f"C:\\Windows\\System32\\drivers\\{drv}",
                    f"C:\\Windows\\System32\\DriverStore\\FileRepository\\{drv}",
                ]
                if os.name == 'nt':
                    for p in drv_paths:
                        if os.path.exists(p):
                            result = chip.copy()
                            result['detected_by'] = 'driver_file'
                            result['driver_path'] = p
                            return result
    return None


def get_chipset_patcher(chipset: Dict) -> str:
    fw_format = chipset.get('fw_format', '')
    return FW_PATCHERS.get(fw_format, 'patch_generic_firmware')


def find_firmware_files(chipset: Dict) -> List[str]:
    fw_files = []
    sysroot = os.environ.get('SystemRoot', 'C:\\Windows')
    search_dirs = [
        os.path.join(sysroot, 'System32', 'drivers'),
        os.path.join(sysroot, 'System32', 'DriverStore', 'FileRepository'),
        os.path.join(sysroot, 'inf'),
    ]
    fw_pat = chipset.get('fw_pattern', '*.bin')
    for base in search_dirs:
        if os.path.exists(base):
            for root, dirs, files in os.walk(base):
                for f in files:
                    if re.match(fw_pat.replace('*', '.*'), f, re.IGNORECASE):
                        fw_files.append(os.path.join(root, f))
    return fw_files
