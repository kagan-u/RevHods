"""
BIOS Patcher — BIOS ROM patch engine.
"""

import struct
from typing import Optional

from .analyzer import BIOSInfo, analyze_bios
from .bios_constants import (
    SIG_BOOTBLOCK_AMI, SIG_BOOTBLOCK_AWARD, SIG_BOOTBLOCK_PHOENIX,
)


class BIOSPatcher:
    def __init__(self, data: bytearray):
        self.data = data
        self.size = len(data)
        self.info: Optional[BIOSInfo] = None
        self.inject_offset: Optional[int] = None
        self.patch_method: str = ""
        self.original_bytes: dict[int, bytes] = {}

    def analyze(self) -> BIOSInfo:
        self.info = analyze_bios(bytes(self.data))
        return self.info

    def inject_payload(self, payload: bytes, force_offset: Optional[int] = None) -> bool:
        if self.info is None:
            self.analyze()
        if force_offset is not None:
            off = force_offset
        else:
            off = None
            for c in self.info.injection_candidates:
                if c['size'] >= len(payload):
                    off = c['offset']
                    break
        if off is None or off + len(payload) > self.size:
            return False
        self.inject_offset = off
        for i, b in enumerate(payload):
            self.data[off + i] = b
        return True

    def patch_post_vector(self) -> bool:
        post_off = self.size - 16
        if post_off < 0 or post_off + 5 > self.size:
            return False
        self.original_bytes[post_off] = bytes(self.data[post_off:post_off + 5])
        rom_base = max(0x100000 - self.size, 0)
        payload_phys = rom_base + self.inject_offset
        seg = (payload_phys >> 4) & 0xFFFF
        off = payload_phys & 0xF
        jmp = struct.pack('<BHH', 0xEA, off, seg)
        for i, b in enumerate(jmp):
            self.data[post_off + i] = b
        self.patch_method = 'post_vector'
        return True

    def patch_bootblock(self) -> bool:
        rom_base = max(0x100000 - self.size, 0)
        payload_phys = rom_base + self.inject_offset
        seg = (payload_phys >> 4) & 0xFFFF
        off = payload_phys & 0xF
        jmp = struct.pack('<BHH', 0xEA, off, seg)
        for sig in [SIG_BOOTBLOCK_AMI, SIG_BOOTBLOCK_AWARD, SIG_BOOTBLOCK_PHOENIX]:
            for scan_off in range(0, min(self.size, 0x10000), 0x10):
                if scan_off + 4 <= self.size:
                    if bytes(self.data[scan_off:scan_off + 4]) == sig:
                        self.original_bytes[scan_off] = bytes(self.data[scan_off:scan_off + 5])
                        for i, b in enumerate(jmp):
                            self.data[scan_off + i] = b
                        self.patch_method = 'bootblock'
                        return True
        return False

    def patch_far_jump_all(self) -> bool:
        rom_base = max(0x100000 - self.size, 0)
        payload_phys = rom_base + self.inject_offset
        seg = (payload_phys >> 4) & 0xFFFF
        off = payload_phys & 0xF
        jmp = struct.pack('<BHH', 0xEA, off, seg)
        search_start = max(self.size - 0x10000, 0)
        found = False
        for scan_off in range(search_start, self.size - 5, 2):
            if bytes(self.data[scan_off:scan_off + 2]) == b'\xEA':
                self.original_bytes[scan_off] = bytes(self.data[scan_off:scan_off + 5])
                for i, b in enumerate(jmp):
                    self.data[scan_off + i] = b
                found = True
        if found:
            self.patch_method = 'far_jump_all'
        return found

    def auto_patch(self) -> bool:
        methods = [
            ('POST vector', self.patch_post_vector),
            ('Bootblock', self.patch_bootblock),
            ('Far jump all', self.patch_far_jump_all),
        ]
        for name, method in methods:
            try:
                if method():
                    return True
            except Exception:
                pass
        return False

    def fix_checksum(self):
        ct = self.info.checksum_type if self.info else 'none'
        if ct == 'ami':
            for off in [0x60F9, 0x59F9]:
                if off + 1 <= self.size:
                    block_start = (off // 0x10000) * 0x10000
                    block_end = min(block_start + 0x10000, self.size)
                    total = sum(self.data[block_start:block_end]) & 0xFF
                    self.data[off] = (0x100 - (total - self.data[off])) & 0xFF
                    return True
        if ct in ('award', 'intel'):
            for block_start in range(0, self.size, 0x10000):
                block_end = min(block_start + 0x10000, self.size)
                if block_end - block_start >= 2:
                    ck_off = block_end - 1
                    total = sum(self.data[block_start:ck_off]) & 0xFF
                    self.data[ck_off] = (0x100 - total) & 0xFF
            return True
        return False

    def restore(self):
        for off, orig in self.original_bytes.items():
            for i, b in enumerate(orig):
                self.data[off + i] = b

    def save(self, path: str):
        with open(path, 'wb') as f:
            f.write(bytes(self.data))
