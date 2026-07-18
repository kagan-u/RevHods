"""
BIOS Analyzer — BIOS ROM detection and analysis.
"""

from typing import List, Dict

from .bios_constants import (
    BIOS_SIGNATURES, SAFE_REGIONS, SIG_FV,
    SIG_BOOTBLOCK_AMI, SIG_BOOTBLOCK_AWARD, SIG_BOOTBLOCK_PHOENIX,
)


class BIOSInfo:
    def __init__(self):
        self.vendor: str = 'unknown'
        self.variant: str = 'unknown'
        self.bios_type: str = 'legacy'
        self.size: int = 0
        self.sig_confidence: int = 0
        self.checksum_type: str = 'none'
        self.entry_points: List[Dict] = []
        self.injection_candidates: List[Dict] = []


def analyze_bios(data: bytes) -> BIOSInfo:
    r = BIOSInfo()
    r.size = len(data)

    best_match = None
    best_sig_len = 0

    for entry in BIOS_SIGNATURES:
        sig = entry['sig']
        for s_off in entry['offsets']:
            offset = s_off if s_off >= 0 else len(data) + s_off
            if 0 <= offset + len(sig) <= len(data):
                if data[offset:offset + len(sig)] == sig:
                    if len(sig) > best_sig_len:
                        best_match = entry
                        best_sig_len = len(sig)
                        r.vendor = entry['vendor']
                        r.variant = entry['id']
                        r.checksum_type = entry['checksum']
                        r.bios_type = entry['type'] if entry['type'] != 'mixed' else 'legacy'
                        r.sig_confidence = min(50 + len(sig) * 5, 95)

    for off in range(0, min(len(data), 0x10000), 0x10):
        if off + 4 <= len(data) and data[off:off + 4] == SIG_FV:
            r.bios_type = 'uefi'
            r.sig_confidence = max(r.sig_confidence, 70)
            break

    _find_entry_points(data, r)
    _find_injection_candidates(data, r)

    return r


def _find_entry_points(data: bytes, r: BIOSInfo):
    size = len(data)

    post_off = size - 16
    if post_off >= 0 and post_off + 5 <= size:
        vec = data[post_off:post_off + 5]
        r.entry_points.append({
            'type': 'post_vector', 'offset': post_off,
            'desc': f'POST vector @ size-16 (0x{post_off:X})',
            'bytes': vec.hex(),
            'is_far_jmp': vec[0:2] == b'\xEA',
        })

    search_start = max(size - 0x10000, 0)
    for off in range(search_start, size - 5, 2):
        if data[off:off + 2] == b'\xEA':
            r.entry_points.append({
                'type': 'far_jump', 'offset': off,
                'desc': f'Far jump @0x{off:X}',
                'bytes': data[off:off + 5].hex(),
                'is_far_jmp': True,
            })
            if len(r.entry_points) >= 20:
                break

    for int_num, name in [(0x13, 'Disk'), (0x10, 'Video'),
                          (0x16, 'Keyboard'), (0x19, 'Boot'),
                          (0x15, 'System'), (0x1A, 'Time')]:
        vec_off = int_num * 4
        if vec_off + 4 <= min(size, 0x400):
            vec = data[vec_off:vec_off + 4]
            if vec != b'\x00' * 4 and vec != b'\xFF' * 4:
                r.entry_points.append({
                    'type': 'int_vector', 'offset': vec_off,
                    'desc': f'INT {int_num:02X}h ({name})',
                    'bytes': vec.hex(),
                    'is_far_jmp': False,
                })

    for sig, name in [(SIG_BOOTBLOCK_AMI, 'AMI bootblock'),
                      (SIG_BOOTBLOCK_AWARD, 'Award bootblock'),
                      (SIG_BOOTBLOCK_PHOENIX, 'Phoenix bootblock')]:
        for off in range(0, min(size, 0x10000), 0x10):
            if off + 4 <= size and data[off:off + 4] == sig:
                r.entry_points.append({
                    'type': 'bootblock', 'offset': off,
                    'desc': f'{name} @0x{off:X}',
                    'bytes': data[off:off + 4].hex(),
                    'is_far_jmp': False,
                })
                break


def _find_injection_candidates(data: bytes, r: BIOSInfo):
    size = len(data)

    i = 0
    while i < size:
        if data[i] == 0xFF:
            start = i
            while i < size and data[i] == 0xFF:
                i += 1
            length = i - start
            if length >= 256:
                score = min(length / size, 0.5) + (i / size) * 0.3
                r.injection_candidates.append({
                    'offset': start, 'size': length, 'type': 'ff_space', 'score': score,
                })
        else:
            i += 1

    if size in SAFE_REGIONS:
        info = SAFE_REGIONS[size]
        safe_off = size - min(size // 4, 0x10000)
        safe_sz = size - safe_off - 0x100
        if safe_sz >= 256 and not any(c['offset'] <= safe_off < c['offset'] + c['size']
                                       for c in r.injection_candidates):
            r.injection_candidates.append({
                'offset': safe_off, 'size': safe_sz, 'type': 'safe_region', 'score': 0.9,
            })

    r.injection_candidates.sort(key=lambda x: x['score'], reverse=True)
