"""
BIOS Constants — Signature database and safe injection regions.
"""

from typing import List, Dict, Any

SIG_AMI_V2 = b'\xDB\x87'
SIG_AMI_V3 = b'\xDB\x88'
SIG_AMI_V8 = b'\xDB\x89'
SIG_AMI_UEFI = b'\x5C\x5C\x5C\x5C'
SIG_AMI_COMPAT = b'AMI'
SIG_AWARD = b'\x5A\xA5'
SIG_AWARD_ALT = b'\xA5\x5A'
SIG_AWARD_STR = b'AWARD'
SIG_PHOENIX = b'\x5A\x5A'
SIG_PHOENIX_STR = b'PHOENIX'
SIG_INSYDE = b'\x49\x6E\x73\x79\x64\x65'
SIG_FV = b'\x5F\x46\x56\x48'
SIG_INTEL = b'INTEL '

SIG_BOOTBLOCK_AMI = b'\xAA\xAA\xAA\xAA'
SIG_BOOTBLOCK_AWARD = b'\xBB\xBB\xBB\xBB'
SIG_BOOTBLOCK_PHOENIX = b'\xCC\xCC\xCC\xCC'

BIOS_SIGNATURES: List[Dict[str, Any]] = [
    {'id': 'ami_v2', 'vendor': 'AMI v2', 'sig': SIG_AMI_V2, 'offsets': [0x59F8, 0x60F8], 'type': 'legacy', 'checksum': 'ami'},
    {'id': 'ami_v3', 'vendor': 'AMI v3', 'sig': SIG_AMI_V3, 'offsets': [0x59F8, 0x60F8, 0x70F8, 0x7FF8], 'type': 'legacy', 'checksum': 'ami'},
    {'id': 'ami_v8', 'vendor': 'AMI v8', 'sig': SIG_AMI_V8, 'offsets': [0x7FF8, 0xFFF8], 'type': 'legacy', 'checksum': 'ami'},
    {'id': 'ami_compat', 'vendor': 'AMI', 'sig': SIG_AMI_COMPAT, 'offsets': [0, 0x10], 'type': 'legacy', 'checksum': 'ami'},
    {'id': 'award', 'vendor': 'Award', 'sig': SIG_AWARD, 'offsets': [-2], 'type': 'legacy', 'checksum': 'award'},
    {'id': 'award_alt', 'vendor': 'Award', 'sig': SIG_AWARD_ALT, 'offsets': [-2], 'type': 'legacy', 'checksum': 'award'},
    {'id': 'award_str', 'vendor': 'Award', 'sig': SIG_AWARD_STR, 'offsets': [0x10, 0x20], 'type': 'legacy', 'checksum': 'award'},
    {'id': 'phoenix', 'vendor': 'Phoenix', 'sig': SIG_PHOENIX, 'offsets': [-2], 'type': 'legacy', 'checksum': 'award'},
    {'id': 'phoenix_str', 'vendor': 'Phoenix', 'sig': SIG_PHOENIX_STR, 'offsets': [0], 'type': 'legacy', 'checksum': 'award'},
    {'id': 'ami_uefi', 'vendor': 'AMI UEFI', 'sig': SIG_AMI_UEFI, 'offsets': [0, 0x3FFC, 0x7FFC], 'type': 'uefi', 'checksum': 'none'},
    {'id': 'ami_uefi_ap', 'vendor': 'AMI UEFI', 'sig': b'APTF', 'offsets': [0], 'type': 'uefi', 'checksum': 'none'},
    {'id': 'insyde', 'vendor': 'Insyde', 'sig': SIG_INSYDE, 'offsets': [0x20, 0x100], 'type': 'uefi', 'checksum': 'none'},
    {'id': 'asus', 'vendor': 'ASUS', 'sig': b'ASUS ', 'offsets': [0, 0x10], 'type': 'mixed', 'checksum': 'ami'},
    {'id': 'gigabyte', 'vendor': 'Gigabyte', 'sig': b'GBT', 'offsets': [0, 0x10], 'type': 'mixed', 'checksum': 'ami'},
    {'id': 'msi', 'vendor': 'MSI', 'sig': b'MSI', 'offsets': [0, 0x10], 'type': 'mixed', 'checksum': 'ami'},
    {'id': 'asrock', 'vendor': 'ASRock', 'sig': b'ASRock', 'offsets': [0], 'type': 'mixed', 'checksum': 'ami'},
    {'id': 'dell', 'vendor': 'Dell', 'sig': b'DELL ', 'offsets': [0], 'type': 'mixed', 'checksum': 'award'},
    {'id': 'hp', 'vendor': 'HP', 'sig': b'HP  ', 'offsets': [0], 'type': 'mixed', 'checksum': 'award'},
    {'id': 'lenovo', 'vendor': 'Lenovo', 'sig': b'LENOVO', 'offsets': [0], 'type': 'mixed', 'checksum': 'ami'},
    {'id': 'intel', 'vendor': 'Intel', 'sig': SIG_INTEL, 'offsets': [0], 'type': 'legacy', 'checksum': 'intel'},
    {'id': 'bb_ami', 'vendor': 'AMI', 'sig': SIG_BOOTBLOCK_AMI, 'offsets': [0xFF00, 0xFE00], 'type': 'legacy', 'checksum': 'none'},
    {'id': 'bb_award', 'vendor': 'Award', 'sig': SIG_BOOTBLOCK_AWARD, 'offsets': [0xFF00, 0xFE00], 'type': 'legacy', 'checksum': 'none'},
    {'id': 'bb_phx', 'vendor': 'Phoenix', 'sig': SIG_BOOTBLOCK_PHOENIX, 'offsets': [0xFF00, 0xFE00], 'type': 'legacy', 'checksum': 'none'},
]

SAFE_REGIONS = {
    0x10000:  {'base': 0xF0000, 'desc': '64KB (F000 segment)'},
    0x20000:  {'base': 0xE0000, 'desc': '128KB (E000-F segment)'},
    0x40000:  {'base': 0xC0000, 'desc': '256KB (C000-F segment)'},
    0x80000:  {'base': 0x80000, 'desc': '512KB'},
    0x100000: {'base': 0x00000, 'desc': '1MB (UEFI/BIOS)'},
    0x200000: {'base': 0x00000, 'desc': '2MB UEFI'},
    0x400000: {'base': 0x00000, 'desc': '4MB UEFI'},
}
