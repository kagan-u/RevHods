"""
Chipset DB — WiFi chipset architecture database.
"""

from typing import List, Dict, Any

CHIPSET_DB: List[Dict[str, Any]] = [
    {
        'vendor': 'Intel',
        'patterns': ['intel', 'netwtw', 'iwlwifi'],
        'drivers': ['netwtw02.sys', 'netwtw04.sys', 'netwtw06.sys',
                    'netwtw08.sys', 'netwtw10.sys', 'netwtw12.sys'],
        'fw_pattern': 'iwlwifi-*.ucode',
        'fw_format': 'iwlwifi',
        'fw_magic': b'IWLW',
        'cpu_arch': 'arm_cortex_r4',
        'packet_hook_offset': 0x0,
        'packet_process_sig': b'\xE5\x9F\x00\x00',
        'description': 'Intel WiFi 6/6E/7 series, most common WiFi chipset'
    },
    {
        'vendor': 'Broadcom',
        'patterns': ['broadcom', 'bcmwl', 'bcm43', 'bcmpciedhd'],
        'drivers': ['bcmpciedhd.sys', 'bcmwl63a.sys', 'bcmwl6.sys', 'BCM43XX.sys'],
        'fw_pattern': 'bcm43*.bin',
        'fw_format': 'bcm_trx',
        'fw_magic': b'HDR0',
        'cpu_arch': 'broadcom_proprietary',
        'packet_hook_offset': 0x0,
        'packet_process_sig': b'\x42\x43\x4D\x00',
        'description': 'Broadcom BCM43xx, found in older MacBooks and Dells'
    },
    {
        'vendor': 'Realtek',
        'patterns': ['realtek', 'rtwl', 'rtl', 'netrtw'],
        'drivers': ['rtwlane.sys', 'rtwlanu.sys', 'rt640x64.sys', 'netrtwlane.sys'],
        'fw_pattern': 'rtl*_fw.bin',
        'fw_format': 'realtek_rtl',
        'fw_magic': b'RTL',
        'cpu_arch': '8051',
        'packet_hook_offset': 0x0,
        'packet_process_sig': b'\x52\x54\x4C\x57',
        'description': 'Realtek RTL8xxx, common in budget WiFi adapters'
    },
    {
        'vendor': 'Atheros',
        'patterns': ['atheros', 'ath', 'qc', 'killer'],
        'drivers': ['athw8x.sys', 'athwnx.sys', 'athrx.sys', 'qcamain.sys', 'killer.sys'],
        'fw_pattern': 'ath*.bin',
        'fw_format': 'atheros_ath',
        'fw_magic': b'\x00\x00\x00\x00',
        'cpu_arch': 'mips',
        'packet_hook_offset': 0x0,
        'packet_process_sig': b'\x41\x54\x48\x00',
        'description': 'Qualcomm Atheros, found in gaming laptops and Killer cards'
    },
    {
        'vendor': 'MediaTek',
        'patterns': ['mediatek', 'mtk', 'mt76'],
        'drivers': ['mt7612.sys', 'mt7662.sys', 'mt7921.sys'],
        'fw_pattern': 'mt*.bin',
        'fw_format': 'mediatek_mtk',
        'fw_magic': b'MTK',
        'cpu_arch': 'arm_cortex_m',
        'packet_hook_offset': 0x0,
        'packet_process_sig': b'\x4D\x54\x4B\x00',
        'description': 'MediaTek MT76xx, newer laptop models'
    },
]

FW_PATCHERS: Dict[str, str] = {
    'iwlwifi': 'patch_iwlwifi_firmware',
    'bcm_trx': 'patch_bcm_firmware',
    'realtek_rtl': 'patch_realtek_firmware',
    'atheros_ath': 'patch_atheros_firmware',
    'mediatek_mtk': 'patch_mediatek_firmware',
}
