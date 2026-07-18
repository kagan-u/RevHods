"""
Firmware Parsers — WiFi chipset firmware blob parsers.
"""

import struct
from typing import Dict, Any


def parse_iwlwifi_firmware(data: bytes) -> Dict[str, Any]:
    result = {
        'valid': False,
        'magic': '',
        'version': 0,
        'timestamp': 0,
        'sections': [],
        'text_offset': 0,
        'text_size': 0,
        'data_offset': 0,
        'data_size': 0,
        'cpu_arch': 'arm_cortex_r4',
        'entry_points': [],
        'packet_handlers': [],
    }
    if len(data) < 16:
        result['error'] = 'Firmware too short'
        return result
    magic = data[0:4]
    if magic != b'IWLW':
        result['error'] = f'Invalid iwlwifi magic: {magic.hex()}'
        return result
    result['magic'] = 'IWLW'
    result['version'] = struct.unpack_from('<I', data, 4)[0]
    result['timestamp'] = struct.unpack_from('<I', data, 8)[0]
    result['valid'] = True
    pos = 16
    while pos + 12 <= len(data):
        sec_type = struct.unpack_from('<I', data, pos)[0]
        sec_off = struct.unpack_from('<I', data, pos + 4)[0]
        sec_size = struct.unpack_from('<I', data, pos + 8)[0]
        sec_info = {
            'type': sec_type,
            'type_name': {1: 'TEXT', 2: 'DATA', 3: 'TX_POWER', 4: 'DEBUG'}.get(sec_type, f'UNKNOWN_{sec_type}'),
            'offset': sec_off,
            'size': sec_size,
            'end': sec_off + sec_size,
        }
        result['sections'].append(sec_info)
        if sec_type == 1:
            result['text_offset'] = sec_off
            result['text_size'] = sec_size
        elif sec_type == 2:
            result['data_offset'] = sec_off
            result['data_size'] = sec_size
        pos += 12
    if result['text_offset'] > 0 and result['text_size'] > 0:
        text_start = result['text_offset']
        text_end = text_start + result['text_size']
        text_data = data[text_start:text_end]
        for i in range(len(text_data) - 8):
            if i + 4 <= len(text_data):
                word = struct.unpack_from('<I', text_data, i)[0]
                if (word & 0xFFFF0000) == 0xE92D0000:
                    regs = word & 0xFFFF
                    if regs & 0x4000:
                        func_addr = result['text_offset'] + i
                        result['entry_points'].append({
                            'offset': func_addr,
                            'type': 'possible_handler',
                            'regs_push': regs,
                        })
                if word == 0xE12FFF1E:
                    pass
    return result


def parse_bcm_firmware(data: bytes) -> Dict[str, Any]:
    result = {
        'valid': False,
        'magic': '',
        'length': 0,
        'crc32': 0,
        'flags': 0,
        'version': 0,
        'partitions': [],
        'firmware_offset': 0,
        'cpu_arch': 'broadcom_proprietary',
        'entry_points': [],
    }
    if len(data) < 20:
        result['error'] = 'Firmware too short'
        return result
    magic = data[0:4]
    if magic in (b'HDR0', b'BCM\xFF'):
        result['magic'] = magic.decode('ascii', errors='replace')
        result['length'] = struct.unpack_from('<I', data, 4)[0]
        result['crc32'] = struct.unpack_from('<I', data, 8)[0]
        result['flags'] = struct.unpack_from('<I', data, 12)[0]
        result['valid'] = True
        pos = 20
        while pos + 12 <= min(len(data), result['length'] if result['length'] > 0 else len(data)):
            ptype = struct.unpack_from('<I', data, pos)[0]
            poff = struct.unpack_from('<I', data, pos + 4)[0]
            psize = struct.unpack_from('<I', data, pos + 8)[0]
            if ptype == 0 or poff == 0:
                break
            result['partitions'].append({
                'type': ptype,
                'type_name': {1: 'MAIN_FW', 2: 'NVRAM', 3: 'CALIBRATION',
                              4: 'SHARED', 5: 'PATCHES'}.get(ptype, f'UNKNOWN_{ptype}'),
                'offset': poff,
                'size': psize,
            })
            if ptype == 1:
                result['firmware_offset'] = poff
            pos += 12
    else:
        result['valid'] = True
        result['format'] = 'raw'
        result['firmware_offset'] = 0
    if result['firmware_offset'] > 0 and result['firmware_offset'] < len(data):
        fw_start = result['firmware_offset']
        fw_data = data[fw_start:]
        for i in range(0, min(len(fw_data) - 4, 0x10000), 4):
            if fw_data[i:i + 4] == b'\x42\x43\x4D\x00':
                result['entry_points'].append({
                    'offset': fw_start + i,
                    'type': 'bcm_marker',
                })
    return result


def parse_realtek_firmware(data: bytes) -> Dict[str, Any]:
    result = {
        'valid': False,
        'chip_id': 0,
        'version': 0,
        'length': 0,
        'code_offset': 0,
        'cpu_arch': '8051',
        'entry_points': [],
    }
    if len(data) < 8:
        result['error'] = 'Firmware too short'
        return result
    if data[0:3] == b'RTL':
        result['valid'] = True
        result['chip_id'] = data[3]
        result['version'] = struct.unpack_from('<H', data, 4)[0]
        result['length'] = struct.unpack_from('<H', data, 6)[0]
        result['code_offset'] = 8
    elif data[0:4] == b'RTLW':
        result['valid'] = True
        result['format'] = 'rtlw'
        result['code_offset'] = 0x10
    else:
        result['valid'] = True
        result['format'] = 'raw'
        result['code_offset'] = 0
    code_start = result['code_offset']
    if code_start < len(data):
        code = data[code_start:]
        for i in range(0, min(len(code) - 2, 0x100), 8):
            if code[i] == 0x02:
                target = struct.unpack_from('<H', code, i + 1)[0]
                result['entry_points'].append({
                    'offset': code_start + i,
                    'type': f'interrupt_vector_0x{i:02X}',
                    'target': code_start + target,
                })
    return result


def parse_atheros_firmware(data: bytes) -> Dict[str, Any]:
    result = {
        'valid': False,
        'format': 'raw',
        'cpu_arch': 'mips',
        'entry_points': [],
        'sections': [],
    }
    if len(data) < 32:
        result['error'] = 'Firmware too short'
        return result
    result['valid'] = True
    for i in range(0, min(len(data) - 8, 0x20000), 4):
        word = struct.unpack_from('<I', data, i)[0]
        if (word & 0xFFFF0000) == 0x27BD0000:
            result['entry_points'].append({
                'offset': i,
                'type': 'mips_function_prologue',
                'value': hex(word),
            })
        if data[i:i + 4] == b'\x41\x54\x48\x00':
            result['entry_points'].append({
                'offset': i,
                'type': 'ath_marker',
            })
    return result


def parse_mediatek_firmware(data: bytes) -> Dict[str, Any]:
    result = {
        'valid': False,
        'cpu_arch': 'arm_cortex_m',
        'entry_points': [],
    }
    if len(data) < 16:
        result['error'] = 'Firmware too short'
        return result
    if data[0:3] == b'MTK':
        result['valid'] = True
        result['format'] = 'mtk_header'
    elif data[0:4] == b'\x00\x00\x00\x00':
        result['valid'] = True
        result['format'] = 'raw_binary'
    else:
        result['valid'] = True
        result['format'] = 'raw'
    if len(data) >= 8:
        sp_init = struct.unpack_from('<I', data, 0)[0]
        reset_handler = struct.unpack_from('<I', data, 4)[0]
        if sp_init > 0x20000000 and reset_handler > 0x10000000:
            result['entry_points'].append({
                'offset': 4,
                'type': 'reset_handler',
                'address': reset_handler,
            })
    return result
