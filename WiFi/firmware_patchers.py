"""
Firmware Patchers — WiFi chipset firmware patching engine.
"""

import struct
from typing import Dict, Any

from .firmware_parsers import (
    parse_iwlwifi_firmware, parse_bcm_firmware,
    parse_realtek_firmware, parse_atheros_firmware, parse_mediatek_firmware,
)
from .utils import find_firmware_hole


def patch_iwlwifi_packet_filter(fw_data: bytearray, payload: bytes) -> Dict[str, Any]:
    result = {'success': False, 'patches': []}
    parsed = parse_iwlwifi_firmware(bytes(fw_data))
    if not parsed['valid']:
        result['error'] = parsed.get('error', 'Invalid firmware')
        return result
    text_off = parsed['text_offset']
    text_size = parsed['text_size']
    if text_off == 0 or text_size == 0:
        result['error'] = 'No TEXT section found'
        return result
    text_data = fw_data[text_off:text_off + text_size]
    rx_handler_offset = None
    for i in range(0, min(len(text_data) - 8, 0x2000), 2):
        if i + 4 <= len(text_data):
            word = struct.unpack_from('<I', text_data, i)[0]
            if (word & 0xFFFFF000) == 0xE92D4000:
                regs = word & 0xFFF
                if regs & 0x4000:
                    rx_handler_offset = text_off + i
                    break
    if rx_handler_offset is None:
        rx_handler_offset = text_off + text_size - 0x200
        result['fallback'] = True
    payload_offset = find_firmware_hole(fw_data, len(payload))
    if payload_offset is None:
        payload_offset = len(fw_data)
        fw_data.extend(b'\x00' * 16)
    for i, b in enumerate(payload):
        idx = payload_offset + i
        if idx >= len(fw_data):
            fw_data.append(b)
        else:
            fw_data[idx] = b
    hook_pc = rx_handler_offset
    target_pc = payload_offset
    bl_offset = (target_pc - hook_pc - 8) // 4
    if bl_offset < 0:
        bl_offset = bl_offset & 0x00FFFFFF
    bl_instruction = 0xEB000000 | (bl_offset & 0x00FFFFFF)
    hook_bytes = struct.pack('<I', bl_instruction)
    original_bytes = bytes(fw_data[rx_handler_offset:rx_handler_offset + 4])
    for i, b in enumerate(hook_bytes):
        fw_data[rx_handler_offset + i] = b
    return_bl = (hook_pc + 4 - target_pc - len(payload) - 4 - 8) // 4
    return_bl = return_bl & 0x00FFFFFF
    return_instruction = 0xEA000000 | return_bl
    return_bytes = struct.pack('<I', return_instruction)
    ret_offset = payload_offset + len(payload)
    if ret_offset + 4 <= len(fw_data):
        for i, b in enumerate(return_bytes):
            fw_data[ret_offset + i] = b
    else:
        fw_data.extend(return_bytes)
    result['success'] = True
    result['patches'].append({
        'hook_offset': rx_handler_offset,
        'hook_type': 'BL to payload',
        'original_bytes': original_bytes.hex(),
        'payload_offset': payload_offset,
        'payload_size': len(payload),
    })
    return result


def patch_bcm_packet_filter(fw_data: bytearray, payload: bytes) -> Dict[str, Any]:
    result = {'success': False, 'patches': []}
    parsed = parse_bcm_firmware(bytes(fw_data))
    if not parsed['valid']:
        result['error'] = parsed.get('error', 'Invalid firmware')
        return result
    fw_off = parsed['firmware_offset']
    if fw_off == 0:
        fw_off = 0
    handler_off = None
    for ep in parsed['entry_points']:
        if ep['type'] == 'bcm_marker':
            handler_off = ep['offset'] + 16
            break
    if handler_off is None:
        handler_off = fw_off + 0x200
    payload_offset = find_firmware_hole(fw_data, len(payload))
    if payload_offset is None:
        payload_offset = fw_off + 0x10000 - len(payload)
    for i, b in enumerate(payload):
        idx = payload_offset + i
        if idx < len(fw_data):
            fw_data[idx] = b
    result['success'] = True
    result['patches'].append({
        'hook_offset': handler_off,
        'payload_offset': payload_offset,
        'payload_size': len(payload),
    })
    return result


def patch_realtek_packet_filter(fw_data: bytearray, payload: bytes) -> Dict[str, Any]:
    result = {'success': False, 'patches': []}
    parsed = parse_realtek_firmware(bytes(fw_data))
    if not parsed['valid']:
        result['error'] = parsed.get('error', 'Invalid firmware')
        return result
    code_off = parsed['code_offset']
    if code_off >= len(fw_data):
        result['error'] = 'Code offset beyond file'
        return result
    irq_handler = None
    for ep in parsed['entry_points']:
        if 'interrupt' in ep['type']:
            irq_handler = ep['target']
            break
    if irq_handler is None:
        irq_handler = code_off + 0x100
    payload_offset = find_firmware_hole(fw_data, len(payload))
    if payload_offset is None:
        payload_offset = len(fw_data)
        fw_data.extend(b'\x00' * len(payload))
    for i, b in enumerate(payload):
        idx = payload_offset + i
        if idx >= len(fw_data):
            fw_data.append(b)
        else:
            fw_data[idx] = b
    if irq_handler + 3 <= len(fw_data):
        original = bytes(fw_data[irq_handler:irq_handler + 3])
        ljmp = bytes([0x02, (payload_offset >> 8) & 0xFF, payload_offset & 0xFF])
        for i, b in enumerate(ljmp):
            fw_data[irq_handler + i] = b
        result['patches'].append({
            'hook_offset': irq_handler,
            'original_bytes': original.hex(),
            'payload_offset': payload_offset,
        })
    ret_addr = irq_handler + 3
    ret_ljmp = bytes([0x02, (ret_addr >> 8) & 0xFF, ret_addr & 0xFF])
    ret_off = payload_offset + len(payload)
    if ret_off + 3 <= len(fw_data):
        for i, b in enumerate(ret_ljmp):
            fw_data[ret_off + i] = b
    else:
        fw_data.extend(ret_ljmp)
    result['success'] = True
    return result


def patch_atheros_packet_filter(fw_data: bytearray, payload: bytes) -> Dict[str, Any]:
    result = {'success': False, 'patches': []}
    parsed = parse_atheros_firmware(bytes(fw_data))
    if not parsed['valid']:
        result['error'] = parsed.get('error', 'Invalid firmware')
        return result
    hook_offset = None
    for ep in parsed['entry_points']:
        if 'prologue' in ep['type']:
            hook_offset = ep['offset']
            break
    if hook_offset is None:
        hook_offset = 0x200
    payload_offset = find_firmware_hole(fw_data, len(payload))
    if payload_offset is None:
        payload_offset = len(fw_data)
        fw_data.extend(b'\x00' * len(payload))
    for i, b in enumerate(payload):
        idx = payload_offset + i
        if idx >= len(fw_data):
            fw_data.append(b)
        else:
            fw_data[idx] = b
    jal_target = (payload_offset & 0x0FFFFFFF) >> 2
    jal = 0x0C000000 | jal_target
    if hook_offset + 4 <= len(fw_data):
        original = bytes(fw_data[hook_offset:hook_offset + 4])
        struct.pack_into('<I', fw_data, hook_offset, jal)
        result['patches'].append({
            'hook_offset': hook_offset,
            'original_bytes': original.hex(),
            'payload_offset': payload_offset,
        })
    result['success'] = True
    return result


def patch_mediatek_packet_filter(fw_data: bytearray, payload: bytes) -> Dict[str, Any]:
    result = {'success': False, 'patches': []}
    parsed = parse_mediatek_firmware(bytes(fw_data))
    if not parsed['valid']:
        result['error'] = parsed.get('error', 'Invalid firmware')
        return result
    hook_offset = 0x100
    for ep in parsed['entry_points']:
        if ep['type'] == 'reset_handler':
            hook_offset = ep['address'] & 0x00FFFFFF
            if hook_offset >= len(fw_data):
                hook_offset = 0x100
            break
    payload_offset = find_firmware_hole(fw_data, len(payload))
    if payload_offset is None:
        payload_offset = len(fw_data)
        fw_data.extend(b'\x00' * len(payload))
    for i, b in enumerate(payload):
        idx = payload_offset + i
        if idx >= len(fw_data):
            fw_data.append(b)
        else:
            fw_data[idx] = b
    bl_off = (payload_offset - hook_offset - 4) // 2
    if bl_off < 0:
        bl_off = bl_off & 0x3FFFFF
    imm10 = (bl_off >> 11) & 0x3FF
    imm11 = bl_off & 0x7FF
    bl_h = 0xF000 | imm10
    bl_l = 0xF800 | imm11
    if hook_offset + 4 <= len(fw_data):
        original = bytes(fw_data[hook_offset:hook_offset + 4])
        struct.pack_into('<H', fw_data, hook_offset, bl_h)
        struct.pack_into('<H', fw_data, hook_offset + 2, bl_l)
        result['patches'].append({
            'hook_offset': hook_offset,
            'original_bytes': original.hex(),
            'payload_offset': payload_offset,
        })
    result['success'] = True
    return result


def patch_generic_firmware(fw_data: bytearray, payload: bytes) -> Dict[str, Any]:
    result = {'success': False, 'patches': []}
    payload_offset = find_firmware_hole(fw_data, len(payload))
    if payload_offset is None:
        payload_offset = len(fw_data)
        fw_data.extend(b'\x00' * len(payload))
    for i, b in enumerate(payload):
        idx = payload_offset + i
        if idx >= len(fw_data):
            fw_data.append(b)
        else:
            fw_data[idx] = b
    result['success'] = True
    result['patches'].append({
        'payload_offset': payload_offset,
        'payload_size': len(payload),
        'type': 'generic_append',
    })
    return result
