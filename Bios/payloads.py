"""
BIOS Payloads — Payload generators for BIOS ROM injection.
"""

import struct


def make_payload_stub(msg=b'BIOS Foundation v3.0'):
    p = bytearray()
    p.extend(b'\xFA\x31\xC0\x8E\xD8\x8E\xC0\x8E\xD0\xBC\x00\x7C\xFB')
    p.extend(b'\xB8\x03\x00\xCD\x10')
    msg_off = len(p) + 1
    p.extend(b'\xBE\x00\x00')
    p.extend(b'\xB4\x0E\xAC\x08\xC0\x74\x04\xCD\x10\xEB\xF7')
    p.extend(b'\xCB')
    struct.pack_into('<H', p, msg_off, len(p))
    p.extend(msg + b'\x00')
    p.extend(b'\x90' * (512 - len(p)))
    return bytes(p)


def make_payload_bootsector():
    p = bytearray()
    p.extend(b'\xFA\x31\xC0\x8E\xD8\x8E\xC0\x8E\xD0\xBC\x00\x7C\xFB')
    p.extend(b'\xB8\x03\x00\xCD\x10')
    msg_off = len(p) + 1
    p.extend(b'\xBE\x00\x00')
    p.extend(b'\xB4\x0E\xAC\x08\xC0\x74\x04\xCD\x10\xEB\xF7')
    p.extend(b'\xF4\xEB\xFC')
    struct.pack_into('<H', p, msg_off, len(p))
    p.extend(b'BIOS Foundation - Custom code running at POST!' + b'\x00')
    p.extend(b'\x90' * (510 - len(p)))
    p.extend(b'\x55\xAA')
    return bytes(p)
