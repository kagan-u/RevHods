#!/usr/bin/env python3
"""Generate pre-compiled payload binaries for BIOS Foundation."""
import struct
import os

def create_test_payload():
    p = bytearray()
    # mov ax, 0x0003  ; set video mode 80x25
    p += b'\xB8\x03\x00'
    p += b'\xCD\x10'  # int 10h

    # mov si, msg
    p += b'\xBE'
    msg_off = len(p)
    p += b'\x00\x00'  # placeholder

    # print loop
    p += b'\xB4\x0E'  # mov ah, 0Eh
    p += b'\xAC'      # lodsb
    p += b'\x08\xC0'  # or al, al
    p += b'\x74\x04'  # jz done
    p += b'\xCD\x10'  # int 10h
    p += b'\xEB\xF7'  # jmp -9

    # done - retf
    p += b'\xCB'

    # message
    msg_text = b'BIOS Foundation: Custom payload running at POST!'
    msg_start = len(p)
    p += msg_text + b'\x00'

    # patch msg offset
    struct.pack_into('<H', p, msg_off, msg_start)

    # pad
    while len(p) < 512:
        p += b'\x90'
    return bytes(p)


def create_bootsector_payload():
    p = bytearray()
    # cli
    p += b'\xFA'
    # xor ax,ax  mov ds,ax  mov es,ax  mov ss,ax  mov sp,0x7C00
    p += b'\x31\xC0\x8E\xD8\x8E\xC0\x8E\xD0\xBC\x00\x7C'
    # sti
    p += b'\xFB'
    # set video mode
    p += b'\xB8\x03\x00\xCD\x10'
    # mov si, msg
    p += b'\xBE'
    msg_off = len(p)
    p += b'\x00\x00'
    # print loop
    p += b'\xB4\x0E\xAC\x08\xC0\x74\x04\xCD\x10\xEB\xF7'
    # done - hlt
    p += b'\xF4\xEB\xFC'

    p += b'\x0D\x0A'
    msg_text = b'BIOS Foundation Boot Sector v1.0 - Custom code executed!'
    msg_start = len(p)
    p += msg_text + b'\x00'

    struct.pack_into('<H', p, msg_off, msg_start)
    while len(p) < 510:
        p += b'\x90'
    p += b'\x55\xAA'
    return bytes(p)


def create_int13_hook_payload():
    p = bytearray()
    # Entry
    p += b'\xFA\x31\xC0\x8E\xD8\x8E\xC0\x8E\xD0\xBC\x00\x7C\xFB'
    # set video
    p += b'\xB8\x03\x00\xCD\x10'
    # Save INT 13h
    p += b'\x31\xC0\x8E\xC0'
    # mov ax, es:[0x4C]
    p += b'\x26\xA1\x4C\x00'
    # store
    p += b'\xA3'
    p += b'\x00\x00'  # placeholder for storage
    # mov ax, es:[0x4E]
    p += b'\x26\xA1\x4E\x00'
    p += b'\xA3'
    p += b'\x00\x00'  # placeholder

    # Hook INT 13h
    # cli ; mov word es:[0x4C], handler_off ; mov es:[0x4E], cs ; sti
    p += b'\xFA\x26\xC7\x06\x4C\x00'
    handler_off_place = len(p)
    p += b'\x00\x00'  # handler offset
    p += b'\x26\x8C\x0E\x4E\x00\xFB'

    # Print message
    p += b'\xBE'
    msg_off = len(p)
    p += b'\x00\x00'
    p += b'\xB4\x0E\xAC\x08\xC0\x74\x04\xCD\x10\xEB\xF7'

    # retf
    p += b'\xCB'

    # INT 13h handler
    handler_start = len(p)
    p += b'\x80\xFC\x77'  # cmp ah, 0x77
    p += b'\x74\x06'      # je custom
    p += b'\x2E\xFF\x2E'  # jmp far [cs:...]
    p += b'\x00\x00\x00\x00'  # placeholder
    p += b'\xCF'  # iret (custom: return 'BF' signature)
    p += b'\xB8\x42\x46'  # mov ax, 'BF'
    p += b'\xBB\x01\x00'  # mov bx, 1
    p += b'\xCF'  # iret

    # Patch handler offset
    struct.pack_into('<H', p, handler_off_place, handler_start)

    # message
    msg_text = b'\r\nINT 13h hooked by BIOS Foundation!\r\nCustom function AH=77h available.\r\n'
    msg_start = len(p)
    p += msg_text + b'\x00'
    struct.pack_into('<H', p, msg_off, msg_start)

    while len(p) < 512:
        p += b'\x90'
    return bytes(p)


def main():
    base_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples')
    os.makedirs(base_dir, exist_ok=True)

    payloads = {
        'payload_test.bin': create_test_payload(),
        'payload_bootsector.bin': create_bootsector_payload(),
        'payload_int13hook.bin': create_int13_hook_payload(),
    }

    for name, data in payloads.items():
        path = os.path.join(base_dir, name)
        with open(path, 'wb') as f:
            f.write(data)
        print(f"Generated: {path} ({len(data)} bytes)")


if __name__ == '__main__':
    main()
