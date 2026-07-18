"""
PEFile — Windows PE (Portable Executable) parser.
"""

import struct
from typing import List, Tuple, Optional, Dict, Any

from .pe_constants import (
    IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE,
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
    IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_DIRECTORY_ENTRY_SECURITY, IMAGE_DIRECTORY_ENTRY_BASERELOC,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    MACHINE_NAMES, SUBSYSTEM_NAMES, DIR_NAMES,
)


class PEFile:
    def __init__(self, data: bytearray, path: str = ""):
        self.data = data
        self.path = path
        self.size = len(data)
        self.valid = False
        self.errors: List[str] = []
        self.warnings: List[str] = []

        self.dos_header = 0
        self.pe_offset = 0
        self.file_header_off = 0
        self.optional_header_off = 0
        self.section_table_off = 0

        self.machine = 0
        self.machine_name = ''
        self.num_sections = 0
        self.timedate = 0
        self.characteristics = 0

        self.is_pe32 = False
        self.is_pe64 = False
        self.entry_point = 0
        self.image_base = 0
        self.section_alignment = 0
        self.file_alignment = 0
        self.size_image = 0
        self.size_headers = 0
        self.size_code = 0
        self.size_init_data = 0
        self.size_uninit_data = 0
        self.checksum = 0
        self.checksum_offset = 0
        self.subsystem = 0
        self.dll_characteristics = 0
        self.stack_reserve = 0
        self.stack_commit = 0
        self.heap_reserve = 0
        self.heap_commit = 0

        self.directories: List[Tuple[int, int, str]] = []
        self.sections: List[Dict[str, Any]] = []
        self.imports: List[Dict[str, Any]] = []
        self.exports: List[Dict[str, Any]] = []
        self.relocations: List[Dict[str, Any]] = []

        self.certificate_rva = 0
        self.certificate_size = 0
        self.has_signature = False

        self._parse()

    def _read(self, offset: int, size: int) -> bytes:
        if offset < 0:
            return b'\x00' * size
        if offset + size > self.size:
            return b'\x00' * size
        return bytes(self.data[offset:offset + size])

    def _read_byte(self, offset: int) -> int:
        return self._read(offset, 1)[0]

    def _read_word(self, offset: int) -> int:
        d = self._read(offset, 2)
        return struct.unpack('<H', d)[0] if len(d) == 2 else 0

    def _read_dword(self, offset: int) -> int:
        d = self._read(offset, 4)
        return struct.unpack('<I', d)[0] if len(d) == 4 else 0

    def _read_qword(self, offset: int) -> int:
        d = self._read(offset, 8)
        return struct.unpack('<Q', d)[0] if len(d) == 8 else 0

    def _write_word(self, offset: int, val: int):
        if offset < 0 or offset + 2 > self.size:
            return
        struct.pack_into('<H', self.data, offset, val)

    def _write_dword(self, offset: int, val: int):
        if offset < 0 or offset + 4 > self.size:
            return
        struct.pack_into('<I', self.data, offset, val)

    def _write_qword(self, offset: int, val: int):
        if offset < 0 or offset + 8 > self.size:
            return
        struct.pack_into('<Q', self.data, offset, val)

    def _parse(self):
        try:
            self._parse_dos_header()
            self._parse_pe_signature()
            self._parse_coff_header()
            self._parse_optional_header()
            self._parse_sections()
            self._parse_imports()
            self._parse_exports()
            self._parse_relocations()
            self._parse_certificates()
            self.valid = True
        except Exception as e:
            self.errors.append(f"Parse error: {e}")

    def _parse_dos_header(self):
        if self.size < 64:
            raise ValueError("File too small for DOS header")
        magic = self._read_word(0)
        if magic != IMAGE_DOS_SIGNATURE:
            raise ValueError(f"Invalid DOS signature: 0x{magic:04X} (expected MZ=0x5A4D)")
        self.dos_header = 0

    def _parse_pe_signature(self):
        self.pe_offset = self._read_dword(0x3C)
        if self.pe_offset + 4 > self.size:
            raise ValueError(f"PE offset 0x{self.pe_offset:X} beyond file")
        sig = self._read_dword(self.pe_offset)
        if sig != IMAGE_NT_SIGNATURE:
            raise ValueError(f"Invalid PE signature: 0x{sig:08X} (expected PE=0x00004550)")

    def _parse_coff_header(self):
        self.file_header_off = self.pe_offset + 4
        self.machine = self._read_word(self.file_header_off)
        self.machine_name = MACHINE_NAMES.get(self.machine, f'Unknown(0x{self.machine:04X})')
        self.num_sections = self._read_word(self.file_header_off + 2)
        self.timedate = self._read_dword(self.file_header_off + 4)
        self.characteristics = self._read_word(self.file_header_off + 18)

    def _parse_optional_header(self):
        self.optional_header_off = self.file_header_off + 20
        opt_hdr_size = self._read_word(self.file_header_off + 16)
        if opt_hdr_size < 2:
            raise ValueError(f"Optional header too small: {opt_hdr_size}")
        magic = self._read_word(self.optional_header_off)
        self.is_pe32 = (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        self.is_pe64 = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        if not (self.is_pe32 or self.is_pe64):
            raise ValueError(f"Unknown optional header magic: 0x{magic:04X}")
        if self.is_pe32:
            self._parse_optional_header_pe32()
        else:
            self._parse_optional_header_pe32plus()

    def _parse_optional_header_pe32(self):
        oh = self.optional_header_off
        self.entry_point = self._read_dword(oh + 0x10)
        self.image_base = self._read_dword(oh + 0x1C)
        self.section_alignment = self._read_dword(oh + 0x20)
        self.file_alignment = self._read_dword(oh + 0x24)
        self.size_code = self._read_dword(oh + 0x04)
        self.size_init_data = self._read_dword(oh + 0x08)
        self.size_uninit_data = self._read_dword(oh + 0x0C)
        self.size_image = self._read_dword(oh + 0x38)
        self.size_headers = self._read_dword(oh + 0x3C)
        self.checksum_offset = oh + 0x40
        self.checksum = self._read_dword(oh + 0x40)
        self.subsystem = self._read_word(oh + 0x44)
        self.dll_characteristics = self._read_word(oh + 0x46)
        self.stack_reserve = self._read_dword(oh + 0x48)
        self.stack_commit = self._read_dword(oh + 0x4C)
        self.heap_reserve = self._read_dword(oh + 0x50)
        self.heap_commit = self._read_dword(oh + 0x54)
        dir_offset = oh + 0x60
        num_dirs = self._read_dword(oh + 0x58)
        self._parse_directories(dir_offset, num_dirs)

    def _parse_optional_header_pe32plus(self):
        oh = self.optional_header_off
        self.entry_point = self._read_dword(oh + 0x10)
        self.image_base = self._read_qword(oh + 0x18)
        self.section_alignment = self._read_dword(oh + 0x20)
        self.file_alignment = self._read_dword(oh + 0x24)
        self.size_code = self._read_dword(oh + 0x04)
        self.size_init_data = self._read_dword(oh + 0x08)
        self.size_uninit_data = self._read_dword(oh + 0x0C)
        self.size_image = self._read_dword(oh + 0x38)
        self.size_headers = self._read_dword(oh + 0x3C)
        self.checksum_offset = oh + 0x40
        self.checksum = self._read_dword(oh + 0x40)
        self.subsystem = self._read_word(oh + 0x44)
        self.dll_characteristics = self._read_word(oh + 0x46)
        self.stack_reserve = self._read_qword(oh + 0x48)
        self.stack_commit = self._read_qword(oh + 0x50)
        self.heap_reserve = self._read_qword(oh + 0x58)
        self.heap_commit = self._read_qword(oh + 0x60)
        dir_offset = oh + 0x70
        num_dirs = self._read_dword(oh + 0x6C)
        self._parse_directories(dir_offset, num_dirs)

    def _parse_directories(self, dir_offset: int, num_dirs: int):
        self.directories = []
        for i in range(min(num_dirs, 16)):
            rva = self._read_dword(dir_offset + i * 8)
            size = self._read_dword(dir_offset + i * 8 + 4)
            name = DIR_NAMES.get(i, f'DIR_{i}')
            self.directories.append((rva, size, name))

    def _parse_sections(self):
        self.section_table_off = self.file_header_off + 20 + \
            self._read_word(self.file_header_off + 16)
        self.sections = []
        sec_off = self.section_table_off
        for i in range(self.num_sections):
            if sec_off + 40 > self.size:
                break
            name_raw = self._read(sec_off, 8)
            name = name_raw.rstrip(b'\x00').decode('ascii', errors='replace')
            section = {
                'index': i,
                'name': name,
                'name_raw': name_raw,
                'virtual_size': self._read_dword(sec_off + 8),
                'virtual_address': self._read_dword(sec_off + 12),
                'raw_size': self._read_dword(sec_off + 16),
                'raw_ptr': self._read_dword(sec_off + 20),
                'reloc_ptr': self._read_dword(sec_off + 24),
                'lineno_ptr': self._read_dword(sec_off + 28),
                'num_relocs': self._read_word(sec_off + 32),
                'num_lineno': self._read_word(sec_off + 34),
                'characteristics': self._read_dword(sec_off + 36),
                'executable': bool(self._read_dword(sec_off + 36) & IMAGE_SCN_MEM_EXECUTE),
                'readable': bool(self._read_dword(sec_off + 36) & IMAGE_SCN_MEM_READ),
                'writable': bool(self._read_dword(sec_off + 36) & IMAGE_SCN_MEM_WRITE),
                'has_code': bool(self._read_dword(sec_off + 36) & IMAGE_SCN_CNT_CODE),
                'has_init_data': bool(self._read_dword(sec_off + 36) & IMAGE_SCN_CNT_INITIALIZED_DATA),
                'has_uninit_data': bool(self._read_dword(sec_off + 36) & IMAGE_SCN_CNT_UNINITIALIZED_DATA),
            }
            self.sections.append(section)
            sec_off += 40

    def _parse_imports(self):
        if len(self.directories) <= IMAGE_DIRECTORY_ENTRY_IMPORT:
            return
        imp_rva, imp_size, _ = self.directories[IMAGE_DIRECTORY_ENTRY_IMPORT]
        if imp_size == 0:
            return
        offset = self.rva_to_offset(imp_rva)
        if offset < 0:
            return
        pos = offset
        while pos + 20 <= self.size:
            lookup_rva = self._read_dword(pos)
            timedate = self._read_dword(pos + 4)
            forwarder = self._read_dword(pos + 8)
            name_rva = self._read_dword(pos + 12)
            iat_rva = self._read_dword(pos + 16)
            if lookup_rva == 0:
                break
            dll_name = self._resolve_name(name_rva)
            funcs = []
            thunk_off = self.rva_to_offset(lookup_rva)
            if thunk_off >= 0:
                entry_size = 8 if self.is_pe64 else 4
                while True:
                    if thunk_off + entry_size > self.size:
                        break
                    if self.is_pe64:
                        val = self._read_qword(thunk_off)
                    else:
                        val = self._read_dword(thunk_off)
                    thunk_off += entry_size
                    if val == 0:
                        break
                    is_ordinal = bool(val & (1 << (63 if self.is_pe64 else 31)))
                    if is_ordinal:
                        funcs.append({
                            'type': 'ordinal',
                            'ordinal': val & 0xFFFF,
                            'value': val,
                        })
                    else:
                        hint_name_off = self.rva_to_offset(val & 0x7FFFFFFF)
                        hint = 0
                        name = ''
                        if hint_name_off >= 0 and hint_name_off + 2 <= self.size:
                            hint = self._read_word(hint_name_off)
                            end = hint_name_off + 2
                            while end < self.size and self.data[end] != 0:
                                end += 1
                            name = self._read(hint_name_off + 2, end - hint_name_off - 2).decode('ascii', errors='replace')
                        funcs.append({
                            'type': 'name',
                            'name': name,
                            'hint': hint,
                            'value': val,
                            'thunk_offset': thunk_off - entry_size,
                        })
            self.imports.append({
                'lookup_rva': lookup_rva,
                'name_rva': name_rva,
                'iat_rva': iat_rva,
                'dll_name': dll_name,
                'functions': funcs,
                'offset': pos,
                'num_functions': len(funcs),
            })
            pos += 20

    def _parse_exports(self):
        if len(self.directories) <= IMAGE_DIRECTORY_ENTRY_EXPORT:
            return
        exp_rva, exp_size, _ = self.directories[IMAGE_DIRECTORY_ENTRY_EXPORT]
        if exp_size == 0:
            return
        offset = self.rva_to_offset(exp_rva)
        if offset < 0 or offset + 40 > self.size:
            return
        name_rva = self._read_dword(offset + 12)
        base = self._read_dword(offset + 16)
        num_funcs = self._read_dword(offset + 20)
        num_names = self._read_dword(offset + 24)
        func_rva = self._read_dword(offset + 28)
        name_ptr_rva = self._read_dword(offset + 32)
        ord_rva = self._read_dword(offset + 36)
        func_off = self.rva_to_offset(func_rva)
        name_ptr_off = self.rva_to_offset(name_ptr_rva)
        ord_off = self.rva_to_offset(ord_rva)
        if func_off < 0 or name_ptr_off < 0:
            return
        for i in range(min(num_funcs, 5000)):
            if func_off + i * 4 + 4 > self.size:
                break
            addr = self._read_dword(func_off + i * 4)
            if addr == 0:
                continue
            fname = ''
            ordinal = base + i
            if name_ptr_off >= 0:
                for j in range(min(num_names, 5000)):
                    if name_ptr_off + j * 4 + 4 > self.size:
                        break
                    name_rva_val = self._read_dword(name_ptr_off + j * 4)
                    name_off = self.rva_to_offset(name_rva_val)
                    if name_off >= 0:
                        end = name_off
                        while end < self.size and self.data[end] != 0:
                            end += 1
                        candidate = self._read(name_off, end - name_off).decode('ascii', errors='replace')
                        if ord_off >= 0 and ord_off + j < self.size:
                            ord_val = self._read_word(ord_off + j * 2)
                            if ord_val == i:
                                fname = candidate
                                break
            self.exports.append({
                'ordinal': ordinal,
                'name': fname,
                'address': addr,
                'name_ordinal': i,
            })

    def _parse_relocations(self):
        if len(self.directories) <= IMAGE_DIRECTORY_ENTRY_BASERELOC:
            return
        reloc_rva, reloc_size, _ = self.directories[IMAGE_DIRECTORY_ENTRY_BASERELOC]
        if reloc_size == 0:
            return
        offset = self.rva_to_offset(reloc_rva)
        if offset < 0:
            return
        self.relocations = []
        pos = offset
        while pos + 8 <= self.size and pos < offset + reloc_size:
            page_rva = self._read_dword(pos)
            block_size = self._read_dword(pos + 4)
            if block_size == 0:
                break
            entries = []
            entry_pos = pos + 8
            num_entries = (block_size - 8) // 2
            for _ in range(num_entries):
                if entry_pos + 2 > self.size:
                    break
                entry = self._read_word(entry_pos)
                entry_pos += 2
                rtype = entry >> 12
                roffset = entry & 0x0FFF
                entries.append({
                    'type': rtype,
                    'offset': roffset,
                    'rva': page_rva + roffset,
                })
            self.relocations.append({
                'page_rva': page_rva,
                'block_size': block_size,
                'num_entries': num_entries,
                'entries': entries,
            })
            pos += block_size

    def _parse_certificates(self):
        if len(self.directories) <= IMAGE_DIRECTORY_ENTRY_SECURITY:
            return
        self.certificate_rva, self.certificate_size, _ = \
            self.directories[IMAGE_DIRECTORY_ENTRY_SECURITY]
        self.has_signature = (self.certificate_size > 0)

    def _resolve_name(self, name_rva: int) -> str:
        name_off = self.rva_to_offset(name_rva)
        if name_off < 0:
            return ''
        end = name_off
        while end < self.size and self.data[end] != 0:
            end += 1
        return bytes(self.data[name_off:end]).decode('ascii', errors='replace')

    def rva_to_offset(self, rva: int) -> int:
        if rva < self.size_headers:
            return rva
        for s in self.sections:
            va = s['virtual_address']
            vs = max(s['virtual_size'], s['raw_size'])
            if va <= rva < va + vs:
                return rva - va + s['raw_ptr']
        return -1

    def offset_to_rva(self, offset: int) -> int:
        if offset < self.size_headers:
            return offset
        for s in self.sections:
            rp = s['raw_ptr']
            rs = s['raw_size']
            if rp <= offset < rp + rs:
                return offset - rp + s['virtual_address']
        return -1

    def calculate_checksum(self) -> int:
        total = 0
        pos = 0
        cs_off = self.checksum_offset
        while pos + 1 < len(self.data):
            if pos == cs_off:
                pos += 4
                continue
            w = struct.unpack_from('<H', self.data, pos)[0]
            total = (total + w) & 0xFFFFFFFF
            pos += 2
        total = (total + len(self.data)) & 0xFFFFFFFF
        return total

    def fix_checksum(self) -> bool:
        if self.checksum_offset < 0 or self.checksum_offset + 4 > self.size:
            return False
        new_cs = self.calculate_checksum()
        self._write_dword(self.checksum_offset, new_cs)
        self.checksum = new_cs
        return True

    def get_signature_info(self) -> Dict[str, Any]:
        return {
            'has_signature': self.has_signature,
            'cert_rva': self.certificate_rva,
            'cert_size': self.certificate_size,
        }

    def remove_signature(self):
        if not self.has_signature:
            return False
        dir_idx = IMAGE_DIRECTORY_ENTRY_SECURITY
        if self.is_pe64:
            dir_off = self.optional_header_off + 0x70 + dir_idx * 8
        else:
            dir_off = self.optional_header_off + 0x60 + dir_idx * 8
        self._write_dword(dir_off, 0)
        self._write_dword(dir_off + 4, 0)
        self.has_signature = False
        self.certificate_rva = 0
        self.certificate_size = 0
        return True

    def add_section(self, name: str, size: int, characteristics: int) -> Dict[str, Any]:
        aligned_size = (size + self.file_alignment - 1) // self.file_alignment * self.file_alignment
        if self.sections:
            last = self.sections[-1]
            file_end = last['raw_ptr'] + last['raw_size']
            va_end = last['virtual_address'] + last['virtual_size']
        else:
            file_end = self.size_headers
            va_end = self.size_headers
        va_end = (va_end + self.section_alignment - 1) // self.section_alignment * self.section_alignment
        new_va = va_end
        new_raw = (file_end + self.file_alignment - 1) // self.file_alignment * self.file_alignment
        while len(self.data) < new_raw:
            self.data.append(0x00)
        while (len(self.data) - new_raw) % self.file_alignment != 0:
            self.data.append(0x00)
        actual_raw = len(self.data)
        self.data.extend(b'\x00' * aligned_size)
        name_bytes = name.encode('ascii')[:8].ljust(8, b'\x00')
        sec_entry = struct.pack(
            '<8sIIIHHHHI',
            name_bytes,
            size,
            new_va,
            aligned_size,
            actual_raw,
            0, 0, 0, 0,
            characteristics,
        )
        insert_off = self.section_table_off + self.num_sections * 40
        while len(self.data) < insert_off + 40:
            self.data.append(0x00)
        for i, b in enumerate(sec_entry):
            self.data[insert_off + i] = b
        self.num_sections += 1
        self._write_word(self.file_header_off + 2, self.num_sections)
        new_image_size = new_va + size
        new_image_size = (new_image_size + self.section_alignment - 1) // self.section_alignment * self.section_alignment
        self._write_dword(self.optional_header_off + 0x38, new_image_size)
        self._parse_sections()
        return self.sections[-1]
