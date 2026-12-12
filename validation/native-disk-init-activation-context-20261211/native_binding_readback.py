#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently bind all retained native text to both linked runtime images.

Only ELF bytes and the retained report are consumed. No original verifier,
compiler, kernel implementation or host native function is imported/executed.
"""
import hashlib
import struct


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf(data):
    need(data[:7] in (b'\x7fELF\x01\x01\x01', b'\x7fELF\x02\x01\x01'), 'little-endian ELF identification')
    bits = 32 if data[4] == 1 else 64
    header = struct.unpack_from('<HHIIIIIHHHHHH' if bits == 32 else '<HHIQQQIHHHHHH', data, 16)
    _, _, _, entry, phoff, shoff, _, _, phsize, phnum, shsize, shnum, shstr = header
    expected_sh = 40 if bits == 32 else 64
    need(shsize == expected_sh and 0 < shnum and shstr < shnum, 'ELF section table geometry')
    need(shoff + shsize * shnum <= len(data), 'ELF section table bounds')
    section_rows = []
    for i in range(shnum):
        row = struct.unpack_from('<IIIIIIIIII' if bits == 32 else '<IIQQQQIIQQ', data, shoff + i * shsize)
        name, typ, flags, address, offset, size, link, info, align, entsize = row
        need(typ == 8 or offset + size <= len(data), 'ELF section bounds')
        section_rows.append({'name_offset': name, 'type': typ, 'flags': flags, 'address': address,
                             'offset': offset, 'size': size, 'link': link, 'info': info,
                             'alignment': align, 'entry_size': entsize,
                             'data': b'' if typ == 8 else data[offset:offset + size]})
    names = section_rows[shstr]['data']
    def string(table, offset):
        need(0 <= offset < len(table), 'ELF string offset')
        end = table.find(b'\0', offset)
        need(end >= offset, 'ELF string termination')
        return table[offset:end].decode('ascii')
    sections = {}
    for row in section_rows:
        name = string(names, row['name_offset'])
        if name:
            need(name not in sections, 'duplicate ELF section')
            sections[name] = row
    symbols = {}; symbol_tables = {}
    for table_index, row in enumerate(section_rows):
        if row['type'] != 2:
            continue
        width = 16 if bits == 32 else 24
        need(row['entry_size'] == width and row['size'] % width == 0 and row['link'] < shnum, 'ELF symbol geometry')
        strings = section_rows[row['link']]['data']
        indexed = []
        for off in range(0, row['size'], width):
            if bits == 32:
                name, value, size, info, other, section = struct.unpack_from('<IIIBBH', row['data'], off)
            else:
                name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', row['data'], off)
            label = string(strings, name) if name else ''
            indexed.append(label)
            if name and section:
                if label in symbols:
                    need(symbols[label] == value, 'ambiguous defined ELF symbol')
                symbols[label] = value
        symbol_tables[table_index] = indexed
    text_relocations = []
    for row in section_rows:
        if row['type'] not in (4, 9):
            continue
        need(row['info'] < shnum and row['link'] in symbol_tables, 'ELF relocation section references')
        destination = section_rows[row['info']]
        if string(names, destination['name_offset']) != '.text':
            continue
        need(bits == 64 and row['type'] == 4 and row['entry_size'] == 24 and row['size'] % 24 == 0,
             'native text relocation format')
        symbols_by_index = symbol_tables[row['link']]
        for off in range(0, row['size'], 24):
            address, info, addend = struct.unpack_from('<QQq', row['data'], off)
            kind, symbol_index = info & 0xffffffff, info >> 32
            need(symbol_index < len(symbols_by_index) and kind in (2, 4) and addend == -4,
                 'native PC-relative relocation type/addend')
            text_relocations.append({'offset': address, 'target': symbols_by_index[symbol_index],
                                     'type': kind, 'addend': addend})
    segments = []
    if phnum:
        need(phsize == (32 if bits == 32 else 56) and phoff + phsize * phnum <= len(data), 'ELF program table bounds')
        for i in range(phnum):
            if bits == 32:
                typ, offset, address, physical, file_bytes, memory_bytes, flags, alignment = struct.unpack_from('<8I', data, phoff + i * phsize)
            else:
                typ, flags, offset, address, physical, file_bytes, memory_bytes, alignment = struct.unpack_from('<II6Q', data, phoff + i * phsize)
            need(offset + file_bytes <= len(data) and file_bytes <= memory_bytes, 'ELF program contents')
            if typ == 1:
                segments.append({'type': typ, 'offset': offset, 'address': address, 'physical': physical,
                                 'file_bytes': file_bytes, 'memory_bytes': memory_bytes,
                                 'flags': flags, 'alignment': alignment})
    return {'bits': bits, 'entry': entry, 'sections': sections, 'symbols': symbols, 'segments': segments,
            'text_relocations': text_relocations}


def replay_native(runtime, read_bytes):
    native = runtime['native']
    paths = native['object_paths']
    expected = native['object_sha256']
    need(len(paths) == len(expected) == runtime['native_linked_object_count'] == 47, '47 native objects')
    objects = {}
    for path, identity in zip(paths, expected, strict=True):
        data = read_bytes(path)
        need(sha(data) == identity, 'native object identity ' + path)
        objects[path] = (data, elf(data))
    images = {32: runtime['executable']['image'], 64: runtime['executable']['linked']}
    checks = []
    for binding in runtime['executable']['executable_binding']['images']:
        bits = binding['bits']; record = images[bits]; raw = read_bytes(record['path'])
        need(len(raw) == record['bytes'] and sha(raw) == record['sha256'], 'runtime ELF identity')
        image = elf(raw)
        need(image['bits'] == bits and image['segments'] == binding['load_segments'], 'actual runtime load segments')
        need({row['path'] for row in binding['native']} == set(paths), 'native span coverage')
        total = relocs = 0
        for row in binding['native']:
            data, obj = objects[row['path']]
            need(sha(data) == row['object_sha256'], 'object binding SHA')
            text = obj['sections']['.text']['data']
            need(len(text) == row['text_bytes'] and sha(text) == row['original_text_sha256'], 'original native text')
            actual_rel = sorted((r['offset'], r['target']) for r in obj['text_relocations'])
            reported_rel = sorted((r['offset'], r['target']) for r in row['relocations'])
            need(actual_rel == reported_rel, 'actual object relocation table matches bound projection')
            projected = bytearray(text)
            for reloc in row['relocations']:
                off = reloc['offset']; address = row['text_base'] + off
                need(0 <= off <= len(projected) - 4, 'relocation bounds')
                target = image['symbols'][reloc['target']]
                displacement = target - (address + 4)
                need(target == reloc['address'] and displacement == reloc['displacement'], 'relocation target and displacement')
                need(-(1 << 31) <= displacement < (1 << 31), 'relocation signed width')
                struct.pack_into('<i', projected, off, displacement)
                relocs += 1
            candidates = [s for s in image['segments'] if s['address'] <= row['text_base'] and
                          row['text_base'] + len(text) <= s['address'] + s['file_bytes']]
            need(len(candidates) == 1 and candidates[0]['flags'] & 1, 'native span executable segment')
            segment = candidates[0]; offset = segment['offset'] + row['text_base'] - segment['address']
            loaded = raw[offset:offset + len(text)]
            need(loaded == projected and sha(loaded) == row['loaded_text_sha256'], 'complete relocated native text')
            for name, address in row['exports'].items():
                need(image['symbols'][name] == address and obj['symbols'][name] + row['text_base'] == address,
                     'native exported symbol binding')
            total += len(text)
        checks.append({'bits': bits, 'image_sha256': sha(raw), 'native_objects': len(objects),
                       'native_text_bytes_recompared': total, 'relocations_reconstructed': relocs,
                       'actual_elf_segments_and_export_symbols_checked': True,
                       'actual_object_relocation_tables_checked': True})
    need({row['bits'] for row in checks} == {32, 64}, 'both linked ELF forms')
    return {'status': 'PASS', 'native_objects': len(objects), 'linked_images': checks,
            'all_native_text_reconstructed_from_original_objects': True,
            'original_verifier_imported': False, 'native_calls_added': 0}
