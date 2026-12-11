#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent disk-ELF creation, source adaptation, and CPL3 observations."""
from __future__ import annotations
import json
from pathlib import Path
import re
import secrets
import struct
import time
import ext2_fixture_support as fixtures
import ext2_virtio_support as transport
import test_elf64_load_segments as elf_oracle
ROOT = transport.ROOT
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_exec.S'
LINKER = transport.LINKER
DISK_BYTES = transport.IMAGE_BYTES
USER_CODE, USER_DATA, USER_STACK = 0x1000000, 0x1001000, 0x1003000
sha, identity, elf, write_json = transport.sha, transport.identity, transport.elf, transport.write_json
MASK = (1 << 64) - 1
HELPERS = {'load': 'elf64_load_segments', 'plan': 'elf64_page_plan',
           'fill': 'elf64_page_fill', 'stack': 'elf64_start_stack'}

def adapt_core_source(raw: bytes) -> bytes:
    header, body = raw.split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    match = re.search(rb'^fn ([A-Za-z_0-9]+)\(', body, re.M)
    assert match
    name = match.group(1)
    if name != b'f0':
        assert b'"function":"' + name + b'"' not in body
        body = body.replace(b'fn ' + name + b'(', b'fn f0(', 1)
    return b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(f0)\n' + body

def expected_stack(entry: int) -> bytes:
    tail = (0, 0, 0, 3, USER_CODE + 64, 4, 56, 5, 2,
            6, 4096, 9, entry, 0, 0, 0)
    return b'\xa5' * 3968 + struct.pack('<16Q', *tail)

def user_program(output: Path, frozen: int, *, bad_magic=False, entry_offset=0x100) -> dict:
    assert time.monotonic_ns() > frozen
    output.mkdir()
    commands = []
    nonce, token = secrets.randbits(64), secrets.randbits(64)
    data = secrets.token_bytes(256)
    source = f'''/* Independent user ELF generated only after the kernel images are frozen. */
.section .text,"ax",@progbits
.global _start,after_int
_start:
    movabsq ${nonce},%rax
    movl ${USER_DATA},%edi
    movl $32,%ecx
1:
    rolq $7,%rax
    xorq (%rdi),%rax
    addq $8,%rdi
    loop 1b
    movq %rsp,%r12
    movq 96(%rsp),%rsi
    movq 32(%rsp),%r15
    xorq %rsi,%rax
    movq {USER_DATA + 512},%r13
    movq %rax,{USER_DATA + 512}
    movabsq ${token},%rdx
    xorl %ebx,%ebx
    movw %cs,%bx
    xorl %r14d,%r14d
    movw %ss,%r14w
    int $0x80
after_int:
    ud2
.section .note.GNU-stack,"",@progbits
'''
    source_path, obj, linked = output / 'user.S', output / 'user.o', output / 'user-linked.elf'
    source_path.write_text(source)
    fixtures.command(output, 'assemble-user', ['as', '--64', '-o', obj, source_path], commands)
    entry = USER_CODE + entry_offset
    fixtures.command(output, 'link-user', ['ld', '-nostdlib', '-z', 'noexecstack',
                        '-Ttext=' + hex(entry), '--entry=_start', '-o', linked, obj], commands)
    parsed = elf(linked.read_bytes())
    code = parsed['sections']['.text']['data']
    assert parsed['symbols']['_start']['value'] == entry
    after_int = parsed['symbols']['after_int']['value']
    assert code[after_int - entry - 2:after_int - entry] == b'\xcd\x80'
    assert entry_offset + len(code) <= 4096
    image = bytearray(4096 + len(data))
    image[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', image, 16, 2, 62, 1, entry, 64, 0, 0,
                     64, 56, 2, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, USER_CODE, USER_CODE,
                     entry_offset + len(code), 4096, 4096)
    struct.pack_into('<IIQQQQQQ', image, 120, 1, 6, 4096, USER_DATA, USER_DATA,
                     len(data), 4096, 4096)
    image[entry_offset:entry_offset + len(code)] = code
    image[4096:] = data
    if bad_magic:
        image[0] = 0
    assert elf_oracle.reference(bytes(image)) == (2 if bad_magic else 0)
    path = output / 'init.elf'
    path.write_bytes(image)
    computed = nonce
    for word, in struct.iter_unpack('<Q', data):
        computed = ((computed << 7) | (computed >> 57)) & MASK
        computed ^= word
    computed ^= entry
    result = dict(path=str(path), bytes=len(image), sha256=sha(bytes(image)),
                  entry=entry, entry_offset=entry_offset, after_int=after_int,
                  nonce=nonce, token=token, data_sha256=sha(data), expected_rax=computed,
                  source=identity(source_path), object=identity(obj), linked=identity(linked),
                  code_sha256=sha(code), created_after_kernel_freeze=True,
                  bad_magic=bad_magic, independent_elf_admission=2 if bad_magic else 0,
                  commands=commands)
    write_json(output / 'program.json', result)
    return result

def executable_disk(output: Path, program: dict, block_size: int, frozen: int) -> dict:
    fixture = fixtures.generate_image(output, block_size=block_size,
                    inode_size=128 if block_size == 1024 else 256,
                    block_count=DISK_BYTES // block_size,
                    frozen_monotonic_ns=frozen, compact=True)
    disk = Path(fixture['image'])
    commands = []
    debugfs, e2fsck = fixtures.executable('debugfs'), fixtures.executable('e2fsck')
    operations = [('mkdir-bin', 'mkdir /bin'),
                  ('write-init', 'write ' + fixtures._quote(program['path']) + ' /bin/init'),
                  ('mode-init', 'set_inode_field /bin/init mode 0100755')]
    for label, operation in operations:
        fixtures.command(output, label, [debugfs, '-w', '-R', operation, disk], commands)
    stat_raw = fixtures.command(output, 'stat-init', [debugfs, '-R', 'stat /bin/init', disk], commands)
    metadata = fixtures.debugfs_metadata(stat_raw.decode(), block_size)
    dumped = output / 'init-debugfs-dump.elf'
    fixtures.command(output, 'dump-init', [debugfs, '-R', 'dump /bin/init ' + fixtures._quote(dumped), disk], commands)
    assert dumped.read_bytes() == Path(program['path']).read_bytes()
    assert metadata[2] == program['bytes'] and metadata[1] == 0o100755
    fixtures.command(output, 'check-executable-disk', [e2fsck, '-fn', disk], commands)
    fixture['metadata']['/bin/init'] = metadata
    fixture['files']['/bin/init'] = dict(payload_path=program['path'], size=program['bytes'],
                                         sha256=program['sha256'], metadata=metadata)
    fixture['image_sha256'] = sha(disk.read_bytes())
    fixture['executable_commands'] = commands
    fixture['program'] = program
    write_json(output / 'executable-fixture.json', fixture)
    return fixture

def observe(trace: bytes, disk: bytes, fixture: dict, built: dict) -> dict:
    program = fixture['program']
    image = Path(program['path']).read_bytes()
    rejected = program['bad_magic']
    expected_size = 256 + 48 + len(image) + 7 * 4096 + 256 + DISK_BYTES
    assert len(trace) == expected_size and len(disk) == DISK_BYTES
    words = struct.unpack_from('<32Q', trace)
    assert trace[:8] == b'HEXE0001'
    assert words[1:6] == (1, 2 if rejected else 1, expected_size, len(image),
                          0 if rejected else program['entry'])
    counters = (1, 2, 1, 0, 0, 0, 0, 0, 0, 2) if rejected else (1, 2, 1, 2, 2, 1, 1, 1, 0, 0)
    assert words[6:16] == counters, ('native calls and entry', words[6:16])
    if rejected:
        assert words[16:29] == (0,) * 13
    else:
        expected_registers = (0x2B, 0x23, program['after_int'], USER_STACK + 3968,
                    0x246, program['expected_rax'], 0x2B, program['token'],
                    program['entry'], USER_STACK + 3968, 0, 0x23, USER_CODE + 64)
        assert words[16:29] == expected_registers, ('actual CPL3 frame/registers', words[16:29])
    assert words[29:] == (built['symbols']['pml4'], 0 if rejected else 0x30, 0)
    cursor = 256
    assert trace[cursor:cursor + 48] == struct.pack('<6Q', *fixture['metadata']['/bin/init'])
    cursor += 48
    assert trace[cursor:cursor + len(image)] == image, 'actual ext2 file bytes'
    cursor += len(image)
    if rejected:
        prepared = [b'\xa5' * 4096] * 3
        after = prepared
        table = bytes(4096)
    else:
        prepared = [image[:4096], image[4096:] + bytes(4096 - len(image[4096:])),
                    expected_stack(program['entry'])]
        changed = bytearray(prepared[1])
        struct.pack_into('<Q', changed, 512, program['expected_rax'])
        after = [prepared[0], bytes(changed), prepared[2]]
        table_data = bytearray(4096)
        struct.pack_into('<Q', table_data, 0, USER_CODE | 5 | 0x20)
        struct.pack_into('<Q', table_data, 8, USER_DATA | (1 << 63) | 7 | 0x60)
        struct.pack_into('<Q', table_data, 24, USER_STACK | (1 << 63) | 7 | 0x20)
        table = bytes(table_data)
    for name, expected in zip(('prepared-code', 'prepared-data', 'prepared-stack',
                              'after-code', 'after-data', 'after-stack', 'user-page-table'),
                             prepared + after + [table]):
        assert trace[cursor:cursor + 4096] == expected, ('complete page', name)
        cursor += 4096
    context = dict(zip(transport.block.CONTEXT_FIELDS, struct.unpack_from('<32Q', trace, cursor)))
    controlled = dict(magic=int.from_bytes(b'VBLK0003', 'little'), phase=1,
                      queue_size=1024, capacity_sectors=DISK_BYTES // 512,
                      submissions=DISK_BYTES // 512, completions=DISK_BYTES // 512,
                      avail_idx=DISK_BYTES // 512, last_used_idx=DISK_BYTES // 512,
                      request_op=1, request_sector=DISK_BYTES // 512 - 1,
                      last_status_byte=0, last_result=1, failure_code=0)
    assert {k: context[k] for k in controlled} == controlled
    cursor += 256
    assert trace[cursor:] == disk, 'all native disk snapshot bytes unchanged'
    return dict(actual_cpl3_entry=not rejected, native_elf_refusal=rejected,
                exact_refusal_code=2 if rejected else None, fault_count=0,
                file_bytes_compared=len(image), file_sha256=sha(image),
                native_materialized_page_bytes_compared=0 if rejected else 3 * 4096,
                full_page_bytes_compared=7 * 4096, full_snapshot_bytes_compared=DISK_BYTES,
                observed_cpu_frame=list(words[16:29]), observed_cr3=words[29],
                context=context, requests_to_cpl3=not rejected,
                bss_zero_observed_by_cpl3=not rejected,
                disk_code_and_data_dependence=not rejected,
                native_initial_stack_observed_by_cpl3=not rejected)
