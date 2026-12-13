#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe ordinary pathname metadata on one disk-loaded runtime image.

Two normal programs run on PC and Q35. One changes resident file sizes and
finishes in its pause loop; the other observes a full descriptor table and
terminates through exit_group. QMP only observes, stops and quits each owned VM.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Path-stat runtime verification requires Python assertions')

import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_path_stat_support as path_frames
from disk_init_fstat_support import expected_fstat, STAT_BYTES, STAT_OBSERVATIONS_AT
import test_disk_init_runtime as original
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT, MASK, sha, words = support.ROOT, support.MASK, support.sha, support.words
IDENTITIES = {39: 1, 186: 1, 110: 0, 102: 0, 104: 0, 107: 0, 108: 0}
HIGH = 0x13579bdf00000000


def plan(variant):
    base = support.COPY
    if variant == 'a':
        rows = [
            ('stat-before-open', 4, base + 32, base + 512, 0, 0),
            ('lstat-before-open', 6, base + 64, base + 1024, 0, 0),
            ('getpid', 39, 0, 0, 0, 0),
            ('open-alpha-rw', 2, base + 32, 2, 0, 0),
            ('dup-alpha', 32, 0, 0, 0, 0),
            ('seek-alias', 8, 1, 17, 0, 0),
            ('stat-overlap-cursor', 4, base + 32, base + 17, 0, 0),
            ('fstat-alias', 5, 1, base + 1024, 0, 0),
            ('truncate-empty', 77, 1, 0, 0, 0),
            ('lstat-empty-inode', 6, base + 32, base + 3952, 0, 0),
            ('truncate-grow', 77, 0, 513, 0, 0),
            ('stat-high-number-grown', HIGH | 4, base + 32, base + 512, 0, 0),
            ('fstat-alias-grown', 5, 1, base + 1024, 0, 0),
            ('gettid', 186, 0, 0, 0, 0),
            ('lstat-missing', 6, base + 33, base + 512, 0, 0),
            ('stat-empty-name', 4, base + 37, base + 512, 0, 0),
            ('stat-unterminated', 4, base + 128, base + 512, 0, 0),
            ('lstat-page-edge', 6, base + 4095, base + 512, 0, 0),
            ('stat-output-overrun', 4, base + 32, base + 3953, 0, 0),
            ('lstat-full-width-pointer', 6, HIGH | (base + 32), base + 512, 0, 0),
            ('stat-absolute', 4, base + 31, base + 512, 0, 0),
            ('lstat-double-leading', 6, base + 30, base + 512, 0, 0),
            ('unsupported-number', 9999, -100, base + 32, base + 512, 0),
            ('getpid-high', HIGH | 39, 0, 0, 0, 0),
            ('close-alias', 3, 1, 0, 0, 0),
            ('close-original', 3, 0, 0, 0, 0),
            ('stat-after-close', 4, base + 32, base + 512, 0, 0),
            ('fstat-closed', 5, 0, base + 512, 0, 0),
            ('lstat-high-number-beta', HIGH | 6, base + 64, base + 3952, 0, 0),
            ('stat-final-overlap', 4, base + 32, base + 32, 0, 0),
        ]
    elif variant == 'b':
        rows = [
            ('stat-before-full', 4, base + 32, base + 512, 0, 0),
            ('lstat-before-full', 6, base + 64, base + 1024, 0, 0),
            ('getpid', 39, 0, 0, 0, 0),
        ]
        rows += [(f'open-full-{index}', 2, base + (32 if index % 2 == 0 else 64), 0, 0, 0)
                 for index in range(8)]
        rows += [
            ('stat-full-alpha', 4, base + 32, base + 3952, 0, 0),
            ('lstat-full-beta', 6, base + 64, base + 512, 0, 0),
            ('open-ninth-emfile', 2, base + 32, 0, 0, 0),
            ('stat-still-full-high', HIGH | 4, base + 32, base + 512, 0, 0),
            ('read-first', 0, 0, base + 128, 17, 0),
            ('stat-preserve-cursor', 4, base + 32, base + 17, 0, 0),
            ('seek-first-current', 8, 0, 0, 1, 0),
            ('read-second', 0, 1, base + 256, 13, 0),
            ('lstat-overlap-beta', 6, base + 64, base + 64, 0, 0),
            ('fstat-second', 5, 1, base + 3952, 0, 0),
            ('getppid', 110, 0, 0, 0, 0),
            ('unsupported', 9999, 0, 0, 0, 0),
            ('lstat-full-high', HIGH | 6, base + 64, base + 512, 0, 0),
            ('lstat-missing', 6, base + 65, base + 512, 0, 0),
            ('stat-invalid-output', 4, base + 32, 0, 0, 0),
            ('stat-absolute', 4, base + 31, base + 512, 0, 0),
            ('seek-second-current', 8, 1, 0, 1, 0),
            ('terminal-full-cleanup', HIGH | 231, 0x1234abcdef42, 0, 0, 0),
        ]
    else:
        raise ValueError(variant)
    assert len(rows) <= 47
    return [dict(label=label, nr=nr, rdi=rdi, rsi=rsi, rdx=rdx, r10=r10,
                 fill=47 if label in ('stat-absolute', 'lstat-double-leading') else 0x51 + index)
            for index, (label, nr, rdi, rsi, rdx, r10) in enumerate(rows)]


def initial_model(contents):
    # The unified pure model additionally implements the existing ftruncate
    # route; imported_model alone is the older seek-only fixture class.
    imported = support.host.imported_model(*contents)
    model = support.unified.Model()
    model.fds, model.ofds, model.inodes = imported.fds, imported.ofds, imported.inodes
    assert support.host.canonical(model) == support.host.canonical(imported)
    return model


def expected_from_contents(contents, program):
    model = initial_model(contents)
    state = support.host.canonical(model)
    namespace = support.host.namespace()
    context = namespace + bytes(224 + 4192) + state + bytes(176)
    returned = []
    rip = program['symbols']['user_return']
    for index, call in enumerate(program['plan']):
        nr = call['nr'] & 0xffffffff
        registers = dict(support.raw.SEEDS, rax=call['nr'], rdi=call['rdi'], rsi=call['rsi'],
                         rdx=call['rdx'], r10=call['r10'], rcx=rip, r11=0x202, rsp=support.USER_RSP)
        frame = words(*(registers[name] for name in support.raw.RAW_ORDER),
                      rip, 0x43, 0x202, support.USER_RSP, 0x3b)
        saved = words(*(registers[name] for name in support.raw.SAVED_ORDER))
        page = bytearray(bytes([call['fill']]) * 4096)
        page[32:40] = b'alpha\0\0\0'
        page[64:72] = b'beta\0\0\0\0'
        user = bytes(page)
        before_state, before_context = state, context
        if nr in (60, 231):
            assert index == len(program['plan']) - 1
            assert all(row[1] is not None for row in model.fds)
            assert model.ofds[0][2] == 17 and model.ofds[1][2] == 13
            before_cleanup = state
            cleanup = bytearray(224)
            struct.pack_into('<Q', cleanup, 0, 436)
            struct.pack_into('<Q', cleanup, 32, 0xffffffff)
            value, packet, arena, state = support.unified.model_result(
                model, bytes(cleanup), context[320:4512], state)
            assert value == 0 and all(row[1] is None for row in model.fds + model.ofds)
            assert state[768:] == before_cleanup[768:]
            process = words(1, call['rdi'] & 255, nr, 0)
            context = namespace + packet + arena + state + saved + bytes(16) + process
            return dict(returned=returned, frame=frame, saved=saved, user=user, context=context,
                        state=state, exited=True, number=nr, exit_status=call['rdi'] & 255,
                        process=process, before_cleanup=before_cleanup,
                        captures=len(returned) + 1, terminal_label=call['label'])
        if nr in (4, 6):
            prediction = path_frames.expected_frame_path_stat(frame, user, context)
            assert prediction['status'] == 0 and prediction['component_invoked']
            value = prediction['value']
            after_frame, user, context = prediction['after']
            state = context[4512:13536]
            assert state == before_state == support.host.canonical(model)
            assert context[320:4512] == before_context[320:4512]
        elif nr in IDENTITIES or nr == 5:
            if nr in IDENTITIES:
                value = IDENTITIES[nr]
            else:
                value, user = expected_fstat(model, call['rdi'], call['rsi'], user)
            context = context[:13536] + saved + words(1, value) + bytes(32)
            after_frame = frame[:112] + words(value) + frame[120:]
            assert state == before_state == support.host.canonical(model)
        else:
            value, packet, arena, state = support.unified.model_result(
                model, saved + namespace, user + context[4416:4512], state)
            user = arena[:4096]
            context = namespace + packet + arena + state + saved + words(1, value) + bytes(32)
            after_frame = frame[:112] + words(value) + frame[120:]
        after = dict(registers, rax=value)
        register_record = words(*(after[name] for name in support.raw.RAW_ORDER),
                                support.USER_RSP, 0x202, 0x43, 0x3b, 0x3b)
        stat = None
        if nr in (4, 5, 6) and value == 0:
            offset = call['rsi'] - support.COPY
            assert 0 <= offset <= 3952
            stat = user[offset:offset + STAT_BYTES]
            assert len(stat) == STAT_BYTES
        returned.append(dict(index=index, label=call['label'], number=nr, result=value,
                             raw_before=frame, frame=after_frame, saved=saved, registers=register_record,
                             user=user, context=context, state=state, before_state=before_state,
                             path_stat=nr in (4, 6), metadata=nr in (4, 5, 6), stat_record=stat))
    assert returned and all(row[1] is None for row in model.fds + model.ofds)
    assert model.inodes[0][1] == 513
    last = returned[-1]
    return dict(returned=returned, frame=last['frame'], saved=last['saved'], user=last['user'],
                context=context, state=state, exited=False, number=None, exit_status=None,
                process=bytes(32), before_cleanup=None, captures=len(returned))


def expected(fixture):
    contents = [Path(fixture['files'][name]['payload_path']).read_bytes()
                for name in ('/vfs/alpha.bin', '/vfs/beta.bin')]
    return expected_from_contents(contents, fixture['program'])


def pure_preflight():
    reports = []
    for variant in ('a', 'b'):
        program = dict(plan=plan(variant), symbols=dict(user_return=0x40000400))
        prediction = expected_from_contents((b'A' * 2399, b'B' * 3073), program)
        rows = prediction['returned']
        by_label = {row['label']: row for row in rows}
        known = ({'lstat-missing': -2, 'stat-empty-name': -2, 'stat-unterminated': -36,
                  'lstat-page-edge': -14, 'stat-output-overrun': -14, 'lstat-full-width-pointer': -14,
                  'lstat-double-leading': -95, 'unsupported-number': -38, 'fstat-closed': -9}
                 if variant == 'a' else
                 {'open-ninth-emfile': -24, 'lstat-missing': -2, 'stat-invalid-output': -14,
                  'unsupported': -38, 'seek-first-current': 17, 'seek-second-current': 13})
        for label, value in known.items():
            assert by_label[label]['result'] == value & MASK, (variant, label)
        assert all(row['state'] == row['before_state'] for row in rows if row['metadata'])
        if variant == 'a':
            assert struct.unpack_from('<Q', by_label['lstat-empty-inode']['stat_record'], 48)[0] == 0
            assert struct.unpack_from('<Q', by_label['stat-high-number-grown']['stat_record'], 48)[0] == 513
            assert by_label['fstat-alias-grown']['stat_record'] == by_label['stat-high-number-grown']['stat_record']
            assert not prediction['exited']
        else:
            assert prediction['exited'] and prediction['exit_status'] == 0x42
            for label in ('stat-full-alpha', 'lstat-full-beta', 'stat-still-full-high', 'stat-absolute'):
                assert by_label[label]['result'] == 0
        reports.append(dict(variant=variant, planned_captures=prediction['captures'],
                            planned_returns=len(rows), path_stat_requests=sum(row['path_stat'] for row in rows),
                            stat_records=sum(row['stat_record'] is not None for row in rows),
                            path_results=dict(Counter(str(support.host.signed(row['result']))
                                                     for row in rows if row['path_stat'])),
                            exited=prediction['exited']))
    return dict(status='PASS', variants=reports, native_calls=0, guest_boots=0)


def observe(output, built, fixture, machine):
    output = Path(output)
    symbols = built['physical_binding']['symbols']
    start = symbols['__kernel_start']
    memory = Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    for row in machine['dumps'].values():
        content = Path(row['file']['path']).read_bytes()
        assert len(content) == row['bytes'] and sha(content) == row['file']['sha256']

    def at(address, size):
        assert start <= address and address + size <= start + len(memory)
        return memory[address - start:address - start + size]

    def get(name, size):
        return at(symbols[name], size)

    def external(name, address, size):
        row = machine['dumps'][name]
        content = Path(row['file']['path']).read_bytes()
        offset = address - row['address']
        assert 0 <= offset and offset + size <= len(content)
        return content[offset:offset + size]

    compare = support.compare
    wanted = expected(fixture)
    returned = wanted['returned']
    program = fixture['program']
    assert program['full_stat_records_observed']
    assert program['stat_observation_numbers'] == [4, 5, 6]
    image = Path(program['path']).read_bytes()
    assert len(image) == program['bytes'] and sha(image) == program['sha256']
    low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff = support.handoff(low, extra, get('boot_request', 32), get('boot_work', 16384))
    assert handoff['result'] == 0 and not handoff['modules']
    pmm = pmm_observer.observe_pmm(get, symbols, low, extra, True)
    diagnostic = [0] * 32
    diagnostic[0] = int.from_bytes(b'HDKINIT1', 'little')
    diagnostic[1], diagnostic[2] = 1, 16 if wanted['exited'] else 11
    diagnostic[4], diagnostic[5] = wanted['captures'], len(returned)
    diagnostic[6] = diagnostic[7] = 1
    diagnostic[8], diagnostic[9] = 2, 1
    diagnostic[10] = diagnostic[11] = 5
    diagnostic[12] = diagnostic[13] = 1
    diagnostic[14] = returned[-1]['result']
    diagnostic[16] = diagnostic[18] = 1
    diagnostic[20], diagnostic[21], diagnostic[22] = len(image), program['entry'], support.USER_RSP
    diagnostic[23] = symbols['syscall_top'] - 224
    diagnostic[24] = diagnostic[25] = symbols['syscall_top'] - 160
    diagnostic[26] = 5
    if wanted['exited']:
        diagnostic[27], diagnostic[28] = wanted['exit_status'], wanted['number']
    diagnostic[29], diagnostic[30] = symbols['boot_top'], 1
    compare(get('runtime_state', 256), words(*diagnostic), 'complete metadata-program diagnostics')
    compare(get('frame_bridge_context', 13712), wanted['context'], 'complete frame/VFS/process context')
    compare(get('bridge_context', 13536), wanted['context'][:13536], 'retained ordinary bridge subroot')
    compare(get('saved', 128), wanted['saved'], 'complete last captured registers')
    compare(get('adapter_request', 16), wanted['context'][13664:13680], 'complete return/terminal adapter packet')
    compare(get('process_state', 32), wanted['process'], 'complete process lifetime record')
    compare(get('captured_frame', 8), words(symbols['syscall_top'] - 160), 'last captured frame address')
    compare(at(symbols['syscall_top'] - 160, 160), wanted['frame'], 'complete last raw frame')
    compare(get('user_first', 4096), wanted['user'], 'complete final fixed copy window')
    compare(get('user_second', 4096), bytes(4096), 'untouched adjacent fixed copy page')
    compare(get('gs_descriptor', 32), words(symbols['syscall_callback'], symbols['syscall_top'],
            symbols['native_disk_init_timer_irq'], symbols['irq_state']), 'retained GS descriptor')
    compare(get('initial_frame', 160), bytes(120) + words(program['entry'], 0x43, 0x202,
            support.USER_RSP, 0x3b), 'retained initial user frame')

    data = bytearray(support.DATA_BYTES)
    data[:256] = image[4096:4352]
    data[256:304] = words(program['expected_hash'], support.USER_RSP, program['entry'],
                          support.CODE + 64, 0, program['token'])
    data[304:336] = words(1, support.STACK + 4032) + b'/bin/init\0' + bytes(6)
    for row in returned:
        index = row['index']
        begin = support.RESULT_OFFSET + index * 160
        data[begin:begin + 160] = row['registers']
        begin = support.HASH_OFFSET + index * 8
        data[begin:begin + 8] = words(support.page_digest(row['user'], index))
        if row['stat_record'] is not None:
            begin = STAT_OBSERVATIONS_AT + index * STAT_BYTES
            data[begin:begin + STAT_BYTES] = row['stat_record']
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET + 160] = returned[-1]['registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET + 8] = words(len(returned))
    if not wanted['exited']:
        data[support.DONE_OFFSET:support.DONE_OFFSET + 8] = words(program['token'])
    stack = bytearray(support.expected_stack(program['entry']))
    struct.pack_into('<Q', stack, 3896, 0x202)
    allocated = support.observe_allocated_user_memory(machine, pmm,
        expected_stack=stack, expected_code=image[:4096], expected_data=data)
    compare(get('stack_request', 40), words(support.STACK, program['entry'], support.CODE + 64, 56, 2),
            'native initial stack request')
    compare(get('stack_receipt', 16), words(support.USER_RSP, 192), 'native initial stack receipt')
    compare(get('load_scratch', 64), bytes(64), 'retained ELF scratch')
    compare(get('plan_status', 40), bytes(40), 'five page-plan results')
    compare(get('fill_status', 40), bytes(40), 'five page-fill results')
    plans = words(0, program['code_file_bytes'], 4096, 0, 0) + b''.join(
        words(4096, 256, support.DATA_BYTES, 0, index) for index in range(4))
    compare(get('load_plans', 200), plans, 'complete initial page plans')
    compare(get('load_reply', 32), words(program['entry'], 64, 56, 2), 'ELF admission receipt')
    compare(get('fill_receipts', 80), (b'\xa5' + bytes(15)) * 5, 'five native fill receipts')
    compare(get('elf_envelope', support.ELF_MAX + 40),
            plans[-40:] + image + bytes(support.ELF_MAX - len(image)), 'complete retained ELF envelope')
    compare(get('file_stat', 48), words(*fixture['metadata']['/bin/init']), 'disk init metadata')

    mapping, paging = support.observe_paging(get, symbols, built['physical_binding'], True, machine['cpu'],
        physical_pages=pmm['physical_pages'], claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),
        loader_alias_retired=True)
    retirement = support.observe_loader_alias_retire(get, symbols, machine['cpu'], calls=1, retired=True)
    descriptors = support.observe_descriptors(get, symbols, True)
    activation = support.observe_activation(get, symbols, machine['cpu'])
    reload = support.observe_cr3_reload(get, symbols, True, machine['cpu'])
    pic = support.observe_pic_mask(get, symbols, True, machine)
    timer = support.observe_timer(get, symbols, True, cpu=machine['cpu'])
    stop_report = support.observe_stop_report(get, False)
    user_context = support.observe_user_context(get, symbols, program, True)
    elf_pages = support.observe_elf_pages(get, program, True)
    boot = Path(built['executable']['image']['path']).read_bytes()
    readonly = 0
    for segment in support.elf(boot)['segments']:
        if segment['type'] == 1 and segment['flags'] == 5:
            compare(at(segment['physical'], segment['file_bytes']),
                    boot[segment['offset']:segment['offset'] + segment['file_bytes']],
                    'complete immutable runtime text and readonly data')
            readonly += segment['file_bytes']

    disk = Path(fixture['image']).read_bytes()
    assert len(disk) == support.IMAGE_BYTES and sha(disk) == fixture['image_sha256']
    compare(external('snapshot-reservation', support.IMAGE, support.IMAGE_BYTES), disk, 'complete disk snapshot')
    device = dict(zip(support.disk.block.CONTEXT_FIELDS,
                      struct.unpack('<32Q', external('context-reservation', support.CTX, 256))))
    controlled = dict(magic=int.from_bytes(b'VBLK0003', 'little'), phase=1, pci_target=0x80002000,
        guest_features=0, queue_size=1024, queue_pfn=support.DMA >> 12, capacity_sectors=8192,
        avail_idx=8192, last_used_idx=8192, request_sector=8191, request_op=1, submissions=8192,
        completions=8192, last_used_head=0, last_used_len=513, last_status_byte=0, last_result=1,
        device_status=7, pci_identity=0x10011af4, failure_code=0)
    assert {name: device[name] for name in controlled} == controlled
    assert device['polls'] >= 8192 and device['last_isr'] in (0, 1)
    support.disk.block.dma_expected(external('dma-reservation', support.DMA, 0x9000),
        dict(ordinal=8192, operation=1, sector=8191, payload=disk[-512:]), [513] * 1024, dma_base=support.DMA)
    for name, address, size in (
            ('dma-reservation', 0x5df000, 4096), ('dma-reservation', 0x5e9000, 4096),
            ('context-reservation', 0x5ef000, 4096), ('context-reservation', support.CTX + 256, 4096 - 256),
            ('snapshot-reservation', 0x7ff000, 4096), ('snapshot-reservation', 0xc00000, 4096)):
        compare(external(name, address, size), bytes(size), 'retained reservation padding ' + hex(address))

    cpu = machine['cpu']
    assert cpu['cr3'] == symbols['pml4'] and cpu['cr2'] == 0 and not cpu['smm']
    assert cpu['cr0'] & 0x80010001 == 0x80010001 and cpu['cr4'] & 0x20
    assert not cpu['cr4'] & 0x211000 and not cpu['rfl'] & 0x400
    if wanted['exited']:
        assert machine['stopped_reason'] == 'process-exited'
        assert cpu['cpl'] == 0 and cpu['hlt'] == 1 and not cpu['rfl'] & 0x600
        assert cpu['cs'] & 3 == cpu['ss'] & 3 == 0
        assert cpu['rsp'] == symbols['syscall_top'] - 224
        assert symbols['process_halt'] <= cpu['rip'] <= symbols['process_halt'] + 4
    else:
        assert machine['stopped_reason'] == 'user-owned-pause-loop'
        assert (cpu['cpl'], cpu['cs'], cpu['ss'], cpu['gs'], cpu['rsp'], cpu['hlt'], cpu['efer']) == (
            3, 0x43, 0x3b, 0x3b, support.USER_RSP, 0, 0xd01)
        assert program['symbols']['user_pause'] <= cpu['rip'] < program['symbols']['user_pause_end']
        assert cpu['rfl'] & 0x200 and cpu['rax'] == program['token']
    assert (output / 'debug.log').read_bytes() == b''

    records = [dict(index=row['index'], label=row['label'], number=row['number'],
                    result=support.host.signed(row['result']), raw_result=row['result'],
                    return_registers_hex=row['registers'].hex(), expected_user_sha256=sha(row['user']),
                    expected_user_digest=support.page_digest(row['user'], row['index']),
                    stat_record_hex=row['stat_record'].hex() if row['stat_record'] is not None else None,
                    model_before_state_sha256=sha(row['before_state']), model_after_state_sha256=sha(row['state']),
                    model_after_context_sha256=sha(row['context']), path_stat=row['path_stat'])
               for row in returned]
    support.write_json(output / 'expected-path-stat.json', dict(
        expected_final_frame_hex=wanted['frame'].hex(), expected_final_context_hex=wanted['context'].hex(),
        expected_final_user_hex=wanted['user'].hex(), expected_data_hex=bytes(data).hex(),
        exited=wanted['exited'], exit_status=wanted['exit_status'], terminating_number=wanted['number'],
        before_cleanup_hex=wanted['before_cleanup'].hex() if wanted['before_cleanup'] is not None else None,
        returns=records, intermediate_kernel_state_observed=False))
    metadata = [row for row in returned if row['metadata']]
    pathname = [row for row in returned if row['path_stat']]
    return dict(status='PASS', actual_syscalls=wanted['captures'], completed_returns=len(returned),
        path_stat_calls=len(pathname), stat_calls=sum(row['number'] == 4 for row in returned),
        lstat_calls=sum(row['number'] == 6 for row in returned), fstat_calls=sum(row['number'] == 5 for row in returned),
        metadata_calls=len(metadata), successful_stat_records=sum(row['stat_record'] is not None for row in returned),
        complete_stat_bytes_compared=sum(STAT_BYTES for row in returned if row['stat_record'] is not None),
        path_stat_errno_returns=sum(row['result'] != 0 for row in pathname),
        path_stat_result_counts=dict(Counter(str(support.host.signed(row['result'])) for row in pathname)),
        full_return_register_bytes_compared=len(returned) * 160, user_page_digests_compared=len(returned),
        final_frame_context_bytes_compared=13712, final_canonical_bytes_compared=9024,
        final_user_frames_bytes_compared=24576, final_copy_window_bytes_compared=8192,
        metadata_state_preserved_in_independent_model=all(row['state'] == row['before_state'] for row in metadata),
        intermediate_canonical_states_observed=False, intermediate_user_pages_compared_bytewise=False,
        per_success_stat_output_compared_bytewise=True, final_all_descriptors_closed=True,
        process_exited=wanted['exited'], terminal_calls=int(wanted['exited']), terminal_returns=0,
        terminating_number=wanted['number'], exit_status=wanted['exit_status'],
        full_immutable_runtime_bytes_compared=readonly, full_disk_snapshot_bytes_compared=support.IMAGE_BYTES,
        runtime_diagnostics=diagnostic, memory_admission=handoff, native_pmm=pmm,
        native_user_memory_claim=pmm['user_memory_claim'], allocated_user_memory=allocated,
        physical_mapping=mapping, native_user_paging=paging, native_loader_alias_retire=retirement,
        native_cr3_reload=reload, descriptor_tables=descriptors, native_descriptor_activation=activation,
        native_pic_mask=pic, native_timer=timer, native_stop_report=stop_report,
        native_user_context=user_context, native_elf_pages=elf_pages, device_context=device,
        actual_privileged_host_entries=0, arbitrary_usercopy_qualified=False, full_linux_acceptance='HOLD')


def source_paths():
    paths = set(original.source_paths()) | {Path(__file__).resolve()}
    for module in tuple(sys.modules.values()):
        raw = getattr(module, '__file__', None)
        if raw:
            path = Path(raw).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def run_case(output, case, args, built, frozen):
    output.mkdir()
    report = dict(case=case, status='FAIL', runtime_image=built['executable']['image'])
    save = lambda: support.write_json(output / 'report.json', report)
    try:
        program = support.user_program(output / 'program', frozen, case['variant'],
            plan=plan(case['variant']), observe_stat_numbers=(4, 5, 6))
        program['path_stat_variant'] = case['variant']
        program['completion'] = ('terminal syscall observed externally' if case['variant'] == 'b' else
                                 'user-owned pause loop observed externally; no kernel completion service')
        support.write_json(output / 'program/program.json', program)
        fixture = support.make_disk(output / 'disk', program, case['block_size'], frozen)
        initial = Path(fixture['image']).read_bytes()
        report.update(program=program, fixture=fixture, disk_before_sha256=sha(initial),
                      created_after_image_and_observer_freeze=program['created_monotonic_ns'] > frozen)
        save()
        machine = support.run_machine(output, case['board'], 64, args.qemu, built, fixture)
        report['machine'] = machine
        save()
        observations = observe(output, built, fixture, machine)
        after = Path(fixture['image']).read_bytes()
        assert after == initial
        report.update(status='PASS', observations=observations, disk_unchanged=True,
                      disk_after_sha256=sha(after), backing_disk_bytes_compared=len(initial),
                      external_qmp_observation_stop_and_quit=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    built = support.runtime.verify_runtime(args.runtime_report)
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-path-stat-runtime.v1', status='FAIL', output=str(output),
        runtime_report=support.identity(args.runtime_report), runtime_image=built['executable']['image'],
        native_frame_bridge=built['native']['frame_bridge'], one_runtime_image_for_all_cases=True,
        path_stat_runtime_qualified=False, single_init_process=True, fixed_user_window=True,
        metadata_numbers=[4, 5, 6], user_stat_snapshot_bytes=144,
        newfstatat_qualified=False, arbitrary_usercopy_qualified=False,
        symbolic_links_qualified=False, mounted_filesystem_metadata_qualified=False,
        intermediate_kernel_state_observation=False, full_linux_acceptance='HOLD', results=[])
    save = lambda: support.write_json(output / 'report.json', report)
    try:
        report['pure_preflight'] = pure_preflight()
        sources = {str(path.relative_to(ROOT)): support.identity(path) for path in source_paths()}
        for name, row in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            content = (ROOT / name).read_bytes()
            assert sha(content) == row['sha256']
            target.write_bytes(content)
        tools = {name: support.identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),
                     qemu=support.identity(args.qemu), qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        commands = []
        version = command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        frozen = time.monotonic_ns()
        assert frozen > built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources, tools=tools, commands=commands,
                      all_inputs_frozen_monotonic_ns=frozen, program_generation_after_runtime_freeze=True)
        support.write_json(output / 'runtime-build-reference.json', dict(
            report=report['runtime_report'], image=report['runtime_image'], manifest=built['artifact_manifest'],
            native_sources=len(built['native']['source_inputs']), external_native_artifacts_must_accompany_capsule=True))
        save()
        for board in ('pc', 'q35'):
            for variant, block_size in (('a', 1024), ('b', 4096)):
                case = dict(name=board + '-' + variant, board=board, variant=variant, block_size=block_size)
                result = run_case(output / case['name'], case, args, built, frozen)
                report['results'].append(result)
                save()
        original.verify_inputs(report)
        assert len(report['results']) == 4
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        fields = ('actual_syscalls', 'completed_returns', 'path_stat_calls', 'stat_calls', 'lstat_calls',
                  'fstat_calls', 'metadata_calls', 'successful_stat_records', 'complete_stat_bytes_compared',
                  'path_stat_errno_returns', 'full_return_register_bytes_compared', 'terminal_calls',
                  'terminal_returns')
        totals = {field: sum(row['observations'][field] for row in report['results']) for field in fields}
        assert (totals['actual_syscalls'], totals['completed_returns'], totals['path_stat_calls']) == (118, 116, 54)
        assert totals['successful_stat_records'] == 42 and totals['complete_stat_bytes_compared'] == 6048
        report.update(status='PASS', path_stat_runtime_qualified=True, boots=4, **totals,
            all_sources_tools_runtime_and_disks_reread=True, artifact_manifest=artifact_manifest(output))
        original.verify_inputs(report)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in
                      ('status', 'boots', 'actual_syscalls', 'completed_returns', 'path_stat_calls',
                       'successful_stat_records', 'complete_stat_bytes_compared')}, sort_keys=True))


if __name__ == '__main__':
    main()
