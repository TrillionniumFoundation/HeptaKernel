#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Closed native IRQ/IRET owner lifecycle with physically owned stack pages.

The immutable v6 source is specialized at four explicit layout constants. The
unchanged normalized v1 recycler is appended and called by a native lifetime
gate. All new storage is separate from the retained original BSS and records.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import x86_owner_registration_retire_v6 as v6
import normalize_x86_owner_current_frame_v1 as alpha

v5 = v6.v5
require, identity, read, write, sha = v6.require, v6.identity, v6.read, v6.write, v6.sha
SOURCE = 'src/x86_owner_stack_reclaim_v7.hepta'
FIXTURE = 'tests/fixtures/x86_owner_stack_reclaim_v7.S'
LINKER = 'tests/fixtures/x86_owner_stack_reclaim_v7.ld'
RECYCLE = 'src/x86_native_page_recycle_v1.hepta'
CASES = ('native', 'wrong-generation', 'live-frame-root', 'old-stack-target')
FS_OFFSET = 524288
POOL_OFFSET = 569344
TOP0 = 585728
TOP1 = 606208
BOOT_BOTTOM, BOOT_TOP = 835584, 901120
CONTROL_BOTTOM, CONTROL_TOP = 905216, 970752
OBSERVER_OFFSET = 974848
BODY_PAGES = (0, 1, 2, 3, 5, 6, 7, 8)
GUARD_PAGES = (4, 9)
GPRS = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
        'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
VALUES = tuple(0 if r == 'rbp' else 0x610000 + 0x111 * (i + 1) for i, r in enumerate(GPRS))
REUSED = 0xdeadbeefcafebabe
PAUSE_COUNT = 20000000
# Actual retained probe r1 repeated native compiler output (156816 bytes).
OBJECT_SHA256 = '205938ddff51045ca5ca6e81d18e84d3b48c87a29bfe020850769fdff9ae5a6a'


class H:
    """Small authoring helper; emits function-wide unique HIA SSA identifiers."""
    def __init__(self, name, args):
        self.name, self.n, self.lines = name, 0, []
        self.block('start', args)
    def block(self, label, args):
        self.env = {}; params = []
        for arg in args:
            value = 'v' + str(self.n); self.n += 1
            self.env[arg] = value; params.append(value + ':u64')
        if not self.lines:
            self.lines.append('fn ' + self.name + '(' + ','.join(params) +
                ') -> (u64) effects(privilege,atomic,read,write,trap) entry(start)')
        self.lines.append('block ' + label + '(' + ','.join(params) + ')')
    def op(self, op, *args, typ='u64', attr=None):
        value = 'v' + str(self.n); self.n += 1
        self.lines.append('  ' + value + ':' + typ + ' = ' + op + '(' + ','.join(args) + ')' +
            (' ' + json.dumps(attr, separators=(',', ':')) if attr is not None else ''))
        return value
    def effect(self, op, *args): self.lines.append('  _ = ' + op + '(' + ','.join(args) + ')')
    def const(self, value, typ='u64'): return self.op('const', typ=typ, attr={'value': value})
    def p(self, key): return self.env[key]
    def call(self, fn, *args): return self.op('call', *args, attr={'function': fn})
    def add(self, value, offset): return self.op('int.add.wrap', value, self.const(offset))
    def eq(self, left, right): return self.op('compare.eq', left, right, typ='bool')
    def expect(self, value, wanted): return self.eq(value, self.const(wanted))
    def all(self, *args):
        value = args[0]
        for other in args[1:]: value = self.op('bool.and', value, other, typ='bool')
        return value
    def edge(self, label, keys): return label + '(' + ','.join(self.p(k) for k in keys) + ')'
    def branch(self, cond, label, keys, bad='bad', bad_keys=()):
        self.lines.append('  branch ' + cond + ' ' + self.edge(label, keys) + ' ' + self.edge(bad, bad_keys))
    def jump(self, label, keys): self.lines.append('  jump ' + self.edge(label, keys))
    def ret(self, value): self.lines.append('  ret(' + self.const(value) + ')')
    def finish(self): return '\n'.join(self.lines + ['end']) + '\n'


def specialized_v6(raw):
    """Exactly four existing numeric instructions change; no body is replaced."""
    text = raw.decode(); replacements = []
    for fn, old, new, count in [('f38', 65536, TOP1 - 160, 1), ('f39', 49296, TOP0, 1),
            ('f39', 65696, TOP1, 1), ('f40', 65536, TOP1 - 160, 1)]:
        start = text.index('fn ' + fn + '(')
        end = text.index('\nend\n', start) + 5
        body = text[start:end]
        before, after = '{"value":' + str(old) + '}', '{"value":' + str(new) + '}'
        require(body.count(before) == count, 'Layout specialization site changed: ' + fn)
        body = body.replace(before, after)
        text = text[:start] + body + text[end:]
        replacements.append(dict(function=fn, old=old, new=new, instructions=count))
    return text, replacements


def native_tail():
    """Native bootstrap, lifetime gate, and complete 64-word ledger checks."""
    # f42 is a one-shot zero-to-generation-1 bootstrap. Its exhausted or used
    # ledger is never reset, and a partial CAS sequence stays quarantined.
    h = H('f42', [])
    base = h.op('x86.cr3.read'); h.env['base'] = base
    fs = h.op('x86.msr.read', h.const(3221225728, 'u32')); h.env['fs'] = fs
    gs = h.op('x86.msr.read', h.const(3221225729, 'u32'))
    flags = h.op('x86.rflags.read')
    h.branch(h.all(h.expect(h.op('bit.and', base, h.const(4095)), 0),
        h.op('compare.ge', base, h.const(1048576), typ='bool'),
        h.op('compare.le', base, h.const(1789952 - FS_OFFSET), typ='bool'),
        h.eq(fs, h.add(base, FS_OFFSET)), h.eq(gs, fs),
        h.expect(h.op('bit.and', flags, h.const(512)), 0)), 'initial_roots', ['base', 'fs'])
    h.block('initial_roots', ['base', 'fs'])
    checks = [h.expect(h.call('f7', h.p('base'), h.const(off)), 0)
              for off in (66104, 66200, 65880, 65888, 65896)]
    checks += [h.expect(h.call('f39', h.add(h.p('base'), 66104), h.p('base'), h.const(2)), 1),
               h.expect(h.call('f44', h.p('fs'), h.const(0)), 1)]
    h.branch(h.all(*checks), 'begin', ['fs'])
    h.block('begin', ['fs']); h.env['i'] = h.const(0); h.jump('seed', ['fs', 'i'])
    h.block('seed', ['fs', 'i'])
    address = h.op('int.add.wrap', h.add(h.p('fs'), 3584), h.op('int.mul.wrap', h.p('i'), h.const(8)))
    h.branch(h.expect(h.op('x86.atomic.cmpxchg64', address, h.const(0), h.const(1024)), 0),
             'next', ['fs', 'i'], 'partial')
    h.block('next', ['fs', 'i']); h.env['i'] = h.add(h.p('i'), 1)
    h.branch(h.op('compare.lt', h.p('i'), h.const(64), typ='bool'), 'seed', ['fs', 'i'], 'check', ['fs'])
    h.block('check', ['fs']); h.effect('x86.fence.mfence')
    h.branch(h.expect(h.call('f44', h.p('fs'), h.const(1)), 1), 'done', [], 'partial')
    for label, result in [('done', 0), ('bad', 1), ('partial', 2)]:
        h.block(label, []); h.ret(result)
    bootstrap = h.finish()

    keys = ['generation', 'sink', 'scratch', 'base', 'fs']
    h = H('f43', keys[:3])
    h.env['base'] = h.op('x86.cr3.read')
    h.env['fs'] = h.op('x86.msr.read', h.const(3221225728, 'u32'))
    flags = h.op('x86.rflags.read')
    h.branch(h.all(h.expect(h.p('generation'), 1),
        h.expect(h.op('bit.and', flags, h.const(512)), 0),
        h.expect(h.op('bit.and', h.p('base'), h.const(4095)), 0),
        h.op('compare.ge', h.p('base'), h.const(1048576), typ='bool'),
        h.op('compare.le', h.p('base'), h.const(1789952 - FS_OFFSET), typ='bool'),
        h.eq(h.p('fs'), h.add(h.p('base'), FS_OFFSET))), 'addresses', keys)
    h.block('addresses', keys)
    gs = h.op('x86.msr.read', h.const(3221225729, 'u32'))
    h.branch(h.all(h.eq(gs, h.add(h.p('base'), 66008)),
        h.eq(h.p('scratch'), h.add(h.p('base'), 211296)),
        h.op('compare.ge', h.p('sink'), h.const(1048576), typ='bool'),
        h.op('compare.lt', h.p('sink'), h.p('base'), typ='bool')), 'roots', keys)
    for label, next_label in [('roots', 'quiet'), ('recheck', 'transfer')]:
        h.block(label, keys)
        h.branch(h.all(h.expect(h.call('f7', h.p('base'), h.const(66104)), v6.TOMBSTONE),
            h.expect(h.call('f39', h.add(h.p('base'), 66104), h.p('base'), h.const(2)), 1),
            h.expect(h.call('f40', h.p('base'), h.const(1)), 1),
            h.expect(h.call('f44', h.p('fs'), h.const(2)), 1)), next_label, keys)
    h.block('quiet', keys); h.branch(h.expect(h.call('f29'), 0), 'idtr', keys)
    h.block('idtr', keys); h.branch(h.expect(h.call('f37', h.p('scratch')), 0), 'routes', keys)
    h.block('routes', keys); gate = h.call('f34', h.p('sink'))
    h.branch(h.all(h.eq(h.call('f7', h.p('base'), h.const(66008)), h.p('sink')),
        h.expect(h.call('f35', h.add(h.p('base'), 16384), gate, gate, gate, h.const(2)), 1)), 'recheck', keys)
    h.block('transfer', keys)
    h.effect('x86.fence.mfence')
    h.effect('x86.msr.write', h.const(3221225729, 'u32'), h.p('fs'))
    h.branch(h.eq(h.op('x86.msr.read', h.const(3221225729, 'u32')), h.p('fs')), 'retire_begin', keys, 'partial')
    for phase, operation, following in [('retire', 1, 'recycle_begin'), ('recycle', 2, 'post')]:
        h.block(phase + '_begin', keys); h.env['i'] = h.const(0); h.jump(phase + '_page', keys + ['i'])
        h.block(phase + '_page', keys + ['i'])
        page = h.op('int.add.wrap', h.add(h.p('fs'), 45056), h.op('int.mul.wrap', h.p('i'), h.const(4096)))
        h.branch(h.expect(h.call('f41', page, h.p('generation'), h.const(operation)), 0),
                 phase + '_next', keys + ['i'], 'partial')
        h.block(phase + '_next', keys + ['i']); h.env['i'] = h.add(h.p('i'), 1)
        h.branch(h.expect(h.p('i'), 4), phase + '_skip', keys + ['i'], phase + '_bound', keys + ['i'])
        h.block(phase + '_skip', keys + ['i']); h.env['i'] = h.add(h.p('i'), 1); h.jump(phase + '_bound', keys + ['i'])
        h.block(phase + '_bound', keys + ['i'])
        h.branch(h.op('compare.lt', h.p('i'), h.const(9), typ='bool'), phase + '_page', keys + ['i'], following, keys)
    h.block('post', keys); h.effect('x86.fence.mfence')
    h.branch(h.all(h.expect(h.call('f44', h.p('fs'), h.const(3)), 1),
        h.expect(h.call('f7', h.p('base'), h.const(66104)), v6.TOMBSTONE),
        h.expect(h.call('f39', h.add(h.p('base'), 66104), h.p('base'), h.const(2)), 1),
        h.expect(h.call('f40', h.p('base'), h.const(1)), 1)), 'done', [], 'partial')
    for label, result in [('done', 0), ('bad', 1), ('partial', 2)]:
        h.block(label, []); h.ret(result)
    reclaim = h.finish()

    h = H('f44', ['fs', 'mode']); keys = ['fs', 'mode', 'i']
    h.env['i'] = h.const(0)
    h.branch(h.op('compare.le', h.p('mode'), h.const(3), typ='bool'), 'word', keys)
    h.block('word', keys)
    h.branch(h.expect(h.p('mode'), 0), 'zero', keys, 'nonzero', keys)
    h.block('zero', keys); h.env['expected'] = h.const(0); h.jump('compare', keys + ['expected'])
    h.block('nonzero', keys)
    h.branch(h.expect(h.p('mode'), 1), 'free1', keys, 'used', keys)
    h.block('used', keys)
    h.branch(h.op('compare.lt', h.p('i'), h.const(10), typ='bool'), 'first10', keys, 'free1', keys)
    h.block('first10', keys)
    guard = h.op('bool.or', h.expect(h.p('i'), 4), h.expect(h.p('i'), 9), typ='bool')
    h.branch(h.op('bool.or', h.expect(h.p('mode'), 2), guard, typ='bool'), 'owned1', keys, 'free2', keys)
    for label, value in [('free1', 1024), ('owned1', 1025), ('free2', 2048)]:
        h.block(label, keys); h.env['expected'] = h.const(value); h.jump('compare', keys + ['expected'])
    h.block('compare', keys + ['expected'])
    offset = h.add(h.op('int.mul.wrap', h.p('i'), h.const(8)), 3584)
    h.branch(h.eq(h.call('f7', h.p('fs'), offset), h.p('expected')), 'next', keys)
    h.block('next', keys); h.env['i'] = h.add(h.p('i'), 1)
    h.branch(h.op('compare.lt', h.p('i'), h.const(64), typ='bool'), 'word', keys, 'done', [])
    for label, result in [('done', 1), ('bad', 0)]: h.block(label, []); h.ret(result)
    return bootstrap + reclaim + h.finish()


def generated_source(repository=ROOT):
    repository = Path(repository)
    prior, changes = specialized_v6((repository / v6.SOURCE).read_bytes())
    header, exports, body = prior.split('\n', 2)
    recycle, proof = alpha.normalize((repository / RECYCLE).read_text())
    tail = recycle.split('\n', 2)[2].replace('fn f0(', 'fn f41(', 1)
    return header + '\n' + exports[:-1] + ',f41,f42,f43)\n' + body + tail + native_tail(), changes, proof


def aliases(repository=ROOT):
    result = v6.aliases(repository)
    result.update(f41='hia_owner_page_recycle_v7', f42='hia_owner_pool_bootstrap_v7',
                  f43='hia_owner_stack_reclaim_v7', f44='hia_owner_pool_words_v7')
    return result


def boot_calls():
    result = [dict(name='bootstrap', function='f42', args=[], result=0),
              dict(name='bootstrap_again', function='f42', args=[], result=1)]
    result += [dict(name='claim_' + str(i), function='f41',
                    args=['owner_v7_pool+' + str(i * 4096), 1, 0], result=0) for i in range(10)]
    result += [dict(name='claim_again', function='f41', args=['owner_v7_pool', 1, 0], result=9)]
    return result


def final_calls(case):
    require(case in CASES, 'Unknown v7 case')
    if case == 'old-stack-target': return []
    result = [dict(name='reclaim', function='f43',
        args=[2 if case == 'wrong-generation' else 1, 'owner_terminal_failure', 'owner_terminal_v4_idtr_scratch'],
        result=0 if case == 'native' else 1)]
    if case != 'native': return result
    for i in BODY_PAGES:
        page = 'owner_v7_pool+' + str(i * 4096)
        result += [dict(name='stale_' + str(i), function='f41', args=[page, 1, 0], result=9),
                   dict(name='reuse_' + str(i), function='f41', args=[page, 2, 0], result=0)]
    for task in (0, 1):
        result.append(dict(name='invalid_old_frame_' + str(task), function='f27', args=[
            f'task{task}_stack_top-160', f'task{task}_stack_top', f'task{task}_loop', f'task{task}_end', task], result=0))
    return result


def call_assembly(row, repository=ROOT):
    result = []
    for reg, value in zip(('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'), row['args']):
        result.append(f'    movabsq ${value},%{reg}' if type(value) is int else f'    leaq {value}(%rip),%{reg}')
    stem = 'owner_v7_' + row['name']
    result += ['    jmp ' + stem + '_call', '.global ' + stem + '_call,' + stem + '_return',
        stem + '_call:', '    call ' + aliases(repository)[row['function']], stem + '_return:',
        '    movq %rax,' + stem + '_result(%rip)', '    cmpq $' + str(row['result']) + ',%rax',
        '    jne owner_v7_failure', '    leaq owner_v7_ledger(%rip),%rsi',
        '    leaq ' + stem + '_ledger(%rip),%rdi', '    movl $64,%ecx', '    rep movsq']
    return result


def fixture_text(parent, case='native', repository=ROOT):
    """Derive the actual caller, retaining placeholders for both old stacks."""
    require(case in CASES, 'Unknown v7 fixture')
    text = parent
    for task in (0, 1):
        before = f'task{task}_stack: .skip 16384\ntask{task}_stack_top: .skip 8'
        after = f'owner_v7_legacy_task{task}_stack: .skip 16384\nowner_v7_legacy_task{task}_stack_top: .skip 8'
        require(text.count(before) == 1, 'Old physical stack placeholder differs')
        text = text.replace(before, after, 1)
    marker = '    outb %al,$0xa1\n    movl 0xf0(%r12),%eax\n'
    require(text.count(marker) == 1, 'Pre-task native ownership insertion site differs')
    rows = ['    outb %al,$0xa1', '    leaq owner_v7_slab(%rip),%rax',
        '    movq %rax,%rdx', '    shrq $32,%rdx', '    movl $0xc0000100,%ecx', '    wrmsr',
        '    movl $0xc0000101,%ecx', '    wrmsr',
        '    leaq owner_v7_boot_stack_top(%rip),%rsp', '    xorq %rbp,%rbp',
        '    movabsq $0x123456780badcafe,%rax', '    movq %rax,owner_v7_boot_stack(%rip)',
        '    movq %rax,owner_v7_control_stack(%rip)', '    movabsq $0x87654321c001d00d,%rax',
        '    movq %rax,owner_v7_boot_stack_top(%rip)', '    movq %rax,owner_v7_control_stack_top(%rip)',
        '    leaq owner_v7_ledger(%rip),%rsi', '    leaq owner_v7_initial_ledger(%rip),%rdi',
        '    movl $64,%ecx', '    rep movsq']
    for row in boot_calls(): rows += call_assembly(row, repository)
    rows += ['    jmp owner_v7_boot_done', '.global owner_v7_boot_done', 'owner_v7_boot_done:',
        '    leaq stack64_top(%rip),%rsp', '    movl 0xf0(%r12),%eax']
    text = text.replace(marker, '\n'.join(rows) + '\n', 1)
    marker = "owner_v6_done:\n    movb $'R',%al\n    outb %al,$0xe9\nowner_v6_halt:\n"
    require(text.count(marker) == 1, 'Post-retirement extension site differs')
    text = text.replace(marker, marker.replace('owner_v6_halt:\n',
        '    jmp owner_v7_pre_pause_setup\nowner_v6_halt:\n'), 1)
    rows = ['\n/* v7: owned task pages, independent permanent reclamation control stack. */', '.global pml4',
        '.section .text.owner_v7,"ax",@progbits', '.code64', '.global owner_v7_pre_pause_setup',
        'owner_v7_pre_pause_setup:', f'    movl ${PAUSE_COUNT},%ecx',
        '.global owner_v7_pre_pause,owner_v7_pre_pause_end',
        'owner_v7_pre_pause:', '    pause', '    subq $1,%rcx', '    jne owner_v7_pre_pause',
        'owner_v7_pre_pause_end:', '    leaq owner_v7_restore_frame(%rip),%rdi',
        '    jmp owner_v7_restore_call', '.global owner_v7_restore_call,owner_v7_unexpected_return',
        'owner_v7_restore_call:', '    call hia_restore_frame', 'owner_v7_unexpected_return:',
        '    jmp owner_v7_failure', '.global owner_v7_control_entry', 'owner_v7_control_entry:']
    for index, reg in enumerate(GPRS):
        rows.append(f'    movq %{reg},owner_v7_incoming_gprs+{index * 8}(%rip)')
    rows += ['    movq %rsp,owner_v7_incoming_rsp(%rip)',
        '    leaq owner_v7_control_stack_top(%rip),%r11', '    cmpq %r11,%rsp',
        '    jne owner_v7_alias_refused']
    for index, value in enumerate(VALUES):
        rows += [f'    movabsq ${value},%r11',
            f'    cmpq %r11,owner_v7_incoming_gprs+{index * 8}(%rip)', '    jne owner_v7_failure']
    rows += ['.global owner_v7_control_stack_admitted', 'owner_v7_control_stack_admitted:',
        '    pushfq', '    popq %rax', '    movq %rax,owner_v7_incoming_flags(%rip)',
        '    testq $0x600,%rax', '    jne owner_v7_failure', "    movb $'H',%al", '    outb %al,$0xe9']
    if case == 'live-frame-root':
        rows += ['    leaq task1_stack_top-160(%rip),%rax', '    movq %rax,task1_frame(%rip)']
    rows += ['    leaq owner_registration(%rip),%rsi', '    leaq owner_v7_gate_registration(%rip),%rdi',
        '    movl $10,%ecx', '    rep movsq', '    movq owner_epoch(%rip),%rax',
        '    movq %rax,owner_v7_gate_epoch(%rip)', '    leaq task0_frame(%rip),%rsi',
        '    leaq owner_v7_gate_triad(%rip),%rdi', '    movl $3,%ecx', '    rep movsq']
    for row in final_calls(case):
        rows += call_assembly(row, repository)
        if row['name'] == 'reclaim' and case == 'native':
            rows += ["    movb $'S',%al", '    outb %al,$0xe9', f'    movl ${PAUSE_COUNT},%ecx',
                '.global owner_v7_scrub_pause,owner_v7_scrub_pause_end', 'owner_v7_scrub_pause:',
                '    pause', '    subq $1,%rcx', '    jne owner_v7_scrub_pause', 'owner_v7_scrub_pause_end:']
        if row['name'].startswith('reuse_'):
            index = int(row['name'].removeprefix('reuse_'))
            rows += [f'    leaq owner_v7_pool+{index * 4096}(%rip),%rdi',
                '    movl $512,%ecx', f'    movabsq ${REUSED},%rax', '    rep stosq']
    marker = {'native': 'P', 'wrong-generation': 'N', 'live-frame-root': 'R', 'old-stack-target': 'F'}[case]
    rows += ['    jmp owner_v7_done', '.global owner_v7_done,owner_v7_halt', 'owner_v7_done:',
        f"    movb $'{marker}',%al", '    outb %al,$0xe9', 'owner_v7_halt:', '    hlt', '    jmp owner_v7_halt',
        '.global owner_v7_alias_refused,owner_v7_alias_halt', 'owner_v7_alias_refused:',
        '    cli', "    movb $'X',%al", '    outb %al,$0xe9', 'owner_v7_alias_halt:',
        '    hlt', '    jmp owner_v7_alias_halt', '.global owner_v7_failure,owner_v7_failure_halt',
        'owner_v7_failure:', '    cli', "    movb $'F',%al", '    outb %al,$0xe9',
        'owner_v7_failure_halt:', '    hlt', '    jmp owner_v7_failure_halt',
        '.section .rodata.owner_v7,"a",@progbits', '.balign 16',
        'owner_v7_restore_guard_lo: .quad 0x123456780badcafe,0', '.global owner_v7_restore_frame',
        'owner_v7_restore_frame:', '    .quad ' + ','.join(str(v) for v in VALUES),
        '    .quad owner_v7_control_entry,24,2,' +
            ('task0_stack_top' if case == 'old-stack-target' else 'owner_v7_control_stack_top') + ',16',
        'owner_v7_restore_frame_end:', 'owner_v7_restore_guard_hi: .quad 0x87654321c001d00d,0',
        '.section .bss.owner_v7_slab,"aw",@nobits', '.balign 4096', '.global owner_v7_slab',
        'owner_v7_slab: .skip 3584', '.global owner_v7_ledger', 'owner_v7_ledger: .skip 512',
        '    .skip 40960', '.section .bss.owner_v7_pool,"aw",@nobits', '.balign 4096',
        '.global owner_v7_pool,task0_stack,task0_stack_top,task1_stack,task1_stack_top',
        'owner_v7_pool:', 'task0_stack: .skip 16384', 'task0_stack_top: .skip 4096',
        'task1_stack: .skip 16384', 'task1_stack_top: .skip 4096', '    .skip 221184',
        'owner_v7_pool_end:', '.section .bss.owner_v7_boot,"aw",@nobits', '.balign 16',
        'owner_v7_boot_stack: .skip 65536', 'owner_v7_boot_stack_top: .skip 16',
        '.section .bss.owner_v7_control,"aw",@nobits', '.balign 16',
        'owner_v7_control_stack: .skip 65536', 'owner_v7_control_stack_top: .skip 16',
        '.section .bss.owner_v7_observer,"aw",@nobits', '.balign 16',
        'owner_v7_observer:','owner_v7_initial_ledger: .skip 512',
        'owner_v7_incoming_gprs: .skip 120', 'owner_v7_incoming_rsp: .skip 8',
        'owner_v7_incoming_flags: .skip 8', 'owner_v7_gate_registration: .skip 80',
        'owner_v7_gate_epoch: .skip 8', 'owner_v7_gate_triad: .skip 24']
    for row in boot_calls() + final_calls(case):
        stem = 'owner_v7_' + row['name']
        rows += [stem + '_result: .skip 8', stem + '_ledger: .skip 512']
    rows += ['owner_v7_observer_end:']
    return text + '\n'.join(rows) + '\n'


def source_binding(repository=ROOT):
    repository = Path(repository)
    prior = v6.source_binding(repository)
    generated, changes, normalization = generated_source(repository)
    require((repository / SOURCE).read_text() == generated, 'Native v7 source derivation differs')
    require((repository / FIXTURE).read_text() == fixture_text((repository / v6.FIXTURE).read_text(), repository=repository),
            'Native v7 fixture derivation differs')
    return dict(prior_registration_source=prior, explicit_layout_specializations=changes,
        recycler_normalization=normalization, source=identity(repository / SOURCE),
        fixture=identity(repository / FIXTURE), linker=identity(repository / LINKER),
        source_functions=45, appended_functions=['f41', 'f42', 'f43', 'f44'],
        body_page_indices=list(BODY_PAGES), permanently_owned_guard_pages=list(GUARD_PAGES),
        initial_allocator_generation=1, recycled_allocator_generation=2,
        original_versioned_objects_unchanged_claimed=False, closed_caller_only=True,
        global_alias_revocation_claimed=False, general_smp_reclamation_claimed=False,
        production_default_changed=False)


def shared_providers(repository, compiler, rf_compiler, folder, attempts, tools):
    result = v6.shared_providers(repository, compiler, rf_compiler, folder, attempts, tools)
    for role, source in [('prior_registration', (Path(repository) / v6.SOURCE).read_bytes()),
            ('recycler', alpha.normalize((Path(repository) / RECYCLE).read_text())[0].encode())]:
        result[role] = v6.repeated_native(source, compiler, Path(folder) / role, attempts, {}, tools)
    require(result['prior_registration']['compilations'][0]['object']['sha256'] == v6.OBJECT_SHA256['native'],
            'Frozen registration provider changed')
    return result


def provider_relation(record, shared, tools):
    original = v5.MODULES['test_x86_owner_current_frame_qemu']
    _, old, old_exports = original.native_object(read(shared['prior_registration']['object']))
    _, new, exports = original.native_object(read(record['object']))
    require(new['data'][:v6.OLD_CORE] == old['data'][:v6.OLD_CORE] and
            sha(new['data'][:v6.OLD_CORE]) == v6.OLD_CORE_SHA256, 'Original 38-function native core changed')
    prior_core = min(row['value'] for row in old_exports.values())
    wanted = bytearray(old['data'][:prior_core]); changes = []
    for before, after, count in [(65536, TOP1 - 160, 2), (49296, TOP0, 1), (65696, TOP1, 1)]:
        old_bytes, new_bytes = struct.pack('<Q', before), struct.pack('<Q', after)
        found = [m.start() for m in re.finditer(re.escape(old_bytes), bytes(wanted))
                 if m.start() >= v6.OLD_CORE]
        require(len(found) == count, 'Qualified native immediate inventory changed')
        for at in found:
            require(wanted[at-2:at] in (b'\x48\xb8', b'\x48\xb9', b'\x48\xba', b'\x48\xbb'),
                    'Changed native layout constant is not an admitted MOVABS immediate')
            wanted[at:at+8] = new_bytes; changes.append(dict(offset=at, old=before, new=after))
    require(new['data'][:prior_core] == wanted, 'Registration private core changed outside four exact immediates')
    _, recycled, recycle_exports = original.native_object(read(shared['recycler']['object']))
    end = min(row['value'] for row in recycle_exports.values())
    require(sha(recycled['data']) == 'ddbe56f128f464b5646db1610afe202a4be1573e67d988a20bf144551e8b2e13' and
            new['data'][prior_core:prior_core+end] == recycled['data'][:end],
            'Appended recycler is not the complete unchanged native private body')
    return dict(unchanged_original_private_bytes=v6.OLD_CORE,
        specialized_registration_private_bytes=prior_core, exact_immediate_changes=sorted(changes,key=lambda r:r['offset']),
        frozen_recycler_private_offset=prior_core, frozen_recycler_private_bytes=end,
        frozen_recycler_private_sha256=sha(recycled['data'][:end]),
        whole_combined_object_sha256=record['compilations'][0]['object']['sha256'],
        whole_combined_text_sha256=sha(new['data']), whole_combined_text_bytes=new['size'])


def build_case(repository, case, compiler, shared, folder, attempts, tools):
    repository, folder = Path(repository), Path(folder); folder.mkdir()
    source = (repository / SOURCE).read_bytes()
    owner = v6.repeated_native(source, compiler, folder / 'owner', attempts, aliases(repository), tools)
    if OBJECT_SHA256 is not None:
        require(owner['compilations'][0]['object']['sha256'] == OBJECT_SHA256, 'Qualified complete v7 object changed')
    relation = provider_relation(owner, shared, tools)
    fixture = folder / 'observer.S'; fixture.write_text(fixture_text((repository / v6.FIXTURE).read_text(), case, repository))
    obj, guest, image = (folder / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
    providers = {k: shared[k] for k in ('schedule', 'restore', 'irq')}; providers['owner'] = owner
    commands = [v6.run([tools['cc']['path'], '-m64', '-c', '-nostdlib', '-fno-pie', fixture, '-o', obj], folder, 'assemble'),
        v6.run([tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T',
            repository / LINKER, '-o', guest, obj,
            *[providers[k]['object']['path'] for k in ('schedule', 'restore', 'irq', 'owner')]], folder, 'link'),
        v6.run([tools['objcopy']['path'], '-O', 'elf32-i386', guest, image], folder, 'elf32')]
    binding = image_binding(guest, image, obj, providers, repository, tools, case)
    return dict(case=case, fixture=identity(fixture), observer=identity(obj), guest=identity(guest),
        image=identity(image), providers=providers, commands=commands, binding=binding, provider_relation=relation)


def interval_binding(symbols):
    s, base = symbols, symbols['pml4']
    offsets = {'owner_v7_slab':FS_OFFSET, 'owner_v7_ledger':FS_OFFSET+3584,
        'owner_v7_pool':POOL_OFFSET, 'task0_stack':POOL_OFFSET, 'task0_stack_top':TOP0,
        'task1_stack':POOL_OFFSET+5*4096, 'task1_stack_top':TOP1, 'owner_v7_pool_end':831488,
        'owner_v7_boot_stack':BOOT_BOTTOM, 'owner_v7_boot_stack_top':BOOT_TOP,
        'owner_v7_control_stack':CONTROL_BOTTOM, 'owner_v7_control_stack_top':CONTROL_TOP,
        'owner_v7_observer':OBSERVER_OFFSET, 'owner_v7_legacy_task0_stack':32912,
        'owner_v7_legacy_task0_stack_top':49296, 'owner_v7_legacy_task1_stack':49312,
        'owner_v7_legacy_task1_stack_top':65696}
    require(all(s[n]-base == v for n,v in offsets.items()), 'Fixed owned-stack physical layout differs')
    ranges = [('retained_original_bss', base, s['owner_v7_old_bss_end']),
        ('native_slab',s['owner_v7_slab'],s['owner_v7_pool']),
        ('owned_pool',s['owner_v7_pool'],s['owner_v7_pool_end']),
        ('permanent_boot_stack',s['owner_v7_boot_stack'],s['owner_v7_boot_stack_top']+16),
        ('permanent_reclaim_stack',s['owner_v7_control_stack'],s['owner_v7_control_stack_top']+16),
        ('new_observations',s['owner_v7_observer'],s['owner_v7_observer_end'])]
    require(all(base <= a < b <= s['__bss_end'] for _,a,b in ranges) and
            all(x[2] <= y[1] for x,y in zip(ranges,ranges[1:])) and
            s['owner_v7_observer_end'] == s['__bss_end'] and
            s['owner_v7_slab'] <= 1789952 and s['owner_v7_slab']%4096 == 0,
            'Complete physical arenas overlap or leave admitted memory')
    require(s['owner_v7_old_bss_end'] == s['owner_v6_quiet_predicate_state']+128,
            'Retained original and v6 observation storage is not complete')
    return dict(ranges=[dict(role=n,start=a,end=b,bytes=b-a) for n,a,b in ranges],
        relative_offsets=offsets, all_arenas_pairwise_disjoint=True,
        legacy_stack_placeholders=[dict(start=s[f'owner_v7_legacy_task{t}_stack'],bytes=16392) for t in (0,1)],
        owned_body_pages=[dict(index=i,address=s['owner_v7_pool']+i*4096,bytes=4096) for i in BODY_PAGES],
        permanently_owned_guard_pages=[dict(index=i,address=s['owner_v7_pool']+i*4096,bytes=4096) for i in GUARD_PAGES])


def image_binding(guest, image, observer, providers, repository, tools, case):
    with patch.object(v5, 'image_binding', parent_image_binding):
        old = v6.image_binding(guest, image, observer, providers, repository, tools, 'native')
    old['registration_points'] = dict(old['points'])
    s, points = old['symbols'], dict(old['points'])
    original = v5.MODULES['test_x86_owner_current_frame_qemu']
    elf = v5.MODULES['virtio_blk_legacy_support'].elf
    obj = elf(Path(guest).read_bytes()); decoded = original.decoded_rows(guest, tools)
    def point(name, address):
        found = [k for k,v in points.items() if v == address]
        if found: return found[0]
        points[name] = address; return name
    direct = []
    for phase, calls in [('boot',boot_calls()),('final',final_calls(case))]:
        for row in calls:
            stem = 'owner_v7_' + row['name']; at = s[stem+'_call']
            code, op, _ = decoded[at]; target = s[aliases(repository)[row['function']]]
            require(op in ('call','callq') and len(code)==5 and code[0]==0xe8 and
                at+5+int.from_bytes(code[1:],'little',signed=True)==target and s[stem+'_return']==at+5,
                'New actual direct native call differs: '+row['name'])
            entry = point('v7-'+row['function']+'-enter', target)
            point('v7-'+row['name']+'-call', at); point('v7-'+row['name']+'-return', at+5)
            direct.append(dict(row,phase=phase,address=at,return_address=at+5,target=target,hex=code.hex(),entry_point=entry))
    wrappers = {}
    for fn in ('f41','f42','f43'):
        name = aliases(repository)[fn]; public = old['native']['owner']['exports'][name]
        start, end = public['address'],public['address']+public['bytes']
        calls = [(a,r[0]) for a,r in decoded.items() if start<=a<end and r[1] in ('call','callq')]
        require(len(calls)==1 and calls[0][1][0]==0xe8, 'New public wrapper must enter one native body')
        at, code = calls[0]; body = at+5+int.from_bytes(code[1:],'little',signed=True)
        require(old['native']['owner']['address']+v6.OLD_CORE<body<start, 'New private body leaves complete object')
        point('v7-'+fn+'-body', body)
        wrappers[fn] = dict(public=start,body=body,private_call=at,private_return=at+5)
    for label,symbol in [('v7-boot-done','owner_v7_boot_done'),('v7-restore-call','owner_v7_restore_call'),
        ('v7-unexpected-return','owner_v7_unexpected_return'),('v7-control-entry','owner_v7_control_entry'),
        ('v7-done','owner_v7_done'),('v7-alias-refused','owner_v7_alias_refused'),('v7-failure','owner_v7_failure')]:
        point(label,s[symbol])
    at = s['owner_v7_restore_call']; code,op,_ = decoded[at]
    require(op in ('call','callq') and len(code)==5 and code[0]==0xe8 and
        at+5+int.from_bytes(code[1:],'little',signed=True)==s['hia_restore_frame'] and
        at+5==s['owner_v7_unexpected_return'], 'Reclaim handoff does not call the whole qualified restore')
    rsp = s['task0_stack_top'] if case=='old-stack-target' else s['owner_v7_control_stack_top']
    frame = struct.pack('<20Q',*VALUES,s['owner_v7_control_entry'],24,2,rsp,16)
    require(v5.bytes_at(obj,s['owner_v7_restore_frame'],160)==frame and
        s['owner_v7_restore_frame_end']-s['owner_v7_restore_frame']==160 and
        s['owner_v7_restore_frame']%16==0 and
        v5.bytes_at(obj,s['owner_v7_restore_guard_lo'],16)==struct.pack('<2Q',0x123456780badcafe,0) and
        v5.bytes_at(obj,s['owner_v7_restore_guard_hi'],16)==struct.pack('<2Q',0x87654321c001d00d,0),
        'Complete immutable independent reclamation frame differs')
    entry = control_entry_binding(obj,decoded,s)
    pause = {}
    for phase in ('pre', 'scrub') if case=='native' else ('pre',):
        start,end = s['owner_v7_'+phase+'_pause'],s['owner_v7_'+phase+'_pause_end']
        raw = v5.bytes_at(obj,start,end-start)
        require(raw==bytes.fromhex('f3904883e90175f8') and
            v5.bytes_at(obj,start-5,5)==b'\xb9'+struct.pack('<I',PAUSE_COUNT),
            'Actual finite pause window differs')
        pause[phase] = dict(start=start,end=end,bytes=end-start,hex=raw.hex(),iterations=PAUSE_COUNT)
    old.update(points=points,v7_case=case,v7_calls=direct,v7_wrappers=wrappers,
        physical_layout=interval_binding(s),v7_control_entry=entry,
        v7_restore_frame=dict(address=s['owner_v7_restore_frame'],bytes=160,hex=frame.hex(),sha256=sha(frame)),
        v7_restore_call=dict(address=at,return_address=at+5,target=s['hia_restore_frame'],hex=code.hex()),
        v7_pause_windows=pause,v7_source_derivation=source_binding(repository))
    return old


def control_entry_binding(image, decoded, symbols):
    start = symbols['owner_v7_control_entry']; at = start
    end = symbols['owner_v7_control_stack_admitted']
    numbers = (15,14,13,12,11,10,9,8,5,7,6,2,1,3,0,4)
    for index, number in enumerate(numbers):
        raw = v5.bytes_at(image,at,7)
        wanted = symbols['owner_v7_incoming_gprs']+index*8 if index<15 else symbols['owner_v7_incoming_rsp']
        require(raw[:3]==bytes((0x48|(4 if number>=8 else 0),0x89,(number&7)*8+5)) and
            at+7+struct.unpack_from('<i',raw,3)[0]==wanted, 'Incoming reclamation registers are not captured before clobber')
        at += 7
    rows = [(a,op,args) for a,(_,op,args) in decoded.items() if start<=a<end]
    require(rows and all(op in ('mov','movabs','lea','cmp','cmpq','jne') for _,op,_ in rows),
            'Pre-admission control entry touches the stack or uses an unexpected operation')
    for _,op,args in rows:
        require(not re.search(r'\([^)]*%(?:rsp|rbp)[^)]*\)',args),'Pre-admission accesses incoming stack memory')
        if op not in ('cmp','cmpq'):
            require(not re.search(r',%(?:rsp|esp|sp|rbp|ebp|bp)$',args),'Pre-admission changes an execution stack root')
        if op=='jne':require(int(args.split()[0],16) in (symbols['owner_v7_alias_refused'],symbols['owner_v7_failure']),
                            'Pre-admission branch leaves refusal path')
    raw = v5.bytes_at(image,at,7)
    require(raw[:3]==bytes.fromhex('4c8d1d') and at+7+struct.unpack_from('<i',raw,3)[0]==symbols['owner_v7_control_stack_top'] and
        decoded[at+7][1:] == ('cmp','%r11,%rsp') and decoded[at+10][1]=='jne' and
        int(decoded[at+10][2].split()[0],16)==symbols['owner_v7_alias_refused'] and
        v5.bytes_at(image,end,1)==b'\x9c', 'First actual stack use is not gated by exact disjoint RSP')
    return dict(start=start,end=end,bytes=end-start,sha256=sha(v5.bytes_at(image,start,end-start)),
        actual_gprs_captured_before_stack_use=15,actual_rsp_captured_before_stack_use=True,
        old_stack_execution_roots_rejected=True)


def kernel_context(cpu, text, symbols, final_cpu, allowed_gs, low, high, *, halted=False):
    irq = v5.MODULES['x86_owner_current_frame_guest_evidence']
    fourth = v5.MODULES['x86_owner_terminal_teardown_evidence_v4']
    require((cpu['cpl'],cpu['cs'],cpu['ss'],cpu['smm'],cpu['hlt'])==(0,24,16,0,int(halted)) and
        not cpu['rfl'] & 0x600 and cpu['cr0'] & 0x80010001==0x80010001 and
        cpu['cr2']==0 and cpu['cr3']==symbols['pml4'] and cpu['cr4']==0x20 and cpu['efer']==0x500 and
        all(cpu[k]==final_cpu[k] for k in irq.CONTROL_FIELDS) and cpu['gs_base'] in allowed_gs and
        low<=cpu['rsp']<=high, 'Native lifetime execution left its admitted CPU/stack context')
    fs = re.findall(r'^FS\s*=[0-9a-f]+\s+([0-9a-f]+)\b',text,re.M|re.I)
    require(len(fs)==1 and int(fs[0],16)==symbols['owner_v7_slab'], 'Actual FS owner arena changed')
    if low==symbols['owner_v7_control_stack']+8:
        require(fourth.idtr_state(text)==dict(base=symbols['idt'],limit=4095),'Reclaim execution changed IDTR')


def execution(raw, binding, pre_cpu):
    irq = v5.MODULES['x86_owner_current_frame_guest_evidence']
    first = v5.MODULES['x86_owner_terminal_evidence']
    second = v5.MODULES['x86_owner_terminal_release_evidence_v2']
    fifth = v5.MODULES['x86_owner_terminal_restore_evidence_v5']
    s, points, case = binding['symbols'],binding['points'],binding['v7_case']
    text, icount = first.icount_retries(raw.decode(),points)
    observed, skipped, all_traces = second.records(text,points)
    names = [r['boundary'] for r in observed]
    require(not set(names)&{'v7-failure','v7-unexpected-return','restore-private-return','v6-failure'},
            'Actual native lifetime execution failed or returned from restore')
    require(names.count('v7-boot-done')==names.count('v7-restore-call')==names.count('v7-control-entry')==1,
            'Native ownership boot or reclamation handoff was missing/repeated')
    boot_end = names.index('v7-boot-done')
    boot = observed[:boot_end+1]
    handoff_at = names.index('v7-restore-call')
    require(boot_end<handoff_at and not irq.EVENT.search(text[:boot[-1]['raw_end']]),
            'Native initial ownership was interrupted or came after the task lifecycle')
    private = fifth.INTERNAL_POINTS | {'v6-retire-body','v7-f41-body','v7-f42-body','v7-f43-body'}
    transactions = []
    def admit_calls(rows, specification, phase):
        at = 0; top = s['owner_v7_boot_stack_top' if phase=='boot' else 'owner_v7_control_stack_top']
        low = s['owner_v7_boot_stack' if phase=='boot' else 'owner_v7_control_stack']+8
        for call in specification:
            name=call['name']; begin,end='v7-'+name+'-call','v7-'+name+'-return'
            require(at<len(rows) and rows[at]['boundary']==begin,'Missing/reordered actual lifetime call: '+name)
            stop=at+1
            while stop<len(rows) and rows[stop]['boundary']!=end:stop+=1
            group=rows[at:stop+1]
            require(stop<len(rows) and len(group)>=3 and group[1]['boundary']==call['entry_point'] and
                    all(r['boundary'] in private for r in group[2:-1]), 'Unaccounted lifetime native call: '+name)
            caller,public,returned=(group[i]['cpu'] for i in (0,1,-1))
            args=[v6.argument(x,s) for x in call['args']]
            require(tuple(public[r] for r in ('rdi','rsi','rdx','rcx','r8','r9')[:len(args)])==tuple(args) and
                caller['rsp']==returned['rsp']==top and public['rsp']==top-8 and
                all(caller[r]==public[r] for r in GPRS) and caller['rfl']==public['rfl'] and
                returned['rax']==call['result'] and
                all(caller[r]==returned[r] for r in ('rbx','rbp','r12','r13','r14','r15')),
                'Actual lifetime native ABI/result differs: '+name)
            if phase=='boot': allowed={s['owner_v7_slab']}
            elif name=='reclaim' and case=='native': allowed={s['owner_v7_slab'],s['irq_dispatch_slot']}
            else: allowed={s['owner_v7_slab'] if case=='native' else s['irq_dispatch_slot']}
            for row in group:
                kernel_context(row['cpu'],text[row['log_offset']:row['raw_end']],s,pre_cpu,allowed,low,top)
            body_counts={fn:sum(r['boundary']=='v7-'+fn+'-body' for r in group) for fn in ('f41','f42','f43')}
            require(body_counts['f42']==int(call['function']=='f42') and body_counts['f43']==int(call['function']=='f43') and
                body_counts['f41']==(16 if call['function']=='f43' and case=='native' else int(call['function']=='f41')),
                'Actual native bootstrap/recycler/gate body count differs: '+name)
            transactions.append(dict(name=name,function=call['function'],phase=phase,args=args,
                result=returned['rax'],body_counts=body_counts,rows=group))
            at=stop+1
        require(at==len(rows),'Unaccounted lifetime transaction suffix')
    admit_calls(boot[:-1],[r for r in binding['v7_calls'] if r['phase']=='boot'],'boot')
    require(boot[-1]['cpu']['rsp']==s['owner_v7_boot_stack_top'],'Boot ownership changed continuation stack')
    # Independently checked boot records are partitioned from the actual log;
    # the complete original IRQ/IRET and registration prefix is replayed intact.
    boot_spans=[(r['log_offset'],r['raw_end']) for r in all_traces if r['log_offset']<boot[-1]['raw_end']]
    prior_text=second.without(text[:observed[handoff_at]['log_offset']],boot_spans)
    registration_binding=dict(binding,points=binding['registration_points'])
    prior=v6.execution(prior_text.encode(),registration_binding,pre_cpu)
    remaining=observed[handoff_at:]
    require([r['boundary'] for r in remaining[:6]]==['v7-restore-call','restore-enter','restore-body-enter',
        'restore-flags-check','restore-pivot','v7-control-entry'],'Independent permanent-control restore chain differs')
    require(not irq.EVENT.search(text[remaining[0]['log_offset']:]),'Interrupt/exception after lifetime handoff')
    transfer=fifth.native_geometry(remaining[1:5],s['owner_v7_restore_frame'],2,s,pre_cpu,text)
    caller,public,entry=remaining[0]['cpu'],remaining[1]['cpu'],remaining[5]['cpu']
    require(caller['rsp']==transfer['reserved_rsp']==s['owner_terminal_control_stack_top'] and
        all(caller[r]==public[r] for r in GPRS) and caller['rfl']==public['rfl'],
        'Second nonreturning restore did not leave the permanent control0 stack')
    for row in remaining[:5]:
        kernel_context(row['cpu'],text[row['log_offset']:row['raw_end']],s,pre_cpu,{s['irq_dispatch_slot']},
            s['owner_terminal_control_stack']+8,s['owner_terminal_control_stack_top'])
    wanted_rsp=s['task0_stack_top'] if case=='old-stack-target' else s['owner_v7_control_stack_top']
    require(entry['rsp']==wanted_rsp and entry['rfl']==2 and all(entry[r]==v for r,v in zip(GPRS,VALUES)),
            'Independent native restore lost incoming GPRs/RSP/RFLAGS')
    irq.kernel_cpu(entry,s,interrupts=False)
    kernel_context(entry,text[remaining[5]['log_offset']:remaining[5]['raw_end']],s,pre_cpu,
        {s['irq_dispatch_slot']},s['task0_stack' if case=='old-stack-target' else 'owner_v7_control_stack']+8,
        wanted_rsp)
    live_values=[entry[r] for r in GPRS]+[entry['rsp']]
    old_ranges=[(s['task0_stack'],s['task0_stack_top']),(s['task1_stack'],s['task1_stack_top'])]
    no_old_roots=all(not any(a<=value<=b for a,b in old_ranges) for value in live_values)
    if case=='old-stack-target':
        require(not no_old_roots and [r['boundary'] for r in remaining[6:]]==['v7-alias-refused'] and
                remaining[6]['cpu']['rsp']==s['task0_stack_top'],'Wrong return stack reached any allocator operation')
    else:
        require(no_old_roots and entry['rbp']==0 and remaining[-1]['boundary']=='v7-done',
                'An incoming old-stack execution root survived reclamation admission')
        admit_calls(remaining[6:-1],[r for r in binding['v7_calls'] if r['phase']=='final'],'final')
        require(remaining[-1]['cpu']['rsp']==s['owner_v7_control_stack_top'] and remaining[-1]['cpu']['rbp']==0,
                'Final current execution stack/frame chain leaves control1')
    transfer.update(caller=remaining[0],control_entry=remaining[5],
        expected_permanent_stack_writes=fifth.old_stack_writes(transfer,
            dict(binding['internal_calls']['restore'],caller_call=binding['v7_restore_call'])),
        nonreturning_provider_complete=True,current_gpr_count_checked=15,
        no_incoming_old_body_execution_root=no_old_roots,independent_control_stack_reached=case!='old-stack-target')
    return dict(status='PASS',registration=prior,transactions=transactions,native_reclaim_handoff=transfer,
        actual_boot_native_calls=len(boot_calls()),actual_reclaim_phase_native_calls=len(final_calls(case)),
        actual_native_recycler_body_calls=sum(r['body_counts']['f41'] for r in transactions),
        actual_hardware_irqs=8,actual_hia_restore_transfers=3,
        complete_irq_iret_registration_prefix_validated=True,raw_trace_sha256=sha(raw),
        normalized_trace_sha256=sha(text.encode()),retained_registration_trace_sha256=sha(prior_text.encode()),
        unexecuted_icount_notifications=icount,unexecuted_stopped_notifications=skipped,
        global_alias_revocation_claimed=False,closed_caller_only=True)


def snapshot_bytes(snapshot, binding, phase):
    irq = v5.MODULES['x86_owner_current_frame_guest_evidence']
    fourth = v5.MODULES['x86_owner_terminal_teardown_evidence_v4']
    s,case=binding['symbols'],binding['v7_case']
    cpu=irq.cpu_state(snapshot['cpu_text'])
    require(snapshot.get('phase')==phase and cpu==snapshot['cpu'] and
        [r['name'] for r in snapshot['dumps']]==['image','bss'], 'Actual phase snapshot inventory differs')
    if phase in ('pre','scrub'):
        window=binding['v7_pause_windows'][phase]
        require(cpu['hlt']==0 and window['start']<=cpu['rip']<window['end'] and
            0<=cpu['rcx']<=PAUSE_COUNT and
            cpu['rsp']==s['owner_terminal_control_stack_top' if phase=='pre' else 'owner_v7_control_stack_top'],
            'Missed actual '+phase+' pause window; final-state inference is forbidden')
        allowed={s['irq_dispatch_slot'] if phase=='pre' else s['owner_v7_slab']}
        low=s['owner_terminal_control_stack' if phase=='pre' else 'owner_v7_control_stack']+8
        high=s['owner_terminal_control_stack_top' if phase=='pre' else 'owner_v7_control_stack_top']
        kernel_context(cpu,snapshot['cpu_text'],s,cpu,allowed,low,high)
    else:
        wrong=case=='old-stack-target'
        require(cpu['hlt']==1 and cpu['rip']==s['owner_v7_alias_halt' if wrong else 'owner_v7_halt']+1 and
            cpu['rsp']==s['task0_stack_top' if wrong else 'owner_v7_control_stack_top'] and cpu['rbp']==0 and
            not cpu['rfl']&0x600 and cpu['gs_base']==s['owner_v7_slab' if case=='native' else 'irq_dispatch_slot'],
            'Final CPU did not stop at the exact admitted/refused lifetime endpoint')
        kernel_context(cpu,snapshot['cpu_text'],s,cpu,
            {s['owner_v7_slab' if case=='native' else 'irq_dispatch_slot']},
            s['task0_stack' if wrong else 'owner_v7_control_stack']+8,
            s['task0_stack_top' if wrong else 'owner_v7_control_stack_top'],halted=True)
    require(fourth.idtr_state(snapshot['cpu_text'])==dict(base=s['idt'],limit=4095), 'Physical phase IDTR changed')
    masks=re.findall(r'pic[01]:[^\r\n]*\bimr=([0-9a-f]+)',snapshot['pic_text'],re.I)
    require(len(masks)==2 and all(int(v,16)==255 for v in masks),'Physical phase PIC is not masked')
    values=[]
    for row,(name,address,size) in zip(snapshot['dumps'],[
            ('image',s['__kernel_start'],s['__bss_start']-s['__kernel_start']),
            ('bss',s['__bss_start'],s['__bss_end']-s['__bss_start'])],strict=True):
        raw=read(row['file'])
        require((row['name'],row['address'],row['bytes'],len(raw))==(name,address,size,size),
                'Actual phase physical dump extent changed')
        values.append(raw)
    image,bss=values
    for section in binding['immutable_sections']:
        at=section['address']-s['__kernel_start']
        require(image[at:at+section['bytes']]==irq.loaded_section_bytes(section,s),
                'Loaded whole immutable native/caller bytes changed during '+phase)
    return bss


def ledger_states(case):
    ledger=[1024]*64; states={}
    for row in boot_calls():
        name=row['name']
        if name.startswith('claim_') and name!='claim_again':ledger[int(name.removeprefix('claim_'))]=1025
        states[name]=list(ledger)
    for row in final_calls(case):
        name=row['name']
        if name=='reclaim' and case=='native':
            for i in BODY_PAGES:ledger[i]=2048
        if name.startswith('reuse_'):ledger[int(name.removeprefix('reuse_'))]=2049
        states[name]=list(ledger)
    return states


def observer_bytes(binding, phase):
    s,case=binding['symbols'],binding['v7_case']
    start,end=s['owner_v7_observer'],s['owner_v7_observer_end']
    expected=bytearray(end-start); intervals=[]
    def put(name,raw):
        address=s[name];at=address-start
        require(0<=at and at+len(raw)<=len(expected), 'Observer field leaves declared storage')
        require(all(at+len(raw)<=a or b<=at for a,b in intervals),'Observer fields overlap')
        intervals.append((at,at+len(raw)));expected[at:at+len(raw)]=raw
    states=ledger_states(case)
    rows=boot_calls()
    if phase!='pre':
        put('owner_v7_incoming_gprs',struct.pack('<15Q',*VALUES))
        put('owner_v7_incoming_rsp',struct.pack('<Q',s['task0_stack_top' if case=='old-stack-target' else 'owner_v7_control_stack_top']))
        if case!='old-stack-target':
            put('owner_v7_incoming_flags',struct.pack('<Q',0x46))
            put('owner_v7_gate_registration',struct.pack('<Q',v6.TOMBSTONE)+bytes(72))
            put('owner_v7_gate_epoch',struct.pack('<Q',v6.EXHAUSTED))
            put('owner_v7_gate_triad',struct.pack('<3Q',0,s['task1_stack_top']-160 if case=='live-frame-root' else 0,8))
            rows+=final_calls(case)[:1] if phase=='scrub' else final_calls(case)
    for row in rows:
        stem='owner_v7_'+row['name']
        put(stem+'_result',struct.pack('<Q',row['result']))
        put(stem+'_ledger',struct.pack('<64Q',*states[row['name']]))
    return bytes(expected)


def physical(snapshots, binding, executed):
    s,case=binding['symbols'],binding['v7_case']
    phases=['pre','scrub','final'] if case=='native' else ['pre','final']
    require(len(snapshots)==len(phases),'Required genuine lifetime snapshots are missing')
    data={phase:snapshot_bytes(snapshot,binding,phase) for phase,snapshot in zip(phases,snapshots,strict=True)}
    control_fields=v5.MODULES['x86_owner_current_frame_guest_evidence'].CONTROL_FIELDS
    require(all(snapshot['cpu'][key]==snapshots[0]['cpu'][key]
        for snapshot in snapshots for key in control_fields),'Physical phase control registers differ from actual pre-reclaim CPU')
    previous=registration_physical(snapshots[0],binding,executed['registration'])
    base=s['pml4'];pre=data['pre'];final=data['final']
    def get(raw,name,count=8):
        address=s[name] if isinstance(name,str) else name;at=address-base
        require(0<=at and at+count<=len(raw),'Physical lifetime read leaves the bound arena')
        return raw[at:at+count]
    def put(raw,name,contents):
        address=s[name] if isinstance(name,str) else name;at=address-base
        require(0<=at and at+len(contents)<=len(raw),'Physical lifetime patch leaves the bound arena')
        raw[at:at+len(contents)]=contents
    initial=[1025 if i<10 else 1024 for i in range(64)]
    require(get(pre,'owner_v7_ledger',512)==struct.pack('<64Q',*initial),
            'All ten task/guard pages were not actually claimed before the real task lifecycle')
    require(get(pre,'owner_v7_slab',3584)==bytes(3584) and
        get(pre,s['owner_v7_ledger']+512,40960)==bytes(40960), 'Native slab changed outside complete owner ledger')
    for phase,raw in data.items():
        require(get(raw,'owner_v7_observer',s['owner_v7_observer_end']-s['owner_v7_observer'])==observer_bytes(binding,phase),
                'Exact native ownership input/output ledger or lifetime observation differs in '+phase)
        for task in (0,1):
            require(get(raw,f'owner_v7_legacy_task{task}_stack',16392)==bytes(16392),
                    'Retained original task placeholder was used or changed')
        for name in ('owner_v7_boot_stack','owner_v7_control_stack'):
            require(get(raw,name)==struct.pack('<Q',0x123456780badcafe) and
                get(raw,name+'_top',16)==struct.pack('<2Q',0x87654321c001d00d,0),
                'Permanent stack guard changed during '+phase)
        for index in GUARD_PAGES:
            require(get(raw,s['owner_v7_pool']+index*4096,4096)==struct.pack('<Q',0x23456789)+bytes(4088),
                    'Permanently owned stack high-guard page changed')
        require(get(raw,s['owner_v7_pool']+10*4096,54*4096)==bytes(54*4096),
                'An unrelated owner-pool page changed')
    require(get(pre,s['owner_v7_control_stack']+8,65528)==bytes(65528),
            'Independent permanent control1 stack retained a preexisting return record')
    # Every byte in every gap is bound. No hidden observer or arena can be
    # smuggled between the retained old BSS, ledger, pool, or permanent stacks.
    ranges=binding['physical_layout']['ranges']
    for left,right in zip(ranges,ranges[1:]):
        count=right['start']-left['end']
        require(get(pre,left['end'],count)==bytes(count),'Unassigned BSS gap contains hidden state')
    expected=bytearray(pre)
    writes=executed['native_reclaim_handoff']['expected_permanent_stack_writes']
    require(len(writes)==8 and len({w['address'] for w in writes})==8,'Permanent control0 restore write inventory differs')
    for row in writes:
        require(s['owner_terminal_control_stack']+8<=row['address'] and row['address']+8<=s['owner_terminal_control_stack_top'],
                'Second native restore wrote outside permanent control0')
        put(expected,row['address'],struct.pack('<Q',row['value']))
    if case=='live-frame-root':put(expected,'task1_frame',struct.pack('<Q',s['task1_stack_top']-160))
    final_ledger=list(initial)
    if case=='native':
        scrub=data['scrub'];free=list(initial)
        for index in BODY_PAGES:
            address=s['owner_v7_pool']+index*4096
            require(get(scrub,address,4096)==bytes(4096),'Actual post-recycle page was not scrubbed before reuse')
            require(get(final,address,4096)==struct.pack('<Q',REUSED)*512,'Actual reclaimed page was not reused completely')
            free[index]=2048;final_ledger[index]=2049
            put(expected,address,struct.pack('<Q',REUSED)*512)
        require(get(scrub,'owner_v7_ledger',512)==struct.pack('<64Q',*free),
                'Actual scrub stop did not observe published free generation 2')
        # The same complete unrelated-byte comparison is applied at the true
        # scrub stop; it cannot borrow the later reused-page state.
        scrub_expected=bytearray(pre)
        for row in writes:put(scrub_expected,row['address'],struct.pack('<Q',row['value']))
        for index in BODY_PAGES:put(scrub_expected,s['owner_v7_pool']+index*4096,bytes(4096))
        put(scrub_expected,'owner_v7_ledger',struct.pack('<64Q',*free))
        put(scrub_expected,s['owner_v7_control_stack']+8,get(scrub,s['owner_v7_control_stack']+8,65528))
        put(scrub_expected,'owner_v7_observer',observer_bytes(binding,'scrub'))
        require(scrub==scrub_expected,'Unrelated actual byte changed before page reuse')
    put(expected,'owner_v7_ledger',struct.pack('<64Q',*final_ledger))
    if case!='old-stack-target':
        put(expected,s['owner_v7_control_stack']+8,get(final,s['owner_v7_control_stack']+8,65528))
    put(expected,'owner_v7_observer',observer_bytes(binding,'final'))
    require(final==expected,'Unrelated original/observer/guard/pool byte changed during native reclaim lifecycle')
    # These are the genuine old native CALL records, independently verified at
    # the pre-reclaim stop by the unchanged v5 stack-effects checker.
    old_writes=executed['registration']['prior']['native_restore_handoff']['expected_old_stack_writes']
    require(len(old_writes)==8,'Missing original native old-task CALL/write evidence')
    for row in old_writes:
        require(get(pre,row['address'])==struct.pack('<Q',row['value']),'Original old-stack native record changed before reclaim')
        if case=='native':require(get(data['scrub'],row['address'])==bytes(8), 'Old native return/frame record survived physical scrub')
    return dict(status='PASS',registration_stage=previous,
        actual_pre_reclaim_pause_observed=True,actual_post_scrub_pause_observed=case=='native',
        initial_native_bootstrap_calls=2,initial_native_page_claims=10,initial_claim_duplicate_refused=True,
        current_gprs_before_reclaim_checked=15,independent_control1_initially_empty=True,
        original_retained_placeholder_bytes=32784,permanently_owned_guard_pages=2,
        reclaimed_body_pages=8 if case=='native' else 0,reclaimed_body_bytes=32768 if case=='native' else 0,
        body_pages_reused_at_generation_2=8 if case=='native' else 0,
        stale_generation_claims_refused=8 if case=='native' else 0,
        old_native_return_records_scrubbed=2 if case=='native' else 0,
        final_allocator_ledger=final_ledger,final_scheduler_generation=8,final_epoch=v6.EXHAUSTED,
        retired_roots_preserved=case!='live-frame-root',recreated_root_refused=case=='live-frame-root',
        wrong_generation_refused=case=='wrong-generation',wrong_restore_stack_refused_before_stack_use=case=='old-stack-target',
        complete_bss_bytes_compared=len(pre),permanent_control0_exact_restore_writes=writes,
        phase_bss_sha256={phase:sha(raw) for phase,raw in data.items()},
        closed_caller_physical_reclamation_claimed=case=='native',
        original_unrelocated_v5_task_stacks_released_claimed=False,
        historical_address_observations_remain=True,identity_large_page_mappings_remain=True,
        global_alias_revocation_claimed=False,general_smp_reclamation_claimed=False,production_default_changed=False)



def parent_image_binding(guest, image, observer, providers, repository, tools):
    original = v5.MODULES["test_x86_owner_current_frame_qemu"]
    elf = v5.MODULES["virtio_blk_legacy_support"].elf
    protocol = v5.MODULES["runtime103_qmp_binding"]
    evidence = v5.MODULES["x86_owner_terminal_restore_evidence_v5"]
    source = v5.MODULES["x86_owner_terminal_restore_source_v5"]
    source_report = source_binding(repository)
    a, b = elf(Path(guest).read_bytes()), elf(Path(image).read_bytes())
    require((a["bits"], b["bits"], a["kind"], b["kind"]) == (64, 32, 2, 2), "Terminal ELF forms differ")
    allocated = {n: r for n, r in a["sections"].items() if r["flags"] & 2 and r["size"]}
    other = {n: r for n, r in b["sections"].items() if r["flags"] & 2 and r["size"]}
    require(set(allocated) == set(other) == {".multiboot", ".text", ".rodata", ".bss"},
            "Terminal allocated section universe differs")
    immutable = []
    for name, row in allocated.items():
        require(all(row[k] == other[name][k] for k in ("address", "size", "flags", "type", "data")),
                "Terminal ELF32 and ELF64 bytes differ")
        if row["type"] != 8:
            require(not row["flags"] & 1, "Unexpected writable file-backed terminal section")
            immutable.append(dict(name=name, address=row["address"], bytes=row["size"], hex=row["data"].hex()))
    symbols = {n: r["value"] for n, r in a["symbols"].items()}
    require(symbols == {n: r["value"] for n, r in b["symbols"].items()}, "Terminal ELF symbols differ")
    loads = [r for r in a["segments"] if r["type"] == 1]
    require(len(loads) == 2 and all(r["address"] == r["physical"] for r in loads), "Terminal load geometry differs")
    bss = a["sections"][".bss"]
    symbols.update(__kernel_start=min(r["physical"] for r in loads),
        __kernel_end=max(r["physical"] + r["memory_bytes"] for r in loads),
        __bss_start=bss["address"], __bss_end=bss["address"] + bss["size"])
    require(symbols["__kernel_start"] == 0x100000 and symbols["__kernel_end"] == symbols["__bss_end"] < 0x400000,
            "Terminal image leaves the fixed mapped domain")
    abi = protocol.strict_json((Path(repository) / "compatibility/x86-owner-current-frame-caller-v1-abi.json").read_bytes())
    offsets = dict(abi["source_geometry"]["relative_offsets"])
    offsets.update(task0_stack=POOL_OFFSET, task0_stack_top=TOP0, task1_stack=POOL_OFFSET+5*4096, task1_stack_top=TOP1)
    require(all(symbols[n] - bss["address"] == v for n, v in offsets.items()),
            "Retained BSS offsets or explicitly relocated task stack geometry changed")
    require(symbols["pml4"] == bss["address"] and all(
        symbols[name] - symbols["pml4"] == offset for name, offset in
        {"idt": 16384, "irq_dispatch_slot": 66008, "owner_registration": 66104,
         "owner_epoch": 66200, "active_task": 65896}.items()),
        "HIA route-detachment fixed physical layout differs")
    require(all(symbols[name] - symbols["pml4"] == offset for name, offset in {
        "owner_terminal_v4_scratch_guard_lo": 211280,
        "owner_terminal_v4_scratch_padding": 211288,
        "owner_terminal_v4_idtr_scratch": source.SCRATCH_OFFSET,
        "owner_terminal_v4_scratch_guard_hi": 211312}.items()),
        "Native SIDT scratch does not follow every complete v3 allocation")
    require(source.SCRATCH_OFFSET == 211296 and symbols["owner_terminal_v4_idtr_scratch"] % 16 == 0 and
        v5.bytes_at(a, symbols["owner_terminal_v4_bad_idtr"], 16) == struct.pack("<HQ6x", 4094, symbols["idt"]) and
        v5.bytes_at(a, symbols["idt_ptr"], 10) == struct.pack("<HQ", 4095, symbols["idt"]),
        "SIDT fixture descriptor address/limit stimulus differs")
    require(symbols["owner_terminal_control_stack"] >= bss["address"] + 66280 and
        symbols["owner_terminal_control_stack_top"] - symbols["owner_terminal_control_stack"] == 65536 and
        symbols["owner_terminal_control_stack_top"] % 16 == 0, "Terminal control stack overlaps parent storage")
    require(set(providers) == {"schedule", "restore", "irq", "owner"}, "Terminal provider universe differs")
    code = a["sections"][".text"]
    native, intervals = {}, []
    for name, record in providers.items():
        obj, text, exports = original.native_object(read(record["object"]))
        require(not any(n.startswith(".hia.") for n in obj["sections"]),
                "Terminal provider retains HIA metadata: " + name)
        shifts = {symbols[n] - r["value"] for n, r in exports.items()}
        require(len(shifts) == 1, "Terminal provider exports do not bind a whole object")
        address = shifts.pop()
        require(v5.bytes_at(a, address, text["size"]) == text["data"], "Whole native provider absent: " + name)
        intervals.append((address, address + text["size"], name))
        native[name] = dict(object=record["object"], address=address, bytes=text["size"],
            text_sha256=hashlib.sha256(text["data"]).hexdigest(),
            exports={n: dict(address=symbols[n], offset=r["value"], bytes=r["size"]) for n, r in exports.items()})
    intervals.sort()
    require(all(x[1] <= y[0] for x, y in zip(intervals, intervals[1:])), "Terminal native objects overlap")
    decoded = original.decoded_rows(guest, tools)
    points, calls = {}, {}
    entries = dict(initialize="hia_owner_lease_initialize", acquire="hia_owner_lease_step",
                   current="hia_owner_current_frame", select="hia_owner_lease_select_mutate", eoi="f4",
                   restore="hia_restore_frame")
    for name, symbol in entries.items():
        address = symbols[symbol]
        matches = [(at, raw) for at, (raw, op, operand) in decoded.items() if op in ("call", "callq") and
                   len(raw) == 5 and raw[0] == 0xe8 and at + 5 + int.from_bytes(raw[1:], "little", signed=True) == address and
                   symbols["_start"] <= at < symbols["owner_terminal_task0"]]
        require(len(matches) == 1, "Original terminal caller call inventory differs: " + name)
        at, raw = matches[0]
        calls[name] = dict(address=at, return_address=at + 5, target=address, hex=raw.hex())
        points[name + "-enter"] = address
        if name != "restore":
            points[name + "-return"] = at + 5
    require(native["irq"]["text_sha256"] == original.RF_TEXT_SHA, "Terminal IRQ provider is not the fixed RF object")
    points.update({"irq-enter": symbols["hia_irq_entry"], "irq-return": symbols["hia_irq_entry"] + 321,
        "irq-capture-flags": symbols["hia_irq_entry"] + 227, "irq-selected-flags": symbols["hia_irq_entry"] + 521,
        "irq-switch": symbols["hia_irq_entry"] + 532, "quarantine": symbols["owner_lease_quarantine"],
        "abort": symbols["abort"]})
    points.update({name: symbols[symbol] for name, symbol in evidence.TERMINAL_SYMBOLS.items()})
    internal = v5.native_layout(a, decoded, native["owner"])
    internal["restore"] = v5.restore_layout(a, decoded, native["restore"], source, evidence)
    points.update(internal["points"])
    points.update(internal["restore"]["points"])
    evidence.filter_spec(points)
    for stem, target in (("quiet_before", "hia_owner_terminal_quiet"), ("dirty", "hia_owner_terminal_release"),
                         ("release", "hia_owner_terminal_release"), ("stale", "hia_owner_terminal_release"),
                         ("quiet_after", "hia_owner_terminal_quiet")):
        at = symbols["owner_terminal_" + stem + "_call"]
        raw, op, operand = decoded[at]
        require(op in ("call", "callq") and len(raw) == 5 and raw[0] == 0xe8 and
                at + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols[target] and
                symbols["owner_terminal_" + stem + "_return"] == at + 5, "Terminal direct native call differs")
    for stem, target in (("quiesce_refuse", "hia_owner_terminal_quiesce_v3"),
                         ("quiesce", "hia_owner_terminal_quiesce_v3"),
                         ("detach_refuse", "hia_owner_terminal_detach_idtr_v4"),
                         ("detach", "hia_owner_terminal_detach_idtr_v4")):
        at = symbols["owner_terminal_v3_" + stem + "_call"]
        raw, op, operand = decoded[at]
        require(op in ("call", "callq") and len(raw) == 5 and raw[0] == 0xe8 and
                at + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols[target] and
                symbols["owner_terminal_v3_" + stem + "_return"] == at + 5,
                "Teardown caller direct native call differs")
    for stem in ("alias", "idtr_bad"):
        at = symbols["owner_terminal_v4_" + stem + "_call"]
        raw, op, operand = decoded[at]
        require(op in ("call", "callq") and len(raw) == 5 and raw[0] == 0xe8 and
                at + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols["hia_owner_terminal_detach_idtr_v4"] and
                symbols["owner_terminal_v4_" + stem + "_return"] == at + 5,
                "SIDT admission-control direct native call differs")
    done = symbols["owner_terminal_done"]
    completion = [(at, raw) for at, (raw, op, operand) in decoded.items() if at + len(raw) == done and
                  op in ("jmp", "jmpq") and raw in (b"\xeb\0", b"\xe9\0\0\0\0")]
    require(len(completion) == 1, "Terminal completion lacks its explicit observable branch boundary")
    completion_at, completion_raw = completion[0]
    bound = bind_observer(Path(observer).read_bytes(), [a, b])
    return dict(symbols=symbols, immutable_sections=immutable, native=native, calls=calls, points=points,
        terminal_completion_branch=dict(address=completion_at, target=done, hex=completion_raw.hex()),
        internal_calls=internal, caller_relocation_binding=bound, source_derivation=source_report,
        complete_whole_object_binding=True, production_default_changed=False)



def bind_observer(raw, images):
    elf = v5.MODULES["virtio_blk_legacy_support"].elf
    obj = elf(raw)
    require((obj["bits"], obj["kind"], obj["machine"]) == (64, 1, 62), "Terminal caller is not ELF64")
    anchors = {".multiboot": ".multiboot", ".rodata": ".rodata", ".bss": ".bss",
               ".text.boot": "_start", ".text.owner_terminal": "owner_terminal_task0",
               ".bss.owner_terminal": "owner_terminal_control_stack",
               ".text.owner_v7": "owner_v7_pre_pause_setup", ".rodata.owner_v7": "owner_v7_restore_guard_lo",
               ".bss.owner_v7_slab": "owner_v7_slab", ".bss.owner_v7_pool": "owner_v7_pool",
               ".bss.owner_v7_boot": "owner_v7_boot_stack", ".bss.owner_v7_control": "owner_v7_control_stack",
               ".bss.owner_v7_observer": "owner_v7_observer"}
    allocated = {n: s for n, s in obj["sections"].items() if s["flags"] & 2 and s["size"]}
    require(set(allocated) == set(anchors), "Terminal caller allocated section universe differs")
    indexed = {s["index"]: s for s in obj["sections"].values()}
    table = obj["sections"][".symtab"]
    strings = indexed[table["link"]]["data"]
    require(table["stride"] == 24, "Terminal caller symbol stride differs")
    symbols = []
    for off in range(0, table["size"], 24):
        n, info, other, section, value, size = struct.unpack_from("<IBBHQQ", table["data"], off)
        symbols.append((strings[n:].split(b"\0", 1)[0].decode(), section, value))
    receipts = []
    for image in images:
        bases = {name: image["sections"][anchor]["address"] if anchor.startswith(".") else
                 image["symbols"][anchor]["value"] for name, anchor in anchors.items()}
        resolved = []
        for name, section, value in symbols:
            if section == 0:
                address = image["symbols"][name]["value"] if name else 0
            elif section == 0xfff1:
                address = value
            elif indexed[section]["name"] in bases:
                address = bases[indexed[section]["name"]] + value
            else:
                require(not name and value == 0, "Unmodeled terminal caller symbol section")
                address = 0
            if name:
                require(image["symbols"][name]["value"] == address, "Terminal caller symbol differs: " + name)
            resolved.append(address)
        for name, section in allocated.items():
            if section["type"] == 8:
                require(section["flags"] == 3, "Terminal BSS is not ordinary writable storage")
                continue
            patched = bytearray(section["data"])
            count = 0
            for reloc in obj["sections"].values():
                if reloc["type"] not in (4, 9) or not reloc["size"]:
                    continue
                require(reloc["type"] == 4 and reloc["stride"] == 24, "Unsupported terminal relocation table")
                if reloc["info"] != section["index"]:
                    continue
                require(reloc["link"] == table["index"], "Terminal relocation symbol table differs")
                for off in range(0, reloc["size"], 24):
                    at, info, addend = struct.unpack_from("<QQq", reloc["data"], off)
                    kind, index = info & 0xffffffff, info >> 32
                    require(kind in (1, 2, 4, 10, 11) and index < len(resolved), "Unsupported caller relocation")
                    if kind == 4:
                        entry = image["symbols"].get(symbols[index][0])
                        source_section = symbols[index][1]
                        require(entry is not None and
                                entry["section"] == image["sections"][".text"]["index"] and
                                ((source_section == 0 and entry["info"] == 18) or
                                 (source_section in indexed and indexed[source_section]["flags"] & 4)),
                                "Terminal PLT32 does not bind native or caller text")
                    width = 8 if kind == 1 else 4
                    value = resolved[index] + addend - (bases[name] + at if kind in (2, 4) else 0)
                    require(at + width <= len(patched), "Terminal relocation lies outside its section")
                    patched[at:at + width] = value.to_bytes(width, "little", signed=kind in (2, 4, 11))
                    count += 1
            require(v5.bytes_at(image, bases[name], len(patched)) == patched, "Whole relocated terminal caller differs")
            if image["bits"] == 64:
                receipts.append(dict(section=name, address=bases[name], bytes=len(patched), relocations=count,
                                     sha256=hashlib.sha256(patched).hexdigest()))
    return receipts



def registration_physical(snapshot, binding, executed):
    irq = v5.MODULES['x86_owner_current_frame_guest_evidence']
    first = v5.MODULES['x86_owner_terminal_evidence']
    third = v5.MODULES['x86_owner_terminal_teardown_evidence_v3']
    fourth = v5.MODULES['x86_owner_terminal_teardown_evidence_v4']
    fifth = v5.MODULES['x86_owner_terminal_restore_evidence_v5']
    s = binding['symbols']; case = binding['v6_case']
    cpu = irq.cpu_state(snapshot['cpu_text'])
    require(cpu == snapshot['cpu'] and cpu['hlt'] == 0 and binding['v7_pause_windows']['pre']['start'] <= cpu['rip'] < binding['v7_pause_windows']['pre']['end'] and
            cpu['rsp'] == s['owner_terminal_control_stack_top'], 'Genuine pre-reclaim pause was not observed on original control stack')
    irq.kernel_cpu(cpu, s, interrupts=False)
    require(fourth.idtr_state(snapshot['cpu_text']) == dict(base=s['idt'], limit=4095), 'Final actual IDTR differs')
    require([d['name'] for d in snapshot['dumps']] == ['image','bss'], 'Physical snapshot inventory differs')
    image_row, bss_row = snapshot['dumps']
    image, bss = read(image_row['file']), read(bss_row['file'])
    require((image_row['address'], image_row['bytes'], len(image)) ==
            (s['__kernel_start'], s['__bss_start']-s['__kernel_start'], s['__bss_start']-s['__kernel_start']) and
            (bss_row['address'], bss_row['bytes'], len(bss)) ==
            (s['__bss_start'], s['__bss_end']-s['__bss_start'], s['__bss_end']-s['__bss_start']),
            'Complete physical dump extents differ')
    for section in binding['immutable_sections']:
        at = section['address'] - image_row['address']
        require(0 <= at and at + section['bytes'] <= len(image) and
                image[at:at+section['bytes']] == irq.loaded_section_bytes(section, s),
                'Loaded complete immutable section changed: ' + section['name'])
    def get(name, count=8, data=bss):
        address = s[name] if isinstance(name, str) else name
        at = address - s['__bss_start']
        require(0 <= at and at + count <= len(data), 'Physical read outside bound BSS')
        return data[at:at+count]
    def word(name, data=bss): return struct.unpack('<Q', get(name, data=data))[0]
    prefix_bytes = s['owner_v6_original_bss_end'] - s['pml4']
    before = get('owner_v6_before', prefix_bytes)
    require(get(s['owner_v6_before'] + prefix_bytes, 262144-prefix_bytes) == bytes(262144-prefix_bytes),
            'Complete pre-retirement observation overflowed')
    registration = struct.pack('<10Q', 3544411269800087368, 1, s['owner_epoch'], s['active_task'],
        s['task0_frame'], s['task1_frame'], 0, 1, s['task0_stack_top'], s['task1_stack_top'])
    triad = struct.pack('<3Q', 0, s['task1_stack_top'] - 160, 8)
    descriptor = struct.pack('<HQ6x', 4095, s['idt'])
    live_state = registration + struct.pack('<Q', 4) + triad + descriptor
    require(len(live_state) == 128 and get('owner_registration',80,before) == registration and
            get('task0_frame',24,before) == triad and word('owner_epoch',before) == 4,
            'Observed pre-retirement live roots differ')
    retired_registration = struct.pack('<Q', v6.TOMBSTONE) + bytes(72)
    retired_triad = struct.pack('<3Q',0,0,8)
    if case == 'native':
        final_registration, final_triad, final_epoch = retired_registration, retired_triad, v6.EXHAUSTED
    elif case == 'partial-clear':
        final_registration, final_triad, final_epoch = struct.pack('<Q',v6.TOMBSTONE)+registration[8:], triad, v6.EXHAUSTED
    else:
        final_registration, final_triad, final_epoch = registration, triad, 4
    final_state = final_registration + struct.pack('<Q', final_epoch) + final_triad + descriptor
    for call in binding['v6_calls']:
        name = 'owner_v6_' + call['name']
        expected = live_state if call['phase'] == 'pre' else final_state
        require(word(name+'_result') == call['result'] and get(name+'_state',128) == expected,
                'Native result or exact immediate roots differ: ' + call['name'])
    require(get('owner_registration',80) == final_registration and get('task0_frame',24) == final_triad and
            word('owner_epoch') == final_epoch, 'Final live ownership roots differ')
    # Every old byte is compared. Only the declared roots and active control
    # stack interior can change; neither old task allocation is exempted.
    expected = bytearray(before)
    patches = [('owner_registration',final_registration), ('task0_frame',final_triad),
               ('owner_epoch',struct.pack('<Q',final_epoch))]
    for name, raw in patches:
        at = s[name] - s['pml4']; expected[at:at+len(raw)] = raw
    low = s['owner_terminal_control_stack'] + 8 - s['pml4']
    high = s['owner_terminal_control_stack_top'] - s['pml4']
    expected[low:high] = bss[low:high]
    require(bss[:prefix_bytes] == expected, 'An unrelated original byte or permanent task stack changed')
    for name, count in [('owner_v6_fresh_registration',80), ('owner_v6_capture',304), ('owner_v6_decision',624)]:
        require(get(name,count) == bytes(count), 'Refused original entry wrote output storage: ' + name)
    exact = {'owner_terminal_stage':6, 'owner_terminal_requested':1, 'owner_terminal_fault':0,
        'owner_terminal_origin_task':0, 'owner_terminal_origin_rsp':s['task0_stack_top'],
        'owner_terminal_entry_rsp':s['owner_terminal_control_stack_top'], 'owner_terminal_generation':8,
        'owner_terminal_generation_after':8, 'owner_terminal_epoch_before':3, 'owner_terminal_epoch_after':4,
        'owner_terminal_quiet_before_result':0, 'owner_terminal_release_result':4,
        'owner_terminal_stale_result':0, 'owner_terminal_quiet_after_result':0,
        'owner_lease_phase':3, 'owner_lease_failure_phase':0, 'owner_lease_held':3,
        'owner_lease_free_expected':2, 'owner_lease_prior':7, 'active_task':8,
        'interrupt_count':8, 'captured_frames':8, 'actual_switches':8, 'native_owner_publications':8,
        'eoi_status':0, 'handler_bad':0, 'irq_dispatch_slot':s['owner_terminal_failure'],
        'owner_terminal_control_stack':0x123456780badcafe, 'owner_terminal_control_stack_top':0x87654321c001d00d,
        'owner_registration_guard_lo':0x31415926, 'owner_registration_guard_hi':0x27182818,
        'owner_epoch_guard_lo':0x16180339, 'owner_epoch_guard_hi':0x14142135,
        'owner_terminal_dirty_result':0, 'owner_terminal_dirty_epoch_before':3,
        'owner_terminal_dirty_epoch_after':3, 'owner_terminal_dirty_lvt_before':0x51, 'owner_terminal_dirty_lvt_after':0x51}
    for name, value in exact.items(): require(word(name) == value, 'Original lifecycle field differs: ' + name)
    require(get('owner_terminal_registration_before',80) == get('owner_terminal_registration_after',80) == registration and
        get('owner_terminal_triad_before',24) == get('owner_terminal_triad_after',24) == triad,
        'Actual original retained observations differ')
    hardware = executed['prior']['irq']['hardware']; stack_receipts = []
    for task in (0,1):
        name = 'task%d' % task; raw = get(name+'_stack',16392)
        require(raw == get('owner_terminal_'+name+'_before',16392) == get('owner_terminal_'+name+'_after',16392) and
            word(name+'_stack') == 0x12345678 and word(name+'_stack_top') == 0x23456789 and
            word(name+'_progress') == word('owner_terminal_progress%d'%task) > 0,
            'Permanent task bytes changed or task progressed after handoff')
        events = [r for r in hardware if r['task'] == task]
        require(events and get(s[name+'_stack_top']-160,160).hex() == events[-1]['frame_hex'],
                'Retained task frame differs from its last genuine IRQ')
        stack_receipts.append(dict(task=task, bytes=16392, sha256=sha(raw), allocation_released=False))
    handoff = executed['prior']['native_restore_handoff']
    old_effect = fifth.stack_effects(get('owner_terminal_v5_pre_call_stack',16392), get('task0_stack',16392),
        s['task0_stack'], fifth.old_stack_writes(handoff,binding['internal_calls']['restore']))
    require(word('owner_terminal_v5_reserved_rsp') == handoff['reserved_rsp'], 'Retained native CALL reservation differs')
    require(get('idt',4096) == third.gate(s['owner_terminal_failure'])*256,
            'An active IDT route points to an old continuation')
    for name,wanted in {'pml4':{0:s['pdpt']|3},'pdpt':{0:s['pd0']|3,3:s['pd3']|3},
        'pd0':{n:n*0x200000|0x83 for n in range(512)},'pd3':{503:0xfee0009b}}.items():
        for index,value in enumerate(struct.unpack('<512Q',get(name,4096))):
            wanted_value=wanted.get(index,0); mask=(0x60 if name in ('pd0','pd3') else 0x20) if wanted_value else 0
            require(value & ~mask == wanted_value, 'Identity page table changed: '+name)
    contexts = [first.quiet_context(list(struct.unpack('<26Q',get('owner_terminal_context_'+suffix,208))))
                for suffix in ('before','after')]
    masks = re.findall(r'pic[01]:[^\r\n]*\bimr=([0-9a-f]+)',snapshot['pic_text'],re.I)
    require(len(masks)==2 and all(int(v,16)==255 for v in masks),'Stopped PIC masks differ')
    native_prerequisites = v6.physical_prerequisites(get, word, s, executed)
    return dict(status='PASS', registration_tombstoned=case!='wrong-generation',
        all_original_registration_fields_cleared=case=='native', both_saved_frame_roots_cleared=case=='native',
        final_epoch=final_epoch, generation_preserved=8, quarantine_after_partial_clear=case=='partial-clear',
        successful_registration_retirements=int(case=='native'),
        precondition_refusals=sum(row['function']=='f38' and row['result']==1 for row in binding['v6_calls']),
        original_prefix_bytes=prefix_bytes, unrelated_original_bytes_compared=prefix_bytes-(high-low)-112,
        pre_retirement_bss_sha256=sha(before), original_final_bss_sha256=sha(bss[:prefix_bytes]),
        native_restore_old_stack=old_effect, task_stacks=stack_receipts, quiet_contexts=contexts,
        native_prerequisites=native_prerequisites, old_task_storage_remains_allocated=True,
        physical_reclamation_claimed=False, allocator_placement_qualified=False)



def replay_image(built, repository, tools, temporary):
    """Reassemble, relink, and reconvert with retained absolute tool paths."""
    temporary=Path(temporary);temporary.mkdir()
    original=v5.MODULES['test_x86_owner_current_frame_qemu'];old=Path(built['fixture']['path']).parent
    fixture=temporary/'observer.S';fixture.write_bytes(read(built['fixture']))
    observer,guest,image=(temporary/name for name in ('observer.o','guest.elf','guest32.elf'))
    originals=[
        [tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',old/'observer.S','-o',old/'observer.o'],
        [tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',
         Path(repository)/LINKER,'-o',old/'guest.elf',old/'observer.o',
         *[built['providers'][k]['object']['path'] for k in ('schedule','restore','irq','owner')]],
        [tools['objcopy']['path'],'-O','elf32-i386',old/'guest.elf',old/'guest32.elf']]
    require(len(built['commands'])==3,'Image build command inventory changed')
    for name,record,command in zip(('assemble','link','elf32'),built['commands'],originals,strict=True):
        v6.verify_build_command(record,command,old,name)
        old_paths={str(old/n) for n in ('observer.S','observer.o','guest.elf','guest32.elf')}
        rerun=[str(temporary/Path(x).name) if str(x) in old_paths else str(x) for x in command]
        result=subprocess.run(rerun,capture_output=True,timeout=120,cwd=temporary,env=dict(os.environ,LC_ALL='C'))
        require(result.returncode==0 and not result.stdout and not result.stderr,'Retained image reproduction failed: '+name)
    require(observer.read_bytes()==read(built['observer']) and guest.read_bytes()==read(built['guest']) and
        image.read_bytes()==read(built['image']),'Reproduced complete observer/image bytes differ')
    return dict(assembler_executions=1,linker_executions=1,converter_executions=1,hia_compiler_executions=0,guest_executions=0)
