#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the HIA owner IRQ driver and its local calls without a foreign ABI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from normalize_x86_owner_current_frame_v1 import normalize
import build_x86_owner_quarantine as quarantine
from build_x86_owner_deferred_observe import ROOT, checked, require, run, symbols

SOURCE = ROOT / 'src/x86_owner_irq_dispatch_v1.hepta.in'
ADMITTED = '9cf8c84c57a3caea710a33b5eeabd70bb79e7910c8ba79f97ce838dda2f22e0d'
# First new function number, old function count and source identity.
MODULES = (
    ('native_owner_current_frame_v1', 2, 28, '433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b'),
    ('owner_lease_transition_v1', 30, 8, '401207dc3826457e7d2a13bdd8f0e626e93357a1f1baae315c371934455b716e'),
    ('owner_deferred_observe_v1', 38, 2, '2905fcbace9f82a5b68f95281e0d9d3ffe13536e539f6bbe1175fff55edcc2f6'),
    ('owner_handoff_publish_v1', 40, 2, '89af19ba2c81de36e3d9f4572f767463345bee6a849837bb04d13ffa4c70379a'),
    ('owner_irq_result_v1', 42, 5, 'a9e19e2c31ba64f8f256e461630423bd072aeadb76de5b5a81f9e46cfcb015b6'),
    ('owner_frame_contract_v1', 47, 3, 'b0e9aa42ca3c0c272b4eb2e4a759b03b892d01b38705b656990df6faa7f302df'),
)
PIT = ROOT / 'src/x86_apic_pit_reference.hepta'
PIT_SHA = 'fbe34e7101d51c8e179627bc00da1d524b11896e7bc49c6ea594206242e2297b'
EXPORTS = {0: 'hia_owner_irq_dispatch', 21: 'hia_owner_lease_initialize', 23: 'hia_owner_lease_step',
           29: 'hia_owner_current_frame', 32: 'hia_owner_release_close', 48: 'hia_owner_job_contract'}


def compose():
    result = SOURCE.read_text()
    for name, start, count, digest in MODULES:
        source = checked(ROOT / ('src/x86_' + name + '.hepta'), digest).decode()
        header, _, body = source.split('\n', 2)
        require(header == result.splitlines()[0] and
                list(map(int, re.findall(r'(?m)^fn f(\d+)\(', body))) == list(range(count)), 'module ' + name)
        def renumber(hit):
            n = int(hit[2])
            require(n < count, 'unbound call in ' + name)
            return hit[1] + str(start+n)
        result += re.sub(r'(?m)(^fn f|"function":"f)(\d+)', renumber, body.rstrip() + '\n')
    pit = checked(PIT, PIT_SHA).decode()
    start = pit.index('fn f4(')
    eoi = pit[start:pit.index('\nend\n', start)+5]
    require('call(' not in eoi, 'EOI dependencies')
    result += eoi.replace('fn f4(', 'fn f50(')
    require(list(map(int, re.findall(r'(?m)^fn f(\d+)\(', result))) == list(range(51)),
            'composed function order')
    normalized, _ = normalize(result)
    return ''.join(row for row in normalized.splitlines(keepends=True) if row != '\n').encode()


RAW = '6656a9b196a8fea425bfb5ba21a350c1f1f15087ba9b5b686fb9fe5bd9454c14'
# The private ABI in this provider replaces six independent public ABIs.
NAMES = ('schedule', 'restore', 'irq', 'terminal', 'reuse', 'allocator', 'pagejob',
         'bootmap', 'mmap', 'init', 'bootctx', 'regs', 'live', 'idtgate', 'idtload',
         'idtpub', 'picmask', 'apic', 'quarantine')
BRIDGE = """\
/* Keep the quarantine entry at raw160 minus 32 including the RF return PC. */
.balign 16
irq_dispatch:
    subq $24,%rsp
    movq %rdi,%rsi
    leaq task0_frame(%rip),%rdi
    movq saved_apic_msr(%rip),%rdx
    leaq owner_frame_contracts(%rip),%rcx
    call hia_owner_irq_dispatch
owner_dispatch_return:
    testq %rax,%rax
    jz owner_lease_quarantine
    addq $24,%rsp
    ret
"""


FAULTS = {
    'msr': ('    movq saved_apic_msr(%rip),%rdx\n', '    xorq %rdx,%rdx\n'),
    'frame': ('    movq %rdi,%rsi\n', '    leaq 8(%rdi),%rsi\n'),
    'table': ('    leaq owner_frame_contracts(%rip),%rcx\n', '    leaq owner_frame_contracts+8(%rip),%rcx\n'),
    'recapture': ('    movq %rdi,%rsi\n', '    movq %rdi,%rsi\n    orq $16,%rsi\n'),
}
LATE_FAULTS = ('release', 'job0', 'job1')


def caller(mode='normal'):
    bridge = BRIDGE
    if mode in FAULTS:
        before, after = FAULTS[mode]
        require(bridge.count(before) == 1, 'ambiguous dispatch refusal')
        bridge = bridge.replace(before, after)
    else:
        require(mode == 'normal' or mode in LATE_FAULTS, 'unknown dispatch mode')
    text = quarantine.caller(mode if mode in LATE_FAULTS else 'normal')
    start = text.rindex('/*', 0, text.index('irq_dispatch:\n'))
    end = text.index('owner_lease_quarantine:\n', start)
    require(text[start:end].count('    call ') == 13, 'prior IRQ callback shape')
    return text[:start] + bridge + text[end:]


def layout(names):
    quarantine.layout(names)
    slots = names['task0_frame']
    require(names['owner_registration'] == slots+224 and names['owner_registration_guard_lo'] == slots+216 and
            names['owner_lease_prior'] == slots+368 and names['owner_lease_held'] == slots+344,
            'dispatch offsets')
    # Bit 4 is set in the first captured frame and clear in the second.
    require((names['task0_stack_top']-160) & 16 and not (names['task1_stack_top']-160) & 16,
            'per-task capture alignment')


def link(compiler, base, output, mode='normal'):
    return link_provider(compiler, base, output, mode, compose(), ADMITTED, RAW, EXPORTS, caller(mode), layout)


def link_provider(compiler, base, output, mode, source, admitted, raw_pin, exports, bridge, check_layout, *,
                  page_rodata=False, modules=NAMES):
    (output / 'dispatch.hepta').write_bytes(source)
    checked(output / 'dispatch.hepta', admitted)
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}), 'repeat compilation differs')
    path = output / 'dispatch-raw.o'
    path.write_bytes(raw)
    checked(path, raw_pin)
    options = [arg for i, name in exports.items() for arg in ('--redefine-sym', f'f{i}={name}')]
    run('objcopy', *options, path, output / 'dispatch.o')
    for name in modules:
        (output / (name + '.o')).write_bytes((base / (name + '.o')).read_bytes())
    (output / 'caller.S').write_text(bridge)
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    script = base / 'result/contract/apic/idt/live/registers/context/discovery/seeded/transitions/fresh/retired/publication/observer/guest.ld'
    if page_rodata:
        previous = script.read_text()
        require(previous.count('.rodata ALIGN(16)') == 1, 'read-only data linker boundary')
        script = output / 'guest.ld'
        script.write_text(previous.replace('.rodata ALIGN(16)', '.rodata ALIGN(4096)'))
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', script, '-o', guest, output / 'caller.o',
        *(output / (name + '.o') for name in (*modules, 'dispatch')))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved guest symbols')
    check_layout(symbols(guest))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
    require((output / 'guest.elf.bin').read_bytes() == (output / 'guest32.elf.bin').read_bytes(),
            'dispatch image text differs')
    report = {'source_sha256': hashlib.sha256(source).hexdigest(),
              'sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(output.iterdir()) if p.is_file()},
              'original_stack_reclamation': False, 'fresh_guest_boots': 0}
    if mode != 'normal':
        report['mode'] = mode
    (output / 'build.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def build(compiler, core, output, *, link_fn=link):
    compiler, core = compiler.resolve(), core.resolve()
    output.mkdir(parents=True, exist_ok=False)
    base = output / 'quarantine'
    result = base / 'result'
    quarantine.result_gate.build(compiler, core, result)
    raw = run(compiler, input=quarantine.SOURCE.read_bytes(), env={'PATH': ''})
    quarantine.variant(result, base, 'normal', raw)
    return link_fn(compiler, base, output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.core, args.output), indent=2))
