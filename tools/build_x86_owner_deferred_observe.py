#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the opt-in HIA observer and complete RF IRQ guest from pinned providers."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_owner_deferred_observe_v1.hepta'
PARENT = ROOT / 'tests/fixtures/x86_owner_current_frame_caller_v1.S'
COMPONENT = ROOT / 'validation/owner-current-frame-20261226/owner-component-evidence.tar.xz'
IRQ = ROOT / 'validation/owner-current-frame-irq-20261226/owner-irq-evidence.tar.xz'
PREFIX = 'original-paths/tmp/heptakernel-f6ac-owner-guest/rf-campaign-r4/'
START = 'owner_lease_observe_next_irq:\n'
END = 'owner_lease_enter_held:\n'
EXPORT = 'hia_owner_deferred_observe'
# Record fields are compared as integers, never trusted as pointers.
BRIDGE = """owner_lease_observe_next_irq:
    leaq owner_registration_guard_lo(%rip),%rdi
    leaq task0_frame(%rip),%rsi
    movq %rbp,%rdx
    leaq task0_stack_top-160(%rip),%rcx
    leaq task1_stack_top-160(%rip),%r8
    call hia_owner_deferred_observe
    cmpq $1,%rax
    jne owner_lease_quarantine

"""
GROUPS = {
    'owner_registration_guard_lo': {
        'owner_registration_guard_hi': 88, 'owner_epoch_guard_lo': 96,
        'owner_epoch': 104, 'owner_epoch_guard_hi': 112, 'owner_lease_held': 128,
        'owner_lease_prior': 152, 'owner_lease_selected_cell': 160,
        'owner_lease_selected_frame': 168,
    },
    'task0_frame': {'task1_frame': 8, 'active_task': 16},
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, digest):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == digest, f'identity mismatch: {path.name}')
    return data


def member(archive, name):
    item = archive.getmember(name)
    require(item.isfile(), f'expected regular member: {name}')
    return archive.extractfile(item).read()


def frozen_caller():
    return checked(PARENT, '372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587').decode()


def replace_span(parent):
    require(parent.count(START) == parent.count(END) == 1, 'ambiguous observer')
    begin, end = parent.index(START), parent.index(END)
    require(begin < end, 'observer label order')
    return parent[:begin] + BRIDGE + parent[end:]


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


def symbols(path):
    return {name: int(addr, 16) for addr, _, name in
            (row.split() for row in run('nm', '--defined-only', path).decode().splitlines())}


def check_layout(names):
    for anchor, offsets in GROUPS.items():
        for name, delta in offsets.items():
            require(names[name] - names[anchor] == delta, f'wrong field offset: {name}')
    base, cells = names['owner_registration_guard_lo'], names['task0_frame']
    require((base | cells) & 7 == 0 and 0 < cells and cells + 24 <= base
            and base + 176 <= 1 << 30, 'observer ranges')


def irq_archive():
    raw = checked(IRQ, 'e22fa7c71dcd3efbb0a98f2f2f37716917fe0c1f7fd1e8ad28f6dd02eca64745')
    return tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz')


def providers(output):
    component = checked(COMPONENT, '3b4d98e6094e4380df8fc5ed662c0e4b58392d400f2029e78e4efc6afa284c8e')
    with tarfile.open(fileobj=io.BytesIO(component), mode='r:xz') as archive:
        (output / 'owner.o').write_bytes(member(archive, 'native/owner-current-frame.o'))
    with irq_archive() as archive:
        for name in ('schedule', 'restore', 'irq'):
            raw = member(archive, PREFIX + f'providers/{name}-linked.o')
            (output / f'{name}.o').write_bytes(raw)
        (output / 'guest.ld').write_bytes(member(archive, PREFIX + 'inputs/008-x86_apic_one_shot_timer.ld'))


def build(compiler, output):
    compiler = compiler.resolve()
    checked(compiler, 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78')
    output.mkdir(parents=True, exist_ok=False)
    source = SOURCE.read_bytes()
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw and raw == run(compiler, input=source, env={'PATH': ''}), 'object mismatch')
    (output / 'raw.o').write_bytes(raw)
    # The private frame sizes and direct edges below apply only to this exact object.
    checked(output / 'raw.o', '1668030844f6c802a015c1d176a55996265fa606bd1e85f607527cf31a293b3d')
    run('objcopy', '--redefine-sym', 'f0=' + EXPORT, output / 'raw.o', output / 'observe.o')
    providers(output)
    (output / 'caller.S').write_text(replace_span(frozen_caller()))
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', output / 'caller.S', '-o', output / 'caller.o')
    guest = output / 'guest.elf'
    image = output / 'guest32.elf'
    objects = ['caller', 'schedule', 'restore', 'irq', 'owner', 'observe']
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', output / 'guest.ld', '-o', guest, *(output / (n + '.o') for n in objects))
    run('objcopy', '-O', 'elf32-i386', guest, image)
    require(not run('nm', '-u', guest), 'unresolved symbols')
    names = symbols(guest)
    check_layout(names)
    require('owner_lease_observe_selected0' not in names, 'stale assembly observer')
    regions = []
    for name in objects[1:]:
        obj = output / (name + '.o')
        run('objcopy', '-O', 'binary', '-j', '.text', obj, output / (name + '.bin'))
        bases = {names[key] - value for key, value in symbols(obj).items()}
        require(len(bases) == 1, f'provider export offset mismatch: {name}')
        regions.append((bases.pop() - names['_start'], (output / (name + '.bin')).read_bytes()))
    for elf in (guest, image):
        run('objcopy', '-O', 'binary', '-j', '.text', elf, output / (elf.name + '.bin'))
        linked = (output / (elf.name + '.bin')).read_bytes()
        end = 0
        for start, data in regions:
            require(start >= end and data and linked[start:start+len(data)] == data, 'provider text mismatch')
            end = start + len(data)
        require(end == len(linked), 'unexpected trailing text')
    calls = re.findall(r'\bcall\s+\w+ <([^>]+)>', run(
        'objdump', '-d', '--start-address=' + str(names['irq_dispatch']),
        '--stop-address=' + str(names['owner_lease_quarantine']), guest).decode())
    require(calls == ['hia_owner_lease_step', EXPORT, 'hia_owner_current_frame',
                      'hia_owner_lease_select_mutate', 'f4'], 'dispatch calls changed')
    # Wrapper, observer and CAS helper each add a return address and saved RBP.
    peak = 0x90 + 0xb50 + 0x2a0 + 3 * 16
    report = {
        'source_sha256': sha256(source).hexdigest(), 'calls_in_address_order': calls,
        'observer_stack_from_call_bytes': peak,
        'observer_with_raw160_return_and_three_saves_bytes': peak + 160 + 8 + 24,
        'full_stack_requalified': False, 'fresh_guest_boots': 0,
        'sha256': {p.name: sha256(p.read_bytes()).hexdigest()
                   for p in sorted(output.iterdir()) if p.is_file()},
    }
    (output / 'build.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), indent=2, sort_keys=True))
