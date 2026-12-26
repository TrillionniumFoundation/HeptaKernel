#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Withhold both timer starts and verify bounded idle exhaustion and one diagnostic."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_x86_smp_pool_return_owner as guest
from test_x86_smp_pool_return_owner import CPUS, CPU_WORDS, FLAGS, SIZE, require, digest, run

STOP = b"""
    if (scenario == 4) {
        CHECK(rendezvous(ROOT, CPU, 1) == 1);
        if (CPU == 1 || CPU == 2) {
            word count = ipi_wait(CPU, 0);
            mine.error = count ? 690 : 691;
            if (first_failure(ROOT+4612*8, CPU, mine.error)) report();
        }
        for (;;) {}
    }
"""


def control(work):
    source = (work/'observe.c').read_bytes()
    marker = b'    install_receiver();\n'
    require(source.count(marker) == 1, 'idle control location')
    (work/'negative.c').write_bytes(source.replace(marker, marker+STOP))
    objects = []
    for cpu in range(CPUS):
        name = f'negative{cpu}.o'
        run('gcc', *FLAGS, '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
            '-ffreestanding', '-fstack-usage', '-mno-red-zone', '-mgeneral-regs-only', f'-DCPU={cpu}',
            '-c', 'negative.c', '-o', name, cwd=work)
        objects.append(name)
    run('as', '--64', '--defsym', 'variant=4', 'start.S', '-o', 'stop.o', cwd=work)
    exe = work/'idle.elf'
    run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'stop.o', *objects,
        'final.o', 'return.o', 'pool.o', 'dispatch.o', 'failure.o', 'completion.o',
        'ipi.o', 'sync.o', 'vector.o', 'switch.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'undefined control symbols')
    symbols = {line[2]: int(line[0], 16) for line in
               map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    require(symbols['capture_bytes'] == SIZE and symbols['arena'] == 0x400000, 'control layout')
    run('objcopy', '-O', 'elf32-i386', exe, work/'idle')
    require(guest.text_bytes(work/'idle') == guest.text_bytes(exe), 'control text')
    return symbols


CONTROL = '1e01c697dbde18a056b788b661497851a80c3ef3195826f8b1715556a2fa2964'


def expected(raw, log, symbols):
    require(len(raw) == SIZE, 'expected exactly one diagnostic')
    require(b'v=' not in log and b'Triple fault' not in log and
            b'check_exception' not in log, 'unexpected event during idle refusal')
    words = struct.unpack(f'<{SIZE//8}Q', raw)
    model = [0]*len(words)
    reporter = (words[4612] >> 16)-1
    require(reporter in (1, 2), 'invalid first reporter')
    model[4612] = ((reporter+1) << 16) | 691
    vector = symbols['irq_enter']
    gate = (vector & 0xffff) | ((vector & 0xffff0000) << 32) | 0x8e0000180000
    for cpu in range(CPUS):
        model[136+cpu] = 1
        model[144+8*cpu] = 1
        region = 1024*cpu
        model[region+193] = symbols[f'ipi_ap{cpu}']
        model[region+194] = ((0x400800+8*region) << 16) | 1023
        model[region+256+2*(48+cpu)] = gate
        record = 4616+CPU_WORDS*cpu
        model[record:record+3] = [4, cpu, cpu+1]
        if cpu == reporter:
            model[region+196:region+198] = [9, 7]
            model[record+4] = 691
        elif cpu in (1, 2):
            # The losing AP can finish during the serial dump. Its two
            # counters precede its error word in the stream.
            status = words[region+196:region+198]
            error = words[record+4]
            require(status in ((0, 0), (9, 0), (9, 7)) and error in (0, 691),
                    'losing worker state')
            model[region+196:region+198] = status
            model[record+4] = error
    require(words == tuple(model), 'idle diagnostic mismatch')
    return reporter


def mutations(raw, log, symbols, cpu):
    def reject(data, events):
        try:
            expected(data, events, symbols)
        except ValueError:
            return
        raise ValueError('accepted altered idle diagnostic')

    reject(raw[:-1], log)
    reject(raw+raw[:64], log)
    reject(raw, log+b'v=31')
    for pos in (4612, 1024*cpu+192, 1024*cpu+196, 1024*cpu+197, 4616+cpu*CPU_WORDS+4):
        changed = bytearray(raw)
        changed[pos*8] ^= 1
        reject(changed, log)
    return 8


def campaign(compiler, switch, gate, source_dir, qemu, output, replay):
    require(digest(compiler.read_bytes()) == guest.selector.COMPILER, 'kernel compiler')
    require(digest(qemu.read_bytes()) == guest.QEMU, 'QEMU wrapper')
    paths = guest.inputs(switch, gate, source_dir)
    sources = [path.read_bytes() for path in paths]
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    inventory = {'summary.json'}
    cases = []
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        images, *_ = guest.build(work, compiler, sources)
        symbols = control(work)
        require(digest((work/'idle').read_bytes()) == CONTROL, 'refusal image')
        for board in ('pc', 'q35'):
            archive = output/f'no-ipi-{board}.bin.xz'
            inventory.add(archive.name)
            if replay:
                require(archive.is_file() and not archive.is_symlink(), 'missing refusal')
                decoder = lzma.LZMADecompressor(memlimit=64 << 20)
                data = decoder.decompress(archive.read_bytes(), max_length=SIZE+(1 << 20))
                require(decoder.eof and not decoder.unused_data, 'refusal archive size or tail')
            else:
                capture = work/f'{board}.bin'
                guest.boot(qemu, work/'idle', board, capture)
                raw = capture.read_bytes()
                require(len(raw) == SIZE, 'interleaved failure reports')
                data = raw+capture.with_suffix('.bin.interrupts').read_bytes()
                archive.write_bytes(lzma.compress(data))
            raw, log = data[:SIZE], data[SIZE:]
            cpu = expected(raw, log, symbols)
            refused = mutations(raw, log, symbols, cpu)
            cases.append(dict(board=board, sha256=digest(raw), log_sha256=digest(log),
                              reporter=cpu, exhausted_windows=8, modified_inputs_refused=refused))
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == guest.selector.COMPILER and
            digest(qemu.read_bytes()) == guest.QEMU, 'input drift')
    summary = dict(schema='heptakernel.x86-smp-pool-idle-refusal.v1',
                   full_linux_acceptance='HOLD', parent_images=images, image=CONTROL,
                   irq_object=guest.OBJECT, reporter_object=guest.owner_proof.REPORT_OBJECT,
                   compiler=guest.selector.COMPILER, qemu=guest.QEMU, cases=cases)
    encoded = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    report = output/'summary.json'
    if replay:
        require(not report.is_symlink() and report.read_bytes() == encoded, 'summary drift')
    else:
        report.write_bytes(encoded)
    require({p.name for p in output.iterdir()} == inventory, 'observation inventory')
    print(json.dumps(dict(fresh_refusals=0 if replay else len(cases), verified=len(cases),
                          full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--switch-object', type=Path, required=True)
    parser.add_argument('--gate', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=guest.selector.READY.parent)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.switch_object, args.gate, args.source_dir,
             args.qemu.resolve(strict=True), args.output.resolve(), args.replay)
