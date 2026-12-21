#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native mixed TLS admission using original compiled provider objects."""
from __future__ import annotations
import argparse
import itertools
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import hia_tls_prelink as gate_support
import kernel_tls_contract
import kernel_buffer_contract
import tlscall_contract
import bootstrap_hia_link_disjoint
import bootstrap_hia_tlscall
import tlscall_released_source
import bootstrap_hia_kernel_tls
from hia_link_scalar_support import elf, gate_call, sha

PROBE = b'''hia-asm.v1 hepta.hia.program.tlscall.v1 selfhost_elf
exports(tls_link_probe)
import native_x86_tls_snapshot(mutbuf) -> (u64) effects(privilege,write,trap)
import native_x86_tls_set_commit(readbuf,mutbuf,u32,u64) -> (u64) effects(atomic,privilege,read,write,trap)
import tls_identity(u64) -> (u64) effects()
fn tls_link_probe(root:mutbuf,option:u32,value:u64) -> (u64) effects(atomic,privilege,read,write,trap) entry(start)
block start(root:mutbuf,option:u32,value:u64)
  size:usize = buffer.len(root)
  capacity:usize = const() {"value":256}
  exact:bool = compare.eq(size,capacity)
  branch exact snapshot(root,option,value) invalid()
block invalid()
  bad:u64 = const() {"value":18446744073709551594}
  ret(bad)
block snapshot(root1:mutbuf,option1:u32,value1:u64)
  at0:usize = const() {"value":0}
  bytes32:usize = const() {"value":32}
  observed:mutbuf = borrow.mut_range(root1,at0,bytes32)
  status:u64 = call(observed) {"function":"native_x86_tls_snapshot"}
  _ = loan.end(observed)
  zero:u64 = const() {"value":0}
  ok:bool = compare.eq(status,zero)
  branch ok commit(root1,option1,value1) failure(status)
block failure(failed_status:u64)
  ret(failed_status)
block commit(root2:mutbuf,option2:u32,value2:u64)
  start0:usize = const() {"value":0}
  length32:usize = const() {"value":32}
  bytes128:usize = const() {"value":128}
  expected:readbuf = borrow.read_range(root2,start0,length32)
  receipt:mutbuf = borrow.mut_range(root2,length32,bytes128)
  result:u64 = call(expected,receipt,option2,value2) {"function":"native_x86_tls_set_commit"}
  _ = loan.end(receipt)
  _ = loan.end(expected)
  answer:u64 = call(result) {"function":"tls_identity"}
  ret(answer)
end
'''


def ordinary(name, target=None, parameter='u64'):
    imports = '' if target is None else f'import {target}({parameter}) -> (u64) effects()\n'
    body = ('  answer:u64 = int.cast(value) {"mode":"wrap"}\n' if target is None else
            f'  answer:u64 = call(value) {{"function":"{target}"}}\n')
    return (f'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports({name})\n' + imports +
            f'fn {name}(value:{parameter}) -> (u64) effects() entry(start)\n'
            f'block start(value:{parameter})\n' + body + '  ret(answer)\nend\n').encode()


def compile_one(directory, name, compiler, source, *, expected_compiler_sha256):
    path = directory / (name + '.o')
    (directory / (name + '.hepta')).write_bytes(source)
    before = sha(Path(compiler).read_bytes())
    assert before == expected_compiler_sha256, 'selected producer differs from qualified producer'
    result = subprocess.run([str(Path(compiler).resolve())], input=source,
                            env={'PATH': ''}, capture_output=True, timeout=120)
    (directory / (name + '.stdout')).write_bytes(result.stdout)
    (directory / (name + '.stderr')).write_bytes(result.stderr)
    receipt = dict(source_sha256=sha(source), compiler_sha256=before,
                   command=[str(Path(compiler).resolve())], environment={'PATH': ''},
                   returncode=result.returncode, stdout_sha256=sha(result.stdout),
                   stderr_sha256=sha(result.stderr))
    (directory / (name + '.receipt.json')).write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    assert result.returncode == 0 and result.stdout.startswith(b'\x7fELF'), (name, result.returncode)
    assert sha(Path(compiler).read_bytes()) == before
    path.write_bytes(result.stdout)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler', 'ordinary-compiler', 'tlscall-compiler', 'tls-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--tlscall-source-report', type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    tls_compiler = bootstrap_hia_kernel_tls.validate_compiler(args.tls_compiler.resolve().parent)
    assert tls_compiler.resolve() == args.tls_compiler.resolve()
    qualifications = dict(
        ordinary=bootstrap_hia_link_disjoint.validate_compiler(args.ordinary_compiler.resolve().parent),
        tlscall=(tlscall_released_source.validate_compiler(args.tlscall_compiler.resolve().parent,
                  args.tlscall_source_report) if args.tlscall_source_report is not None else
                  bootstrap_hia_tlscall.validate_compiler(args.tlscall_compiler.resolve().parent)),
        tls=dict(path=str(tls_compiler), compiler_sha256=sha(tls_compiler.read_bytes()),
                 report_sha256=sha((tls_compiler.parent / 'report.json').read_bytes())))
    for name, executable in (('ordinary', args.ordinary_compiler), ('tlscall', args.tlscall_compiler)):
        assert sha(executable.read_bytes()) == qualifications[name]['compiler_sha256'], name
    qualified_digests = {str(executable.resolve()): qualifications[name]['compiler_sha256']
                        for name, executable in (('ordinary', args.ordinary_compiler),
                          ('tlscall', args.tlscall_compiler), ('tls', args.tls_compiler))}

    def compile(name, executable, source):
        return compile_one(out, name, executable, source,
                           expected_compiler_sha256=qualified_digests[str(executable.resolve())])
    (out / 'gate').mkdir()
    library, gate, gate_receipt = gate_support.load_gate(out / 'gate', args.core_compiler)
    paths = [compile('caller', args.tlscall_compiler, PROBE),
             compile('snapshot', args.tls_compiler, (ROOT / 'src/x86_tls_snapshot.hepta').read_bytes()),
             compile('set', args.tls_compiler, (ROOT / 'src/x86_tls_set_commit.hepta').read_bytes()),
             compile('identity', args.ordinary_compiler, ordinary('tls_identity'))]
    raws = [path.read_bytes() for path in paths]
    kernel_buffer_contract.inspect_object(raws[1], exports={'native_x86_tls_snapshot': ([7], 1, 28, 0)})
    kernel_tls_contract.inspect_object(raws[2], exports={'native_x86_tls_set_commit': ([6, 7, 3, 1], 1, 62, 0)})
    tlscall_contract.inspect_object(raws[0], imports={
        'native_x86_tls_snapshot': ([7], 1, 28, 1),
        'native_x86_tls_set_commit': ([6, 7, 3, 1], 1, 62, 1),
        'tls_identity': ([1], 1, 0, 1)}, exports={'tls_link_probe': ([7, 3, 1], 1, 62, 0)})
    observations = []

    def observe(name, payload, expected):
        code, output, workspace = gate_call(gate, payload)
        assert code == expected, (name, code, expected)
        if expected:
            assert output == b'\xa5' * 256, name
        row = dict(name=name, expected=expected, actual=code,
                   input_sha256=sha(payload), output_sha256=sha(output),
                   workspace_sha256=sha(workspace))
        observations.append(row)
        return output

    for order in itertools.permutations(range(4)):
        selected = [raws[i] for i in order]
        output = observe('order-' + '-'.join(map(str, order)), gate_support.bundle(selected), 0)
        gate_support.inspect_order(selected, output)
    observe('missing-snapshot', gate_support.bundle([raws[0], raws[2], raws[3]]), 10)
    observe('duplicate-provider', gate_support.bundle(raws + [raws[1]]), 9)
    wrong = compile('wrong-signature', args.ordinary_compiler, ordinary('tls_identity', parameter='u32'))
    observe('wrong-signature', gate_support.bundle(raws[:3] + [wrong.read_bytes()]), 8)
    cycle = [compile('cycle-' + name, args.ordinary_compiler, ordinary(name, target)).read_bytes()
             for name, target in [('cycle_a', 'cycle_b'), ('cycle_b', 'cycle_a')]]
    observe('dependency-cycle', gate_support.bundle(cycle), 11)
    multi = ordinary('export_a').replace(b'exports(export_a)', b'exports(export_a,export_b)')
    multi += b'fn export_b' + ordinary('export_b').split(b'fn export_b', 1)[1]
    pair = compile('two-exports', args.ordinary_compiler, multi).read_bytes()
    observe('two-exports', gate_support.bundle([pair]), 0)
    parsed = elf(pair)
    changed = bytearray(pair)
    first, second = parsed['symbols']['export_a'], parsed['symbols']['export_b']
    symbol_index = next(i for i, row in enumerate(parsed['records']) if row['name'] == 'export_b')
    struct.pack_into('<QQ', changed, parsed['sections']['.symtab']['offset'] + 24 * symbol_index + 8,
                     first['value'], first['size'])
    observe('overlapping-exports', gate_support.bundle([bytes(changed)]), 6)
    extras = [compile(f'extra-{i}', args.ordinary_compiler, ordinary(f'extra_{i}')).read_bytes()
              for i in range(21)]
    output = observe('capacity-24', gate_support.bundle(raws + extras[:20]), 0)
    gate_support.inspect_order(raws + extras[:20], output)
    observe('capacity-25', gate_support.bundle(raws + extras), 2)
    observe('empty', b'HIATLS01' + bytes(24), 2)
    for index, original in enumerate(raws):
        parsed = elf(original)
        metadata = next(parsed['sections'][name] for name in gate_support.SECTIONS if name in parsed['sections'])
        changed = bytearray(original)
        struct.pack_into('<Q', changed, metadata['offset'] + 32 + 312, 99)
        selected = list(raws); selected[index] = bytes(changed)
        observe(f'unknown-record-contract-{index}', gate_support.bundle(selected), 5)
    for offset, value, label in ((32, 14, 'import-effects'), (40, 6, 'import-view')):
        original = raws[0]
        parsed = elf(original)
        metadata = parsed['sections']['.hia.tcabi']
        data = metadata['data']
        count = struct.unpack_from('<Q', data, 16)[0]
        record = next(32 + 320 * i for i in range(count)
                      if data[32 + 320 * i + 168:32 + 320 * i + 168 + 23] == b'native_x86_tls_snapshot')
        changed = bytearray(original)
        struct.pack_into('<Q', changed, metadata['offset'] + record + offset, value)
        observe(label, gate_support.bundle([bytes(changed)] + raws[1:]), 5)
    linked = gate_support.link_graph(out / 'linked', paths, [sha(raw) for raw in raws],
                                    args.core_compiler, 'tls_link_probe')
    for receipt_path in out.glob('*.receipt.json'):
        receipt = json.loads(receipt_path.read_bytes())
        assert receipt['compiler_sha256'] == qualified_digests[receipt['command'][0]]
    image = (out / 'linked/graph.elf').read_bytes()
    altered = bytearray(image)
    altered[elf(image)['sections']['.text']['offset']] ^= 1
    try:
        gate_support.linked_binding([raws[i] for i in linked['graph']['order']], bytes(altered))
    except AssertionError:
        pass
    else:
        raise AssertionError('Changed linked text was accepted')
    report = dict(schema='heptakernel.hia-tls-prelink-qualification.v1', status='PASS',
                  gate=gate_receipt, compiler_qualifications=qualifications,
                  tlscall_source_materialization=(tlscall_released_source.identity(args.tlscall_source_report)
                      if args.tlscall_source_report is not None else None),
                  observations=observations, linked=linked,
                  original_tls_provider_objects=True, host_subject_calls=0,
                  altered_linked_text_rejected=True,
                  native_gate_calls=len(observations) + 1, guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_gate_calls', 'host_subject_calls')}, sort_keys=True))


if __name__ == '__main__':
    main()
