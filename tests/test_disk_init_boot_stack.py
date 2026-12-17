#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the boot-stack proof with assembled controls and changed images."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-stack controls require assertions; disable optimization')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import check_disk_init_boot_stack as stack

BASE = 0x100000
HEAD = '.text\nentry:\n push %rbp\n mov %rsp,%rbp\n sub $32,%rsp\n'
TAIL = '\n leave\n ret\n'
CHILD = '''
child:
 push %rbp
 mov %rsp,%rbp
 sub $4096,%rsp
 mov (%rsp),%rax
 sub $4096,%rsp
 mov (%rsp),%rax
 sub $64,%rsp
 mov %rax,-8192(%rbp)
 leave
 ret
'''


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def assembled(output, name, source, assembler, objdump, *, boot=False):
    directory = output / name
    directory.mkdir()
    path, obj = directory / 'fixture.S', directory / 'fixture.o'
    path.write_text(source)
    argv = [str(assembler), '--64', '-o', str(obj), str(path)]
    run = subprocess.run(argv, capture_output=True, check=True, timeout=30)
    assert not run.stderr
    write_json(directory / 'command.json', argv)
    parsed = stack.elf(obj.read_bytes())
    raw = parsed['sections']['.text']['data']
    instructions = stack.decode(raw, BASE, objdump)
    symbols = {key: BASE+value['value'] for key,value in parsed['symbols'].items()} if boot else {}
    spans = [(symbols['native_start'] if boot else BASE, BASE + len(raw))]
    analyzer = stack.Analyzer(instructions, spans, symbols, -1, 65536)
    try:
        result = analyzer.function(BASE, 'boot' if boot else 'native')
    except stack.ProofError as error:
        result = dict(status='REJECT', reason=str(error))
    else:
        result = dict(status='PASS', bound=result['bytes'],
                      functions=len(analyzer.functions), calls=sum(len(row['calls']) for row in analyzer.functions.values()))
    result.update(source=stack.identity(path), object=stack.identity(obj))
    write_json(directory / 'result.json', result)
    return result


def changed_images(output, name, executable, patches, *, refresh_native_hashes=True, both=True):
    directory = output / name
    directory.mkdir()
    modified = copy.deepcopy(executable)
    for index, key in enumerate(('linked', 'image')):
        raw = bytearray(Path(executable[key]['path']).read_bytes())
        section = stack.elf(raw)['sections']['.text']
        if both or index == 0:
            for address, wanted in patches:
                at = section['offset'] + address - section['address']
                assert section['offset'] <= at and at + len(wanted) <= section['offset'] + section['size']
                raw[at:at+len(wanted)] = wanted
        path = directory / (key + '.elf')
        path.write_bytes(raw)
        modified[key] = stack.identity(path)
        if refresh_native_hashes:
            for row in modified['executable_binding']['images'][index]['native']:
                at = section['offset'] + row['text_base'] - section['address']
                row['loaded_text_sha256'] = stack.sha(raw[at:at+row['text_bytes']])
    return modified


def image_control(output, name, executable, symbols, patches, reason, *,
                  expected_stop_kind=stack.STOP_KINDS[0], **kwargs):
    changed = changed_images(output, name, executable, patches, **kwargs)
    try:
        stack.prove(changed, symbols, candidate_bytes=65536, expected_stop_kind=expected_stop_kind)
    except stack.ProofError as error:
        observed = str(error)
        assert reason in observed, (name, observed, reason)
    else:
        raise AssertionError(('changed image was accepted', name))
    result = dict(name=name, status='REJECT', reason=observed,
                  input_identities_refreshed=True, native_loaded_hashes_refreshed=kwargs.get('refresh_native_hashes', True))
    write_json(output / name / 'result.json', result)
    return result


def loader_entry_control(output, executable, symbols, *, expected_stop_kind=stack.STOP_KINDS[0]):
    name = 'image-elf32-loader-entry'
    changed = changed_images(output, name, executable, [])
    path = Path(changed['image']['path'])
    raw = bytearray(path.read_bytes())
    struct.pack_into('<I', raw, 24, symbols['_start']+1)
    path.write_bytes(raw)
    changed['image'] = stack.identity(path)
    try:
        stack.prove(changed, symbols, candidate_bytes=65536, expected_stop_kind=expected_stop_kind)
    except stack.ProofError as error:
        assert 'unexpected loader entry' in str(error)
        result = dict(name=name, status='REJECT', reason=str(error), input_identity_refreshed=True)
    else:
        raise AssertionError('changed ELF32 loader entry was accepted')
    write_json(output/name/'result.json', result)
    return result


def run_controls(runtime_report, output, *, expected_stop_kind=stack.STOP_KINDS[0]):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report_raw = Path(runtime_report).read_bytes()
    runtime = json.loads(report_raw)
    executable, symbols = runtime['executable'], runtime['physical_binding']['symbols']
    assembler = Path(shutil.which('as')).resolve()
    objdump = Path(shutil.which('objdump')).resolve()
    identities = {str(path): stack.identity(path) for path in stack.source_paths() | {assembler, objdump}}
    result = dict(schema='heptakernel.disk-init-boot-stack-controls.v1', status='FAIL',
                  runtime_qualified=False, full_linux_acceptance='HOLD', qemu_boots=0,
                  output=str(output))
    try:
        baseline = stack.prove(executable, symbols, candidate_bytes=65536,
                               expected_stop_kind=expected_stop_kind)
        assert baseline['fatal_path_kind'] == expected_stop_kind
        write_json(output / 'image-proof.json', baseline)
        positive = assembled(output, 'positive-transitive-probes',
            HEAD + ' mov %rax,-24(%rbp)\n call child\n' + TAIL + CHILD, assembler, objdump)
        # Manual arithmetic independent of the checker: caller push/frame40,
        # CALL8, child push8 plus two4096-byte probes and the64-byte remainder.
        assert positive['status'] == 'PASS' and positive['bound'] == 40 + 8 + 8 + 4096 + 4096 + 64 == 8312
        assert positive['functions'] == 2 and positive['calls'] == 1
        balanced = assembled(output, 'positive-balanced-branch-loop', HEAD + '''
 mov $2,%ecx
again:
 cmp $0,%ecx
 je done
 push %rax
 pop %rax
 sub $1,%ecx
 jmp again
done:
''' + TAIL, assembler, objdump)
        assert balanced['status'] == 'PASS' and balanced['bound'] == 48
        manual_source = '''.text
entry:
 call invoke_parser
 jmp fatal_status
invoke_parser:
 sub $8,%rsp
 call native_start
 add $8,%rsp
 ret
syscall_callback:
 nop
fatal_status:
 cli
stop_report_arguments_site:
 push %r12
 mov %rsp,%r12
 and $-16,%rsp
 call reporter
 mov %r12,%rsp
 pop %r12
stop_report_restore_return:
halt_forever:
 cli
 hlt
 jmp halt_forever
native_start:
 push %rbp
 mov %rsp,%rbp
 sub $96,%rsp
 leave
 ret
reporter:
 push %rbp
 mov %rsp,%rbp
 sub $256,%rsp
 leave
 ret
'''
        manual = assembled(output, 'positive-manual-parser-and-stop', manual_source,
                           assembler, objdump, boot=True)
        # Parser path: CALL8 + manual8 + CALL8 + child104 =128.
        # Stop path: saved r12=8 + align padding8 + CALL8 + reporter264 =288.
        assert manual['status'] == 'PASS' and manual['bound'] == 288
        manual_parser = assembled(output, 'positive-manual-parser-depth',
            manual_source.replace('sub $256,%rsp', 'sub $32,%rsp'), assembler, objdump, boot=True)
        assert manual_parser['status'] == 'PASS' and manual_parser['bound'] == 128
        native_flow_source=manual_source.replace(' call invoke_parser\n',' call native_start\n',1).replace(
            'invoke_parser:\n sub $8,%rsp\n call native_start\n add $8,%rsp\n ret\n','boot_flow_end:\n',1)
        native_flow=assembled(output,'positive-native-fetch-boot-flow',
            native_flow_source.replace('sub $256,%rsp','sub $32,%rsp'),assembler,objdump,boot=True)
        assert native_flow['status']=='PASS' and native_flow['bound']==8+8+96==112
        controls = [
            ('unknown-rsp-write', 'mov %rax,%rsp', 'unmodeled stack pointer mutation'),
            ('unknown-esp-write', 'mov %eax,%esp', 'unmodeled stack pointer mutation'),
            ('unknown-sp-write', 'mov %ax,%sp', 'unmodeled stack pointer mutation'),
            ('exchange-rsp-first', 'xchg %rax,%rsp', 'unmodeled register exchange'),
            ('exchange-rsp-second', 'xchg %rsp,(%rax)', 'unmodeled register exchange'),
            ('dynamic-stack-allocation', 'sub %rax,%rsp', 'dynamic or unparsed stack allocation'),
            ('dynamic-stack-alignment', 'and $-16,%rsp', 'unmodeled stack pointer mutation'),
            ('oversized-frame', 'sub $65536,%rsp', 'stack extent exhausted'),
            ('frame-pointer-write', 'mov %rax,%rbp', 'unmodeled frame pointer mutation'),
            ('partial-frame-pointer-write', 'mov %eax,%ebp', 'unmodeled frame pointer mutation'),
            ('saved-r12-clobber', 'mov %rax,%r12', 'callee can clobber'),
            ('pop-over-saved-rbp', 'add $32,%rsp\n pop %rax\n push %rax', 'crosses the live saved-frame-pointer slot'),
            ('add-over-saved-rbp', 'add $40,%rsp\n push %rax', 'crosses the live saved-frame-pointer slot'),
            ('call-over-saved-rbp', 'add $40,%rsp\n call child', 'crosses the live saved-frame-pointer slot'),
            ('indirect-call', 'call *%rax', 'indirect or unsupported control transfer'),
            ('indirect-jump', 'jmp *%rax', 'indirect or unsupported control transfer'),
            ('recursion', 'call entry', 'recursive call graph'),
            ('mutual-recursion', 'call child', 'recursive call graph'),
            ('unbalanced-return', 'ret', 'unbalanced or unsupported return'),
            ('callee-pop-return', 'ret $8', 'unbalanced or unsupported return'),
            ('cfg-merge-debt', 'test %rax,%rax\n je merge\n push %rax\nmerge:\n nop', 'inconsistent stack at CFG merge'),
            ('loop-growth', 'again:\n sub $8,%rsp\n jmp again', 'inconsistent stack at CFG merge'),
            ('unaligned-call', 'sub $8,%rsp\n call child', 'unaligned native call'),
            ('indexed-stack-reference', 'lea -16(%rbp,%rax,8),%rdx', 'indexed or unknown stack-relative reference'),
            ('spill-outside-frame', 'mov %rax,-8192(%rbp)', 'stack-relative reference exceeds'),
            ('overwrite-saved-rbp', 'mov %rax,(%rbp)', 'overwrite saved frame pointer'),
            ('overwrite-return-address', 'mov %rax,8(%rbp)', 'crosses function entry'),
            ('short-stack-push', 'pushw %ax', 'unsupported push/pop operand'),
            ('pop-rsp', 'pop %rsp', 'unsupported push/pop operand'),
            ('restore-flags', 'popfq', 'unsupported instruction'),
            ('enable-interrupts', 'sti', 'unsupported instruction'),
            ('unknown-enter', 'enter $8,$0', 'unsupported instruction'),
            ('unknown-condition', 'jo done\ndone:\n nop', 'unsupported instruction'),
            ('unexpected-halt', 'hlt', 'unmodeled halt path'),
            ('unexpected-iret', 'iretq', 'unsupported instruction'),
            ('outside-code-branch', 'jmp entry+1048576', 'control leaves admitted'),
            ('middle-of-instruction', 'jmp entry+2', 'control target is not an instruction boundary'),
        ]
        rejected = []
        for name, body, reason in controls:
            child = '\nchild:\n push %rbp\n mov %rsp,%rbp\n sub $32,%rsp\n call entry\n leave\n ret\n' if name == 'mutual-recursion' else CHILD
            observed = assembled(output, name, HEAD + body + TAIL + child, assembler, objdump)
            assert observed['status'] == 'REJECT' and reason in observed['reason'], (name, observed, reason)
            rejected.append(dict(name=name, reason=observed['reason']))
        native_rows = executable['executable_binding']['images'][0]['native']
        importer = next(row for row in native_rows if 'ext2_vfs_import' in row['exports'])
        import_entry = importer['exports']['ext2_vfs_import']
        linked_raw = Path(executable['linked']['path']).read_bytes()
        section = stack.elf(linked_raw)['sections']['.text']
        at = section['offset'] + import_entry - section['address']
        assert linked_raw[at:at+7] == bytes.fromhex('554889e54881ec')
        original_frame = struct.unpack_from('<I', linked_raw, at+7)[0]
        handoff = baseline['enter_user_handoff']['address']
        enter_export = next(row['exports']['native_enter_user'] for row in native_rows if 'native_enter_user' in row['exports'])
        early_call = symbols['descriptors_call_site']
        start = symbols['long64']
        boot_end = symbols['boot_flow_end'] if 'boot_flow_end' in symbols else symbols['invoke_parser']
        boot_text = section['data'][start-section['address']:boot_end-section['address']]
        decoded = stack.decode(boot_text, start, objdump)
        guard = next(ins for ins in decoded.values() if ins.operation == 'jne' and
                     stack.direct_target(ins) == symbols['fatal_status'] and len(ins.raw) == 6)
        def image_reject(*arguments, **options):
            options.setdefault('expected_stop_kind', expected_stop_kind)
            return image_control(*arguments, **options)
        changed = [
            image_reject(output, 'image-entry-sti', executable, symbols,
                          [(symbols['_start'], b'\xfb')], 'unmodeled 32-bit bootstrap'),
            image_reject(output, 'image-oversized-native-frame', executable, symbols,
                          [(import_entry+7, struct.pack('<I', 65536))], 'stack extent exhausted'),
            image_reject(output, 'image-insufficient-margin', executable, symbols,
                          [(import_entry+7, struct.pack('<I', original_frame+4096))], 'required transitive-bound margin'),
            image_reject(output, 'image-handoff-changed', executable, symbols,
                          [(handoff, bytes.fromhex('4801c4'))], 'unreviewed enter-user implementation'),
            image_reject(output, 'image-elf32-text-divergence', executable, symbols,
                          [(symbols['_start'], b'\xfb')], 'ELF32 and ELF64 loaded text differ', both=False),
            image_reject(output, 'image-stale-native-binding', executable, symbols,
                          [(import_entry+7, struct.pack('<I', original_frame+4096))], 'bound native text changed', refresh_native_hashes=False),
            image_reject(output, 'image-unbound-handoff-caller', executable, symbols,
                          [(early_call, b'\xe8'+struct.pack('<i',enter_export-(early_call+5)))],
                          'user handoff has an unbound external caller'),
            image_reject(output, 'image-bypass-frame-argument', executable, symbols,
                          [(guard.address+2, struct.pack('<i',symbols['enter_call_site']-guard.following))],
                          'user handoff call can bypass its bound frame argument'),
            loader_entry_control(output, executable, symbols, expected_stop_kind=expected_stop_kind),
        ]
        assert Path(runtime_report).read_bytes() == report_raw
        assert all(stack.identity(path) == before for path, before in identities.items())
        if 'boot_flow_end' in symbols:
            for label,mutation,reason in (
                ('boundary-past-callback',{'boot_flow_end':symbols['syscall_callback']+1},'end exactly'),
                ('ambiguous-parser-boundary',{'invoke_parser':symbols['boot_flow_end']},'ambiguous')):
                altered={**symbols,**mutation}
                try:stack.prove(executable,altered,candidate_bytes=65536,expected_stop_kind=expected_stop_kind)
                except stack.ProofError as error:
                    assert reason in str(error)
                    changed.append(dict(name=label,status='REJECT',reason=str(error),actual_images_unchanged=True))
                else:raise AssertionError(('changed boot boundary accepted',label))
        preserved_controls = len(rejected)+len(changed)
        assert preserved_controls == (48 if 'boot_flow_end' in symbols else 46)
        added_stop_controls = 0
        if expected_stop_kind == stack.STOP_KINDS[1]:
            stop_parts = baseline['stop_binding']['parts']
            # Authored instruction mutations; both image identities stay fresh.
            stop_mutations = [
                ('status-scalar-narrowed', 'status_scalar', 0, b'\x49', b'\x41'),
                ('status-from-other-register', 'status_scalar', 2, b'\xc0', b'\xc8'),
                ('runtime-length', 'runtime_bytes', 1, struct.pack('<I',512), struct.pack('<I',511)),
                ('observation-length', 'observation_bytes', 1, struct.pack('<I',16), struct.pack('<I',15)),
                ('r12-save-changed', 'save_r12', 1, b'\x54', b'\x55'),
                ('original-rsp-not-captured', 'save_rsp', 2, b'\xe4', b'\xe5'),
                ('alignment-mask-changed', 'align_rsp', 3, b'\xf0', b'\xf8'),
                ('stack-restore-changed', 'restore_rsp', 2, b'\xe4', b'\xec'),
                ('r12-pop-changed', 'restore_r12', 1, b'\x5c', b'\x5d'),
            ]
            for name, part_name, offset, before, after in stop_mutations:
                row = stop_parts[part_name]
                raw = bytes.fromhex(row['hex'])
                assert raw[offset:offset+len(before)] == before
                changed.append(image_reject(output, 'stop-start-'+name, executable, symbols,
                    [(row['address']+offset,after)], 'stop envelope byte binding failed'))
            for part_name in ('runtime_root','observation_root'):
                row = stop_parts[part_name]
                raw = bytes.fromhex(row['hex'])
                assert len(raw) == 7 and raw[:3] in (bytes.fromhex('488d3d'),bytes.fromhex('488d15'))
                before = raw[3:]
                after = struct.pack('<i',struct.unpack('<i',before)[0]+8)
                name,offset = part_name+'-displaced',3
                changed.append(image_reject(output, 'stop-start-'+name, executable, symbols,
                    [(row['address']+offset,after)], 'stop envelope byte binding failed'))
            row = stop_parts['native_call']
            raw = bytes.fromhex(row['hex'])
            assert len(raw)==5 and raw[:1]==b'\xe8'
            name,offset,before = 'wrong-native-target',1,raw[1:]
            after = struct.pack('<i',symbols['native_disk_init_stop_report']-(row['address']+5))
            changed.append(image_reject(output, 'stop-start-'+name, executable, symbols,
                    [(row['address']+offset,after)], 'stop envelope byte binding failed'))
            changed.append(image_reject(output,'wrong-explicit-stop-kind',executable,symbols,[], '',
                expected_stop_kind=stack.STOP_KINDS[0]))
            added_stop_controls = 13
        assert len(rejected)+len(changed) == preserved_controls+added_stop_controls
        result.update(status='PASS', positive_controls=[positive, balanced, manual, manual_parser,native_flow],
            assembled_rejection_controls=rejected, changed_image_controls=changed,
            rejection_controls=len(rejected)+len(changed), preserved_rejection_controls=preserved_controls,
            stop_argument_alignment_restore_controls=added_stop_controls,
            expected_stop_kind=expected_stop_kind, fatal_path_kind=baseline['fatal_path_kind'],
            stop_binding=baseline['stop_binding'],
            maximum_stack_bytes=baseline['maximum_stack_bytes'],
            required_stack_bytes=baseline['required_stack_bytes'],
            evaluated_stack_bytes=65536, all_inputs_reread=True,
            source_and_tool_inputs=identities, runtime_report=stack.identity(runtime_report),
            proof=stack.identity(output/'image-proof.json'))
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        write_json(output/'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--stop-kind', choices=stack.STOP_KINDS, default=stack.STOP_KINDS[0])
    args = parser.parse_args()
    result = run_controls(args.runtime_report.resolve(), args.output, expected_stop_kind=args.stop_kind)
    print(json.dumps({key: result[key] for key in ('status', 'rejection_controls',
        'maximum_stack_bytes', 'required_stack_bytes', 'runtime_qualified')}))


if __name__ == '__main__':
    main()
