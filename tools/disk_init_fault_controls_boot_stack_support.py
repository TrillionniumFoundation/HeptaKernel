#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged generic boot-stack consumer on verified runtime102."""
from __future__ import annotations
import ast
import copy
from pathlib import Path
import re
import struct
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_publication_support as publication

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'test-disk-init-boot-stack'
OBSERVER = 'tests/test_disk_init_boot_stack.py'
require, identity, read = roles.require, roles.identity, roles.read_receipt


def select(report_path):
    candidate, matrix, built, selection = roles.select(report_path)
    original = candidate.BASELINE_ROOT.resolve()
    path = original / OBSERVER
    require(path.read_bytes() == (ROOT / OBSERVER).read_bytes(), 'Original boot-stack consumer changed')
    observer = roles.load_module('_fault_controls_original_boot_stack', path)
    require(observer.ROOT == original and observer.stack is candidate.runtime.boot_stack,
            'Boot-stack consumer imported another checker')
    workflow = native.workflow_inventory()
    recipes = []
    for root in (original, ROOT):
        text = (root / 'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
        found = re.findall(r'^' + TARGET + r':[^\n]*\n((?:\t[^\n]*\n)+)', text, re.M)
        require(len(found) == 1 and 'tests/test_disk_init_boot_stack.py' in found[0] and
                '--runtime-report "$(disk_init_runtime_report)"' in found[0], 'Boot-stack target recipe differs')
        recipes.append(found[0])
    require(TARGET in workflow['targets'] and recipes[0] == recipes[1], 'Boot-stack target or original recipe changed')
    proof = observer.stack.prove(built['executable'], built['physical_binding']['symbols'])
    require(proof == built['stack_proofs']['boot'] and proof['status'] == 'PASS' and
            proof['native_regions'] == 102, 'Candidate complete boot-stack proof differs')
    sources = {}
    for source in observer.stack.source_paths() | {path}:
        relative = source.relative_to(original)
        require(source.read_bytes() == (ROOT / relative).read_bytes(), 'Original stack checker source differs')
        sources[str(source)] = identity(source)
    bound = dict(runtime_selection=selection, original_observer=identity(path), original_root=str(original),
        original_checker_sources=sources, workflow=workflow, original_recipe=recipes[0],
        direct_original_main_required=True, original_make_recipe_executed=False,
        original_profile_wrapper_executed=False, old_verifier_used_on_candidate=False,
        validator_functions_replaced=False, complete_boot_stack_proof=proof)
    return candidate, matrix, built, observer, bound


def sources(candidate, matrix, built, selection, runner):
    result = roles.source_inputs(candidate, matrix, built, runner)
    result.update(selection['original_checker_sources'])
    for path in (Path(__file__), Path(native.__file__), Path(publication.__file__), native.WORKFLOW, native.MAKEFILE):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def command(selection, python, directory):
    return [python, '-I', '-S', '-B', selection['original_observer']['path'], '--runtime-report',
            selection['runtime_selection']['runtime_report']['path'], '--output', str(directory)]


def text_expression(node, values):
    """Read the old fixture declarations without executing the old test body."""
    if isinstance(node, ast.Constant) and type(node.value) in (str, int):
        return node.value
    if isinstance(node, ast.Name) and node.id in values:
        return values[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = text_expression(node.left, values), text_expression(node.right, values)
        require(type(left) is type(right) is str, 'Fixture addition is not literal text')
        return left + right
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'replace':
        source = text_expression(node.func.value, values)
        arguments = [text_expression(item, values) for item in node.args]
        require(type(source) is str and not node.keywords and len(arguments) in (2, 3) and
                all(type(value) is str for value in arguments[:2]) and
                (len(arguments) == 2 or type(arguments[2]) is int), 'Fixture replacement is not literal text')
        return source.replace(*arguments)
    raise ValueError('Unsupported original boot-stack fixture expression')


def catalog(observer):
    tree = ast.parse(Path(observer.__file__).read_bytes())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'run_controls']
    require(len(functions) == 1, 'Original boot-stack main body differs')
    body = functions[0]
    values = {name: getattr(observer, name) for name in ('HEAD', 'TAIL', 'CHILD')}
    declarations = {}
    for node in ast.walk(body):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ('manual_source', 'native_flow_source', 'controls'):
                    require(target.id not in declarations, 'Ambiguous original fixture declaration')
                    declarations[target.id] = node.value
    values['manual_source'] = text_expression(declarations['manual_source'], values)
    values['native_flow_source'] = text_expression(declarations['native_flow_source'], values)
    positives = []
    bounds = (8312, 48, 288, 128, 112)
    for node in ast.walk(body):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'assembled':
            if len(node.args) >= 3 and isinstance(node.args[1], ast.Constant):
                name = node.args[1].value
                if type(name) is str and name.startswith('positive-'):
                    boot = any(item.arg == 'boot' and isinstance(item.value, ast.Constant) and item.value.value is True
                               for item in node.keywords)
                    positives.append(dict(name=name, source=text_expression(node.args[2], values), boot=boot))
    require([row['name'] for row in positives] == ['positive-transitive-probes', 'positive-balanced-branch-loop',
        'positive-manual-parser-and-stop', 'positive-manual-parser-depth', 'positive-native-fetch-boot-flow'],
        'Original boot-stack positive catalog differs')
    for row, bound in zip(positives, bounds, strict=True):
        row.update(status='PASS', bound=bound)
    negatives = ast.literal_eval(declarations['controls'])
    require(len(negatives) == 37 and len({row[0] for row in negatives}) == 37 and
            all(type(row) is tuple and len(row) == 3 and all(type(item) is str for item in row) for row in negatives),
            'Original boot-stack refusal catalog differs')
    alternate = [node.value for node in ast.walk(body) if isinstance(node, ast.Assign) and
                 any(isinstance(target, ast.Name) and target.id == 'child' for target in node.targets)]
    require(len(alternate) == 1 and isinstance(alternate[0], ast.IfExp) and
            isinstance(alternate[0].body, ast.Constant) and type(alternate[0].body.value) is str,
            'Original mutual-recursion fixture differs')
    result = list(positives)
    for name, source, reason in negatives:
        child = alternate[0].body.value if name == 'mutual-recursion' else observer.CHILD
        result.append(dict(name=name, source=observer.HEAD + source + observer.TAIL + child,
                           boot=False, status='REJECT', reason=reason))
    require(len(result) == len({row['name'] for row in result}) == 42, 'Boot-stack fixture catalog is incomplete')
    return result


def replay_fixture(observer, entry, directory, assembler, objdump):
    stack = observer.stack
    directory = Path(directory) / entry['name']
    source, obj = directory / 'fixture.S', directory / 'fixture.o'
    require(source.read_bytes() == entry['source'].encode(), 'Original assembled fixture source differs')
    require(roles.strict_json((directory / 'command.json').read_bytes()) ==
            [assembler, '--64', '-o', str(obj), str(source)], 'Original fixture assembler command differs')
    object_id, source_id = identity(obj), identity(source)
    parsed = stack.elf(read(object_id))
    raw = parsed['sections']['.text']['data']
    instructions = stack.decode(raw, observer.BASE, Path(objdump))
    symbols = {name: observer.BASE + row['value'] for name, row in parsed['symbols'].items()} if entry['boot'] else {}
    spans = [(symbols['native_start'] if entry['boot'] else observer.BASE, observer.BASE + len(raw))]
    analyzer = stack.Analyzer(instructions, spans, symbols, -1, 65536)
    try:
        observed = analyzer.function(observer.BASE, 'boot' if entry['boot'] else 'native')
    except stack.ProofError as error:
        result = dict(status='REJECT', reason=str(error))
    else:
        result = dict(status='PASS', bound=observed['bytes'], functions=len(analyzer.functions),
                      calls=sum(len(row['calls']) for row in analyzer.functions.values()))
    require(result['status'] == entry['status'] and
            (result['bound'] == entry['bound'] if entry['status'] == 'PASS' else entry['reason'] in result['reason']),
            'Saved assembled fixture semantic result differs')
    result.update(source=source_id, object=object_id)
    require(result == roles.strict_json((directory / 'result.json').read_bytes()),
            'Saved original assembled proof record differs')
    read(object_id)
    read(source_id)
    return result


def image_catalog(observer, built):
    stack, executable = observer.stack, built['executable']
    symbols, baseline = built['physical_binding']['symbols'], built['stack_proofs']['boot']
    native_rows = executable['executable_binding']['images'][0]['native']
    importer = next(row for row in native_rows if 'ext2_vfs_import' in row['exports'])
    entry = importer['exports']['ext2_vfs_import']
    parsed = stack.elf(read(executable['linked']))
    section = parsed['sections']['.text']
    at = entry - section['address']
    require(section['data'][at:at + 7] == bytes.fromhex('554889e54881ec'), 'Original importer frame differs')
    frame = struct.unpack_from('<I', section['data'], at + 7)[0]
    handoff = baseline['enter_user_handoff']['address']
    target = next(row['exports']['native_enter_user'] for row in native_rows if 'native_enter_user' in row['exports'])
    early, start, stop = symbols['descriptors_call_site'], symbols['long64'], symbols['boot_flow_end']
    decoded = stack.decode(section['data'][start - section['address']:stop - section['address']], start,
                           Path(baseline['decoder']['path']))
    guard = next(row for row in decoded.values() if row.operation == 'jne' and
                 stack.direct_target(row) == symbols['fatal_status'] and len(row.raw) == 6)
    specifications = [
        ('image-entry-sti', symbols['_start'], b'\xfb', 'unmodeled 32-bit bootstrap', True, True),
        ('image-oversized-native-frame', entry + 7, struct.pack('<I', 65536), 'stack extent exhausted', True, True),
        ('image-insufficient-margin', entry + 7, struct.pack('<I', frame + 4096), 'required transitive-bound margin', True, True),
        ('image-handoff-changed', handoff, bytes.fromhex('4801c4'), 'unreviewed enter-user implementation', True, True),
        ('image-elf32-text-divergence', symbols['_start'], b'\xfb', 'ELF32 and ELF64 loaded text differ', True, False),
        ('image-stale-native-binding', entry + 7, struct.pack('<I', frame + 4096), 'bound native text changed', False, True),
        ('image-unbound-handoff-caller', early, b'\xe8' + struct.pack('<i', target - early - 5), 'user handoff has an unbound external caller', True, True),
        ('image-bypass-frame-argument', guard.address + 2, struct.pack('<i', symbols['enter_call_site'] - guard.following),
         'user handoff call can bypass its bound frame argument', True, True),
    ]
    return [dict(name=name, address=address, after_hex=raw.hex(), reason=reason,
                 refresh_native_hashes=refresh, both=both, loader_entry=False)
            for name, address, raw, reason, refresh, both in specifications] + [
        dict(name='image-elf32-loader-entry', reason='unexpected loader entry',
             refresh_native_hashes=True, both=True, loader_entry=True)]


def derive_image(raw, parsed, control, index, symbols):
    changed = bytearray(raw)
    section = parsed['sections']['.text']
    if control['loader_entry']:
        if index == 1:
            require(parsed['bits'] == 32, 'Loader control is not ELF32')
            struct.pack_into('<I', changed, 24, symbols['_start'] + 1)
    elif control['both'] or index == 0:
        after = bytes.fromhex(control['after_hex'])
        offset = section['offset'] + control['address'] - section['address']
        require(section['offset'] <= offset < offset + len(after) <= section['offset'] + section['size'] and
                raw[offset:offset + len(after)] != after, 'Boot-stack mutation leaves its original text or changes nothing')
        changed[offset:offset + len(after)] = after
    require(len(changed) == len(raw), 'Boot-stack mutation changed file extent')
    return bytes(changed)


def replay_images(observer, built, directory):
    stack, executable, symbols = observer.stack, built['executable'], built['physical_binding']['symbols']
    result = []
    for control in image_catalog(observer, built):
        output = Path(directory) / control['name']
        changed = copy.deepcopy(executable)
        for index, key in enumerate(('linked', 'image')):
            raw = read(executable[key])
            image = stack.elf(raw)
            wanted = derive_image(raw, image, control, index, symbols)
            path = output / (key + '.elf')
            changed[key] = publication.control_file(path, wanted, False)
            if control['refresh_native_hashes']:
                section = image['sections']['.text']
                for row in changed['executable_binding']['images'][index]['native']:
                    offset = section['offset'] + row['text_base'] - section['address']
                    row['loaded_text_sha256'] = stack.sha(wanted[offset:offset + row['text_bytes']])
        try:
            stack.prove(changed, symbols, candidate_bytes=65536)
        except stack.ProofError as error:
            reason = str(error)
            require(control['reason'] in reason, 'Saved image control failed for another reason')
        else:
            raise ValueError('Saved boot-stack image mutation was accepted')
        observed = dict(name=control['name'], status='REJECT', reason=reason)
        if control['loader_entry']:
            observed['input_identity_refreshed'] = True
        else:
            observed.update(input_identities_refreshed=True, native_loaded_hashes_refreshed=control['refresh_native_hashes'])
        require(observed == roles.strict_json((output / 'result.json').read_bytes()), 'Saved image-control result differs')
        for key in ('linked', 'image'):
            read(changed[key])
        result.append(observed)
    for name, changes, reason in (
            ('boundary-past-callback', {'boot_flow_end': symbols['syscall_callback'] + 1}, 'end exactly'),
            ('ambiguous-parser-boundary', {'invoke_parser': symbols['boot_flow_end']}, 'ambiguous')):
        try:
            stack.prove(executable, dict(symbols, **changes), candidate_bytes=65536)
        except stack.ProofError as error:
            require(reason in str(error), 'Saved boundary control failed for another reason')
            result.append(dict(name=name, status='REJECT', reason=str(error), actual_images_unchanged=True))
        else:
            raise ValueError('Saved boot-stack boundary mutation was accepted')
    require(len(result) == 11, 'Boot-stack image and boundary catalog differs')
    return result


def original_readback(observer, built, selection, directory):
    directory = Path(directory)
    receipt = identity(directory / 'report.json')
    report = roles.strict_json(read(receipt))
    require(report['schema'] == 'heptakernel.disk-init-boot-stack-controls.v1' and report['status'] == 'PASS' and
            report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD' and
            type(report['qemu_boots']) is int and report['qemu_boots'] == 0 and
            report['runtime_report'] == selection['runtime_selection']['runtime_report'] and
            report['output'] == str(directory) and report['all_inputs_reread'] is True,
            'Original candidate boot-stack result or scope differs')
    proof = roles.strict_json(read(report['proof']))
    require(report['proof']['path'] == str(directory / 'image-proof.json') and
            proof == dict(built['stack_proofs']['boot'], candidate_only=True) and proof['native_regions'] == 102 and
            all(report[key] == proof[key] for key in ('maximum_stack_bytes', 'required_stack_bytes')) and
            report['evaluated_stack_bytes'] == 65536, 'Original complete candidate proof differs')
    inputs = report['source_and_tool_inputs']
    require(set(selection['original_checker_sources']) <= set(inputs), 'Original stack source inventory incomplete')
    for path, row in inputs.items():
        require(row['path'] == path, 'Original stack tool or source role differs')
        read(row)
    extras = set(inputs) - set(selection['original_checker_sources'])
    require(len(extras) == 2, 'Original stack assembler/decoder inventory differs')
    assembler = [path for path in extras if Path(path).name in ('as', 'x86_64-linux-gnu-as')]
    objdump = [path for path in extras if Path(path).name in ('objdump', 'x86_64-linux-gnu-objdump')]
    require(len(assembler) == len(objdump) == 1, 'Original stack tool roles are ambiguous')
    entries = catalog(observer)
    fixtures = [replay_fixture(observer, row, directory, assembler[0], objdump[0]) for row in entries]
    require(report['positive_controls'] == fixtures[:5] and
            report['assembled_rejection_controls'] == [dict(name=row['name'], reason=actual['reason'])
                for row, actual in zip(entries[5:], fixtures[5:], strict=True)], 'Original assembled catalog differs')
    image_controls = replay_images(observer, built, directory)
    require(report['changed_image_controls'] == image_controls and report['rejection_controls'] == 48,
            'Original boot-stack refusal catalog differs')
    expected = {'report.json', 'image-proof.json'}
    for row in entries:
        expected.update(row['name'] + '/' + name for name in ('fixture.S', 'fixture.o', 'command.json', 'result.json'))
    for row in image_controls[:9]:
        expected.update(row['name'] + '/' + name for name in ('linked.elf', 'image.elf', 'result.json'))
    files = native.census(directory)
    require(set(files) == expected, 'Original boot-stack complete artifact inventory differs')
    read(receipt)
    return dict(original_report=receipt, original_complete_102_object_proof=report['proof'],
        original_positive_controls=5, original_assembled_refusals=37, original_image_and_boundary_refusals=11,
        original_fixture_assembler_executions=42, saved_refusals_replayed=48, saved_positives_replayed=5,
        original_sources_and_tools=inputs, complete_artifacts=files,
        new_assembler_executions=0, new_native_calls=0, new_guest_executions=0,
        original_stdout_summary={key: report[key] for key in ('status', 'rejection_controls',
            'maximum_stack_bytes', 'required_stack_bytes', 'runtime_qualified')})
