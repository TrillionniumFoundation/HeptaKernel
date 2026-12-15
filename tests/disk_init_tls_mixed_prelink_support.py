#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile an ordinary HIA gate and admit only sealed inert TLS ELF inputs."""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native mixed admission requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_hia_tls_mixed_prelink as author
import bootstrap_hia as core
import check_disk_init_boot_stack as stack
from hia_link_scalar_support import elf
from hia_object_snapshot import sealed_objects, verify_originals

SCHEMA = 'heptakernel.disk-init-tls-mixed-prelink.v1'
COMPILED_SCHEMA = 'heptakernel.tls-mixed-prelink-compiled.v1'
AUTHOR = ROOT / 'tools/author_hia_tls_mixed_prelink.py'
ABI = ROOT / 'compatibility/hia-tls-mixed-prelink-abi.json'
DOC = ROOT / 'docs/native-hia-tls-mixed-prelink.md'
WORKFLOW = ROOT / '.github/workflows/native-hia-tls-mixed-prelink-source.yml'
CORE_SHA = '87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
GENERATED_SOURCE = ROOT / 'src/hia_tls_mixed_prelink.hepta'
CANONICAL_SHA = 'bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37'
ORDER = ('caller','snapshot','set_commit','arch_prctl','usercopy_plan','anon_ownership','raw_usercopy')
TOPOLOGY = [1,2,3,5,6,4,0]
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(value, sort_keys=True, indent=2) + '\n').encode('utf-8'))


def source_paths():
    return sorted({Path(__file__).resolve(), AUTHOR, ABI, DOC, WORKFLOW,
        Path(author.scalar.__file__).resolve(), Path(author.views.__file__).resolve(),
        ROOT / 'tools/hia_link_scalar_overlay.py', Path(core.__file__).resolve(), core.LOCK,
        ROOT / 'tests/hia_link_scalar_support.py', ROOT / 'tools/hia_object_snapshot.py',
        *stack.source_paths(), *({GENERATED_SOURCE} if GENERATED_SOURCE.is_file() else set())})


def source_rows():
    return {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}


def upstream_rows(root):
    root = Path(root).resolve()
    lock = json.loads(core.LOCK.read_bytes())
    custody = core.source_identity(root, lock)
    listed = subprocess.run(['git','-C',str(root),'ls-files','-z'], capture_output=True, check=True, timeout=30).stdout
    result = {}
    for raw in listed.split(b'\0'):
        if not raw:
            continue
        name = raw.decode('utf-8')
        path = root / name
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        if path.is_file():
            assert not path.is_symlink()
            result[name] = identity(path)
    assert result and lock['compiler_source'] in result
    assert result[lock['compiler_source']]['sha256'] == lock['compiler_source_sha256']
    return dict(checkout=custody, root=str(root), files=result)


def command(output, label, argv, *, data=None, environment=None, pass_fds=()):
    result = subprocess.run([str(x) for x in argv], input=data, capture_output=True,
        env=environment, timeout=120, pass_fds=pass_fds)
    (output / (label + '.stdout')).write_bytes(result.stdout)
    (output / (label + '.stderr')).write_bytes(result.stderr)
    receipt = dict(argv=[str(x) for x in argv], returncode=result.returncode,
        stdin=None if data is None else dict(bytes=len(data), sha256=sha(data)),
        stdout=identity(output / (label + '.stdout')), stderr=identity(output / (label + '.stderr')))
    if environment is not None:
        receipt['environment'] = dict(environment)
    write_json(output / (label + '.command.json'), receipt)
    assert result.returncode == 0, (label, receipt)
    return result.stdout


def native_stack(raw, decoder):
    assert identity(Path(stack.__file__))['sha256'] == CANONICAL_SHA
    policy = stack.load_policy()
    parsed = elf(raw)
    text = parsed['sections']['.text']['data']
    entry = parsed['symbols']['f0']
    assert entry['info'] == 18 and entry['section'] == parsed['sections']['.text']['index']
    instructions = stack.decode(text, 0, decoder)
    analyzer = stack.Analyzer(instructions, [(0,len(text))], {}, -1, 65536)
    bound = analyzer.function(entry['value'])
    assert bound['return_sites'] > 0 and not analyzer.handoff_sites
    required = 3 * (8 + bound['bytes']) + 4096
    assert required <= 65536, dict(configured_bytes=65536,
        transitive_bytes=bound['bytes'], caller_return_bytes=8,
        required_bytes=required, chain=bound['chain'], root=bound,
        functions=[dict(row) for _,row in sorted(analyzer.functions.items())])
    return dict(status='PASS', configured_bytes=65536, entry=entry['value'],
        transitive_bytes=bound['bytes'], caller_return_bytes=8,
        minimum_capacity_multiple=policy['minimum_capacity_multiple'],
        additional_reserve_bytes=policy['additional_reserve_bytes'],
        required_bytes=required, canonical_checker=identity(Path(stack.__file__)),
        policy=identity(stack.POLICY), decoder=identity(decoder),
        complete_text_bytes=len(text), complete_text_sha256=sha(text),
        decoded_instructions=len(instructions), root=bound,
        functions=[dict(row) for _,row in sorted(analyzer.functions.items())],
        ordinary_gate_only=True, whole_image_stack_proof=False)


def compile_gate(output, *, core_compiler, author_root):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    core_compiler, author_root = Path(core_compiler).resolve(), Path(author_root).resolve()
    result = dict(schema=COMPILED_SCHEMA, status='FAIL', output=str(output),
        native_gate_executions=0, provider_object_executions=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        before = source_rows()
        tools = {name: identity(Path(shutil.which(name) or '').resolve()) for name in ('ld','nm','objdump','git')}
        tools['python'] = identity(Path(sys.executable).resolve())
        upstream = upstream_rows(author_root)
        compiler = identity(core_compiler)
        assert compiler['sha256'] == CORE_SHA
        abi = json.loads(ABI.read_bytes())
        assert abi['source_author_sha256'] == identity(AUTHOR)['sha256']
        assert abi['schema'] == 'heptakernel.hia-tls-mixed-prelink-abi.v1'
        bootstrap_path = core_compiler.parent / 'bootstrap-report.json'
        bootstrap = json.loads(bootstrap_path.read_bytes())
        assert bootstrap['schema'] == 'heptakernel.hia-bootstrap.v1' and bootstrap['status'] == 'PASS'
        assert bootstrap['source'] == upstream['checkout']
        assert bootstrap['native_compiler_sha256'] == CORE_SHA
        assert bootstrap['native_compiler_bytes'] == compiler['bytes']
        for name, row in before.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert identity(target)['sha256'] == row['sha256']
        for index in range(2):
            command(output, 'author-' + str(index), [sys.executable,'-I','-S','-B',AUTHOR,
                '--root',author_root,'--output',output / ('author-' + str(index))])
        source = (output / 'author-0/prelink.hepta').read_bytes()
        assert source == (output / 'author-1/prelink.hepta').read_bytes()
        if GENERATED_SOURCE.is_file():
            assert GENERATED_SOURCE.read_bytes() == source
        shape = json.loads((output / 'author-0/authoring-report.json').read_bytes())
        assert shape == json.loads((output / 'author-1/authoring-report.json').read_bytes())
        assert shape['status'] == 'AUTHORED_NOT_COMPILED'
        assert shape['source_bytes'] == len(source) and shape['source_sha256'] == sha(source)
        assert shape['functions'] <= 128 and shape['blocks'] <= 1536 and shape['instructions'] <= 8192
        assert shape['maximum_block_parameters'] <= 16
        assert shape['maximum_blocks_per_function'] <= 256
        assert shape['maximum_ssa_names_per_function'] <= 2048
        assert source.startswith(b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n')
        assert not re.findall(rb'^import ',source,re.M) and b'x86.' not in source
        native = [command(output, 'compile-' + str(i), [core_compiler], data=source, environment={'PATH':''})
                  for i in range(2)]
        assert native[0] == native[1] and native[0][:8] == b'\x7fELF\x02\x01\x01\x00'
        assert all(not (output / ('compile-' + str(i) + '.stderr')).read_bytes() for i in range(2))
        raw = native[0]
        obj = output / 'gate.o'
        obj.write_bytes(raw)
        parsed = elf(raw)
        assert struct.unpack_from('<HHI',raw,16) == (1,62,1)
        text_section = parsed['sections']['.text']
        exports = {name:row for name,row in parsed['symbols'].items()
            if row['info'] == 18 and row['section'] == text_section['index']}
        assert set(exports) == {'f0'}
        assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
        assert not command(output,'undefined-object',[tools['nm']['path'],'-u',obj]).strip()
        proof = native_stack(raw, tools['objdump']['path'])
        shared = output / 'gate.so'
        with sealed_objects([obj], [sha(raw)]) as snapshot:
            command(output,'link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',shared,*snapshot['paths']],pass_fds=snapshot['descriptors'])
            verify_originals([obj],snapshot['payloads'])
            seals = snapshot['seals']
        assert not command(output,'undefined-shared',[tools['nm']['path'],'-u',shared]).strip()
        final = elf(shared.read_bytes())
        assert final['sections']['.text']['data'] == text_section['data']
        assert not any(row['size'] for row in final['sections'].values() if row['type'] in (4,9))
        assert source_rows() == before and upstream_rows(author_root) == upstream
        assert identity(core_compiler) == compiler
        for name,row in tools.items():
            assert identity(row['path']) == row
        result.update(status='COMPILED_STACK_BOUND', source_inputs=before, upstream=upstream,
            compiler=compiler, original_bootstrap=identity(bootstrap_path), tools=tools,
            authoring=shape, hia_source=identity(output / 'author-0/prelink.hepta'),
            identical_authoring_passes=2, empty_PATH_identical_compiles=2,
            object=identity(obj), shared=identity(shared), sealed_gate_object_mask=seals,
            text_bytes=len(text_section['data']), text_sha256=sha(text_section['data']),
            stack_proof=proof, every_source_tool_object_reread=True,
            mixed_graph_admitted=False, provider_objects_loaded=False,
            machine_code_authored_by_python=False)
        result['artifacts'] = {str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'compiled-report.json'}
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'compiled-report.json', result)
    return result


def verify_compiled(report):
    assert report['schema'] == COMPILED_SCHEMA and report['status'] == 'COMPILED_STACK_BOUND'
    assert report['source_inputs'] == source_rows()
    assert report['upstream'] == upstream_rows(report['upstream']['root'])
    assert report['compiler']['sha256'] == CORE_SHA and identity(report['compiler']['path']) == report['compiler']
    assert identity(report['original_bootstrap']['path']) == report['original_bootstrap']
    for row in report['tools'].values():
        assert identity(row['path']) == row
    output = Path(report['output'])
    assert json.loads((output / 'compiled-report.json').read_bytes()) == report
    inventory = {str(path.relative_to(output)):identity(path)
        for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'compiled-report.json'}
    assert inventory == report['artifacts']
    for name,row in report['source_inputs'].items():
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    source = Path(report['hia_source']['path']).read_bytes()
    assert identity(report['hia_source']['path']) == report['hia_source']
    assert source == (output / 'author-1/prelink.hepta').read_bytes()
    raw = Path(report['object']['path']).read_bytes()
    assert identity(report['object']['path']) == report['object']
    assert raw == (output / 'compile-0.stdout').read_bytes() == (output / 'compile-1.stdout').read_bytes()
    assert identity(report['shared']['path']) == report['shared']
    assert elf(Path(report['shared']['path']).read_bytes())['sections']['.text']['data'] == elf(raw)['sections']['.text']['data']
    assert native_stack(raw, report['tools']['objdump']['path']) == report['stack_proof']
    assert report['native_gate_executions'] == report['provider_object_executions'] == report['guest_executions'] == 0
    assert report['empty_PATH_identical_compiles'] == report['identical_authoring_passes'] == 2
    return report


def bundle(objects, reference):
    assert len(objects) == 7 and len(reference) == len(objects[6])
    cursor = 144
    header = bytearray(b'HIATLM01' + struct.pack('<QQQ',1,7,len(reference)))
    for raw in objects:
        assert 64 <= len(raw) <= 1048576
        header.extend(struct.pack('<QQ',cursor,len(raw)))
        cursor += len(raw)
    answer = bytes(header) + b''.join(objects) + reference
    assert len(header) == 144 and len(answer) <= 16777216
    return answer


def success_output():
    out = bytearray(256)
    out[:8] = b'HIATLO01'
    struct.pack_into('<QQQQQQ',out,8,1,7,17,8,1,7)
    struct.pack_into('<7Q',out,64,*TOPOLOGY)
    return bytes(out)


class OwnedBuffer:
    def __init__(self, value, salt):
        self.length = len(value)
        self.prefix = bytes([salt]) * 64
        self.suffix = bytes([salt ^ 255]) * 64
        self.before = self.prefix + value + self.suffix
        self.storage = C.create_string_buffer(self.before, len(self.before))
        self.base = C.addressof(self.storage)
        self.address = self.base + 64

    def payload(self):
        return self.storage.raw[64:64 + self.length]

    def check(self, expected):
        assert len(expected) == self.length
        after = self.storage.raw
        assert after == self.prefix + expected + self.suffix
        return dict(logical_bytes=self.length, allocated_bytes=len(after),
            complete_before_sha256=sha(self.before), complete_after_sha256=sha(after),
            canary_bytes=128, complete_canaries_unchanged=True)


def loaded_gate(compiled):
    verify_compiled(compiled)
    shared = Path(compiled['shared']['path'])
    assert shared == Path(compiled['output']) / 'gate.so'
    final = elf(shared.read_bytes())
    library = C.CDLL(str(shared))
    function = library.f0
    function.argtypes = [C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64]
    function.restype = C.c_uint32
    base = C.cast(function,C.c_void_p).value - final['symbols']['f0']['value']
    section = final['sections']['.text']
    address = base + section['address']
    assert C.string_at(address,section['size']) == section['data']
    assert sha(section['data']) == compiled['text_sha256']
    return library,function,address,section['data']


def call_gate(function, loaded_address, loaded_text, payload):
    source = OwnedBuffer(payload,0xA3)
    output = OwnedBuffer(b'\xA5' * 256,0xB7)
    workspace = OwnedBuffer(b'\x5A' * 65536,0xC9)
    spans = sorted((x.base,x.base + len(x.before)) for x in (source,output,workspace))
    assert all(a[1] <= b[0] for a,b in zip(spans,spans[1:]))
    assert C.string_at(loaded_address,len(loaded_text)) == loaded_text
    code = function(source.address,source.length,output.address,output.length,
                    workspace.address,workspace.length)
    observed = output.payload()
    scratch = workspace.payload()
    memory = dict(source=source.check(payload),output=output.check(observed),workspace=workspace.check(scratch))
    assert C.string_at(loaded_address,len(loaded_text)) == loaded_text
    return code,observed,scratch,memory


def refusal_inputs(objects, reference):
    original = bundle(objects,reference)
    rows = []
    def wire(name, at, value, code=2):
        changed = bytearray(original)
        struct.pack_into('<Q',changed,at,value)
        rows.append((name,bytes(changed),code))
    wire('wire-magic',0,0)
    wire('wire-version',8,2)
    wire('wire-object-count',16,8)
    wire('wire-overlapping-first-range',32,143)
    wire('wire-short-object',40,63)
    wire('wire-reference-size',24,len(reference)-1,12)
    rows.append(('wire-trailing-byte',original+b'\0',2))
    for index in range(6):
        parsed = elf(objects[index])
        name = author.METADATA[index][0]
        at = parsed['sections'][name]['offset']
        for suffix, position, value in (
            ('metadata-magic',at,0),
            ('contract-domain',at+32+312,255)):
            changed = bytearray(objects[index])
            struct.pack_into('<Q',changed,position,value)
            others = list(objects)
            others[index] = bytes(changed)
            rows.append((ORDER[index]+'-'+suffix,bundle(others,reference),5))
    caller = elf(objects[0])
    metadata = caller['sections']['.hia.tcabi']['offset']
    for label, position, value in (
        ('caller-effect-domain',metadata+32+2*320+32,126),
        ('caller-raw-view-type',metadata+32+9*320+40,7),
        ('caller-declared-call-count',metadata+32+4*320+304,1)):
        changed = bytearray(objects[0])
        struct.pack_into('<Q',changed,position,value)
        rows.append((label,bundle([bytes(changed),*objects[1:]],reference),5))
    relocation = caller['sections']['.rela.text']['offset']
    for label, position, width, value in (
        ('caller-relocation-zero-offset',relocation,8,0),
        ('caller-relocation-kind',relocation+8,4,2),
        ('caller-relocation-symbol',relocation+12,4,0),
        ('caller-relocation-addend',relocation+16,8,(1<<64)-8)):
        changed = bytearray(objects[0])
        struct.pack_into('<Q' if width == 8 else '<I',changed,position,value)
        rows.append((label,bundle([bytes(changed),*objects[1:]],reference),7))
    changed = bytearray(objects[6])
    text_at = elf(objects[6])['sections']['.text']['offset']
    changed[text_at] ^= 1
    rows.append(('raw-candidate-complete-identity',bundle([*objects[:6],bytes(changed)],reference),12))
    changed = bytearray(reference)
    changed[text_at] ^= 1
    rows.append(('independent-reference-byte-mismatch',bundle(objects,bytes(changed)),12))
    swapped = list(objects)
    swapped[1],swapped[2] = swapped[2],swapped[1]
    rows.append(('snapshot-SET-role-substitution',bundle(swapped,reference),5))
    assert len(rows) == 29 and len({row[0] for row in rows}) == len(rows)
    return rows


def build(output, *, core_compiler, author_root, native_build):
    import disk_init_tls_dispatch_runtime_build_support as native
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_qualified=False, default158_qualified=False,
        provider_object_executions=0, guest_executions=0,
        invalid_or_protected_memory_probes=0, modified_machine_code_executions=0,
        full_linux_acceptance='HOLD', observations=[], actual_mixed_gate_entries=0)
    try:
        native.verify_build(native_build)
        native_path = Path(native_build['output']) / 'report.json'
        assert json.loads(native_path.read_bytes()) == native_build
        native_identity = identity(native_path)
        inputs = native.mixed_gate_inventory(native_build)
        assert inputs['role_order'] == list(ORDER)
        assert (inputs['object_count'],inputs['typed_record_count'],inputs['external_relocations']) == (7,17,8)
        reference = inputs['original_raw_reference']
        assert reference['caller_supplied_reference_allowed'] is False
        compiled = compile_gate(output / 'native-gate',core_compiler=core_compiler,author_root=author_root)
        library,function,address,text = loaded_gate(compiled)
        paths = [Path(inputs['objects'][name]['path']) for name in ORDER]
        hashes = [inputs['objects'][name]['sha256'] for name in ORDER]
        reference_path = Path(reference['object']['path'])
        (output / 'input-objects').mkdir()
        (output / 'observations').mkdir()
        with sealed_objects(paths,hashes) as objects, \
                sealed_objects([reference_path],[reference['object']['sha256']]) as original:
            raws = [path.read_bytes() for path in objects['paths']]
            ref_raw = original['paths'][0].read_bytes()
            assert raws == objects['payloads'] and [ref_raw] == original['payloads']
            assert raws[6] == ref_raw
            for index,(name,raw) in enumerate(zip(ORDER,raws,strict=True)):
                (output / 'input-objects' / (str(index)+'-'+name+'.elf-data')).write_bytes(raw)
            (output / 'input-objects/original98-raw-reference.elf-data').write_bytes(ref_raw)
            payload = bundle(raws,ref_raw)
            cases = [('original-complete-graph-0',payload,0),('original-complete-graph-1',payload,0)]
            cases += refusal_inputs(raws,ref_raw)
            result.update(status='RUNNING',native_build=native_identity,inputs=inputs,compiled_gate=compiled,
                sealed_inputs=dict(object_sha256=hashes,object_seals=objects['seals'],
                    reference_seals=original['seals'],independent_reference=reference))
            for name,data,expected in cases:
                result['current_case'] = name
                write_json(output / 'report.json',result)
                code,observed,scratch,memory = call_gate(function,address,text,data)
                result['actual_mixed_gate_entries'] += 1
                directory = output / 'observations' / name
                directory.mkdir()
                (directory / 'input.bundle').write_bytes(data)
                (directory / 'output.bin').write_bytes(observed)
                (directory / 'workspace.bin').write_bytes(scratch)
                row = dict(name=name,expected_status=expected,actual_status=code,
                    input=identity(directory / 'input.bundle'),output=identity(directory / 'output.bin'),
                    workspace=identity(directory / 'workspace.bin'),memory=memory,
                    provider_ELFs_are_inert_data=True,ordinary_gate_only_executed=True,
                    complete_loaded_gate_text_sha256=sha(text))
                result['observations'].append(row)
                write_json(output / 'report.json',result)
                assert code == expected,(name,code,expected)
                assert observed == (success_output() if expected == 0 else b'\xA5' * 256),name
            verify_originals(paths,objects['payloads'])
            verify_originals([reference_path],original['payloads'])
            assert [path.read_bytes() for path in objects['paths']] == raws
            assert original['paths'][0].read_bytes() == ref_raw
        assert C.string_at(address,len(text)) == text
        assert native.mixed_gate_inventory(native_build) == inputs
        assert identity(native_path) == native_identity
        verify_compiled(compiled)
        result.pop('current_case')
        result.update(status='PASS',native_gate_pass=True,object_count=7,typed_record_count=17,
            external_relocations=8,raw_leaf_records_fabricated=0,topology=TOPOLOGY,
            complete_original_reference_bound=True,positive_admissions=2,inert_data_refusals=29,
            full_input_and_canary_readback=True,provider_objects_loaded=False,
            same_original_objects_retained=True,whole_image_stack_proof=False,
            physical_task_authority_proved=False,new_mixed_gate_compiles=2)
        result['artifacts'] = {str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'report.json'}
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        raise
    finally:
        write_json(output / 'report.json',result)
    verify(result,native_build)
    return result


def verify(report, native_build):
    import disk_init_tls_dispatch_runtime_build_support as native
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    native.verify_build(native_build)
    inputs = native.mixed_gate_inventory(native_build)
    assert inputs == report['inputs']
    native_path = Path(native_build['output']) / 'report.json'
    assert identity(native_path) == report['native_build']
    assert json.loads(native_path.read_bytes()) == native_build
    verify_compiled(report['compiled_gate'])
    output = Path(report['output'])
    assert json.loads((output / 'report.json').read_bytes()) == report
    raws = []
    for index,name in enumerate(ORDER):
        raw = Path(inputs['objects'][name]['path']).read_bytes()
        assert raw == (output / 'input-objects' / (str(index)+'-'+name+'.elf-data')).read_bytes()
        assert sha(raw) == inputs['objects'][name]['sha256']
        raws.append(raw)
    reference = Path(inputs['original_raw_reference']['object']['path']).read_bytes()
    assert reference == raws[6]
    assert reference == (output / 'input-objects/original98-raw-reference.elf-data').read_bytes()
    assert report['sealed_inputs']['independent_reference'] == inputs['original_raw_reference']
    assert report['sealed_inputs']['object_sha256'] == [sha(raw) for raw in raws]
    assert report['sealed_inputs']['object_seals'] == report['sealed_inputs']['reference_seals'] == 15
    payload = bundle(raws,reference)
    cases = [('original-complete-graph-0',payload,0),('original-complete-graph-1',payload,0)]
    cases += refusal_inputs(raws,reference)
    assert len(report['observations']) == report['actual_mixed_gate_entries'] == len(cases) == 31
    for row,(name,data,expected) in zip(report['observations'],cases,strict=True):
        assert (row['name'],row['expected_status'],row['actual_status']) == (name,expected,expected)
        directory = output / 'observations' / name
        assert (directory / 'input.bundle').read_bytes() == data
        observed = (directory / 'output.bin').read_bytes()
        scratch = (directory / 'workspace.bin').read_bytes()
        assert observed == (success_output() if expected == 0 else b'\xA5' * 256)
        assert len(scratch) == 65536
        for key,file in (('input','input.bundle'),('output','output.bin'),('workspace','workspace.bin')):
            assert identity(directory / file) == row[key]
        for key,before,after,salt in (('source',data,data,0xA3),
                ('output',b'\xA5'*256,observed,0xB7),('workspace',b'\x5A'*65536,scratch,0xC9)):
            whole_before = bytes([salt])*64 + before + bytes([salt^255])*64
            whole_after = bytes([salt])*64 + after + bytes([salt^255])*64
            assert row['memory'][key] == dict(logical_bytes=len(before),allocated_bytes=len(whole_before),
                complete_before_sha256=sha(whole_before),complete_after_sha256=sha(whole_after),
                canary_bytes=128,complete_canaries_unchanged=True)
        assert row['ordinary_gate_only_executed'] is row['provider_ELFs_are_inert_data'] is True
        assert row['complete_loaded_gate_text_sha256'] == report['compiled_gate']['text_sha256']
    inventory = {str(path.relative_to(output)):identity(path)
        for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'report.json'}
    assert inventory == report['artifacts']
    assert report['native_gate_pass'] is report['complete_original_reference_bound'] is True
    assert (report['object_count'],report['typed_record_count'],report['external_relocations']) == (7,17,8)
    assert (report['positive_admissions'],report['inert_data_refusals'],report['new_mixed_gate_compiles']) == (2,29,2)
    assert report['topology'] == TOPOLOGY and report['raw_leaf_records_fabricated'] == 0
    assert report['provider_object_executions'] == report['guest_executions'] == 0
    assert report['invalid_or_protected_memory_probes'] == report['modified_machine_code_executions'] == 0
    assert report['provider_objects_loaded'] is report['runtime_qualified'] is report['default158_qualified'] is False
    assert report['whole_image_stack_proof'] is report['physical_task_authority_proved'] is False
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--author-root',type=Path,required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--compile-only',action='store_true')
    mode.add_argument('--native-report',type=Path)
    args = parser.parse_args()
    if args.compile_only:
        report = compile_gate(args.output,core_compiler=args.core_compiler,author_root=args.author_root)
        verify_compiled(report)
        source = Path(report['hia_source']['path']).read_bytes()
        assert source.endswith(b'\n')
        print('TLS_MIXED_PRELINK_HIA_SOURCE_BEGIN')
        sys.stdout.write(source.decode('utf-8'))
        print('TLS_MIXED_PRELINK_HIA_SOURCE_END')
        print('TLS_MIXED_PRELINK_COMPILED_RECEIPT_BEGIN')
        print(json.dumps(report,sort_keys=True))
        print('TLS_MIXED_PRELINK_COMPILED_RECEIPT_END')
    else:
        native_build = json.loads(args.native_report.read_bytes())
        report = build(args.output,core_compiler=args.core_compiler,
                       author_root=args.author_root,native_build=native_build)
        print('TLS_MIXED_PRELINK_GATE_RECEIPT_BEGIN')
        print(json.dumps(report,sort_keys=True))
        print('TLS_MIXED_PRELINK_GATE_RECEIPT_END')


if __name__ == '__main__':
    main()
