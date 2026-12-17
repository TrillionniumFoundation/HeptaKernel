#!/usr/bin/env python3
"""Independently read all saved scalar results and seal the complete local originals."""
from pathlib import Path
import gzip
import hashlib
import io
import json
import math
import os
import shutil
import stat
import struct
import tarfile

ROOT = Path('/workspace/scratch/8180d1087e74/scalar-local-work')
OUT = ROOT / 'publication'
assert not OUT.exists()
os.umask(0o077)
MASK = (1 << 64) - 1
EXPECTED = {'sqrt': (1772, 1, '6494fecfa11de298'), 'gcd': (2496, 2, '98c8505e3339a9e3'),
            'pow': (2528, 1, '5363b4f3987283a2')}
OBJECTS = {'sqrt': '8ec8aff57f384a1ec1a1a0d59538f5195eb228e7',
           'gcd': 'fd5e1fa79f2769ce3069cf617f6d458eb4d7086b',
           'pow': 'f50180ce71b94ce2b8112c96b2ef1b2606eea60f'}

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result
        result[key] = value
    return result

def data(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def write(path, raw):
    with path.open('xb') as handle:
        handle.write(raw)
    path.chmod(0o600)
    assert path.read_bytes() == raw
    return identity(raw)

def write_json(path, value):
    return write(path, json.dumps(value, sort_keys=True, indent=2).encode() + b'\n')

def elf_sections(raw):
    assert raw[:7] == b'\x7fELF\x02\x01\x01' and len(raw) >= 64
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert header[1:4] == (1, 62, 1)
    offset, stride, count, names_index = header[6], header[11], header[12], header[13]
    assert stride == 64 and 0 < names_index < count and offset + stride * count <= len(raw)
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, offset + stride * index) for index in range(count)]
    name_header = sections[names_index]
    names = raw[name_header[4]:name_header[4] + name_header[5]]
    result = {}
    for section in sections[1:]:
        name = names[section[0]:].split(b'\0', 1)[0].decode('ascii')
        assert name and name not in result
        start, length = section[4], section[5]
        assert start + length <= len(raw)
        result[name] = raw[start:start + length]
    return result

catalog = data((ROOT.parent / 'math-work/generated/source-catalog.json').read_bytes())
modules = {}
for module, (regular, references, checksum_expected) in EXPECTED.items():
    objdir, native = ROOT / (module + '-objects'), ROOT / (module + '-native-02')
    original = (objdir / 'ordinary/original.o').read_bytes()
    assert identity(original)['git_blob'] == OBJECTS[module]
    compile_report = data((objdir / 'report.json').read_bytes())
    assert compile_report['status'] == 'PASS' and compile_report['actual_original_compiler_calls'] == 2
    compiler = (objdir / 'ordinary/inputs/original-compiler').read_bytes()
    assert identity(compiler)['git_blob'] == '56a78bd57f33313b8ecbec3a87cf10794940956f'
    source_path = ROOT / 'repo' / catalog['modules'][module]['configuration']['paths']['SOURCE_PATH']
    for number, command in enumerate(compile_report['commands'], 1):
        assert number <= 2 and command['label'] == 'ordinary-compile-' + str(number)
        assert command['started'] is True and command['exit_code'] == 0 and command['timeout_seconds'] == 120
        assert command['environment'] == {'PATH': '', 'LC_ALL': 'C'}
        assert command['stdin'] == identity(source_path.read_bytes())
        stdout = (objdir / ('ordinary/ordinary-compile-' + str(number) + '.stdout')).read_bytes()
        stderr = (objdir / ('ordinary/ordinary-compile-' + str(number) + '.stderr')).read_bytes()
        assert stdout == original and stderr == b''
        assert command['stdout'] == identity(stdout) and command['stderr'] == identity(stderr)
    assert number == 2
    sections = elf_sections(original)
    meta_name = catalog['modules'][module]['configuration']['paths']['METADATA_HEX_PATH']
    expected_metadata = bytes.fromhex((ROOT / 'repo' / meta_name).read_text())
    assert len(expected_metadata) == 352 and sections['.hia.abi'] == expected_metadata
    layout = compile_report['profiles']['ordinary']['canonical_layout']
    assert layout['metadata'] == identity(expected_metadata) and layout['text'] == identity(sections['.text'])
    stdout = (native / 'streams/native-execution.stdout').read_bytes()
    stderr = (native / 'streams/native-execution.stderr').read_bytes()
    assert stderr == b'' and stdout.endswith(b'\n') and len(stdout) <= 1048576
    lines = stdout.splitlines()
    assert len(lines) == regular + 4
    checksum, ordinary, negative = 0xcbf29ce484222325, 0, 0
    faults = []
    fields = {'kind','index','a','b','hia','oracle','linux','fault','mutant'}
    for index, raw in enumerate(lines[:-1], 1):
        row = data(raw)
        assert set(row) == fields and type(row['index']) is int and row['index'] == index
        assert all(isinstance(row[key], str) and len(row[key]) == 16 for key in ('a','b','hia','oracle'))
        a, b = int(row['a'], 16), int(row['b'], 16)
        assert all(row[key] == format(int(row[key],16), '016x') for key in ('a','b','hia','oracle'))
        if module == 'sqrt':
            assert b == 0
            expected = math.isqrt(a)
        elif module == 'gcd':
            expected = math.gcd(a, b)
        else:
            assert b <= 0xffffffff
            expected = pow(a, b, 1 << 64)
        assert row['hia'] == row['oracle'] == format(expected, '016x')
        assert row['linux'] == [format(expected, '016x')] * references
        if index <= regular:
            assert row['kind'] == 'case' and row['fault'] is None and row['mutant'] is None
            ordinary += 1
        else:
            assert row['kind'] == 'negative' and isinstance(row['fault'], str)
            assert len(row['mutant']) == 16 and int(row['mutant'],16) != expected
            faults.append({'fault': row['fault'], 'a': row['a'], 'b': row['b'],
                           'expected': format(expected,'016x'), 'mutant': row['mutant']})
            negative += 1
        for value in (a,b,expected):
            checksum = ((checksum ^ value) * 1099511628211) & MASK
    receipt = data(lines[-1])
    expected_receipt = {'schema':'heptakernel.linux-scalar-math-native-abi.v1',
                        'status':'NATIVE_ABI_PASS','module':module,'data_model':'LP64',
                        'regular_cases':regular,'negative_controls_detected':3,
                        'hia_calls':regular+3,'reference_calls':(regular+3)*references,
                        'checksum_hex':format(checksum,'016x'),
                        'ILP32_native_ABI_qualified':False,'kernel_runtime_qualified':False}
    assert ordinary == regular and negative == 3 and format(checksum,'016x') == checksum_expected
    assert receipt == expected_receipt
    report = data((native / 'report.json').read_bytes())
    numeric = data((native / 'numeric-results.json').read_bytes())
    assert report['status'] == 'LOCAL_ORIGINAL_OBJECT_NATIVE_NUMERIC_PASS'
    assert report['original_receipt'] == receipt and numeric['original_receipt'] == receipt
    assert numeric['stdout'] == identity(stdout) and numeric['stderr'] == identity(stderr)
    assert report['unchanged_numeric_reader']['git_blob'] == '195d693bdcf40e0d258edfec6e0dff46c5c6c759'
    assert [row['label'] for row in report['commands']] == ['gcc-version','gcc-target','native-build','native-execution']
    for command in report['commands']:
        assert command['exit_code'] == 0 and command['process_starts'] == 1 and command['problem'] is None
        assert command['executable_before'] == command['executable_after']
        for stream in ('stdout','stderr'):
            assert command[stream] == identity((native / ('streams/' + command['label'] + '.' + stream)).read_bytes())
    assert report['original_HIA_compiler_calls_in_this_native_phase'] == 0
    assert report['SMT_solver_executions_in_this_native_phase'] == 0
    assert report['all147_source_inputs_unchanged'] and report['all_original_object_outputs_unchanged']
    assert report['selected_tools_and_runtime_libraries_unchanged']
    for path, observed in report['complete_native_products'].items():
        product = native / 'native/products' / path
        assert identity(product.read_bytes()) == {key:observed[key] for key in ('bytes','sha256','git_blob')}
        assert stat.S_IMODE(product.stat().st_mode) == observed['mode']
    first_failure = data((ROOT / (module + '-native/failure.json')).read_bytes())
    assert first_failure['commands'] == [] and first_failure['problem']['type'] == 'FileNotFoundError'
    modules[module] = {
        'original_HIA_source': identity(source_path.read_bytes()), 'original_compiler':identity(compiler),
        'original_compiler_processes':2,'full_compiler_outputs_equal':True,'compiler_stderr_bytes':0,
        'object':identity(original),'text':identity(sections['.text']),'metadata':identity(expected_metadata),
        'compile_report':identity((objdir/'report.json').read_bytes()),
        'native_report':identity((native/'report.json').read_bytes()),
        'numeric_reader_report':identity((native/'numeric-results.json').read_bytes()),
        'native_stdout':identity(stdout),'native_stderr':identity(stderr),
        'every_numeric_and_original_C_value_independently_recomputed':True,
        'fixture_order_checked_by_original_frozen_reader_in_campaign':True,
        'this_second_reader_does_not_reexecute_original_reader':True,
        'receipt':receipt,'negative_controls':faults,
        'one_GCC_build':1,'one_native_execution':1,
        'first_parent_path_failure':identity((ROOT/(module+'-native/failure.json')).read_bytes()),
        'first_parent_failure_GCC_native_HIA_executions':0,
        'all_original_products_and_selected_environment_unchanged':True}
restore_failure = data((ROOT/'invocation-restore/result.json').read_bytes())
restore_result = data((ROOT/'invocation-restore-02/result.json').read_bytes())
assert restore_failure['exit_code'] != 0 and restore_result['exit_code'] == 0
assert len(restore_result['outputs']) == 49
review = {
    'schema':'heptakernel.scalar-math-local-results-root-review.v1',
    'status':'THREE_ORIGINAL_OBJECTS_AND_FINITE_LP64_NATIVE_NUMERIC_RESULTS_PASS',
    'modules':modules,
    'actual_original_HIA_compiler_processes':6,'actual_GCC_builds':3,'actual_native_executions':3,
    'actual_HIA_native_calls':sum(x['receipt']['hia_calls'] for x in modules.values()),
    'actual_original_C_calls':sum(x['receipt']['reference_calls'] for x in modules.values()),
    'negative_controls_detected':9,
    'original_toolchain_restoration':identity((ROOT/'restored-toolchain-02/report.json').read_bytes()),
    'original_toolchain_restoration_parent':identity((ROOT/'invocation-restore-02/result.json').read_bytes()),
    'preserved_failed_toolchain_restoration':identity((ROOT/'invocation-restore/result.json').read_bytes()),
    'preserved_failed_partial_restoration_directory':'restored-toolchain',
    'restoration_failure_recovery':identity((ROOT/'restore-capacity-recovery.json').read_bytes()),
    'preserved_initial_native_parent_errors':'The new local parent used the template .py.in path while the147-file materialization contains its byte-identical active .py alias. All3 failures occurred before any process invocation. Only that parent path and new output directory names changed; frozen inputs were unchanged.',
    'scope':{'local_Linux_x86_64_LP64':True,'frozen_source_and_native_harness_unchanged':True,
             'SMT_solver_executions':0,'actual_SMT_results':None,'official_GitHub_CI_result':None,
             'ILP32_native_ABI_qualified':False,'kernel_runtime_qualified':False,
             'all_Linux_rewrite_blockers_closed':False},
    'saved_data_reader_execution':{'compiler':0,'linker':0,'native':0,'original_numeric_reader':0,
                                   'direct_integer_recomputation':True,'ELF_section_readback':True}
}
review_id = write_json(ROOT/'root-results-review.json',review)
selected = []
for path in sorted(ROOT.rglob('*')):
    if OUT in path.parents or path == OUT:
        continue
    assert not path.is_symlink()
    if path.is_file():
        raw = path.read_bytes()
        assert len(raw) <= 64*1024*1024
        selected.append({'path':path.relative_to(ROOT).as_posix(),**identity(raw),
                         'mode':stat.S_IMODE(path.stat().st_mode)})
assert len(selected) < 1000
total = sum(row['bytes'] for row in selected)
assert total < 128*1024*1024 and shutil.disk_usage(ROOT).free > total+1024*1024
OUT.mkdir(mode=0o700)
archive = OUT/'complete-originals.tar.gz'
with archive.open('xb') as raw_handle:
    with gzip.GzipFile(filename='',mode='wb',fileobj=raw_handle,mtime=0,compresslevel=6) as gz:
        with tarfile.open(fileobj=gz,mode='w|',format=tarfile.USTAR_FORMAT) as tar:
            for row in selected:
                raw = (ROOT/row['path']).read_bytes()
                assert identity(raw) == {key:row[key] for key in ('bytes','sha256','git_blob')}
                member=tarfile.TarInfo(row['path']);member.size=len(raw);member.mode=row['mode']
                member.uid=member.gid=member.mtime=0
                tar.addfile(member,io.BytesIO(raw))
archive.chmod(0o600)
compressed=archive.read_bytes()
uncompressed=gzip.decompress(compressed)
expected={row['path']:row for row in selected}
with tarfile.open(fileobj=io.BytesIO(uncompressed),mode='r:',format=tarfile.USTAR_FORMAT) as tar:
    members=tar.getmembers()
    assert [member.name for member in members] == [row['path'] for row in selected]
    for member in members:
        row=expected[member.name]
        assert member.isfile() and member.mode == row['mode'] and not member.linkname
        raw=tar.extractfile(member).read()
        assert identity(raw) == {key:row[key] for key in ('bytes','sha256','git_blob')}
        assert raw == (ROOT/member.name).read_bytes()
manifest={'schema':'heptakernel.scalar-math-local-complete-originals.v1',
          'archive':identity(compressed),'uncompressed_tar':identity(uncompressed),
          'format':'gzip deterministic USTAR ordinary files preserving original payloads and modes',
          'files':selected,'file_count':len(selected),'payload_bytes':total,
          'all_GZIP_CRC_and_original_member_bytes_reread':True,
          'root_saved_data_review':review_id,'all_failed_partial_inputs_and_outputs_included':True,
          'new_subject_processes_for_packaging':0}
manifest_id=write_json(OUT/'archive-manifest.json',manifest)
print(json.dumps({'root_review':review_id,'archive':identity(compressed),'archive_manifest':manifest_id,
                  'files':len(selected),'raw_payload_bytes':total,
                  'HIA_calls':review['actual_HIA_native_calls'],'C_calls':review['actual_original_C_calls'],
                  'negative_controls':9,'available_bytes_after':shutil.disk_usage(ROOT).free},sort_keys=True))
