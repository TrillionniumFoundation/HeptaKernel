"""Bounded uname64 native campaign and complete saved-observation replay.

Default execution is pure Python. --native enables original qualified compilation
and real ordinary native calls. No runtime dispatcher or guest is changed.
"""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes
import gzip
import io
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import uname64_model as model
import uname64_native_support as native

CANARY = bytes((index*13+0x61)&255 for index in range(32))
GUARD_FILL = bytes([0xa6])*4096
SCHEMA = 'heptakernel.native-uname64-observations.v1'
GUARD_SCHEMA = 'heptakernel.native-uname64-protected-pages.v1'


def check(condition, message):
    if not condition:
        raise ValueError(message)


def command(argv, prefix, *, timeout=120):
    prefix = Path(prefix)
    completed = subprocess.run([str(value) for value in argv], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=timeout, check=False)
    stdout, stderr = prefix.with_suffix('.stdout'), prefix.with_suffix('.stderr')
    stdout.write_bytes(completed.stdout)
    stderr.write_bytes(completed.stderr)
    row = dict(argv=[str(value) for value in argv], returncode=completed.returncode,
               stdout=native.identity(stdout), stderr=native.identity(stderr))
    native.write_json(prefix.with_suffix('.command.json'), row)
    check(completed.returncode == 0, f'command failed ({completed.returncode}): {argv[0]}')
    return row


def reread(row):
    check(native.identity(row['path']) == row, f'artifact identity changed: {row["path"]}')
    return Path(row['path']).read_bytes()


def validate_linux(value):
    check(value['schema'] == 'heptakernel.uname64-linux-reference.v1', 'Linux schema differs')
    check(value['abi'] == 'native-x86_64' and value['record_bytes'] == 390 and
          value['field_bytes'] == 65 and value['field_offsets'] == [0,65,130,195,260,325] and
          value['page_bytes'] == 4096, 'Linux UAPI shape differs')
    check(value['status'] == 'PASS' and value['initial_raw_return'] == 0 and
          value['normal_personality'] is True and value['personality_errno'] == 0 and
          type(value['personality_query']) is int and value['personality_query'] >= 0 and
          value['personality_query'] & 0xff == 0 and not value['personality_query'] & 0x20000,
          'Linux normal personality observation failed')
    snapshot = bytes.fromhex(value['snapshot_hex'])
    check(len(snapshot) == 390 and
          model.expected((model.saved(), snapshot, model.DIRTY)).status == 0,
          'Linux snapshot does not meet normal-personality input contract')
    definitions = (
        ('first',0,63,0), ('unaligned',1,63,0), ('before-field-edge',64,63,0),
        ('field-edge',65,63,0), ('last-complete-record',3706,63,0),
        ('high32-syscall-number',0,(1 << 32)|63,0),
        ('cross-guard-one-byte',3707,63,-14), ('cross-guard-many-bytes',4095,63,-14),
        ('trailing-guard',4096,63,-14), ('leading-guard',-1,63,-14),
        ('null',0,63,-14), ('bit63-pointer',0,63,-14), ('all-ones-pointer',0,63,-14))
    check(len(value['rows']) == len(definitions), 'Linux observation count differs')
    page = None
    for row, (label,offset,number,status) in zip(value['rows'], definitions):
        check((row['label'],row['offset'],row['number'],row['expected_return']) ==
              (label,offset,number,status), 'Linux trial definition differs')
        check(type(row['address']) is int and 0 <= row['address'] <= model.MASK,
              'Linux raw pointer is not u64')
        if label == 'first':
            page = row['address']
            check(page != 0 and page % 4096 == 0, 'Linux mapping is not page aligned')
        address = (page+offset)&model.MASK
        if label == 'null':
            address = 0
        elif label == 'bit63-pointer':
            address = page|(1 << 63)
        elif label == 'all-ones-pointer':
            address = model.MASK
        check(row['address'] == address, 'Linux actual pointer differs')
        after = bytes.fromhex(row['after_page_hex'])
        check(len(after) == 4096 and row['before_fill'] == 165 and
              row['raw_return'] == status and row['matched'] is True,
              'Linux result or complete page differs')
        check(row['changed_accessible_bytes'] == sum(octet != 165 for octet in after),
              'Linux changed-byte count differs')
        if status == 0:
            expected = bytes([165])*offset+snapshot+bytes([165])*(4096-offset-390)
            check(after == expected and row['snapshot_equal'] is True and
                  row['outside_record_unchanged'] is True, 'Linux success snapshot differs')
        else:
            check(row['snapshot_equal'] is False and row['outside_record_unchanged'] is False,
                  'Linux fault was incorrectly represented as an atomicity assertion')
    check(value['uname_calls'] == 14 and value['personality_queries'] == 1 and
          value['linux_efault_atomicity_asserted'] is False and
          value['pinned_linux_kernel_executed'] is False, 'Linux execution scope differs')
    return snapshot


def linux_reference(output):
    output = Path(output)
    output.mkdir(exist_ok=False)
    source = ROOT/'tests/linux_reference/uname64_oracle.c'
    header = ROOT/'tests/linux_reference/uname_locked/include/uapi/linux/utsname.h'
    cc = shutil.which('cc')
    check(cc is not None, 'missing C compiler for independent Linux reference')
    cc = Path(cc).resolve()
    binary = output/'uname64-linux-oracle'
    flags = ['-std=gnu11','-O2','-Wall','-Wextra','-Werror']
    row = dict(source=native.identity(source), header=native.identity(header),
               compiler=native.identity(cc), flags=flags)
    row['version'] = command([cc,'--version'],output/'compiler-version')
    row['compile'] = command([cc,*flags,source,'-o',binary],output/'compile')
    row['binary'] = native.identity(binary)
    row['execute'] = command([binary],output/'execute')
    snapshot = validate_linux(json.loads(reread(row['execute']['stdout'])))
    target = output/'snapshot.bin'
    target.write_bytes(snapshot)
    row['snapshot'] = native.identity(target)
    row['uname_calls'], row['personality_queries'] = 14, 1
    row['linux_efault_atomicity_asserted'] = False
    native.write_json(output/'receipt.json',row)
    return row, snapshot


def verify_linux(row):
    for name in ('source','header','compiler','binary','snapshot'):
        reread(row[name])
    check(row['source'] == native.identity(ROOT/'tests/linux_reference/uname64_oracle.c') and
          row['header'] == native.identity(ROOT/'tests/linux_reference/uname_locked/include/uapi/linux/utsname.h'),
          'Linux observer input paths differ')
    cc, binary = row['compiler']['path'], row['binary']['path']
    flags = ['-std=gnu11','-O2','-Wall','-Wextra','-Werror']
    check(row['flags'] == flags and row['version']['argv'] == [cc,'--version'] and
          row['compile']['argv'] == [cc,*flags,row['source']['path'],'-o',binary] and
          row['execute']['argv'] == [binary], 'Linux observer command binding differs')
    for name in ('version','compile','execute'):
        check(row[name]['returncode'] == 0, f'Linux {name} did not succeed')
        reread(row[name]['stdout'])
        reread(row[name]['stderr'])
    snapshot = validate_linux(json.loads(Path(row['execute']['stdout']['path']).read_bytes()))
    check(snapshot == reread(row['snapshot']) and row['uname_calls'] == 14 and
          row['personality_queries'] == 1 and row['linux_efault_atomicity_asserted'] is False,
          'Linux observer snapshot/count differs')
    return snapshot


class Trace:
    def __init__(self,path):
        self.path = Path(path)
        self.file = self.path.open('xb')
        self.gzip = gzip.GzipFile(filename='',mode='wb',fileobj=self.file,mtime=0)
        self.stream = io.TextIOWrapper(self.gzip,encoding='utf-8',newline='\n')

    def write(self,value):
        self.stream.write(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n')
        self.stream.flush()
        self.file.flush()

    def close(self):
        self.stream.close()
        self.file.close()


def fixture_row(index,case):
    return dict(event='input',index=index,group=case.group,label=case.label,
                before=[value.hex() for value in case.before],lengths=list(case.lengths),
                known_status=case.known_status)


def count_result(summary,case,result):
    summary['native_calls'] += 1
    summary['publications' if result.status == 0 else 'refusals'] += 1
    summary['root_bytes_compared'] += sum(map(len,case.before))
    summary['statuses'][str(result.status)] += 1
    summary['groups'][case.group] += 1
    summary['phases'][result.phase] += 1


def new_counts():
    return dict(native_calls=0,publications=0,refusals=0,root_bytes_compared=0,
                statuses=Counter(),groups=Counter(),phases=Counter())


def ordinary_calls(function,snapshot,path):
    summary = new_counts()
    trace = Trace(path)
    try:
        for index,case in enumerate(model.cases(snapshot)):
            result = model.expected(case.before,case.lengths)
            check(result.status == case.known_status, 'fixture/independent oracle disagree')
            buffers = [ctypes.create_string_buffer(CANARY+value+CANARY,len(value)+64)
                       for value in case.before]
            addresses = [ctypes.addressof(value)+32 for value in buffers]
            before = tuple(ctypes.string_at(address,len(value))
                           for address,value in zip(addresses,case.before))
            check(before == case.before,'actual native inputs differ before call')
            trace.write(fixture_row(index,case))
            raw = function(*[part for pair in zip(addresses,case.lengths) for part in pair])
            after = tuple(ctypes.string_at(address,len(value))
                          for address,value in zip(addresses,case.before))
            guards = [(value.raw[:32],value.raw[32+len(initial):])
                      for value,initial in zip(buffers,case.before)]
            trace.write(dict(event='output',index=index,raw_return=raw,
                after=[value.hex() for value in after],
                canaries=[[left.hex(),right.hex()] for left,right in guards]))
            check(raw == result.raw and after == result.after,
                  f'native mismatch at {index}/{case.group}/{case.label}')
            check(all(pair == (CANARY,CANARY) for pair in guards),
                  f'native canary changed at {index}/{case.group}/{case.label}')
            count_result(summary,case,result)
    finally:
        trace.close()
    summary['canary_bytes_compared'] = summary['native_calls']*3*64
    return summary


def guard_cases(snapshot):
    for index,(offset,placement) in enumerate(((0,'first'),(3706,'last'),(1,'last'),(64,'first'))):
        yield model.Case('guard-success',str(index),
                        (model.saved(pointer=model.BASE+offset),snapshot,model.DIRTY),0), placement
    for pointer in (model.BASE+3707,model.BASE+4095,model.BASE+4096,
                    (1 << 32)|model.BASE,(1 << 63)|model.BASE,model.MASK):
        yield model.Case('guard-pointer-refusal',hex(pointer),
                        (model.saved(pointer=pointer),snapshot,model.DIRTY),-14),'last'
    for field in range(6):
        broken = bytearray(snapshot)
        broken[field*65+64] = 1
        yield model.Case('guard-terminal-refusal',str(field),
                        (model.saved(),bytes(broken),model.DIRTY),-22),'last'
    for field in (0,4):
        broken = bytearray(snapshot)
        broken[field*65] ^= 1
        yield model.Case('guard-identity-refusal',str(field),
                        (model.saved(),bytes(broken),model.DIRTY),-22),'first'
    yield model.Case('guard-number-refusal','wrong-number-before-invalid-pointer',
                    (model.saved(number=62,pointer=0),snapshot,model.DIRTY),-38),'last'
    for root in range(3):
        before = [model.saved(),snapshot,model.DIRTY]
        before[root] = b''
        yield model.Case('guard-empty-inaccessible-root',str(root),tuple(before),-22),'last'
    for root,correct in enumerate((128,390,4096)):
        declared = [128,390,4096]
        declared[root] = (1 << 32)|correct
        yield model.Case('guard-full64-length-refusal',str(root),
                        (model.saved(),snapshot,model.DIRTY),-22,tuple(declared)),'last'
    yield model.Case('guard-declared-length-refusal','saved-129',
                    (model.saved(),snapshot,model.DIRTY),-22,(129,390,4096)),'first'


class ProtectedRoot:
    def __init__(self,value,readonly,placement):
        self.libc = ctypes.CDLL(None,use_errno=True)
        self.libc.mmap.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,
                                  ctypes.c_int,ctypes.c_int,ctypes.c_long]
        self.libc.mmap.restype = ctypes.c_void_p
        self.libc.mprotect.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int
        self.libc.munmap.argtypes = [ctypes.c_void_p,ctypes.c_size_t]
        self.libc.munmap.restype = ctypes.c_int
        self.reservation = self.libc.mmap(None,12288,0,0x22,-1,0)
        check(self.reservation not in (None,ctypes.c_void_p(-1).value),
              f'mmap failed: {ctypes.get_errno()}')
        self.page = self.reservation+4096
        self.offset = 4096 if not value else (0 if placement == 'first' else 4096-len(value))
        self.address = self.page+self.offset
        check(self.libc.mprotect(self.page,4096,3) == 0,
              f'mprotect RW failed: {ctypes.get_errno()}')
        self.before = bytearray(GUARD_FILL)
        self.before[self.offset:self.offset+len(value)] = value
        ctypes.memmove(self.page,bytes(self.before),4096)
        self.before = bytes(self.before)
        self.readonly = bool(readonly)
        if readonly:
            check(self.libc.mprotect(self.page,4096,1) == 0,
                  f'mprotect read-only failed: {ctypes.get_errno()}')
        self.permissions = self.observe_permissions()
        check(ctypes.string_at(self.page,4096) == self.before,
              'protected mapping initialization changed')

    def observe_permissions(self):
        rows = []
        lines = Path('/proc/self/maps').read_text().splitlines()
        for start,wanted in ((self.reservation,'---p'),
                             (self.page,'r--p' if self.readonly else 'rw-p'),
                             (self.page+4096,'---p')):
            covering = []
            for line in lines:
                fields = line.split()
                lo,hi = (int(value,16) for value in fields[0].split('-'))
                if lo <= start and hi >= start+4096:
                    covering.append(dict(start=lo,end=hi,permissions=fields[1]))
            check(len(covering) == 1 and covering[0]['permissions'] == wanted,
                  'actual protected mapping permissions differ')
            rows.append(covering[0])
        return rows

    def record(self):
        return dict(reservation=self.reservation,page=self.page,address=self.address,
                    root_offset=self.offset,readonly=self.readonly,
                    before_page=self.before.hex(),permissions=self.permissions)

    def close(self):
        check(self.libc.munmap(self.reservation,12288) == 0,
              f'munmap failed: {ctypes.get_errno()}')


def guard_worker(build_report,snapshot_path,output):
    native.require_native(True)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    check(os.sysconf('SC_PAGE_SIZE') == 4096,'protected tests require 4096-byte pages')
    output = Path(output).resolve()
    output.mkdir(exist_ok=False)
    build_report,snapshot_path = Path(build_report).resolve(),Path(snapshot_path).resolve()
    report = dict(schema=GUARD_SCHEMA,status='RUNNING',output=str(output),
                  build_report=native.identity(build_report),snapshot=native.identity(snapshot_path),
                  native_calls_attempted=0,native_calls_completed=0,guest_executions=0,
                  interpreter=native.identity(sys.executable))
    native.write_json(output/'report.json',report)
    trace = Trace(output/'trace.jsonl.gz')
    try:
        dependencies = native.native_dependencies(native=True)
        built = json.loads(build_report.read_bytes())
        native.verify(built,dependencies)
        snapshot = snapshot_path.read_bytes()
        check(model.expected((model.saved(),snapshot,model.DIRTY)).status == 0,
              'guard snapshot does not meet input contract')
        report['preflight'] = model.pure_preflight(snapshot)
        function,loaded = native.load_library(built['graph']['linked']['path'],
                            built['object']['path'],dependencies,native=True)
        report['loaded'] = loaded
        summary = new_counts()
        for index,(case,placement) in enumerate(guard_cases(snapshot)):
            result = model.expected(case.before,case.lengths)
            check(result.status == case.known_status,'guard fixture/independent oracle disagree')
            mappings = []
            try:
                for root,value in enumerate(case.before):
                    mappings.append(ProtectedRoot(value,root < 2,placement))
                intervals = [(mapping.reservation,mapping.reservation+12288) for mapping in mappings]
                check(all(hi <= lo2 or hi2 <= lo for i,(lo,hi) in enumerate(intervals)
                          for lo2,hi2 in intervals[i+1:]),'protected roots alias')
                for mapping in mappings:
                    mapping.permissions = mapping.observe_permissions()
                initial = fixture_row(index,case)
                initial.update(placement=placement,storage=[mapping.record() for mapping in mappings])
                trace.write(initial)
                report['native_calls_attempted'] += 1
                native.write_json(output/'report.json',report)
                args = [part for pair in zip([mapping.address for mapping in mappings],case.lengths)
                        for part in pair]
                raw = function(*args)
                report['native_calls_completed'] += 1
                pages = [ctypes.string_at(mapping.page,4096) for mapping in mappings]
                after = tuple(page[mapping.offset:mapping.offset+len(value)]
                              for page,mapping,value in zip(pages,mappings,case.before))
                permissions = [mapping.observe_permissions() for mapping in mappings]
                trace.write(dict(event='output',index=index,raw_return=raw,
                                 after=[value.hex() for value in after],
                                 after_pages=[page.hex() for page in pages],permissions=permissions))
                check(raw == result.raw and after == result.after,'protected native result differs')
                for mapping,page,expected in zip(mappings,pages,result.after):
                    wanted = bytearray(mapping.before)
                    wanted[mapping.offset:mapping.offset+len(expected)] = expected
                    check(page == bytes(wanted),'bytes outside protected logical root changed')
                check(permissions == [mapping.permissions for mapping in mappings],
                      'protected mappings changed during call')
                count_result(summary,case,result)
                native.write_json(output/'report.json',report)
            finally:
                for mapping in reversed(mappings):
                    mapping.close()
        native.reread_loaded(function,loaded,dependencies)
        native.verify(built,dependencies)
        report.update(status='PASS',counts=summary,actual_root_readonly=[True,True,False],
            complete_pages_compared=summary['native_calls']*3,
            whole_page_bytes_compared=summary['native_calls']*3*4096,
            guard_pages_per_root=2,protected_pages_per_case=9,
            kernel_fault_handling_qualified=False,full_linux_acceptance='HOLD')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        raise
    finally:
        trace.close()
        report['trace'] = native.identity(output/'trace.jsonl.gz')
        native.write_json(output/'report.json',report)
    return report


def next_row(stream,expected_event,index):
    line = stream.readline()
    check(bool(line),f'missing trace {expected_event}/{index}')
    row = json.loads(line)
    check(row['event'] == expected_event and type(row['index']) is int and row['index'] == index,
          'trace event order differs')
    return row


def replay_trace(path,snapshot,*,protected=False):
    summary = new_counts()
    fixtures = guard_cases(snapshot) if protected else ((case,None) for case in model.cases(snapshot))
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for index,(case,placement) in enumerate(fixtures):
            initial = next_row(stream,'input',index)
            expected_input = fixture_row(index,case)
            check(all(initial[key] == value for key,value in expected_input.items()),
                  f'saved input differs from independent fixture at {index}')
            output = next_row(stream,'output',index)
            expected = model.expected(case.before,case.lengths)
            check(type(output['raw_return']) is int and output['raw_return'] == expected.raw and
                  tuple(bytes.fromhex(value) for value in output['after']) == expected.after and
                  expected.status == case.known_status,f'saved native output differs at {index}')
            if protected:
                check(set(initial) == set(expected_input)|{'placement','storage'} and
                      set(output) == {'event','index','raw_return','after','after_pages','permissions'} and
                      initial['placement'] == placement and len(initial['storage']) == 3 and
                      len(output['after_pages']) == 3 and len(output['permissions']) == 3,
                      'protected trace shape differs')
                intervals = []
                for root,(storage,after_page,value,after,permissions) in enumerate(zip(
                        initial['storage'],output['after_pages'],case.before,
                        expected.after,output['permissions'])):
                    reservation,page,address = (storage[name] for name in ('reservation','page','address'))
                    offset = 4096 if not value else (0 if placement=='first' else 4096-len(value))
                    check(all(type(item) is int for item in (reservation,page,address)) and
                          reservation > 0 and reservation % 4096 == 0 and page == reservation+4096 and
                          address == page+offset and storage['root_offset'] == offset and
                          storage['readonly'] is (root < 2),'protected geometry differs')
                    intervals.append((reservation,reservation+12288))
                    before_page = bytearray(GUARD_FILL)
                    before_page[offset:offset+len(value)] = value
                    check(storage['before_page'] == bytes(before_page).hex(),
                          'protected pre-call page differs')
                    before_page[offset:offset+len(after)] = after
                    check(bytes.fromhex(after_page) == bytes(before_page),
                          'protected complete saved page differs')
                    check(permissions == storage['permissions'] and len(permissions) == 3,
                          'protected saved permissions changed')
                    for part,(permission,wanted) in enumerate(zip(permissions,(
                            '---p','r--p' if root < 2 else 'rw-p','---p'))):
                        start = reservation+part*4096
                        check(set(permission) == {'start','end','permissions'} and
                              type(permission['start']) is type(permission['end']) is int and
                              permission['start'] <= start and permission['end'] >= start+4096 and
                              permission['permissions'] == wanted,'protected page permissions differ')
                check(all(hi <= lo2 or hi2 <= lo for i,(lo,hi) in enumerate(intervals)
                          for lo2,hi2 in intervals[i+1:]),'saved protected roots overlap')
            else:
                check(set(initial) == set(expected_input) and
                      set(output) == {'event','index','raw_return','after','canaries'} and
                      output['canaries'] == [[CANARY.hex(),CANARY.hex()]]*3,
                      'saved native canary/trace shape differs')
            count_result(summary,case,expected)
        check(stream.readline() == '', 'extra saved trace observations')
    summary['native_calls_replayed'] = summary.pop('native_calls')
    summary['new_native_calls'] = 0
    return summary


def check_replay_counts(observed,replayed):
    wanted = {**replayed,'native_calls':replayed['native_calls_replayed']}
    del wanted['native_calls_replayed'],wanted['new_native_calls']
    check(all(observed[key] == value for key,value in wanted.items()),'saved observation counts differ')
    check(set(observed)-set(wanted) <= {'canary_bytes_compared'},'unknown native count fields')
    if 'canary_bytes_compared' in observed:
        check(observed['canary_bytes_compared'] == observed['native_calls']*192,
              'saved canary byte count differs')


def verify_artifacts(report):
    manifest = json.loads(reread(report['artifact_manifest']))
    output = Path(report['output'])
    check(manifest['schema'] == 'heptakernel.native-uname64-artifacts.v1' and
          manifest['excludes'] == ['artifact-manifest.json','report.json'] and
          manifest['members'] == len(manifest['files']) and manifest['all_members_reread'] is True,
          'artifact manifest shape differs')
    paths = {path.relative_to(output).as_posix() for path in output.rglob('*') if path.is_file()
             and path.relative_to(output).as_posix() not in manifest['excludes']}
    check(paths == set(manifest['files']),'artifact inventory differs')
    for relative,row in manifest['files'].items():
        check(Path(row['path']) == output/relative,'artifact path domain differs')
        reread(row)


def verify_saved(report_path,*,verify_manifest=True):
    report_path = Path(report_path).resolve()
    report = json.loads(report_path.read_bytes())
    check(report['schema'] == SCHEMA and report['status'] == 'PASS' and
          Path(report['output']) == report_path.parent,'native report shape differs')
    dependencies = native.native_dependencies(native=True)
    built = json.loads(reread(report['build_report']))
    check(Path(report['build_report']['path']) == report_path.parent/'native/report.json',
          'native build path domain differs')
    native.verify(built,dependencies)
    check(report['binding'] == native.binding(),'native source binding differs')
    snapshot = verify_linux(report['linux_reference'])
    check(report['pure_preflight'] == model.pure_preflight(snapshot) and
          report['default_pure_preflight'] == model.pure_preflight(),
          'saved model preflight differs')
    ordinary = replay_trace(reread_trace(report['ordinary_trace']),snapshot)
    check_replay_counts(report['ordinary_counts'],ordinary)
    guard = json.loads(reread(report['guard_report']))
    check(guard['schema'] == GUARD_SCHEMA and guard['status'] == 'PASS' and
          guard['build_report'] == report['build_report'] and
          guard['snapshot'] == report['linux_reference']['snapshot'],
          'protected report input binding differs')
    expected_command = [report['interpreter']['path'],'-I','-S','-B',str(Path(__file__).resolve()),
                        '--native','--guard-worker','--build-report',report['build_report']['path'],
                        '--snapshot',report['linux_reference']['snapshot']['path'],
                        '--output',str(report_path.parent/'protected')]
    check(report['guard_execute']['argv'] == expected_command and
          report['guard_execute']['returncode'] == 0 and
          Path(guard['output']) == report_path.parent/'protected' and
          report['guard_report']['path'] == str(report_path.parent/'protected/report.json') and
          guard['interpreter'] == report['interpreter'],'protected execution command/path differs')
    reread(report['interpreter'])
    for name in ('stdout','stderr'):
        reread(report['guard_execute'][name])
    protected = replay_trace(reread_trace(guard['trace']),snapshot,protected=True)
    check_replay_counts(guard['counts'],protected)
    count = protected['native_calls_replayed']
    check(guard['native_calls_attempted'] == guard['native_calls_completed'] == count and
          guard['preflight'] == report['pure_preflight'] and
          guard['actual_root_readonly'] == [True,True,False] and
          guard['complete_pages_compared'] == count*3 and
          guard['whole_page_bytes_compared'] == count*3*4096 and
          guard['guard_pages_per_root'] == 2 and guard['protected_pages_per_case'] == 9 and
          guard['guest_executions'] == 0 and guard['kernel_fault_handling_qualified'] is False and
          guard['full_linux_acceptance'] == 'HOLD','protected observation scope/count differs')
    for loaded in (report['loaded'],guard['loaded']):
        check(loaded['object'] == native.identity(built['object']['path']) and
              loaded['shared_library'] == native.identity(built['graph']['linked']['path']) and
              loaded['text_bytes'] == built['object']['text_bytes'] and
              loaded['text_sha256'] == built['object']['text_sha256'] and
              loaded['register_words'] == 6 and loaded['result_bits'] == 64 and
              loaded['object_linked_loaded_text_equal'] is True,'executed native identity differs')
    total = ordinary['native_calls_replayed']+count
    check(report['native_owner_calls'] == total and report['linux_reference_calls'] == 14 and
          report['guest_executions'] == 0 and report['runtime_qualified'] is False and
          report['full_linux_acceptance'] == 'HOLD' and
          report['linux_efault_atomicity_asserted'] is False,
          'overall bounded observation scope/count differs')
    result = dict(schema='heptakernel.native-uname64-saved-replay.v1',status='PASS',
        original_report=native.identity(report_path),ordinary=ordinary,protected=protected,
        replayed_native_calls=total,new_native_calls=0,new_compiler_invocations=0,new_guest_executions=0,
        linux_snapshot_sha256=native.sha(snapshot),original_linux_calls=14,
        full_linux_acceptance='HOLD',runtime_qualified=False)
    if verify_manifest:
        observations = json.loads(reread(report['observations']))
        check(report['observations']['path'] == str(report_path.parent/'observations.json') and
              observations == {name:value for name,value in report.items()
                  if name not in ('observations','saved_replay','artifact_manifest')},
              'immutable observation report differs from final report')
        saved = json.loads(reread(report['saved_replay']))
        check(saved == {**result,'original_report':report['observations']},
              'saved replay receipt differs from fresh replay')
        verify_artifacts(report)
    return result


def reread_trace(row):
    reread(row)
    return Path(row['path'])


def campaign(output,compiler,disjoint_compiler):
    native.require_native(True)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report = dict(schema=SCHEMA,status='RUNNING',output=str(output),
                  interpreter=native.identity(sys.executable),native_owner_calls=0,
                  linux_reference_calls=0,guest_executions=0,runtime_qualified=False,
                  full_linux_acceptance='HOLD',linux_efault_atomicity_asserted=False)
    native.write_json(output/'report.json',report)
    try:
        report['binding'] = native.binding()
        report['default_pure_preflight'] = model.pure_preflight()
        report['linux_reference'],snapshot = linux_reference(output/'linux-reference')
        report['linux_reference_calls'] = 14
        report['pure_preflight'] = model.pure_preflight(snapshot)
        dependencies = native.native_dependencies(native=True)
        built = native.build(output/'native',compiler,disjoint_compiler,native=True,
                             dependencies=dependencies)
        report['build_report'] = native.identity(output/'native/report.json')
        function,report['loaded'] = native.load_library(built['graph']['linked']['path'],
                            built['object']['path'],dependencies,native=True)
        report['ordinary_counts'] = ordinary_calls(function,snapshot,output/'ordinary.jsonl.gz')
        report['ordinary_trace'] = native.identity(output/'ordinary.jsonl.gz')
        report['native_owner_calls'] = report['ordinary_counts']['native_calls']
        native.reread_loaded(function,report['loaded'],dependencies)
        argv = [report['interpreter']['path'],'-I','-S','-B',str(Path(__file__).resolve()),
                '--native','--guard-worker','--build-report',report['build_report']['path'],
                '--snapshot',report['linux_reference']['snapshot']['path'],
                '--output',str(output/'protected')]
        report['guard_execute'] = command(argv,output/'protected-execute',timeout=240)
        report['guard_report'] = native.identity(output/'protected/report.json')
        guard = json.loads(Path(report['guard_report']['path']).read_bytes())
        report['native_owner_calls'] += guard['native_calls_completed']
        native.reread_loaded(function,report['loaded'],dependencies)
        native.verify(built,dependencies)
        verify_linux(report['linux_reference'])
        report['status'] = 'PASS'
        native.write_json(output/'observations.json',report)
        replay = verify_saved(output/'observations.json',verify_manifest=False)
        report['observations'] = native.identity(output/'observations.json')
        native.write_json(output/'saved-replay.json',replay)
        report['saved_replay'] = native.identity(output/'saved-replay.json')
        report['artifact_manifest'] = native.artifact_manifest(output)
        native.write_json(output/'report.json',report)
        verify_saved(output/'report.json')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        raise
    finally:
        native.write_json(output/'report.json',report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native',action='store_true')
    parser.add_argument('--compiler',type=Path)
    parser.add_argument('--disjoint-compiler',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',action='store_true')
    parser.add_argument('--report',type=Path)
    parser.add_argument('--guard-worker',action='store_true',help=argparse.SUPPRESS)
    parser.add_argument('--build-report',type=Path,help=argparse.SUPPRESS)
    parser.add_argument('--snapshot',type=Path,help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    check(not sys.flags.optimize and __debug__,'Python assertions must be enabled')
    if args.verify_only:
        native.require_native(args.native)
        check(args.report is not None and not args.guard_worker and args.output is None,
              '--verify-only requires --report and no --output')
        result = verify_saved(args.report)
    elif args.guard_worker:
        native.require_native(args.native)
        check(args.build_report is not None and args.snapshot is not None and args.output is not None,
              'protected worker requires exact saved inputs and fresh output')
        result = guard_worker(args.build_report,args.snapshot,args.output)
    elif args.native:
        check(args.compiler is not None and args.disjoint_compiler is not None and args.output is not None,
              '--native requires --compiler, --disjoint-compiler and fresh --output')
        result = campaign(args.output,args.compiler,args.disjoint_compiler)
    else:
        check(all(value is None for value in (args.compiler,args.disjoint_compiler,args.output,args.report,
                                             args.build_report,args.snapshot)),
              'native paths require explicit --native')
        result = dict(binding=native.binding(),pure_preflight=model.pure_preflight(),
                      native_calls=0,guest_executions=0)
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())



