#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append wait4 to the real default101 image, preserving its original verifier.

The retained verifier is imported from its recorded, byte-pinned repository.
No report paths are rewritten, no original condition is disabled, and no old
guest result is credited to this new image. Candidate readback runs separately
in its own repository so original module roots cannot be silently rebound.
"""
from __future__ import annotations
import argparse
import fnmatch
import hashlib
import importlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 image verification requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
SCHEMA='heptakernel.disk-init-wait4-nochild-default101-image.v1'
EXPORT='native_disk_init_wait4_nochild_frame'
PREDECESSOR='native_disk_init_usercopy_frame'
CLOSURE=ROOT/'compatibility/disk-init-wait4-nochild-default101-source-closure.json'
CLOSURE_SHA='aa96c6aa3f498bd7c658261ca3160e4ad5f33e49464332169f930eea6fcc2fc6'
FALSE_CLAIMS=('runtime_qualified','guest_qualified','default_runtime_integrated',
              'unified_mixed_profile_gate_claimed','mixed_profile_prelink_claimed')


def require(value,message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def receipt(path,raw):
    return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=sha(raw))


def identity(path):
    return receipt(path,Path(path).read_bytes())


def same(left,right,message):
    require(left==right,message)


def integer(value,expected,label):
    require(type(value) is int and value==expected,label+' differs')


def read_receipt(row):
    path=Path(row['path']);require(path.is_absolute() and str(path.resolve())==row['path'],
                                  'Noncanonical receipt path')
    raw=path.read_bytes();same(receipt(path,raw),row,'Receipt bytes changed: '+str(path));return raw


def write_json(path,value):
    path=Path(path);temporary=path.with_name(path.name+'.new')
    temporary.write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n')
    temporary.replace(path)


def configure(baseline_repository):
    global runtime,native,user_contract,author,frame_author,boot_stack,syscall_stack,fault_stack,callback_stack
    global sealed_objects,verify_originals,ALL_SEALS,IMPORTS,EXPORTS,BASELINE_ROOT
    BASELINE_ROOT=Path(baseline_repository).resolve()
    raw=CLOSURE.read_bytes();require(sha(raw)==CLOSURE_SHA,'Default101 closure definition changed')
    frozen=json.loads(raw);require(frozen['source_count']==len(frozen['files'])==554,
                                  'Default101 source count changed')
    for name,row in frozen['files'].items():
        path=BASELINE_ROOT/name;require(path.is_file() and not path.is_symlink(),'Missing original source: '+name)
        data=path.read_bytes();require(len(data)==row['bytes'] and sha(data)==row['sha256'],
                                     'Original source cohort changed: '+name)
    sys.path[:0]=[str(BASELINE_ROOT/'tools'),str(BASELINE_ROOT/'tests'),str(ROOT/'tools'),str(ROOT/'tests')]
    runtime=importlib.import_module('build_disk_init_runtime')
    native=importlib.import_module('disk_init_callback_dispatch_runtime_build_support')
    user_contract=importlib.import_module('userviews_contract')
    boot_stack=importlib.import_module('check_disk_init_boot_stack')
    fault_stack=importlib.import_module('check_disk_init_fault_stack')
    callback_stack=importlib.import_module('check_disk_init_wait4_nochild_callback_stack')
    author=importlib.import_module('author_disk_init_wait4_nochild_runtime')
    frame_author=importlib.import_module('author_disk_init_wait4_nochild_frame')
    syscall_stack=importlib.import_module('check_disk_init_wait4_nochild_stack')
    snapshots=importlib.import_module('hia_object_snapshot')
    sealed_objects,verify_originals,ALL_SEALS=snapshots.sealed_objects,snapshots.verify_originals,snapshots.ALL_SEALS
    require(runtime.ROOT==native.ROOT==BASELINE_ROOT,'Original verifier root was rebound')
    require(author.ROOT==frame_author.ROOT==ROOT,'Candidate author root was rebound')
    IMPORTS={name:(row['parameters'],row['result'],row['effects'],row['calls'])
             for name,row in frame_author.import_contract().items()}
    EXPORTS={EXPORT:([7,7,7],3,30,0)}
    return frozen


def run(output,label,arguments,journal,*,pass_fds=(),timeout=120):
    started=time.monotonic();command=list(map(str,arguments));timed_out=False
    try:
        process=subprocess.run(command,cwd=output,capture_output=True,env={'PATH':''},
                               timeout=timeout,pass_fds=pass_fds)
        stdout,stderr,code=process.stdout,process.stderr,process.returncode
    except subprocess.TimeoutExpired as error:
        stdout,stderr,code,timed_out=error.stdout or b'',error.stderr or b'',None,True
    streams={}
    for name,data in [('stdout',stdout),('stderr',stderr)]:
        path=output/(label+'.'+name);path.write_bytes(data);streams[name]=identity(path)
    journal.append(dict(label=label,command=command,cwd=str(output),environment={'PATH':''},
                        timeout_seconds=timeout,elapsed_seconds=time.monotonic()-started,
                        exit_code=code,timed_out=timed_out,inherited_descriptors=list(pass_fds),**streams))
    write_json(output/'commands.json',journal)
    require(not timed_out and code==0,'Tool failed or timed out: '+label)
    return stdout


def retained_sources(original):
    frozen=json.loads(CLOSURE.read_bytes());observed={}
    for row in original['source_inputs'].values():
        path=Path(row['path']);require(path.is_relative_to(BASELINE_ROOT),'Original source left recorded repository')
        name=path.relative_to(BASELINE_ROOT).as_posix();require(name not in observed,'Duplicate source identity')
        read_receipt(row);observed[name]={key:row[key] for key in ('bytes','sha256')}
    same(observed,frozen['files'],'Original runtime is not the exact default101 source cohort')
    require(original['one_bsp_fixed_process'] is True,'Original runtime is not one fixed BSP process')
    require(original['native_single_process_exit'] is True,'Original process-exit authority changed')
    return frozen


def read_inputs(original_path,candidate_path):
    original_path=Path(original_path).resolve();candidate_path=Path(candidate_path).resolve()
    original_raw=original_path.read_bytes();candidate_raw=candidate_path.read_bytes()
    original=runtime.verify_runtime(original_path)
    same(original,json.loads(original_raw),'Original saved runtime document changed')
    retained_sources(original)
    old=original['native'];require(old['linked_object_count']==len(old['object_paths'])==101,
                                  'Expected exactly the retained default101 native objects')
    require(old['exports']['bridge']==PREDECESSOR,'Actual default101 frame export differs')
    candidate=json.loads(candidate_raw)
    require(candidate['status']=='COMPILED' and candidate['schema']==
            'heptakernel.disk-init-wait4-nochild-frame-native-build.v1','Expected qualified wait4 compile receipt')
    same(candidate['binding']['contract'],frame_author.check(),'Candidate source and ABI differ')
    same(candidate['compiler'],old['compiler_identities']['user_views'],'Candidate uses another original compiler')
    same(candidate['compiler_qualification'],old['toolchains']['user_views'],'Original compiler qualification differs')
    for name in ('native_calls','actual_privileged_calls','guest_executions'):
        integer(candidate[name],0,'Candidate compile '+name)
    added=candidate['compile']['object'];read_receipt(added)
    inventory=dict(object_paths=old['object_paths']+[added['path']],
                   object_sha256=old['object_sha256']+[added['sha256']])
    require(len(inventory['object_paths'])==len(set(inventory['object_paths']))==102,'Native input collision')
    for path,digest in zip(inventory['object_paths'],inventory['object_sha256'],strict=True):
        require(sha(Path(path).read_bytes())==digest,'Native object changed: '+path)
    require(original_path.read_bytes()==original_raw and candidate_path.read_bytes()==candidate_raw,
            'Input reports changed during validation')
    return original,candidate,inventory,dict(original=receipt(original_path,original_raw),
                                           candidate=receipt(candidate_path,candidate_raw))


def provider_binding(original,inventory):
    old=original['native'];require(old['usercopy_frame']['native']['path']==inventory['object_paths'][75],
                                 'Original default caller lost its original slot')
    old_raw=Path(inventory['object_paths'][75]).read_bytes();new_raw=Path(inventory['object_paths'][-1]).read_bytes()
    old_contract=user_contract.inspect_object(old_raw,imports=IMPORTS,exports={PREDECESSOR:([7,7,7],3,30,0)})
    new_contract=user_contract.inspect_object(new_raw,imports=IMPORTS,exports=EXPORTS)
    def imported(observed):
        return {row['name']:{k:v for k,v in row.items() if k!='symbol'}
                for row in observed['records'] if row['kind']==1}
    same(imported(new_contract),imported(old_contract),'New import ABI differs from retained caller')
    providers={}
    for index,(path,digest) in enumerate(zip(inventory['object_paths'],inventory['object_sha256'],strict=True)):
        obj=native.object_elf(Path(path).read_bytes());text=obj['sections']['.text']
        for name,symbol in obj['symbols'].items():
            if symbol['info']!=18 or symbol['section']!=text['index']:continue
            require(name not in providers,'Native export collision: '+name)
            providers[name]=dict(path=path,object_sha256=digest,index=index)
    for name in IMPORTS:require(name in providers and providers[name]['index']<101,'Changed original provider: '+name)
    require(providers[PREDECESSOR]['index']==75 and providers[EXPORT]['index']==101,'Entry ownership differs')
    forbidden=('native_task_pair','native_default_task','native_task_wait','native_task_accounting',
               'native_fork','native_clone','native_spawn')
    require(not any(name.startswith(forbidden) for name in providers if name!=EXPORT),
            'Child-capable graph is outside this no-child route')
    return dict(imports_identical_to_original_caller=True,original_caller=identity(inventory['object_paths'][75]),
                candidate=identity(inventory['object_paths'][-1]),
                imports=imported(new_contract),providers={name:providers[name] for name in IMPORTS},
                all_exports=providers,original_objects_retained=101,appended_objects=1,
                no_child_premise_requires_pinned_554_source_cohort=True)


def source_inputs(original):
    result={str(Path(row['path'])):row for row in original['source_inputs'].values()}
    own={Path(__file__).resolve(),CLOSURE,author.BOOT,author.LINKER,author.STACK,author.CALLBACK,
         Path(author.__file__).resolve(),Path(frame_author.__file__).resolve(),
         frame_author.SOURCE,frame_author.ABI,ROOT/'tests/disk_init_wait4_nochild_frame_build_support.py',
         ROOT/'tests/disk_init_wait4_nochild_oracle.py',ROOT/'tests/test_disk_init_wait4_nochild_frame.py'}
    for path in own:result[str(path)]=identity(path)
    return dict(sorted(result.items()))


def tools_for(original):
    result={name:original['tools'][name] for name in ('ld','nm','objcopy','objdump','python')}
    name=shutil.which('as');require(name is not None,'Assembler is missing')
    result['as']=identity(Path(name).resolve())
    for row in result.values():read_receipt(row)
    return result


# Complete per-byte/relocation/metadata/stack checks retained for this new graph.
def candidate_text_binding(inventory, final):
    path, expected = inventory['object_paths'][-1], inventory['object_sha256'][-1]
    raw = Path(path).read_bytes(); require(sha(raw) == expected, 'Candidate object changed')
    contract = user_contract.inspect_object(raw, imports=IMPORTS,
                                                 exports=EXPORTS)
    original = native.object_elf(raw); text = original['sections']['.text']
    exports = {name: row for name, row in original['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    require(set(exports) == {EXPORT}, 'Candidate export inventory differs')
    loaded = final['sections']['.text']; destination = final['symbols'][EXPORT]
    require(loaded['type'] == 1 and loaded['flags'] & 7 == 6 and
            destination['section'] == loaded['index'] and
            all(destination[key] == exports[EXPORT][key] for key in ('info', 'other', 'size')) and
            loaded['address'] <= destination['value'] < destination['value'] + destination['size'] <=
            loaded['address'] + loaded['size'], 'Candidate export is not fully in executable text')
    base = destination['value'] - exports[EXPORT]['value']
    wanted = bytearray(text['data']); relocations = []; touched = set()
    relocation = original['sections']['.rela.text']
    require(relocation['stride'] == 24 and relocation['size'] == 35 * 24,
            'Expected exactly 35 candidate relocations')
    require(all(not row['size'] or name == '.rela.text' for name, row in original['sections'].items()
                if row['type'] in (4, 9)), 'Unexpected candidate relocation section')
    names = set()
    for at in range(0, relocation['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
        require(info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted) and
                wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4),
                'Candidate relocation is not an unresolved rel32 call')
        operands = set(range(offset, offset + 4)); require(not touched & operands, 'Relocations overlap')
        touched |= operands
        name = original['records'][info >> 32]['name']; names.add(name)
        require(name in IMPORTS, 'Candidate import differs')
        symbol = final['symbols'][name]
        require(symbol['section'] == loaded['index'] and symbol['info'] == 18 and symbol['other'] == 0,
                'Candidate provider is not a bound executable export')
        displacement = symbol['value'] + addend - base - offset
        require(-(1 << 31) <= displacement < 1 << 31, 'Candidate rel32 displacement overflows')
        struct.pack_into('<i', wanted, offset, displacement)
        relocations.append(dict(offset=offset, target=name, address=symbol['value'], displacement=displacement))
    require(names == set(IMPORTS) and len(names) == 19, 'Candidate import inventory differs')
    require(native.disk.block.section_bytes_at(final, base, len(wanted)) == wanted,
            'Complete linked candidate text differs')
    return dict(path=path, object_sha256=expected, text_base=base, text_bytes=len(wanted),
                original_text_sha256=sha(text['data']), loaded_text_sha256=sha(wanted),
                exports={EXPORT: destination['value']}, relocations=relocations, contract=contract)

def metadata_binding(inventory, final):
    expected = {}
    for index, (path, digest) in enumerate(zip(inventory['object_paths'], inventory['object_sha256'], strict=True)):
        raw = Path(path).read_bytes(); require(sha(raw) == digest, 'Metadata source changed')
        parsed = native.object_elf(raw)
        if index == 101:
            require({name for name in parsed['sections'] if name.startswith('.hia.')} == {'.hia.uabi'},
                    'Appended caller contains unexpected metadata')
        for name, section in parsed['sections'].items():
            if not name.startswith('.hia.'):
                continue
            output_name = author.OWNED_SECTION if index == 101 else name
            alignment = section['alignment']
            require(section['type'] == 1 and section['flags'] == 0 and type(alignment) is int and
                    alignment > 0 and alignment & (alignment - 1) == 0, 'Metadata geometry differs')
            row = expected.setdefault(output_name, dict(data=bytearray(), alignment=1, inputs=[]))
            row['data'].extend(bytes((-len(row['data'])) % alignment))
            row['inputs'].append(dict(path=path, index=index, source_section=name, offset=len(row['data']),
                                      bytes=section['size'], sha256=sha(section['data']), alignment=alignment))
            row['data'].extend(section['data']); row['alignment'] = max(row['alignment'], alignment)
    require(set(expected) == {name for name in final['sections'] if name.startswith('.hia.')},
            'Final metadata section inventory differs')
    result = {}
    for name, row in expected.items():
        section = final['sections'][name]
        require(section['type'] == 1 and section['flags'] == 0 and section['address'] == 0 and
                section['alignment'] == row['alignment'] and section['data'] == row['data'] and
                section['size'] == len(row['data']), 'Complete final metadata differs: ' + name)
        result[name] = dict(bytes=len(row['data']), sha256=sha(row['data']), alignment=row['alignment'], inputs=row['inputs'])
    require(len(result[author.OWNED_SECTION]['inputs']) == 1 and
            result[author.OWNED_SECTION]['inputs'][0]['index'] == 101, 'New metadata lost its exclusive owner')
    require(len(result['.hia.uabi']['inputs']) == 1 and result['.hia.uabi']['inputs'][0]['index'] == 75,
            'Original User-view metadata lost its exclusive owner')
    return result

def native_ranges(rows, final, inventory):
    require(len(rows) == 102 and [row['path'] for row in rows] == inventory['object_paths'],
            'Complete native row inventory differs')
    text = final['sections']['.text']; require(text['flags'] & 7 == 6 and text['type'] == 1, 'Invalid text section')
    spans = []
    for row in rows:
        start, size = row['text_base'], row['text_bytes']
        require(type(start) is int and type(size) is int and size > 0 and
                text['address'] <= start < start + size <= text['address'] + text['size'],
                'Native object is outside executable text')
        spans.append(dict(path=row['path'], start=start, end=start + size))
    require(all(a['end'] <= b['start'] for a, b in zip(spans, spans[1:])),
            'Native object order changed or whole text intervals overlap')
    return spans

def linked_binding(original, selected, inventory, linked, image):
    # Execute the unchanged 101-object owner against BOTH actual new images.
    previous = native.linked_binding(original, linked, image)
    images = []; additions = []; metadata = []; intervals = []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = native.image_elf(Path(path).read_bytes())
        require(len(retained['native']) == 101 and final['bits'] == retained['bits'], 'Original proof scope differs')
        added = candidate_text_binding(inventory, final); additions.append(added)
        rows = retained['native'] + [{key: value for key, value in added.items() if key != 'contract'}]
        intervals.append(native_ranges(rows, final, inventory))
        metadata.append(metadata_binding(inventory, final))
        images.append(dict(retained, native=rows))
    same(additions[0], additions[1], 'Candidate ELF32 binding differs')
    same(metadata[0], metadata[1], 'ELF32 metadata differs')
    same(intervals[0], intervals[1], 'ELF32 text ranges differ')
    require(previous['bootcall_aggregate']['object_inventory_count'] == 101 and
            previous['timercall_aggregate']['object_inventory_count'] == 99, 'Preserved profile scopes differ')
    return dict(images=images, preserved_101_binding=previous, total_native_object_count=102,
        candidate_text=additions[0], complete_metadata=metadata[0], complete_text_intervals=intervals[0],
        retained_object_count=101, appended_object_count=1, original_101_linked_binding_reexecuted=True,
        retained_native_text_order_unchanged=True, original_user_view_metadata_exclusive=True,
        separate_owned_metadata_section=author.OWNED_SECTION,
        bootcall_inventory_scope='unchanged-101-object-prefix', timercall_inventory_scope='unchanged-99-object-prefix',
        candidate_imports=19, candidate_rel32_calls=35, unified_mixed_profile_gate_claimed=False,
        runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD')

def descriptor_binding(sealing, inventory, script):
    descriptors = sealing['native_descriptors']; host = sealing['host_descriptors']
    require(len(descriptors) == 102 and len(host) == 2 and len(set(descriptors + host)) == 104 and
            all(type(fd) is int and fd >= 0 for fd in descriptors + host), 'Sealed FD inventory differs')
    for key in ('native_seals', 'observer_seals', 'linker_seals'):
        integer(sealing[key], ALL_SEALS, key)
    same(sealing['object_sha256'], inventory['object_sha256'], 'Sealed native bytes differ')
    candidate_fd = descriptors[-1]
    require(sealing['candidate_descriptor'] == candidate_fd, 'Candidate FD differs from appended native input')
    pattern = author.descriptor_pattern(candidate_fd)
    require(sealing['candidate_selector'] == pattern and script == author.linker_bytes(candidate_fd),
            'Exact linker selector derivation differs')
    all_paths = ['/proc/self/fd/' + str(fd) for fd in host + descriptors]
    matches = [name for name in all_paths if fnmatch.fnmatchcase(name, pattern)]
    require(matches == ['/proc/self/fd/' + str(candidate_fd)], 'Metadata selector does not match exactly one input')
    return dict(candidate_descriptor=candidate_fd, selector=pattern, unique_match=matches[0],
                source_native_object=inventory['object_paths'][-1], sealed_native_objects=102,
                original_input_order_preserved=True, actual_linker_script_bound=True)

def normal_return_binding(images, symbols):
    base = symbols['callback_finish_restore_frame_site']
    require(base == symbols['callback_dispatch_guard_return'], 'Normal return does not follow dispatch guard')
    wanted = b'\x48\x8b\x05' + struct.pack('<i', symbols['captured_frame'] - base - 7)
    wanted += bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    require(symbols['callback_finish_restore_return'] == base + 7 and
            symbols['callback_finish_return_end'] == symbols['process_exit'] == base + len(wanted),
            'Original normal-return boundary differs')
    for image in images:
        require(native.disk.block.section_bytes_at(image, base, len(wanted)) == wanted,
                'Captured-frame restoration or saved-register return differs')
    return dict(address=base, bytes=len(wanted), sha256=sha(wanted), raw_frame_restored_to_rax=True,
                all_six_saved_registers_restored=True, alignment_debt_released=True,
                native_user_return_executions=0, ordinary_user_return_qualified=False)

def observer_bytes_binding(report):
    """Bind all allocated observer bytes, including every resolved relocation."""
    original=native.object_elf(read_receipt(report['observer']))
    allocated={row['index']:row for row in original['sections'].values() if row['flags']&2 and row['size']}
    observations=[]
    for key in ('linked','image'):
        raw=read_receipt(report[key]);final=native.image_elf(raw);bases={};destinations={}
        for index,section in allocated.items():
            anchors={name:row for name,row in original['symbols'].items() if row['section']==index}
            assert all(name in final['symbols'] for name in anchors)
            if anchors:
                placements={final['symbols'][name]['value']-row['value'] for name,row in anchors.items()}
                assert len(placements)==1,('observer section anchors disagree',section['name'])
                base=placements.pop()
            else:
                assert section['name']=='.multiboot' and section['size']==12
                header=final['sections']['.multiboot']
                assert header['address']==0x100000 and header['size']==section['size']
                base=header['address']
            bases[index]=base
            owners=[s for s in final['sections'].values() if s['flags']&2 and s['address']<=base and base+section['size']<=s['address']+s['size']]
            assert len(owners)==1 and owners[0]['flags']==section['flags'] and owners[0]['type']==section['type']
            assert all(final['symbols'][name]['section']==owners[0]['index'] for name in anchors)
            assert base%max(1,section['alignment'])==0
            destinations[index]=owners[0]
        spans=sorted((bases[i],bases[i]+s['size']) for i,s in allocated.items())
        assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
        expected={i:bytearray(s['data'] if s['type']!=8 else bytes(s['size'])) for i,s in allocated.items()}
        changed={i:set() for i in allocated};relocations=[]
        for section in original['sections'].values():
            if section['type']!=4:continue
            index=section['info'];assert index in allocated
            assert section['stride']==24 and section['size']%24==0
            for at in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                symbol=original['records'][info>>32];kind=info&0xffffffff
                if symbol['section']==0:
                    assert symbol['name'] in final['symbols']
                    value=final['symbols'][symbol['name']]['value']
                elif symbol['section']==0xfff1:value=symbol['value']
                else:
                    assert symbol['section'] in bases
                    value=bases[symbol['section']]+symbol['value']
                if kind==1:width,fmt,wanted=8,'<Q',value+addend
                elif kind in (2,4):width,fmt,wanted=4,'<i',value+addend-bases[index]-offset
                elif kind==10:width,fmt,wanted=4,'<I',value+addend
                elif kind==11:width,fmt,wanted=4,'<i',value+addend
                else:raise AssertionError(('unmodeled observer relocation',kind))
                assert 0<=offset and offset+width<=len(expected[index])
                touched=set(range(offset,offset+width));assert not changed[index]&touched;changed[index]|=touched
                expected[index][offset:offset+width]=struct.pack(fmt,wanted)
                relocations.append(dict(section=allocated[index]['name'],offset=offset,kind=kind,target=symbol['name'],value=wanted))
        sections=[]
        for index,wanted in expected.items():
            base=bases[index];section=allocated[index]
            loads=[s for s in final['segments'] if s['type']==1 and s['physical']<=base and base+len(wanted)<=s['physical']+s['memory_bytes']]
            assert len(loads)==1;load=loads[0]
            assert load['address']==load['physical'] and load['flags']==(6 if section['flags']&1 else 5)
            payload=raw[load['offset']:load['offset']+load['file_bytes']]+bytes(load['memory_bytes']-load['file_bytes'])
            offset=base-load['physical'];assert payload[offset:offset+len(wanted)]==wanted,('complete observer section',section['name'])
            sections.append(dict(name=section['name'],address=base,bytes=len(wanted),sha256=sha(wanted),flags=section['flags'],type=section['type']))
        observations.append(dict(bits=final['bits'],sections=sections,relocations=relocations))
    assert observations[0]['sections']==observations[1]['sections']
    assert observations[0]['relocations']==observations[1]['relocations']
    return dict(images=observations,complete_allocated_observer_bytes_bound=True,
        complete_observer_relocations_bound=True,observer_source=author.check(),guest_executions=0)

def static_proofs(report):
    images = [native.image_elf(read_receipt(report[key])) for key in ('linked', 'image')]
    symbols = image_symbols(images)
    physical = runtime.physical_binding(report['linked']['path'])
    same(physical['symbols'], symbols, 'Current physical-symbol binding differs')
    executable = {key: report[key] for key in ('linked', 'image', 'executable_binding')}
    return dict(physical_binding=physical, observer_binding=observer_bytes_binding(report),
        normal_return_binding=normal_return_binding(images, symbols),
        boot_stack=boot_stack.prove(executable, symbols),
        syscall_stack=syscall_stack.prove(executable, physical, callback_kind='native-dispatch'),
        fault_stack=fault_stack.prove(executable, physical, expected_capture_kind='hia-fault-publish-v1'),
        callback_dispatch_stack=callback_stack.prove(executable, physical),
        static_only=True, native_guest_executions=0, irq_execution_qualified=False)

def _observer_calls(raw):
    """Require a real direct relocation to the new caller in the supplied observer."""
    parsed = native.object_elf(raw)
    require(struct.unpack_from('<HHI', raw, 16) == (1, 62, 1), 'Observer must be an x86-64 relocatable object')
    symbol = parsed['symbols'][EXPORT]
    require(symbol['section'] == symbol['value'] == symbol['size'] == 0,
            'Observer must import the wait4 no-child caller')
    indexed = {row['index']: row for row in parsed['sections'].values()}
    calls = []
    for name, relocation in parsed['sections'].items():
        if relocation['type'] != 4:
            continue
        require(relocation['stride'] == 24 and relocation['size'] % 24 == 0,
                'Observer relocation table differs')
        section = indexed[relocation['info']]
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            target = parsed['records'][info >> 32]['name']
            if target != EXPORT:
                continue
            require(info & 0xffffffff == 4 and addend == -4 and section['flags'] & 4,
                    'Observer caller reference is not an executable rel32 call')
            require(1 <= offset and offset + 4 <= len(section['data']) and
                    section['data'][offset - 1] == 0xe8 and section['data'][offset:offset + 4] == bytes(4),
                    'Observer caller operand differs')
            calls.append(dict(section=section['name'], relocation_section=name,
                              offset=offset, target=target, addend=addend))
    require(calls and len({(row['section'], row['offset']) for row in calls}) == len(calls),
            'Observer has no unique direct wait4 no-child call')
    return calls

def observer_linked_calls(raw, linked, image):
    """Bind the final direct call sites, without claiming observer semantics."""
    original = native.object_elf(raw)
    calls = _observer_calls(raw)
    observations = []
    for path in (linked, image):
        final = native.image_elf(Path(path).read_bytes())
        text = final['sections']['.text']
        require(text['type'] == 1 and text['flags'] & 7 == 6,
                'Observer call must be in executable nonwritable text')
        target = final['symbols'][EXPORT]
        require(target['section'] == text['index'] and target['info'] == 18,
                'Final observer target is not the owned text function')
        rows = []
        for call in calls:
            source_section = original['sections'][call['section']]
            anchors = {name: row for name, row in original['symbols'].items()
                       if row['section'] == source_section['index'] and name in final['symbols']}
            require(anchors, 'Observer call section has no retained placement anchor')
            require(all(final['symbols'][name]['section'] == text['index'] for name in anchors),
                    'Observer placement anchor is not in final text')
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in anchors.items()}
            require(len(bases) == 1, 'Observer placement anchors disagree')
            base = bases.pop()
            address = base + call['offset']
            require(text['address'] <= address - 1 < address + 4 <= text['address'] + text['size'],
                    'Observer direct call is outside final executable text')
            displacement = target['value'] - address - 4
            require(-(1 << 31) <= displacement < 1 << 31, 'Observer direct call is out of rel32 range')
            expected = b'\xe8' + struct.pack('<i', displacement)
            require(native.disk.block.section_bytes_at(final, address - 1, 5) == expected,
                    'Final observer call does not target the wait4 no-child caller')
            rows.append(dict(**call, section_base=base, call_address=address - 1,
                target_address=target['value'], displacement=displacement, bytes_hex=expected.hex()))
        observations.append(dict(bits=final['bits'], calls=rows))
    require([row['bits'] for row in observations] == [64, 32], 'Observer image classes differ')
    same(observations[0]['calls'], observations[1]['calls'], 'ELF32 observer calls differ')
    return dict(images=observations, direct_call_sites_bound=True,
                complete_observer_semantics_qualified=False, guest_executions=0)

def observer_provider_bindings(selected, raw):
    parsed = native.object_elf(raw)
    providers = {}
    for path, expected in zip(selected['object_paths'], selected['object_sha256'], strict=True):
        content = Path(path).read_bytes()
        require(sha(content) == expected, 'Observer provider object changed')
        for name in object_exports(content):
            require(name not in providers, 'Observer provider export collision')
            providers[name] = dict(path=path, object_sha256=expected)
    imported = {name for name, row in parsed['symbols'].items() if row['section'] == 0}
    defined = {name for name, row in parsed['symbols'].items() if row['section'] != 0}
    require(not defined & set(providers), 'Observer defines a retained native export')
    require(imported - set(providers) <= {'__kernel_start', '__kernel_end'},
            'Observer import is absent from the 102-object graph')
    require(EXPORT in imported, 'Observer does not import the owned caller')
    return dict(native=[dict(name=name, **providers[name]) for name in sorted(imported & set(providers))],
                linker_symbols=sorted(imported - set(providers)),
                every_native_import_selected=True)

def image_symbols(images):
    """Bind all symbols, with the one pinned ELF32 absolute-alias truncation."""
    assert [image['bits'] for image in images]==[64,32]
    left,right=images[0]['symbols'],images[1]['symbols']
    assert set(left)==set(right)
    for name,row in left.items():
        if name=='HIGH_ALIAS':
            wanted=dict(name='HIGH_ALIAS',info=0,other=0,section=0xfff1,
                value=0xffff800000000000,size=0)
            same(row,wanted,'ELF64 absolute alias differs')
            same(right[name],dict(wanted,value=0),'ELF32 absolute alias differs')
        else:
            same(row,right[name],'ELF32 resident symbol differs: '+name)
    return {name:row['value'] for name,row in left.items()}


def object_exports(raw):
    parsed=native.object_elf(raw);text=parsed['sections']['.text']
    return {name:row for name,row in parsed['symbols'].items()
            if row['info']==18 and row['section']==text['index']}


def candidate_readback(output,candidate,journal,label):
    command=[str(Path(sys.executable).resolve()),'-I','-S','-B',
             str(ROOT/'tests/disk_init_wait4_nochild_frame_build_support.py'),
             '--verify-report',str(Path(candidate).resolve())]
    raw=run(output,label,command,journal)
    lines=raw.decode().splitlines();require(lines,'Candidate verifier returned no receipt')
    value=json.loads(lines[-1]);require(value['status']=='COMPILED' and value['mode']=='readback',
                                      'Candidate saved verifier did not complete')
    return value


def build(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),commands=[],
                baseline_repository=str(args.baseline_repository.resolve()),
                candidate_repository=str(ROOT),compiler_invocations=0,native_calls=0,
                actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD',
                **dict.fromkeys(FALSE_CLAIMS,False))
    try:
        configure(args.baseline_repository)
        report['candidate_saved_readback']=candidate_readback(output,args.candidate_report,
                                                              report['commands'],'candidate-readback')
        original,candidate,inventory,receipts=read_inputs(args.baseline_runtime_report,args.candidate_report)
        sources=source_inputs(original);tools=tools_for(original);source=author.check()
        report.update(inputs=receipts,inventory=inventory,source_inputs=sources,tools=tools,
                      source_binding=source,validator=identity(__file__),
                      original_runtime_verifier=identity(runtime.__file__),
                      original_default101_readback_completed=True,
                      provider_binding=provider_binding(original,inventory),
                      default_source_closure=identity(CLOSURE))
        inputs=output/'inputs';inputs.mkdir()
        for name,row in receipts.items():(inputs/(name+'.json')).write_bytes(read_receipt(row))
        (inputs/'observer.S').write_bytes(author.BOOT.read_bytes())
        (inputs/'linker-template.ld.in').write_bytes(author.LINKER.read_bytes())
        snapshots={p.name:identity(p) for p in inputs.iterdir() if p.is_file()}
        report['input_snapshots']=snapshots
        for path,row in sources.items():
            source_path=Path(path)
            if source_path.is_relative_to(ROOT):relative=Path('candidate')/source_path.relative_to(ROOT)
            else:relative=Path('original')/source_path.relative_to(BASELINE_ROOT)
            destination=inputs/'source'/relative;destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(read_receipt(row))
        observer=output/'observer.o'
        with sealed_objects([inputs/'observer.S'],[snapshots['observer.S']['sha256']]) as assembly:
            run(output,'assemble',[tools['as']['path'],'--64','-o',observer,assembly['paths'][0]],
                report['commands'],pass_fds=assembly['descriptors'])
            verify_originals([inputs/'observer.S'],assembly['payloads'])
            report['assembly_sealing']=dict(descriptors=list(assembly['descriptors']),seals=assembly['seals'],
                                            source_sha256=snapshots['observer.S']['sha256'])
        report['observer']=identity(observer)
        report['observer_providers']=observer_provider_bindings(inventory,observer.read_bytes())
        require(len(_observer_calls(observer.read_bytes()))==1,'Default callback must select the new entry exactly once')
        linked,image,script=output/'kernel.elf',output/'kernel-multiboot.elf',output/'resolved-linker.ld'
        with sealed_objects(inventory['object_paths'],inventory['object_sha256']) as objects:
            descriptor=objects['descriptors'][-1];script.write_bytes(author.linker_bytes(descriptor))
            report['linker']=identity(script)
            with sealed_objects([observer,script],[report['observer']['sha256'],report['linker']['sha256']]) as host:
                sealing=dict(native_descriptors=list(objects['descriptors']),host_descriptors=list(host['descriptors']),
                             candidate_descriptor=descriptor,candidate_selector=author.descriptor_pattern(descriptor),
                             native_seals=objects['seals'],observer_seals=host['seals'],linker_seals=host['seals'],
                             object_sha256=objects['sha256'])
                report['sealed_inputs']=sealing
                report['descriptor_binding']=descriptor_binding(sealing,inventory,script.read_bytes())
                run(output,'link',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                                   '-T',host['paths'][1],'-o',linked,host['paths'][0],*objects['paths']],
                    report['commands'],pass_fds=objects['descriptors']+host['descriptors'])
                verify_originals([observer,script],host['payloads'])
            verify_originals(inventory['object_paths'],objects['payloads'])
        require(not run(output,'undefined',[tools['nm']['path'],'-u',linked],report['commands']).strip(),
                'New image has undefined imports')
        run(output,'convert',[tools['objcopy']['path'],'-O','elf32-i386',linked,image],report['commands'])
        report.update(linked=identity(linked),image=identity(image),
                      executable_binding=linked_binding(original['native'],candidate,inventory,linked,image),
                      observer_linked_calls=observer_linked_calls(observer.read_bytes(),linked,image))
        report['static_proofs']=static_proofs(report)
        for path,row in sources.items():same(identity(path),row,'Source changed while linking: '+path)
        report.update(status='LINKED',preserved_object_count=101,appended_object_count=1,
                      linked_object_count=102,candidate_import_count=19,candidate_external_call_sites=35,
                      original_101_linked_binding_reexecuted=True,complete_sources_reread=True,
                      complete_observer_bytes_bound=True,current_callback_stack_statically_bound=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        write_json(output/'report.json',report)
    return report


def verify(report):
    require(report['schema']==SCHEMA and report['status']=='LINKED','Expected completed wait4 image')
    require(report['candidate_repository']==str(ROOT),'Candidate source repository changed')
    configure(report['baseline_repository'])
    for key in FALSE_CLAIMS:require(report[key] is False,'Unsupported claim: '+key)
    for key,value in {'compiler_invocations':0,'native_calls':0,'actual_privileged_calls':0,'guest_executions':0,
                      'preserved_object_count':101,'appended_object_count':1,'linked_object_count':102,
                      'candidate_import_count':19,'candidate_external_call_sites':35}.items():
        integer(report[key],value,key)
    require(report['full_linux_acceptance']=='HOLD','Whole Linux claim changed')
    same(identity(__file__),report['validator'],'New image validator changed')
    same(identity(runtime.__file__),report['original_runtime_verifier'],'Original production verifier changed')
    same(identity(CLOSURE),report['default_source_closure'],'Default no-child source closure changed')
    same(author.check(),report['source_binding'],'New observer derivation changed')
    # Preserve the candidate's own complete saved compile verifier, including
    # both attempt streams, original compiler qualification and captured roots.
    # It runs with its repository imports in a separate process; no output is
    # written to the already frozen image or native evidence directories.
    candidate_command=[str(Path(sys.executable).resolve()),'-I','-S','-B',
        str(ROOT/'tests/disk_init_wait4_nochild_frame_build_support.py'),
        '--verify-report',report['inputs']['candidate']['path']]
    candidate_read=subprocess.run(candidate_command,capture_output=True,env={'PATH':''},timeout=120)
    require(candidate_read.returncode==0,'Complete candidate saved verifier refused')
    candidate_lines=candidate_read.stdout.decode().splitlines();require(candidate_lines,'Missing candidate readback receipt')
    same(json.loads(candidate_lines[-1]),report['candidate_saved_readback'],'Candidate saved verification changed')
    original,candidate,inventory,receipts=read_inputs(report['inputs']['original']['path'],
                                                    report['inputs']['candidate']['path'])
    same(receipts,report['inputs'],'Original reports changed')
    same(inventory,report['inventory'],'102-object inventory changed')
    same(provider_binding(original,inventory),report['provider_binding'],'Provider ABI binding changed')
    same(source_inputs(original),report['source_inputs'],'Complete source closure changed')
    same(tools_for(original),report['tools'],'Native host tools changed')
    output=Path(report['output']);require(output.is_absolute() and output.resolve()==output,'Noncanonical output')
    for name,row in report['input_snapshots'].items():
        require(row['path']==str(output/'inputs'/name),'Snapshot escaped assigned directory')
        read_receipt(row)
    for name,row in receipts.items():
        require((output/'inputs'/(name+'.json')).read_bytes()==read_receipt(row),'Input snapshot changed')
    require((output/'inputs/observer.S').read_bytes()==author.BOOT.read_bytes(),'Observer snapshot changed')
    require((output/'inputs/linker-template.ld.in').read_bytes()==author.LINKER.read_bytes(),'Linker snapshot changed')
    expected_source_paths=set()
    for path,row in report['source_inputs'].items():
        p=Path(path);relative=(Path('candidate')/p.relative_to(ROOT) if p.is_relative_to(ROOT)
                              else Path('original')/p.relative_to(BASELINE_ROOT))
        destination=output/'inputs/source'/relative;expected_source_paths.add(destination)
        require(destination.read_bytes()==read_receipt(row),'Captured source changed: '+path)
    actual={p for p in (output/'inputs/source').rglob('*') if p.is_file()}
    require(actual==expected_source_paths,'Captured source inventory changed')
    for key,filename in [('observer','observer.o'),('linker','resolved-linker.ld'),
                         ('linked','kernel.elf'),('image','kernel-multiboot.elf')]:
        require(report[key]['path']==str(output/filename),'Image path escaped assigned output: '+key)
        read_receipt(report[key])
    observer=read_receipt(report['observer'])
    same(observer_provider_bindings(inventory,observer),report['observer_providers'],'Observer providers changed')
    same(descriptor_binding(report['sealed_inputs'],inventory,read_receipt(report['linker'])),
         report['descriptor_binding'],'Sealed descriptor binding changed')
    same(linked_binding(original['native'],candidate,inventory,report['linked']['path'],report['image']['path']),
         report['executable_binding'],'Complete old and new native image bytes changed')
    same(observer_linked_calls(observer,report['linked']['path'],report['image']['path']),
         report['observer_linked_calls'],'Actual selected callback changed')
    same(static_proofs(report),report['static_proofs'],'Physical/frame/stack proof changed')
    for row in report['commands']:
        require(row['exit_code']==0 and row['timed_out'] is False,'Recorded host tool failed')
        for stream in ('stdout','stderr'):read_receipt(row[stream])
    require(json.loads((output/'commands.json').read_bytes())==report['commands'],'Command journal changed')
    return dict(status='READBACK_PASS',linked_object_count=102,preserved_object_count=101,
                source_count=len(report['source_inputs']),native_calls=0,guest_executions=0,
                original_runtime_verifier_unchanged=True,full_linux_acceptance='HOLD')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-repository',type=Path)
    parser.add_argument('--baseline-runtime-report',type=Path)
    parser.add_argument('--candidate-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args(argv)
    if args.verify_report is not None:
        if any(getattr(args,name) is not None for name in
               ('baseline_repository','baseline_runtime_report','candidate_report','output')):
            parser.error('Readback cannot be mixed with build options')
        raw=args.verify_report.read_bytes();report=json.loads(raw);result=verify(report)
        require(args.verify_report.read_bytes()==raw,'Saved report changed during readback')
        result['report']=receipt(args.verify_report,raw)
    else:
        if any(getattr(args,name) is None for name in
               ('baseline_repository','baseline_runtime_report','candidate_report','output')):
            parser.error('Build requires isolated output, original repository/runtime report and candidate report')
        report=build(args)
        result=dict(status=report['status'],report=identity(args.output/'report.json'),
                    linked=report['linked'],image=report['image'],preserved_object_count=101,
                    linked_object_count=102,native_calls=0,guest_executions=0)
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
