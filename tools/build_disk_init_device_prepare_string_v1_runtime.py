#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and independently bind an additive 103-object device/string candidate.

The original verifier is used only on its original 101-object report. The new
image has its own complete text, export, relocation and metadata inventory.
The existing four image stack proofs accept the unchanged execution contracts.
"""
from __future__ import annotations
import argparse
import ast
import fnmatch
import hashlib
import importlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_device_prepare_string_v1_runtime as author
SCHEMA = 'heptakernel.disk-init-device-prepare-string-runtime.v1'
EXPORT = author.EXPORT
PREDECESSOR = author.PREDECESSOR
PROVIDER = 'native_linux_memset_v1'


def configure(baseline_report):
    """Import the original verifier from the source tree named by its report."""
    global BASELINE_ROOT, runtime, native, snapshots, abi_records
    path = Path(baseline_report).resolve()
    base = json.loads(path.read_bytes())
    require(base['schema'] == 'heptakernel.disk-init-runtime-build.v1' and
            base['status'] == 'BUILT' and base['native_linked_object_count'] == 101,
            'Expected the complete original 101-object baseline')
    BASELINE_ROOT = Path(base['source_inputs']['tools/build_disk_init_runtime.py']['path']).resolve().parents[1]
    author.original_identities(BASELINE_ROOT)
    sys.path[:0] = [str(BASELINE_ROOT / 'tools'), str(BASELINE_ROOT / 'tests'),
                    str(ROOT / 'tools'), str(ROOT / 'tests')]
    runtime = importlib.import_module('build_disk_init_runtime')
    native = importlib.import_module('disk_init_callback_dispatch_runtime_build_support')
    snapshots = importlib.import_module('hia_object_snapshot')
    abi_records = importlib.import_module('hia_link_views_support').abi_records
    require(runtime.ROOT == native.ROOT == BASELINE_ROOT,
            'Original verifier must retain its original repository root')
    return base


def baseline_binding(path, *, execute_verifier=True):
    path = Path(path).resolve()
    before = identity(path)
    base = configure(path)
    require(base['runtime_qualified'] is False and base['native']['linked_object_count'] == 101,
            'Original baseline scope changed')
    if execute_verifier:
        require(runtime.verify_runtime(path) == base, 'Original verifier returned another baseline')
    for row in base['source_inputs'].values():
        read_receipt(row)
    for row in base['tools'].values():
        read_receipt(row)
    for key in ('linked', 'image', 'observer', 'linker'):
        read_receipt(base['executable'][key])
    paths, hashes = base['native']['object_paths'], base['native']['object_sha256']
    require(len(paths) == len(set(paths)) == len(hashes) == 101, 'Original whole-object inventory changed')
    for p, digest in zip(paths, hashes, strict=True):
        require(sha(Path(p).read_bytes()) == digest, 'Original native object changed: ' + p)
    require(identity(path) == before, 'Original report changed during readback')
    require(base['native_call_binding'].keys() == runtime.CALLS.keys() and len(runtime.CALLS) == 25,
            'Original direct-call inventory changed')
    return base, dict(report=before, original_source_count=len(base['source_inputs']),
        original_objects=101, original_images_tools_and_verifier_bound=True,
        original101_verifier_required=True, original101_verifier_used_on_candidate=False,
        verifier=identity(BASELINE_ROOT / 'tools/build_disk_init_runtime.py'))


def component_binding(path, base):
    path = Path(path).resolve()
    before = identity(path)
    part = json.loads(path.read_bytes())
    # The baseline and candidate may have different source roots. An isolated
    # verifier process prevents shared Python module names from rebinding the
    # original stack/compiler helpers to the candidate checkout, or vice versa.
    verifier_name = 'tests/disk_init_device_prepare_string_v1_build_support.py'
    verifier = Path(part['source_inputs'][verifier_name]['path']).resolve()
    require(all(identity(verifier)[key] == identity(ROOT / verifier_name)[key] for key in ('bytes', 'sha256')),
            'Recorded component verifier differs from the candidate implementation')
    for name, row in part['source_inputs'].items():
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts,
                'Component source name leaves its checkout')
        require(all(identity(ROOT / relative)[key] == row[key] for key in ('bytes', 'sha256')),
                'Candidate component input differs from the compiled source tree: ' + name)
    checked = subprocess.run([sys.executable, '-I', '-S', '-B', str(verifier), '--verify-only', str(path)],
                             capture_output=True, timeout=900)
    require(checked.returncode == 0 and not checked.stderr,
            'Isolated component readback failed: ' + checked.stderr.decode(errors='replace'))
    terminal = json.loads(checked.stdout)
    require(terminal['status'] == 'COMPILED' and terminal['objects'] == 2 and terminal['native_calls'] == 0,
            'Isolated component readback scope differs')
    for name in ('core', 'disjoint'):
        require(all(part['compilers'][name][key] == base['native']['compiler_identities'][name][key]
                    for key in ('bytes', 'sha256')), 'Candidate uses another qualified compiler: ' + name)
    paths, hashes = part['object_paths'], part['object_sha256']
    require(len(paths) == len(set(paths)) == len(hashes) == 2, 'Expected caller and whole string provider')
    records = [abi_records(Path(p)) for p in paths]
    caller_exports = [r for r in records[0] if r['kind'] == 2]
    caller_imports = [r for r in records[0] if r['kind'] == 1]
    require(len(caller_exports) == len(caller_imports) == 1 and
            caller_exports[0]['name'] == EXPORT and caller_imports[0]['name'] == PROVIDER,
            'New caller ABI export/import inventory changed')
    require((caller_exports[0]['parameters'], caller_exports[0]['result'], caller_exports[0]['effects']) ==
            ([7, 7], 1, 14), 'New caller ABI differs from unchanged four-word transport')
    require((caller_imports[0]['parameters'], caller_imports[0]['result'], caller_imports[0]['effects']) ==
            ([7, 1, 1, 1], 1, 14), 'Imported memset ABI changed')
    provider_exports = {r['name'] for r in records[1] if r['kind'] == 2}
    require(len(records[1]) == len(provider_exports) == 7 and PROVIDER in provider_exports,
            'Whole unchanged string object is required')
    selected_paths = list(base['native']['object_paths']) + list(paths)
    selected_hashes = list(base['native']['object_sha256']) + list(hashes)
    require(len(selected_paths) == len(set(selected_paths)) == 103, 'Native input paths collide')
    owners = {}
    for index, (p, digest) in enumerate(zip(selected_paths, selected_hashes, strict=True)):
        raw = Path(p).read_bytes()
        require(sha(raw) == digest, 'Native input changed: ' + p)
        parsed = native.object_elf(raw)
        for name, row in parsed['symbols'].items():
            if row['info'] == 18 and row['section'] == parsed['sections']['.text']['index']:
                require(name not in owners, 'Duplicate native export: ' + name)
                owners[name] = index
    require(owners[EXPORT] == 101 and all(owners[n] == 102 for n in provider_exports) and
            owners[PREDECESSOR] < 101, 'Original or appended export ownership changed')
    require(identity(path) == before, 'Component report changed during readback')
    return part, dict(report=before, caller=identity(paths[0]), provider=identity(paths[1]),
        object_paths=selected_paths, object_sha256=selected_hashes,
        all_export_owners=owners, caller_abi=records[0], provider_abi=records[1],
        isolated_readback=dict(verifier=identity(verifier), stdout=checked.stdout.decode(),
                              stderr=checked.stderr.decode(), exit_code=checked.returncode),
        original_objects_preserved=101, whole_string_exports=sorted(provider_exports))


def require(value, message):
    if not value: raise ValueError(message)

def sha(content): return hashlib.sha256(content).hexdigest()

def identity(path):
    path = Path(path).resolve(); content = path.read_bytes()
    return dict(path=str(path), bytes=len(content), sha256=sha(content))

def read_receipt(row):
    path = Path(row['path']); content = path.read_bytes()
    require(path.is_absolute() and str(path.resolve()) == row['path'] and
            dict(path=str(path), bytes=len(content), sha256=sha(content)) == row, 'Input changed: ' + str(path))
    return content

def write_json(path, value):
    path = Path(path); tmp = path.with_suffix(path.suffix + '.new')
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n'); tmp.replace(path)

def command(output, label, argv, journal, *, pass_fds=(), timeout=900):
    output=Path(output); argv=list(map(str,argv)); stdout=output/(label+'.stdout'); stderr=output/(label+'.stderr')
    started=time.monotonic()
    with stdout.open('xb') as out, stderr.open('xb') as err:
        p=subprocess.run(argv,cwd=output,stdout=out,stderr=err,pass_fds=pass_fds,timeout=timeout)
    row=dict(label=label,command=argv,cwd=str(output),returncode=p.returncode,timeout_seconds=timeout,
        elapsed_seconds=time.monotonic()-started,inherited_descriptors=list(pass_fds),stdout=identity(stdout),stderr=identity(stderr))
    journal.append(row);write_json(output/'commands.json',journal)
    require(p.returncode==0,'Tool failed: '+label);return stdout.read_bytes()

def section_bytes(image,address,size):
    rows=[r for r in image['sections'].values() if r['flags']&2 and r['type']!=8 and
          r['address']<=address and address+size<=r['address']+r['size']]
    require(len(rows)==1,'Native byte span has no unique allocated owner');row=rows[0]
    return row['data'][address-row['address']:address-row['address']+size]

def observer_binding(observer,linked,image):
    """Reuse the complete existing general observer-byte binder verbatim."""
    path=ROOT/'tools/build_disk_init_workspace_claim_runtime.py';source=path.read_text()
    nodes=[n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='observer_binding']
    require(len(nodes)==1,'General complete observer binder inventory differs')
    body=ast.get_source_segment(source,nodes[0])
    scope=dict(Path=Path,struct=struct,object_elf=native.object_elf,image_elf=runtime.elf,
               sha=sha,identity=identity,section_bytes=section_bytes)
    exec(compile(body,str(path),'exec'),scope)
    return dict(original_binder=identity(path),complete_original_function_sha256=sha(body.encode()),
                binding=scope['observer_binding'](observer,linked,image))

def save_inputs(output,rows):
    target=output/'inputs';target.mkdir();result={}
    for index,(name,row) in enumerate(rows.items()):
        path=target/('%04d-%s'%(index,Path(name).name));path.write_bytes(read_receipt(row));result[name]=identity(path)
    return result

def native_image_binding(paths,hashes,linked,image):
    images=[runtime.elf(Path(p).read_bytes()) for p in (linked,image)]
    require([i['bits'] for i in images]==[64,32],'Actual image formats differ')
    rows=[];metadata={};exports={}
    for index,(path,digest) in enumerate(zip(paths,hashes,strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==digest and struct.unpack_from('<HHI',raw,16)==(1,62,1),'Native object differs')
        parsed=native.object_elf(raw);text=parsed['sections']['.text']
        public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
        require(public and not set(public)&set(exports),'Native exports collide or vanish')
        bases={images[0]['symbols'][n]['value']-r['value'] for n,r in public.items()}
        require(len(bases)==1,'Whole native text placement differs');base=bases.pop();wanted=bytearray(text['data'])
        rel=parsed['sections'].get('.rela.text',dict(size=0,data=b''));calls=[];touched=set()
        require(all(not r['size'] or n=='.rela.text' for n,r in parsed['sections'].items() if r['type'] in (4,9)),
                'Native object has unmodeled relocation sections')
        for at in range(0,rel['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
            require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted) and
                    wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4),'Unmodeled native call relocation')
            require(not touched&set(range(offset,offset+4)),'Overlapping native relocations');touched.update(range(offset,offset+4))
            symbol=parsed['records'][info>>32];require(symbol['section']==0,'External call has a local target')
            name=symbol['name'];dest=images[0]['symbols'][name]
            require(dest['info']==18 and dest['section']==images[0]['sections']['.text']['index'],'Native import is not an executable native export')
            address=dest['value'];delta=address+addend-base-offset;require(-(1<<31)<=delta<1<<31,'Native rel32 overflow')
            struct.pack_into('<i',wanted,offset,delta);calls.append(dict(offset=offset,target=name,address=address,displacement=delta))
        for final in images:
            require(section_bytes(final,base,len(wanted))==wanted,'Complete loaded native text differs')
            for name,row in public.items():
                actual=final['symbols'][name]
                require(actual['value']==base+row['value'] and actual['section']==final['sections']['.text']['index'] and
                        all(actual[k]==row[k] for k in ('info','other','size')),'Native export symbol differs')
        row=dict(path=str(Path(path).resolve()),object_sha256=digest,text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
            exports={n:base+r['value'] for n,r in public.items()},relocations=calls,metadata_blocks=[])
        exports.update(row['exports'])
        for name,section in parsed['sections'].items():
            if name.startswith('.hia.'):
                require(index < 101 or name == '.hia.abi', 'New ordinary object has unexpected metadata')
                target=author.CALLER_SECTION if index==101 else author.PROVIDER_SECTION if index==102 else name
                require((section['type'],section['flags'],section['alignment'])==(1,0,8) and section['size']%8==0,'Metadata geometry differs')
                data=metadata.setdefault(target,bytearray())
                row['metadata_blocks'].append(dict(section=target,source_section=name,offset=len(data),bytes=section['size'],sha256=sha(section['data'])))
                data.extend(section['data'])
            elif section['flags']&2 and name!='.text':require(section['size']==0,'Native object has unmodeled allocated storage')
        rows.append(row)
    require(len(rows)==103 and sum(len(r['relocations']) for r in rows[:101])==130 and
            len(rows[101]['relocations'])==1 and not rows[102]['relocations'],
            'Full original/new object-call inventory differs')
    require(all(a['text_base']+a['text_bytes']<=b['text_base'] for a,b in zip(rows,rows[1:])),'Whole native text overlaps or reordered')
    meta={};bound=[]
    for final in images:
        actual={n:r['value'] for n,r in final['symbols'].items() if r['info']==18 and r['section']==final['sections']['.text']['index']}
        require(actual==exports,'Final native export universe differs')
        require({n for n in final['sections'] if n.startswith('.hia.')}==set(metadata),'Metadata section universe differs')
        for name,data in metadata.items():
            s=final['sections'][name]
            require((s['type'],s['flags'],s['alignment'],s['address'])==(1,0,8,0) and s['data']==data,'Complete metadata differs: '+name)
            meta[name]=dict(bytes=len(data),sha256=sha(data),alignment=8)
        loads=[{k:s[k] for k in ('type','flags','address','physical','file_bytes','memory_bytes','alignment')}
               for s in final['segments'] if s['type']==1]
        bound.append(dict(bits=final['bits'],native=rows,load_segments=loads))
    expected_allocated = {'.multiboot': (1, 2), '.text': (1, 6), '.rodata': (1, 2),
                          '.data': (1, 3), '.bss': (8, 3)}
    allocated = []
    for final in images:
        selected = {name: section for name, section in final['sections'].items() if section['flags'] & 2}
        require(set(selected) == set(expected_allocated), 'Final allocated section universe differs')
        require([segment['type'] for segment in final['segments']] == [1, 1] and
                [segment['flags'] for segment in final['segments']] == [5, 6],
                'Final program-header universe differs')
        layout = {}
        for name, section in sorted(selected.items()):
            require((section['type'], section['flags']) == expected_allocated[name] and section['size'] > 0,
                    'Final allocated section kind or permissions differ: ' + name)
            layout[name] = {key: section[key] for key in ('type', 'flags', 'address', 'size', 'alignment')}
            layout[name]['sha256'] = sha(section['data'])
        allocated.append(layout)
    require(allocated[0] == allocated[1] and bound[0]['load_segments'] == bound[1]['load_segments'],
            'ELF32 altered allocated bytes or PT_LOAD geometry')
    return dict(images=bound,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        complete_allocated_section_binding=allocated[0],exact_allocated_section_universe=True,
        whole_native_metadata=meta,native_objects=103,native_external_call_sites=131,
        original_whole_objects_retained=101,appended_whole_objects=2,
        original_metadata_aggregates_preserved=True,unified_mixed_profile_gate_claimed=False)

def device_prepare_binding(linked,boot,symbols):
    """Bind four ABI words, both success handoffs, and the original snapshot call."""
    activation=runtime.paging_activate_binding(linked,boot,symbols)
    site=symbols['device_prepare_arguments_site']
    assert site==symbols['device_context_initialize_site']==symbols['paging_activate_guard_return']
    args=b'\x48\x8d\x3d'+struct.pack('<i',symbols['exec_fetch_context']-(site+7))
    args+=b'\xbe'+struct.pack('<I',512)+b'\xba'+struct.pack('<I',0x5f0000)+b'\xb9'+struct.pack('<I',256)
    called=symbols['device_prepare_call_site'];returned=symbols['device_prepare_call_return']
    assert len(args)==22 and called==site+len(args) and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[EXPORT]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    snapshot=symbols['snapshot_arguments_site']
    assert returned+len(guard)==symbols['device_prepare_guard_return']==symbols['device_context_initialize_return']==snapshot
    following=b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304)
    following+=b'\x31\xd2\xb9'+struct.pack('<I',8192)+b'\x41\xb8'+struct.pack('<I',1000000)
    snapshot_call=symbols['snapshot_call_site'];snapshot_return=symbols['snapshot_call_return']
    assert len(following)==23 and snapshot+len(following)==snapshot_call and snapshot_call+5==snapshot_return
    snapshot_code=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['snapshot']]-snapshot_return)
    names=('device_prepare_arguments_site','device_context_initialize_site','paging_activate_guard_return',
        'device_prepare_call_site','device_prepare_call_return','device_prepare_guard_return',
        'device_context_initialize_return','snapshot_arguments_site','snapshot_call_site','snapshot_call_return',
        'exec_fetch_context','runtime_state','CTX','fatal_status',EXPORT,native.EXPORTS['snapshot'])
    assert symbols['CTX']==0x5f0000 and symbols['runtime_state']==symbols['exec_fetch_context']
    assert not {'device_zero_site','device_admitted_publication_site','device_phase_publication_site',
        'snapshot_count_publication_site'}&set(symbols)
    for path in (linked,boot):
        parsed=runtime.elf(Path(path).read_bytes());text=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((site,args),(called,call),(returned,guard),
                (snapshot,following),(snapshot_call,snapshot_code)):
            offset=address-text['address']
            assert 0<=offset and offset+len(wanted)<=text['size']
            assert text['data'][offset:offset+len(wanted)]==wanted
    return dict(native_export=EXPORT,root_bytes=[512,256],machine_argument_words=4,
        argument_bytes_hex=args.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),status_bits=64,
        paging_activate_binding=activation,only_after_paging_activate_zero=True,
        snapshot_argument_bytes_hex=following.hex(),snapshot_call_bytes_hex=snapshot_code.hex(),
        snapshot_export=native.EXPORTS['snapshot'],snapshot_only_after_device_prepare_zero=True,
        device_prepare_arguments_site=site,device_prepare_call_site=called,device_prepare_call_return=returned,
        device_prepare_guard_return=snapshot,device_context_initialize_site=site,
        device_context_initialize_return=snapshot,snapshot_arguments_site=snapshot,
        device_context_bytes=256,device_context_address=0x5f0000,
        runtime_fields=dict(phase=16,snapshot_count=48,device_admitted=144),
        publication_order=['zero_device_context_256','publish_device_admitted_1','publish_phase3','wrapped_snapshot_count'],
        device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
        assembly_device_prepare_publications=False,original_snapshot_arguments_preserved=True,
        original_snapshot_provider_unchanged=True,external_component_imports=1, imported_provider=PROVIDER,
        no_privileged_or_device_operations_in_component=True)

def pic_binding(linked,boot,symbols):
    """Bind PIC completion, HIA device preparation, and the original snapshot handoff."""
    preparation=device_prepare_binding(linked,boot,symbols)
    activation=preparation['paging_activate_binding']
    return dict(native_export=native.EXPORTS['pic_mask'],coordinator_export=activation['native_export'],
        paging_activate_binding=activation,device_prepare_binding=preparation,
        status_guard_bytes_hex=activation['status_guard_bytes_hex'],status_bits=64,
        device_context_bytes=256,device_to_snapshot_bytes_hex=preparation['snapshot_argument_bytes_hex'],
        snapshot_call_bytes_hex=preparation['snapshot_call_bytes_hex'],
        device_context_initialize_site=preparation['device_context_initialize_site'],
        device_context_initialize_return=preparation['device_context_initialize_return'],
        after_successful_cr3_reload=True,before_device_context_initialization=True,
        device_and_snapshot_only_after_coordinator_zero=True,snapshot_only_after_device_prepare_zero=True,
        count_and_status_owned_by_hia=True,assembly_observation_publications=False,
        assembly_direct_pic_calls=0,assembly_pic_port_writes=False,
        device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
        assembly_device_prepare_publications=False)


def physical_transport(executable, physical, base):
    s, previous = physical['symbols'], base['physical_binding']['symbols']
    roots = [row for row in physical['resident_roots'] if row['kind'] != 'readonly']
    prior_roots = [row for row in base['physical_binding']['resident_roots'] if row['kind'] != 'readonly']
    require(roots == prior_roots, 'Original writable roots changed')
    require(s['__writable_start'] == previous['__writable_start'] == 0x400000 and
            s['__kernel_end'] == previous['__kernel_end'] == 0x4d2000,
            'Fixed writable arena or physical image limit changed')
    images = [runtime.elf(read_receipt(executable[k])) for k in ('linked', 'image')]
    baseline = runtime.elf(read_receipt(base['executable']['linked']))
    for name in ('.data', '.bss'):
        old = baseline['sections'][name]
        for image in images:
            current = image['sections'][name]
            require(all(current[k] == old[k] for k in ('type', 'flags', 'address', 'size', 'data')),
                    'Initial writable storage changed: ' + name)
    for image in images:
        text = image['sections']['.text']
        require(text['address'] + text['size'] < s['__writable_start'],
                'Appended text intrudes into writable storage')
    targets = dict(runtime.CALLS, device_prepare=EXPORT)
    require(len(targets) == 25 and targets['device_prepare'] == EXPORT,
            'Candidate must retain all 25 assembly call sites')
    calls = {}
    for name, target in targets.items():
        site, returned = s[name + '_call_site'], s[name + '_call_return']
        require(site + 5 == returned, 'Direct call geometry changed: ' + name)
        code = b'\xe8' + struct.pack('<i', s[target] - returned)
        require(all(section_bytes(image, site, 5) == code for image in images),
                'Actual candidate direct call differs: ' + name)
        calls[name] = dict(site=site, returned=returned, target=target, bytes_hex=code.hex())
    unchanged = ('fault_publish', 'exit_publish', 'callback_observe', 'callback_dispatch',
        'exec_start', 'paging', 'paging_start', 'stop_report', 'activation_start',
        'paging_activate', 'descriptor_start', 'import_prepare', 'syscall_start',
        'boot_policy', 'stack', 'context_start', 'pages_start', 'pages_start_alias',
        'timer', 'memory_admit', 'memory_start', 'pmm', 'user_memory_claim',
        'loader_alias_retire', 'anonymous', 'anon_start')
    bindings = {name: getattr(runtime, name + '_binding')(
        executable['linked']['path'], executable['image']['path'], s) for name in unchanged}
    bindings['device_prepare'] = device_prepare_binding(
        executable['linked']['path'], executable['image']['path'], s)
    bindings['pic'] = pic_binding(executable['linked']['path'], executable['image']['path'], s)
    require(physical['native_device_prepare_views'] == base['physical_binding']['native_device_prepare_views'],
            'Original device physical views changed')
    return dict(all_actual_direct_calls=calls, direct_assembly_call_sites=25,
        changed_call_target='device_prepare', new_target=EXPORT, original_writable_roots=roots,
        initial_writable_storage_unchanged=True, original_kernel_end=s['__kernel_end'],
        new_physical_storage_bytes=0, new_elf_resident_roots=0,
        complete_physical_and_transport_bindings=bindings,
        root_bytes=[512, 256], machine_argument_words=4,
        new_internal_import=PROVIDER, default_profile_changed=False)


def source_inputs(base, part):
    result = {row['path']: row for row in base['source_inputs'].values()}
    for row in part.get('source_inputs', {}).values():
        result[row['path']] = row
    files = [Path(__file__).resolve(), Path(author.__file__).resolve(), author.BOOT, author.LINKER,
        ROOT / 'tests/disk_init_device_prepare_string_v1_build_support.py',
        ROOT / 'tools/build_disk_init_workspace_claim_runtime.py',
        ROOT / 'src/disk_init_device_prepare_string_v1.hepta', ROOT / 'src/linux_string_v1.hepta',
        ROOT / 'tests/test_disk_init_device_prepare_string_v1_runtime_binding.py',
        ROOT / 'tests/test_guest_disk_init_device_prepare_string_v1.py',
        ROOT / 'tools/disk_init_device_prepare_string_v1_runtime.mk',
        ROOT / 'docs/native-disk-init-device-prepare-string-v1-runtime.md']
    result.update({str(p): identity(p) for p in files})
    return dict(sorted(result.items()))


def stack_proofs(executable, physical):
    """These original proof functions are generic over the complete object rows."""
    result = dict(
        boot=runtime.boot_stack.prove(executable, physical['symbols']),
        fault=runtime.fault_stack.prove(executable, physical, expected_capture_kind='hia-fault-publish-v1'),
        syscall=runtime.syscall_exit_stack.prove(executable, physical,
            expected_exit_kind='hia-exit-publish-v1', expected_callback_kind='hia-callback-observe-v1',
            callback_kind='native-dispatch'),
        callback=runtime.callback_finish_stack.prove(executable, physical))
    require(all(row['status'] == 'PASS' for row in result.values()), 'A complete stack proof failed')
    require(result['syscall']['native_regions'] == result['callback']['native_regions'] == 103,
            'Stack proof omitted candidate native objects')
    return result


def build(output, baseline_report, component_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
        guest_executions=0, privileged_host_calls=0, actual_new_compiler_executions=0,
        default_profile_changed=False, full_linux_acceptance='HOLD')
    try:
        base, binding = baseline_binding(baseline_report)
        part, selected = component_binding(component_report, base)
        journal = []
        result.update(baseline=binding, component=selected, commands=journal,
                      source_derivation=author.check(), source_inputs=source_inputs(base, part))
        result['input_snapshots'] = save_inputs(output, result['source_inputs'])
        result['tools'] = {name: base['tools'][name] for name in ('cc', 'ld', 'nm', 'objcopy', 'objdump')}
        result['tools']['python'] = identity(sys.executable)
        source = output / 'runtime.S'
        source.write_bytes(author.BOOT.read_bytes())
        objects = []
        for index in range(2):
            obj = output / ('runtime-%d.o' % index)
            command(output, 'assemble-%d' % index,
                [result['tools']['cc']['path'], '-m64', '-c', '-nostdlib', '-fno-pie', source, '-o', obj], journal)
            objects.append(obj)
        require(objects[0].read_bytes() == objects[1].read_bytes(), 'Repeated bootstrap assembly differs')
        observer = objects[0]
        dis = command(output, 'disassembly', [result['tools']['objdump']['path'], '-dr', observer], journal).decode()
        runtime.check_assembly_disassembly(dis, observer)
        undefined = command(output, 'observer-undefined', [result['tools']['nm']['path'], '-u', observer], journal)
        wanted = (set(runtime.CALLS.values()) - {PREDECESSOR}) | {
            EXPORT, 'native_syscall_capture', 'native_disk_init_irq_user', 'native_disk_init_timer_irq',
            '__kernel_start', '__kernel_end'}
        require({line.split()[-1].decode() for line in undefined.splitlines()} == wanted,
                'Candidate bootstrap import inventory changed')
        paths, hashes = selected['object_paths'], selected['object_sha256']
        linked, image, linker = output / 'guest.elf', output / 'guest32.elf', output / 'runtime.ld'
        with snapshots.sealed_objects([observer], [sha(observer.read_bytes())]) as boot, \
                snapshots.sealed_objects(paths, hashes) as native_inputs:
            fds = native_inputs['descriptors']
            linker.write_bytes(author.linker_bytes(fds[101], fds[102]))
            selectors = [author.descriptor_pattern(fd) for fd in fds[101:]]
            for pattern, fd in zip(selectors, fds[101:], strict=True):
                require([str(p) for p in native_inputs['paths'] if fnmatch.fnmatchcase(str(p), pattern)] ==
                        ['/proc/self/fd/' + str(fd)], 'Metadata selector does not uniquely identify its object')
            with snapshots.sealed_objects([linker], [sha(linker.read_bytes())]) as script:
                command(output, 'link', [result['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
                    '-z', 'max-page-size=0x1000', '-T', script['paths'][0], '-o', linked,
                    *boot['paths'], *native_inputs['paths']], journal,
                    pass_fds=boot['descriptors'] + native_inputs['descriptors'] + script['descriptors'])
                snapshots.verify_originals([linker], script['payloads'])
                result['sealed_inputs'] = dict(objects=103, object_sha256=native_inputs['sha256'],
                    native_seals=native_inputs['seals'], observer_seals=boot['seals'], linker_seals=script['seals'],
                    caller_descriptor=fds[101], provider_descriptor=fds[102], selectors=selectors)
            snapshots.verify_originals([observer], boot['payloads'])
            snapshots.verify_originals(paths, native_inputs['payloads'])
        require(not command(output, 'undefined', [result['tools']['nm']['path'], '-u', linked], journal).strip(),
                'Unresolved candidate image symbols')
        command(output, 'convert', [result['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image], journal)
        executable = dict(linked=identity(linked), image=identity(image), observer=identity(observer),
            linker=identity(linker), executable_binding=native_image_binding(paths, hashes, linked, image))
        physical = runtime.physical_binding(linked)
        result.update(executable=executable, physical_binding=physical,
            observer_binding=observer_binding(observer, linked, image),
            physical_transport=physical_transport(executable, physical, base))
        write_json(output / 'report.json', result)
        result['stack_proofs'] = stack_proofs(executable, physical)
        result.update(status='BUILT', original_native_objects=101, new_whole_native_objects=2,
            native_linked_object_count=103, external_native_call_sites=131,
            original101_verifier_completed=True, image_frozen_monotonic_ns=time.monotonic_ns())
        verify(result, rerun_stack=False, rerun_baseline=False)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def verify(result, *, rerun_stack=True, rerun_baseline=True):
    if isinstance(result, (str, Path)):
        result = json.loads(Path(result).read_bytes())
    require(result['schema'] == SCHEMA and result['status'] == 'BUILT', 'Expected a built 103-object candidate')
    require(result['runtime_qualified'] is False and result['default_profile_changed'] is False and
            result['guest_executions'] == result['privileged_host_calls'] == result['actual_new_compiler_executions'] == 0 and
            result['full_linux_acceptance'] == 'HOLD' and result['original101_verifier_completed'] is True,
            'Unsupported candidate scope claim')
    base, binding = baseline_binding(result['baseline']['report']['path'], execute_verifier=rerun_baseline)
    require(binding == result['baseline'], 'Original baseline binding changed')
    part, selected = component_binding(result['component']['report']['path'], base)
    require(selected == result['component'] and author.check() == result['source_derivation'],
            'Component/source derivation changed')
    require(result['source_inputs'] == source_inputs(base, part) and
            set(result['input_snapshots']) == set(result['source_inputs']), 'Source inventory changed')
    for name, row in result['source_inputs'].items():
        require(read_receipt(row) == read_receipt(result['input_snapshots'][name]), 'Source snapshot differs')
    for row in result['tools'].values():
        read_receipt(row)
    output, executable, seals = Path(result['output']), result['executable'], result['sealed_inputs']
    require((output / 'runtime.S').read_bytes() == author.BOOT.read_bytes() and
            (output / 'runtime-0.o').read_bytes() == (output / 'runtime-1.o').read_bytes(),
            'Assembled source or repeated object changed')
    require(seals['objects'] == 103 and seals['object_sha256'] == selected['object_sha256'] and
            seals['native_seals'] == seals['observer_seals'] == seals['linker_seals'] == snapshots.ALL_SEALS,
            'Sealed input identities changed')
    require(read_receipt(executable['linker']) ==
            author.linker_bytes(seals['caller_descriptor'], seals['provider_descriptor']),
            'Actual linker metadata selectors changed')
    for key in ('linked', 'image', 'observer'):
        read_receipt(executable[key])
    require(executable['executable_binding'] == native_image_binding(selected['object_paths'], selected['object_sha256'],
            executable['linked']['path'], executable['image']['path']), 'Complete native image binding changed')
    physical = runtime.physical_binding(executable['linked']['path'])
    require(physical == result['physical_binding'] and
            physical_transport(executable, physical, base) == result['physical_transport'],
            'Complete physical or transport binding changed')
    require(observer_binding(executable['observer']['path'], executable['linked']['path'],
            executable['image']['path']) == result['observer_binding'], 'Complete bootstrap binding changed')
    require(set(result['stack_proofs']) == {'boot', 'fault', 'syscall', 'callback'} and
            all(p['status'] == 'PASS' for p in result['stack_proofs'].values()), 'Missing stack proof')
    if rerun_stack:
        require(stack_proofs(executable, physical) == result['stack_proofs'], 'Complete stack bounds changed')
    require((result['original_native_objects'], result['new_whole_native_objects'],
             result['native_linked_object_count'], result['external_native_call_sites']) == (101, 2, 103, 131),
            'Candidate graph counts changed')
    journal = json.loads((output / 'commands.json').read_bytes())
    require(journal == result['commands'], 'Command journal changed')
    for row in journal:
        require(row['returncode'] == 0, 'Build command failed')
        read_receipt(row['stdout'])
        read_receipt(row['stderr'])
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-report', type=Path)
    names = ('baseline-report', 'component-report', 'output')
    for name in names:
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not any(getattr(args, n.replace('-', '_')) for n in names), 'Build and readback arguments conflict')
        report = verify(args.verify_report)
    else:
        require(all(getattr(args, n.replace('-', '_')) for n in names), 'Missing explicit build argument')
        report = build(args.output, args.baseline_report, args.component_report)
    print(json.dumps(dict(status=report['status'], native_objects=103, original_objects=101,
        assembly_calls=25, external_native_calls=131, image=report['executable']['image'],
        stack_statuses={k: v['status'] for k, v in report['stack_proofs'].items()},
        guest_executions=0, default_profile_changed=False)))


if __name__ == '__main__':
    main()

