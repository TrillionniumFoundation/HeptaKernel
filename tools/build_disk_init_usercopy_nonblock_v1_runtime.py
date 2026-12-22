#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a separate fixed 103-object full-bridge/NONBLOCK default image.

All 553 original sources, 101 original whole objects, original images and the
historical complete saved readback remain immutable. New image verification
binds every native byte/relocation/metadata block and the full syscall stack.
No privileged provider is executed on the host; no mixed-profile gate claim.
"""
from __future__ import annotations
import argparse, ast, fnmatch, hashlib, importlib, json, struct, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Full-bridge image qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.disk-init-usercopy-nonblock-runtime.v1'
BASE_REPORT_SHA256 = '4b009f18e9f1b743aaa2bd7c56695fe0c6f41e2dc08cc3f2784c83b95179c398'
BASE_IMAGE_SHA256 = '36f0c7f7ac0546b8c213d8d3b20f6f93cdc05c36a3c3e69c71e58ef07000b181'
EXPORT = 'native_disk_init_usercopy_nonblock_v1'
BEGIN, END = 'native_disk_init_nonblock_begin', 'native_disk_init_nonblock_end'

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

def configure(baseline_report):
    global BASELINE_ROOT, runtime, native, author, source_author, user_contract, stack, callback_stack, snapshots, abi_records
    raw = Path(baseline_report).read_bytes()
    require(sha(raw) == BASE_REPORT_SHA256, 'Frozen original 101-object report differs')
    base = json.loads(raw)
    BASELINE_ROOT = Path(base['source_inputs']['tools/build_disk_init_runtime.py']['path']).resolve().parents[1]
    sys.path[:0] = [str(BASELINE_ROOT/'tools'), str(BASELINE_ROOT/'tests'), str(ROOT/'tools'), str(ROOT/'tests')]
    runtime = importlib.import_module('build_disk_init_runtime')
    native = importlib.import_module('disk_init_callback_dispatch_runtime_build_support')
    user_contract = importlib.import_module('userviews_contract')
    snapshots = importlib.import_module('hia_object_snapshot')
    abi_records = importlib.import_module('hia_link_views_support').abi_records
    author = importlib.import_module('author_disk_init_usercopy_nonblock_v1_runtime')
    source_author = importlib.import_module('author_disk_init_usercopy_nonblock_v1')
    stack = importlib.import_module('check_disk_init_usercopy_nonblock_v1_stack')
    callback_stack = importlib.import_module('check_disk_init_usercopy_nonblock_v1_callback_stack')
    require(runtime.ROOT == native.ROOT == BASELINE_ROOT, 'Original verifier root was rebound')
    require(author.ROOT == source_author.ROOT == ROOT, 'New source author root was rebound')
    return base

def baseline_binding(path, readback):
    path, readback = Path(path).resolve(), Path(readback).resolve(); base = configure(path)
    require(base['status'] == 'BUILT' and base['native_linked_object_count'] == 101 and
            base['runtime_qualified'] is False, 'Original 101-object scope differs')
    require(base['executable']['image']['sha256'] == BASE_IMAGE_SHA256, 'Original image pin differs')
    old = json.loads(readback.read_bytes())
    require(old['schema'] == 'heptakernel.workspace-physical-baseline-readback.v1' and old['status'] == 'PASS' and
            old['report'] == identity(path), 'Original full saved readback differs')
    require(old['native_objects'] == 101 and old['original_verifier_unchanged'] is True and
            old['new_native_calls'] == old['new_guest_executions'] == 0, 'Original saved readback scope differs')
    require(old['image'] == base['executable']['image'] and old['linked'] == base['executable']['linked'] and
            old['verifier'] == base['source_inputs']['tools/build_disk_init_runtime.py'], 'Original verifier/image binding differs')
    read_receipt(old['verifier']); require(len(base['source_inputs']) == 553, 'Original source count differs')
    for row in base['source_inputs'].values(): read_receipt(row)
    for name in ('linked','image','observer','linker'): read_receipt(base['executable'][name])
    for row in base['tools'].values(): read_receipt(row)
    paths, hashes = base['native']['object_paths'], base['native']['object_sha256']
    require(len(paths) == len(set(paths)) == len(hashes) == 101, 'Original whole-object inventory differs')
    for p, h in zip(paths, hashes, strict=True): require(sha(Path(p).read_bytes()) == h, 'Original object changed: '+p)
    author.check()
    return base, dict(report=identity(path), full_original_saved_readback=identity(readback),
        frozen_report_sha256=BASE_REPORT_SHA256, original_sources_reread=553, original_objects_reread=101,
        original_images_tools_and_verifier_reread=True, fresh_nested_original101_verifier_execution=False,
        original_verifier_preserved=True, fixed_baseline_only=True)

def command(output, label, argv, journal, *, pass_fds=(), timeout=900):
    output=Path(output); argv=list(map(str,argv)); stdout=output/(label+'.stdout'); stderr=output/(label+'.stderr')
    started=time.monotonic()
    with stdout.open('xb') as out, stderr.open('xb') as err:
        p=subprocess.run(argv,cwd=output,stdout=out,stderr=err,pass_fds=pass_fds,timeout=timeout)
    row=dict(label=label,command=argv,cwd=str(output),returncode=p.returncode,timeout_seconds=timeout,
        elapsed_seconds=time.monotonic()-started,inherited_descriptors=list(pass_fds),stdout=identity(stdout),stderr=identity(stderr))
    journal.append(row);write_json(output/'commands.json',journal)
    require(p.returncode==0,'Tool failed: '+label);return stdout.read_bytes()

def component_binding(path, base):
    path=Path(path).resolve(); part=json.loads(path.read_bytes())
    require(part['schema']=='heptakernel.disk-init-usercopy-nonblock-native.v1' and part['status']=='COMPILED',
            'Missing qualified new native component')
    require(part['binding']['contract']==source_author.check(),'Caller source/ABI differs')
    require(part['compiler']==base['native']['compiler_identities']['user_views'] and
            part['compiler_qualification']==base['native']['toolchains']['user_views'],'Original qualified User-view compiler differs')
    require(all(type(part[n]) is int and part[n]==0 for n in ('native_calls','actual_privileged_calls','guest_executions')),
            'Component claims unsupported execution')
    for row in part['source_inputs'].values():read_receipt(row)
    caller,nb=part['compile']['object'],part['nonblock_object'];content=read_receipt(caller);nb_content=read_receipt(nb)
    imports={name:(r['parameters'],r['result'],r['effects'],r['calls'])
             for name,r in source_author.import_contract(source_author.compose()).items()}
    contract=user_contract.inspect_object(content,imports=imports,exports={EXPORT:([7,7,7],1,30,0)})
    old_imports={name:r for name,r in imports.items() if name not in (BEGIN,END)}
    old_contract=user_contract.inspect_object(Path(base['native']['object_paths'][75]).read_bytes(),
        imports=old_imports,exports={source_author.PREDECESSOR:([7,7,7],3,30,0)})
    nb_elf=native.object_elf(nb_content);records=abi_records(Path(nb['path']))
    require(not nb_elf['sections'].get('.rela.text',dict(size=0))['size'],'NONBLOCK acquired external calls')
    require(len(records)==2 and {r['name'] for r in records}=={BEGIN,END},'NONBLOCK ABI inventory differs')
    for row in records:
        require(row['kind']==2 and row['parameters']==({BEGIN:[7,7],END:[7,7,3]}[row['name']]) and
                row['result']==1 and row['effects']==14 and row['calls']==0,'Original NONBLOCK ABI changed')
    paths=list(base['native']['object_paths'])+[caller['path'],nb['path']]
    hashes=list(base['native']['object_sha256'])+[caller['sha256'],nb['sha256']]
    require(len(paths)==len(set(paths))==103,'New native inputs collide');providers={};ordinary=[]
    for index,p in enumerate(paths):
        raw=Path(p).read_bytes();parsed=native.object_elf(raw)
        if '.hia.abi' in parsed['sections']:ordinary.extend(abi_records(Path(p)))
        for name,row in parsed['symbols'].items():
            if row['info']==18 and row['section']==parsed['sections']['.text']['index']:
                require(name not in providers,'Duplicate native export: '+name);providers[name]=index
    require(providers[EXPORT]==101 and providers[BEGIN]==providers[END]==102 and
            providers[source_author.PREDECESSOR]==75,'Whole native entry ownership differs')
    require(all(providers[n]<101 for n in old_imports),'Original provider replaced')
    return part,dict(report=identity(path),caller=caller,nonblock=nb,
        original_caller=identity(base['native']['object_paths'][75]),original_caller_contract=old_contract,
        caller_contract=contract,nonblock_records=records,
        ordinary_import_bindings=user_contract.bind_ordinary_providers(contract,ordinary),
        preserved_original_imports=19,added_ordinary_imports=2,exact_original_privileged_whitelist=True,
        object_paths=paths,object_sha256=hashes,all_export_owners=providers)

def section_bytes(image,address,size):
    rows=[r for r in image['sections'].values() if r['flags']&2 and r['type']!=8 and
          r['address']<=address and address+size<=r['address']+r['size']]
    require(len(rows)==1,'Native byte span has no unique allocated owner');row=rows[0]
    return row['data'][address-row['address']:address-row['address']+size]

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
                target=author.OWNED_SECTION if index==101 else author.NONBLOCK_SECTION if index==102 else name
                require((section['type'],section['flags'],section['alignment'])==(1,0,8) and section['size']%8==0,'Metadata geometry differs')
                data=metadata.setdefault(target,bytearray())
                row['metadata_blocks'].append(dict(section=target,source_section=name,offset=len(data),bytes=section['size'],sha256=sha(section['data'])))
                data.extend(section['data'])
            elif section['flags']&2 and name!='.text':require(section['size']==0,'Native object has unmodeled allocated storage')
        rows.append(row)
    require(len(rows)==103 and sum(len(r['relocations']) for r in rows[:101])==130 and
            len(rows[101]['relocations'])==37 and not rows[102]['relocations'],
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
    allocated=[{n:(s['address'],s['size'],s['type'],s['flags'],s['data']) for n,s in f['sections'].items() if s['flags']&2} for f in images]
    require(allocated[0]==allocated[1] and bound[0]['load_segments']==bound[1]['load_segments'],'ELF32 altered allocated bytes or PT_LOAD geometry')
    return dict(images=bound,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        whole_native_metadata=meta,native_objects=103,native_external_call_sites=167,
        original_whole_objects_retained=101,appended_whole_objects=2,
        original_metadata_aggregates_preserved=True,unified_mixed_profile_gate_claimed=False)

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

def physical_transport(executable,physical,base):
    s,old=physical['symbols'],base['physical_binding']['symbols']
    retained=[r for r in physical['resident_roots'] if r['kind']!='readonly']
    baseline=[r for r in base['physical_binding']['resident_roots'] if r['kind']!='readonly']
    require(retained==baseline,'Original writable roots moved or changed extent')
    require(s['__writable_start']==old['__writable_start']==0x400000 and
            s['__kernel_end']==old['__kernel_end']==0x4d2000,'Fixed writable arena or kernel end changed')
    for name in ('system_context','exec_fetch_context','runtime_state','captured_frame','boot_stack','boot_top',
                 'fault_stack','fault_top','syscall_stack','syscall_top','irq_stack','irq_top'):
        require(s[name]==old[name],'Fixed original root identity changed: '+name)
    begin,end=s['system_context'],s['system_context']+122880
    record=[begin+122816,end];nb=[begin+119040,begin+119200]
    require(nb[1]<=record[0]<record[1] and record[1]-record[0]==64,'Record overlaps NONBLOCK owner')
    images=[runtime.elf(read_receipt(executable[k])) for k in ('linked','image')]
    prior=section_bytes(runtime.elf(read_receipt(base['executable']['linked'])),old['system_context'],122880)
    require(not any(prior[119040:]),'Reserved tail was not originally empty')
    for final in images:
        require(section_bytes(final,begin,122880)==prior,'Initial complete context changed')
        require(final['sections']['.text']['address']+final['sections']['.text']['size']<s['__writable_start'],
                'New native text intrudes into fixed writable roots')
    at,called,returned=(s[n] for n in ('bridge_arguments_site','bridge_call_site','bridge_call_return'))
    args=bytearray(b'\x48\x8b\x3d'+struct.pack('<i',s['captured_frame']-at-7))
    args+=b'\xbe'+struct.pack('<I',160)+b'\xba'+struct.pack('<I',0x600000)+b'\xb9'+struct.pack('<I',4096)
    args+=b'\x4c\x8d\x05'+struct.pack('<i',begin-at-len(args)-7)+b'\x41\xb9'+struct.pack('<I',122880)
    require(at+len(args)==called and called+5==returned,'Complete six-word bridge arguments changed')
    call=b'\xe8'+struct.pack('<i',s[EXPORT]-returned)
    for final in images:
        require(section_bytes(final,at,len(args))==args and section_bytes(final,called,5)==call,
                'Actual full bridge arguments or target differ')
    bindings={name:getattr(runtime,name+'_binding')(executable['linked']['path'],executable['image']['path'],s)
              for name in ('callback_observe','callback_dispatch','exit_publish','anonymous')}
    calls={}
    for name,target in dict(runtime.CALLS,bridge=EXPORT).items():
        site,ret=s[name+'_call_site'],s[name+'_call_return'];require(site+5==ret,'Original call geometry differs')
        code=b'\xe8'+struct.pack('<i',s[target]-ret)
        require(all(section_bytes(final,site,5)==code for final in images),'Actual direct call differs: '+name)
        calls[name]=dict(site=site,returned=ret,target=target,bytes_hex=code.hex())
    return dict(root_bytes=[160,4096,122880],machine_argument_words=6,
        raw_root=[s['syscall_top']-160,s['syscall_top']],user_virtual_root=[0x600000,0x601000],
        context_root=[begin,end],nonblock_root=nb,observation_root=record,
        all_original_writable_roots_exact=retained,readonly_requests_relocated_and_rebound=True,
        original_kernel_end=s['__kernel_end'],new_physical_storage_bytes=0,
        argument_bytes_hex=args.hex(),call_bytes_hex=call.hex(),preserved_callback_and_context_contracts=bindings,
        actual_bridge_export=EXPORT,all_actual_direct_calls=calls,original_dispatch_finish_exit_exactly_once=True,
        paired_roots_or_callback_v4_completion_used=False)

def source_inputs(base,component):
    result={str(Path(r['path'])):r for r in base['source_inputs'].values()}
    result.update({str(Path(r['path'])):r for r in component['source_inputs'].values()})
    files=[Path(__file__).resolve(),Path(author.__file__).resolve(),author.BOOT,author.LINKER,author.STACK,author.CALLBACK,
           ROOT/'tools/author_disk_init_wait4_nochild_runtime.py',ROOT/'tools/build_disk_init_workspace_claim_runtime.py']
    result.update({str(p):identity(p) for p in files});return dict(sorted(result.items()))

def save_inputs(output,rows):
    target=output/'inputs';target.mkdir();result={}
    for index,(name,row) in enumerate(rows.items()):
        path=target/('%04d-%s'%(index,Path(name).name));path.write_bytes(read_receipt(row));result[name]=identity(path)
    return result

def stack_proofs(executable,physical):
    return dict(boot=runtime.boot_stack.prove(executable,physical['symbols']),
        fault=runtime.fault_stack.prove(executable,physical,expected_capture_kind='hia-fault-publish-v1'),
        syscall=stack.prove(executable,physical,callback_kind='native-dispatch'),
        callback=callback_stack.prove(executable,physical))

def build(output,baseline_report,baseline_readback,component_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,guest_executions=0,
        privileged_host_calls=0,actual_new_compiler_executions=0,default_profile_changed=False,full_linux_acceptance='HOLD')
    try:
        base,binding=baseline_binding(baseline_report,baseline_readback);journal=[]
        part,selected=component_binding(component_report,base)
        result.update(baseline=binding,component=selected,commands=journal,source_derivation=author.check(),
                      source_inputs=source_inputs(base,part))
        result['input_snapshots']=save_inputs(output,result['source_inputs'])
        result['tools']={n:base['tools'][n] for n in ('cc','ld','nm','objcopy','objdump')}
        result['tools']['python']=identity(sys.executable)
        command(output,'component-readback',[sys.executable,'-I','-S',ROOT/'tests/disk_init_usercopy_nonblock_v1_build_support.py',
                '--verify-report',component_report],journal)
        source=output/'runtime.S';source.write_bytes(author.BOOT.read_bytes());objects=[]
        for i in range(2):
            obj=output/('runtime-%d.o'%i)
            command(output,'assemble-%d'%i,[result['tools']['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',source,'-o',obj],journal)
            objects.append(obj)
        require(objects[0].read_bytes()==objects[1].read_bytes(),'Repeated fixed bootstrap assembly differs');observer=objects[0]
        dis=command(output,'disassembly',[result['tools']['objdump']['path'],'-dr',observer],journal).decode()
        runtime.check_assembly_disassembly(dis,observer)
        undefined=command(output,'observer-undefined',[result['tools']['nm']['path'],'-u',observer],journal)
        wanted=(set(runtime.CALLS.values())-{source_author.PREDECESSOR})|{EXPORT,'native_syscall_capture',
            'native_disk_init_irq_user','native_disk_init_timer_irq','__kernel_start','__kernel_end'}
        require({line.split()[-1].decode() for line in undefined.splitlines()}==wanted,'Bootstrap import inventory differs')
        paths,hashes=selected['object_paths'],selected['object_sha256'];linked=output/'guest.elf';image=output/'guest32.elf';linker=output/'runtime.ld'
        with snapshots.sealed_objects([observer],[sha(observer.read_bytes())]) as boot, snapshots.sealed_objects(paths,hashes) as ns:
            fds=ns['descriptors'];linker.write_bytes(author.linker_bytes(fds[101],fds[102]))
            patterns=[author.descriptor_pattern(fd) for fd in fds[101:]]
            for pattern,fd in zip(patterns,fds[101:],strict=True):
                require([str(p) for p in ns['paths'] if fnmatch.fnmatchcase(str(p),pattern)]==['/proc/self/fd/'+str(fd)],
                        'Metadata selector lacks a unique complete owner')
            with snapshots.sealed_objects([linker],[sha(linker.read_bytes())]) as script:
                command(output,'link',[result['tools']['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                    '-T',script['paths'][0],'-o',linked,*boot['paths'],*ns['paths']],journal,
                    pass_fds=boot['descriptors']+ns['descriptors']+script['descriptors'])
                snapshots.verify_originals([linker],script['payloads'])
                result['sealed_inputs']=dict(objects=103,object_sha256=ns['sha256'],native_seals=ns['seals'],
                    observer_seals=boot['seals'],linker_seals=script['seals'],caller_descriptor=fds[101],
                    nonblock_descriptor=fds[102],selectors=patterns)
            snapshots.verify_originals([observer],boot['payloads']);snapshots.verify_originals(paths,ns['payloads'])
        require(not command(output,'undefined',[result['tools']['nm']['path'],'-u',linked],journal).strip(),'Unresolved new image symbols')
        command(output,'convert',[result['tools']['objcopy']['path'],'-O','elf32-i386',linked,image],journal)
        executable=dict(linked=identity(linked),image=identity(image),observer=identity(observer),linker=identity(linker),
                        executable_binding=native_image_binding(paths,hashes,linked,image))
        physical=runtime.physical_binding(linked)
        result.update(executable=executable,physical_binding=physical,observer_binding=observer_binding(observer,linked,image),
                      physical_transport=physical_transport(executable,physical,base))
        write_json(output/'report.json',result);result['stack_proofs']=stack_proofs(executable,physical)
        result.update(status='BUILT',original_native_objects=101,new_whole_native_objects=2,native_linked_object_count=103,
                      external_native_call_sites=167,image_frozen_monotonic_ns=time.monotonic_ns())
        verify(result,rerun_stack=False)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result,*,rerun_stack=True):
    require(result['schema']==SCHEMA and result['status']=='BUILT','Expected a built 103-object image')
    require(result['runtime_qualified'] is False and result['default_profile_changed'] is False and
            result['guest_executions']==result['privileged_host_calls']==result['actual_new_compiler_executions']==0 and
            result['full_linux_acceptance']=='HOLD','Unsupported whole-runtime/host execution claim')
    base,binding=baseline_binding(result['baseline']['report']['path'],result['baseline']['full_original_saved_readback']['path'])
    require(binding==result['baseline'],'Original fixed baseline binding changed')
    part,selected=component_binding(result['component']['report']['path'],base)
    require(selected==result['component'] and author.check()==result['source_derivation'],'Component/source derivation changed')
    require(result['source_inputs']==source_inputs(base,part) and set(result['input_snapshots'])==set(result['source_inputs']),
            'Complete source inventory differs')
    for name,row in result['source_inputs'].items():require(read_receipt(row)==read_receipt(result['input_snapshots'][name]),'Captured source bytes differ')
    for row in result['tools'].values():read_receipt(row)
    output=Path(result['output']);executable=result['executable'];seals=result['sealed_inputs']
    require((output/'runtime.S').read_bytes()==author.BOOT.read_bytes() and
            (output/'runtime-0.o').read_bytes()==(output/'runtime-1.o').read_bytes(),'Assembled source/repeated object differs')
    require(seals['objects']==103 and seals['object_sha256']==selected['object_sha256'] and
            seals['native_seals']==seals['observer_seals']==seals['linker_seals']==snapshots.ALL_SEALS,'Complete sealed inputs differ')
    require(read_receipt(executable['linker'])==author.linker_bytes(seals['caller_descriptor'],seals['nonblock_descriptor']),
            'Actual linker metadata selectors differ')
    for key in ('linked','image','observer'):read_receipt(executable[key])
    require(executable['executable_binding']==native_image_binding(selected['object_paths'],selected['object_sha256'],
            executable['linked']['path'],executable['image']['path']),'Complete native image binding differs')
    physical=runtime.physical_binding(executable['linked']['path'])
    require(physical==result['physical_binding'] and physical_transport(executable,physical,base)==result['physical_transport'],
            'Actual full bridge/root physical transport differs')
    require(observer_binding(executable['observer']['path'],executable['linked']['path'],executable['image']['path'])==result['observer_binding'],
            'Complete fixed bootstrap bytes/relocations differ')
    require(all(p['status']=='PASS' for p in result['stack_proofs'].values()),'Missing complete stack proof')
    if rerun_stack:require(stack_proofs(executable,physical)==result['stack_proofs'],'Recomputed complete stack bounds differ')
    require(result['original_native_objects']==101 and result['new_whole_native_objects']==2 and
            result['native_linked_object_count']==103 and result['external_native_call_sites']==167,'Native graph counts differ')
    journal=json.loads((output/'commands.json').read_bytes());require(journal==result['commands'],'Original command journal differs')
    for row in journal:
        require(row['returncode']==0,'Build tool did not complete');read_receipt(row['stdout']);read_receipt(row['stderr'])
    return result

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--verify-report',type=Path)
    names=('baseline-report','baseline-readback','component-report','output')
    for name in names:parser.add_argument('--'+name,type=Path)
    args=parser.parse_args(argv)
    if args.verify_report:
        require(all(getattr(args,n.replace('-','_')) is None for n in names),'Cannot combine build and saved readback')
        report=verify(json.loads(args.verify_report.read_bytes()))
    else:
        require(all(getattr(args,n.replace('-','_')) is not None for n in names),'Missing explicit build argument')
        report=build(args.output,args.baseline_report,args.baseline_readback,args.component_report)
    print(json.dumps(dict(status=report['status'],native_objects=103,original_objects=101,
        kernel_end=report['physical_binding']['symbols']['__kernel_end'],
        syscall_required_stack_bytes=report['stack_proofs']['syscall']['required_stack_bytes'],
        callback_required_stack_bytes=report['stack_proofs']['callback']['required_stack_bytes'],guest_executions=0,privileged_host_calls=0)))

if __name__=='__main__':main()
