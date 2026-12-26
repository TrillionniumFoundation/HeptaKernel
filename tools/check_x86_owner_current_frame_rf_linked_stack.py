#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate fixed-RF raw gate and actual linked owner stack proof.

Old raw-gate constants, old checkers and old report identities remain intact.
Only the separately qualified kernel-rf compiler/object bytes are admitted.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('RF linked stack verification requires assertions')

LEGACY_SHA='7073c3978a11284e824bfbbac1b0b55e58b3139c6d497405476a442baafef9ea'
INSPECTOR_SHA='5f879bfd3ea5a3135ec4c543a92c5ef0ae69728a5a67e6cac16409ce58412efa'
RF_COMPILER_SHA='79002b59b2fc6ad16a2a3a450935f9b3e70c1648df6549a88c391bca3cbf50cd'
RF_RAW_SHA='ac48554ea22515ea9b1cfc0d2fe45df072a6e0af2a901d6fe46b6fe4c368fa90'
RF_ALIAS_SHA='3572ca8058a0606728933cc814cb06f09371cdbc89860c0ce43f7469cba4a2e2'
RF_TEXT_SHA='f59831b50da071c998ed97fbadd52bd54e88b96d2c2de0ec1f00b8797c35a77d'
RF_SOURCE_SHA='60b010a9fe2f62b0a568596cd64f2d58de1dcece068daf219d47214b4cbef6e0'
RF_PROFILE='hia-asm.v1 hepta.hia.program.kernel-rf.v1 selfhost_elf'
RF_SOURCE_PINS={
 'tools/bootstrap_hia_kernel_rf.py':'9d4f89fc0defee9486a6b257cb1763f1e42f1639d726920ce99d0cef451bb902',
 'tools/hia_kernel_rf_overlay.py':'3a60c2484ed83e4881d566453bebb6a820a86bdaee954776c2d27110135a05d2',
 'compatibility/hia-kernel-rf-toolchain-lock.json':'0f887add966fb5260530586d8421457dbe3fd7663ebb417a225cc2289ce096e9',
 'compatibility/hia-kernel-toolchain-lock.json':'a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba',
 'src/x86_native_kernel_rf_irq.hepta':RF_SOURCE_SHA}
RF_CALL_OFFSET=343
RF_RETURN_OFFSET=345
RF_SWITCH_OFFSET=556
RF_EXPORT_OFFSET=24
RF_EXPORT_BYTES=562


def require(value,message):
    if not value:raise ValueError(message)


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def module_at(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module
    spec.loader.exec_module(module)
    return module


LEGACY_PATH=Path(__file__).with_name('check_x86_owner_current_frame_linked_stack.py')
require(identity(LEGACY_PATH)['sha256']==LEGACY_SHA,'old linked checker identity differs')
legacy=module_at('_owner_rf_unchanged_linked_helpers',LEGACY_PATH)
read=legacy.read
bytes_at=legacy.bytes_at
image_binding=legacy.image_binding
bind_observer=legacy.bind_observer
bootstrap32=legacy.bootstrap32
CallerAnalyzer=legacy.CallerAnalyzer
CALLER_SHA,LINKER_SHA=legacy.CALLER_SHA,legacy.LINKER_SHA
RAW_PINS={**legacy.RAW_PINS,'irq':RF_RAW_SHA}
ALIASES=legacy.ALIASES


def rf_stack_geometry(base, text, decoder):
    require(text==RF_TEXT and hashlib.sha256(text).hexdigest()==RF_TEXT_SHA,
            'RF complete machine bytes differ')
    decoded=base.decode(text,0,decoder)
    entry={a:i for a,i in decoded.items() if a>=RF_EXPORT_OFFSET}
    traps=sorted(a for a,i in entry.items() if i.operation=='ud2')
    require(traps==sorted([*RF_GUARDS.values(),584]), 'RF exact guard/sentinel inventory differs')
    for at in RF_GUARDS.values():
        require(text[at-2:at] in (b'\x74\x02',b'\x75\x02') and text[at:at+2]==b'\x0f\x0b',
                'RF guard does not skip exactly one UD2')
    depth,peak=0,0
    pushes=[]
    flags=False
    callback_debt=None
    stack_ops=[]
    for address,ins in entry.items():
        if address==RF_SWITCH_OFFSET:
            require(ins.raw==b'\x48\x89\xc4' and depth==120 and not flags,
                    'RF exact terminal stack switch differs')
            break
        if ins.operation=='push':
            pushes.append(base.push_pop_register(ins,True));depth+=8
            stack_ops.append(dict(address=address,operation='push',debt=depth))
        elif ins.operation=='pushf':
            require(ins.raw==b'\x9c' and not flags,'RF flags temporary differs')
            flags=True;depth+=8
            stack_ops.append(dict(address=address,operation='pushf',debt=depth))
        elif ins.operation=='pop':
            require(flags and base.push_pop_register(ins,False)=='rdx','RF flags restore differs')
            flags=False;depth-=8
            stack_ops.append(dict(address=address,operation='pop',debt=depth))
        elif ins.operation=='call':
            require(address==RF_CALL_OFFSET and ins.raw==b'\xff\xd0' and
                    ins.following==RF_RETURN_OFFSET and depth==120 and not flags,
                    'RF callback CALL geometry differs')
            callback_debt=depth
            peak=max(peak,depth+8)
        elif ins.operands.split(',',1)[0] in base.SP_NAMES and ins.operation not in base.READ_ONLY:
            require(address==339 and ins.raw==b'\x48\x83\xe4\xf0' and
                    (8-depth)%16==0, 'RF unknown stack adjustment')
            stack_ops.append(dict(address=address,operation='align',debt=depth,dropped_bytes=0))
        peak=max(peak,depth)
    require(pushes==['rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15'] and
            callback_debt==120 and peak==128, 'RF GPR/temporary stack geometry differs')
    tail=[i for a,i in entry.items() if a>RF_SWITCH_OFFSET]
    pops=[base.push_pop_register(i,False) for i in tail if i.operation=='pop']
    require(pops==list(reversed(pushes)) and text[582:]==b'\x48\xcf\x0f\x0b',
            'RF exact selected-frame restore differs')
    return dict(export_offset=24,export_bytes=562,export_sha256=hashlib.sha256(text[24:]).hexdigest(),
        whole_text_bytes=len(text),whole_text_sha256=RF_TEXT_SHA,
        callback_call_offset=343,callback_return_offset=345,terminal_switch_offset=556,
        callback_offsets_relative_to_export=dict(call=319,return_=321,switch=532),
        hardware_frame_bytes=40,saved_gpr_bytes=120,temporary_flags_bytes=8,
        raw_gate_peak_excluding_callback_bytes=128,callback_return_address_bytes=8,
        raw_gate_alignment_drop_under_frame_preconditions=0,stack_operations=stack_ops,
        guard_offsets=RF_GUARDS,guard_count=37,allowed_rflags=0x10ad7,required_rflags=2,
        complete_text_fixed=True)


def validate_rf_provider(provider_path,checker_root,inspector_path):
    root=Path(checker_root).resolve()
    require(identity(inspector_path)['sha256']==INSPECTOR_SHA, 'old object inspector identity differs')
    inputs={str(Path(p).resolve()):identity(p) for p in
            (provider_path,inspector_path,__file__,LEGACY_PATH)}
    for name,expected in RF_SOURCE_PINS.items():
        row=identity(root/name)
        require(row['sha256']==expected, 'RF pinned source identity differs: '+name)
        inputs[row['path']]=row
    provider=json.loads(Path(provider_path).read_bytes())
    require(provider['schema']=='heptakernel.kernel-rf-provider-compilation.v1' and
            provider['status']=='COMPILED' and provider['actual_compiler_executions']==2 and
            provider['default_profile_changed'] is False, 'RF provider receipt scope differs')
    for key in ('source','retained_source','raw_object','object','compiler','compiler_report','objcopy'):
        row=provider[key];read(row);inputs[row['path']]=row
    require(provider['source']['sha256']==provider['retained_source']['sha256']==RF_SOURCE_SHA and
            provider['compiler']['sha256']==RF_COMPILER_SHA and
            provider['raw_object']['sha256']==RF_RAW_SHA and provider['object']['sha256']==RF_ALIAS_SHA,
            'RF provider source/compiler/whole-object identity differs')
    directory=Path(provider['compiler']['path']).resolve().parent
    require(Path(provider['compiler_report']['path']).resolve()==directory/'report.json',
            'RF compiler receipt is not bound to artifact directory')
    bootstrap=module_at('_owner_rf_pinned_compiler_validator',root/'tools/bootstrap_hia_kernel_rf.py')
    qualification=bootstrap.validate_compiler(directory)
    require(qualification==provider['compiler_qualification'], 'RF compiler qualification receipt differs')
    for name,expected in qualification['artifacts'].items():
        row=identity(directory/name)
        require(row['sha256']==expected, 'RF compiler artifact differs')
        inputs[row['path']]=row
    qualification_report=json.loads(read(provider['compiler_report']))
    rf=qualification_report['kernel_rf']
    require(rf['profile']==RF_PROFILE and rf['operation']=='x86.irq.dispatch_kernel_rf' and
            rf['source_sha256']==RF_SOURCE_SHA and rf['elf_sha256']==RF_RAW_SHA and
            rf['text_sha256']==RF_TEXT_SHA and rf['lowering_offset']==24 and rf['sentinel_offset']==584 and
            rf['guard_offsets']==RF_GUARDS and rf['refusals']==RF_REFUSALS and
            rf['old_profile_byte_identical_objects']==RF_OLD_PROFILE_IDENTITIES and
            rf['old_compiler_refuses_new_profile'] is True and
            rf['allowed_rflags']==0x10ad7 and rf['required_rflags']==2 and
            rf['frame_bytes']==160 and rf['frame_alignment']==16 and
            rf['caller_cs']==rf['saved_cs']==24 and rf['caller_ss']==rf['saved_ss']==16,
            'RF exact qualified terminal contract differs')
    base_compiler='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
    def retained_cli(name,expected_code,compiler,source_sha=None,object_sha=None):
        rows={suffix:identity(directory/(name+suffix)) for suffix in ('.input','.stdout','.stderr','.json')}
        inputs.update({row['path']:row for row in rows.values()})
        receipt=json.loads(read(rows['.json']))
        expected=dict(compiler_sha256=compiler,expected_returncode=expected_code,returncode=expected_code,
                      source_sha256=rows['.input']['sha256'],output_sha256=rows['.stdout']['sha256'])
        require(receipt==expected and rows['.stderr']['bytes']==0, 'RF retained CLI evidence differs: '+name)
        require(source_sha is None or rows['.input']['sha256']==source_sha,'RF retained source differs: '+name)
        require(object_sha is None or rows['.stdout']['sha256']==object_sha,'RF retained output differs: '+name)
        require(expected_code==0 or rows['.stdout']['bytes']==0,'RF refused input produced native output')
    for name in RF_REFUSALS:
        retained_cli('kernel-rf-refuse-'+name,2,RF_COMPILER_SHA)
    retained_cli('kernel-rf-old-compiler',2,base_compiler,RF_SOURCE_SHA)
    for name,row in RF_OLD_PROFILE_IDENTITIES.items():
        retained_cli('base-'+name,0,base_compiler,row['source_sha256'],row['elf_sha256'])
        retained_cli('extended-'+name,0,RF_COMPILER_SHA,row['source_sha256'],row['elf_sha256'])
    require(len(provider['compilations'])==2, 'RF repeated compilation count differs')
    for run in provider['compilations']:
        require(run['command']==[provider['compiler']['path']] and run['environment']=={'PATH':''} and
                run['returncode']==0 and run['object']['sha256']==RF_RAW_SHA,
                'RF native compilation provenance differs')
        for key in ('object','stderr'):
            row=run[key];read(row);inputs[row['path']]=row
        require(run['stderr']['bytes']==0,'RF native compilation emitted diagnostics')
    alias=provider['alias_command']
    require(alias['command']==[provider['objcopy']['path'],'--redefine-sym','f0=hia_irq_entry',
            provider['raw_object']['path'],provider['object']['path']] and alias['returncode']==0,
            'RF alias command differs')
    for key in ('stdout','stderr'):
        row=alias[key];read(row);inputs[row['path']]=row
        require(row['bytes']==0,'RF alias command emitted diagnostics')
    inspector=module_at('_owner_rf_original_inspector',inspector_path)
    base=inspector.load_base(root)
    for p in base.source_paths()|{Path(base.elf.__globals__['__file__']).resolve()}:
        row=identity(p);inputs[row['path']]=row
    _,raw,public=inspector.object_text(base,provider['raw_object']['path'])
    _,aliased,renamed=inspector.object_text(base,provider['object']['path'])
    require(raw==aliased==RF_TEXT and set(public)=={'f0'} and set(renamed)=={'hia_irq_entry'} and
            public['f0']['value']==renamed['hia_irq_entry']['value']==24 and
            public['f0']['size']==renamed['hia_irq_entry']['size']==562 and
            {k:v for k,v in public['f0'].items() if k!='name'}==
            {k:v for k,v in renamed['hia_irq_entry'].items() if k!='name'},
            'RF full-text alias relation differs')
    decoder=Path(shutil.which('objdump') or '')
    require(decoder.is_file(), 'RF decoder unavailable')
    inputs[str(decoder.resolve())]=identity(decoder)
    geometry=rf_stack_geometry(base,raw,decoder)
    require({p:identity(p) for p in inputs}==inputs, 'RF qualification inputs changed')
    return dict(schema='heptakernel.owner-kernel-rf-machine-provider.v1',
        status='FIXED_QUALIFIED_RF_MACHINE_BOUND',inputs=inputs,compiler_qualification=qualification,
        machine=geometry,source=provider['source'],raw_object=provider['raw_object'],object=provider['object'],
        compiler=provider['compiler'],compiler_report=provider['compiler_report'],
        retained_refusal_receipts=len(RF_REFUSALS)+1,retained_old_profile_pairs=len(RF_OLD_PROFILE_IDENTITIES),
        all_inputs_reread=True,target_executions=0,guest_executions=0,
        old_profile_definition_changed=False,complete_runtime_stack_qualified=False)

RF_TEXT=bytes.fromhex('554889e54881ec60020000488b04244889b5f8ffffff0f0b5053515256575541504151415241534154415541564157fc4889e04885c075020f0b48f7c00f00000074020f0b4889c248c1ea2f4885d274020f0b488d909f00000048c1ea2f4885d274020f0b9c5a48f7c20002000074020f0b668cca6683fa1874020f0b668cd26683fa1074020f0b488b90800000004881fa1800000074020f0b488b90980000004881fa1000000074020f0b488b90780000004885d275020f0b48c1ea2f4885d274020f0b488b90900000004885d275020f0b48f7c20f00000074020f0b48c1ea2f4885d274020f0b488b908800000048f7c228f5feff74020f0b48f7c20200000075020f0b4889c7b9010100c00f3248c1e2204809d04885c075020f0b48f7c00700000074020f0b4889c248c1ea2f4885d274020f0b488b80000000004885c075020f0b4889c248c1ea2f4885d274020f0b4883e4f0ffd04885c075020f0b48f7c00f00000074020f0b4889c248c1ea2f4885d274020f0b488d909f00000048c1ea2f4885d274020f0b9c5a48f7c20002000074020f0b668cca6683fa1874020f0b668cd26683fa1074020f0b488b90800000004881fa1800000074020f0b488b90980000004881fa1000000074020f0b488b90780000004885d275020f0b48c1ea2f4885d274020f0b488b90900000004885d275020f0b48f7c20f00000074020f0b48c1ea2f4885d274020f0b488b908800000048f7c228f5feff74020f0b48f7c20200000075020f0b4889c4415f415e415d415c415b415a415941585d5f5e5a595b5848cf0f0b')
RF_GUARDS={'callback-canonical': 337, 'callback-null': 323, 'descriptor-alignment': 295, 'descriptor-canonical': 309, 'descriptor-null': 284, 'post-caller-cs': 417, 'post-caller-if': 406, 'post-caller-ss': 428, 'post-flags-allowed': 543, 'post-flags-required': 554, 'post-frame-alignment': 361, 'post-frame-canonical': 375, 'post-frame-end': 393, 'post-frame-null': 350, 'post-rip-canonical': 489, 'post-rip-null': 478, 'post-rsp-alignment': 514, 'post-rsp-canonical': 525, 'post-rsp-null': 503, 'post-saved-cs': 446, 'post-saved-ss': 464, 'pre-caller-cs': 123, 'pre-caller-if': 112, 'pre-caller-ss': 134, 'pre-flags-allowed': 249, 'pre-flags-required': 260, 'pre-frame-alignment': 67, 'pre-frame-canonical': 81, 'pre-frame-end': 99, 'pre-frame-null': 56, 'pre-rip-canonical': 195, 'pre-rip-null': 184, 'pre-rsp-alignment': 220, 'pre-rsp-canonical': 231, 'pre-rsp-null': 209, 'pre-saved-cs': 152, 'pre-saved-ss': 170}
RF_REFUSALS=['attribute', 'core-profile', 'executable-module', 'extra-block', 'extra-effect-alloc', 'extra-effect-atomic', 'extra-effect-privilege', 'extra-effect-read', 'extra-effect-trap', 'extra-effect-write', 'extra-export', 'extra-function', 'following-op', 'initial-iret-in-new-profile', 'kernel-frame-in-new-profile', 'kernel-profile', 'missing-export', 'missing-privilege', 'missing-read', 'missing-trap', 'missing-write', 'no-terminal', 'old-irq-in-new-profile', 'operand-bool', 'operand-i64', 'operand-readbuf', 'operand-u16', 'operand-u32', 'operand-u64', 'operand-u8', 'operand-usize', 'ordinary-return', 'parameter-bool', 'parameter-i64', 'parameter-readbuf', 'parameter-u16', 'parameter-u32', 'parameter-u64', 'parameter-u8', 'parameter-usize', 'preceding-op', 'result', 'return-value', 'selfhost-module', 'user-frame-profile', 'wrong-trap']
RF_OLD_PROFILE_IDENTITIES={'x86_iret_user': {'elf_sha256': 'd5ee32c55549a8b68be5160898351094d76e416e9b9cda9a4d6aa47e5431cc41', 'source_sha256': '4d315a5bba878ce810df55755387ac80b7a0a29a2ba71ce50394f81b33ac992c'}, 'x86_native_bound_irq_entry': {'elf_sha256': '2416ada4d28f8d2fa6c3b685965c51d2eefa33a6086b81d0acbdd81c251bdc81', 'source_sha256': 'e2424cba5033f8e690aad0148243854c879e0376649044a222ad88a2d4ea17d3'}, 'x86_native_frame_slab_entry': {'elf_sha256': '5be25556efb5059236bef980fa5f9d8dd0b4587b2dec6c158026608cdd8bb986', 'source_sha256': '0bac0c0de11d8dde65e47dc6d54f001b894c43499698b9a09a55edeb47674f80'}, 'x86_native_generation_irq_entry': {'elf_sha256': '5bffbc217e24f57379ef63b0a7ba468e41dd27f12611d22baf9e688e0a9cc91f', 'source_sha256': 'e09b50875148a1e924f2620a043cb46ce95a44f5c8bfff5fa5a2c6e8430c8ab1'}, 'x86_native_irq_entry': {'elf_sha256': 'f42b5bc59894dd99ec6bbb42f01e9ea2da4843931103e8438717cb9cb415331a', 'source_sha256': 'a64670a106e29d3a980c04421a776889b1b2e9a8146483f95a825862db83a986'}, 'x86_native_kernel_frame': {'elf_sha256': 'dd2f89a4864066746d4229fa22745380e29b77ca65e323ddcb53115a3b46e419', 'source_sha256': '5f9e40d6960c4fd4acb69d0be0df4bce52b359ae6fa4ac1ac1a115246401caca'}, 'x86_native_percpu_irq': {'elf_sha256': 'f6dfacb9f119091bf3530b3614f904ffb8de9759c4242489c42825d13f97df88', 'source_sha256': 'b9edbbc6dd2b8dd91c12711b4a6746f35e0ef9131b59fabc14ed82770fa1c6b7'}, 'x86_native_slab_irq_entry': {'elf_sha256': 'f1685433d0990084524ddc55efa8ded3762c335c615787efbebafe226e88daa7', 'source_sha256': '118c8a2f446298a64f0aee9eae7ea7932dfb315c4b015949bd1807b27430aaae'}}


def prove(build_path,checker_root,inspector_path,rf_provider_report):
    rf=validate_rf_provider(rf_provider_report,checker_root,inspector_path)
    before={str(Path(p).resolve()):identity(p) for p in (build_path,inspector_path,__file__)}
    before.update(rf['inputs'])
    report=json.loads(Path(build_path).read_bytes())
    require(report['caller_macros']==[] and report['fixture_changed'] is False,
            'caller is not the unchanged default fixture')
    require(report['caller_source']['sha256']==CALLER_SHA and
            report['linker_source']['sha256']==LINKER_SHA, 'frozen caller/linker identity differs')
    for key in ('caller_source','linker_source','observer','owner_report','guest','image'):
        row=report[key]
        read(row)
        before[row['path']]=row
    inspector=module_at('_owner_linked_object_inspector',inspector_path)
    base=inspector.load_base(checker_root)
    sources=set(base.source_paths())|{Path(__file__).resolve(),Path(inspector_path).resolve(),
        Path(base.elf.__globals__['__file__']).resolve()}
    before.update({str(p.resolve()):identity(p) for p in sources})
    decoder=Path(shutil.which('objdump') or '')
    require(decoder.is_file(), 'objdump unavailable')
    before[str(decoder.resolve())]=identity(decoder)
    images,symbols=image_binding(base,report)
    caller_binding=bind_observer(base,read(report['observer']),images)
    objects={}
    spans=[]
    instructions={}
    exports=set()
    require(set(report['providers'])=={'schedule','restore','irq','owner'}, 'provider inventory differs')
    for name,row in report['providers'].items():
        read(row['object'])
        before[row['object']['path']]=row['object']
        obj,text,public=inspector.object_text(base,row['object']['path'])
        if name=='irq':
            require(row['object']['sha256']==RF_ALIAS_SHA and text==RF_TEXT,
                    'linked RF provider differs from qualified whole object')
        if name!='owner':
            original=row['original_object']
            require(original['sha256']==RAW_PINS[name], 'original provider object pin differs')
            read(original)
            before[original['path']]=original
            _,old,old_public=inspector.object_text(base,original['path'])
            wanted={ALIASES[name].get(n,n):(r['value'],r['size']) for n,r in old_public.items()}
            require(text==old and wanted=={n:(r['value'],r['size']) for n,r in public.items()},
                    'whole provider alias relation differs')
        else:
            require(set(public)==set(inspector.ALIASES.values()), 'owner alias inventory differs')
            owner_report=json.loads(read(report['owner_report']))
            require(owner_report['object']==row['object'], 'owner compilation report/object binding differs')
        shifts={symbols[n]-r['value'] for n,r in public.items()}
        require(len(shifts)==1, 'public aliases do not identify one whole object')
        address=shifts.pop()
        require(all(bytes_at(image,address,len(text))==text for image in images),
                'whole native object absent from loaded image')
        for n,r in public.items():
            for image in images:
                actual=image['symbols'][n]
                require(actual['value']==address+r['value'] and actual['size']==r['size'] and
                        actual['info']==r['info'] and actual['section']==image['sections']['.text']['index'],
                        'native symbol extent differs')
        spans.append((address,address+len(text)))
        decoded=base.decode(text,address,decoder)
        for ins in decoded.values():
            if ins.operation=='lock':
                require(ins.raw==inspector.LOCK_CMPXCHG64 and
                        ins.operands=='cmpxchg QWORD PTR [rdx],rcx', 'unmodeled native locked instruction')
        require(not set(decoded)&set(instructions), 'decoded native spans overlap')
        instructions.update(decoded)
        exports.update(address+r['value'] for r in public.values())
        objects[name]=dict(address=address,bytes=len(text),text_sha256=hashlib.sha256(text).hexdigest(),
            exports={n:dict(address=address+r['value'],bytes=r['size'],offset=r['value']) for n,r in public.items()})
    spans.sort()
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])), 'native text spans overlap')
    code=images[0]['sections']['.text']
    require(symbols['_start']==code['address'] and symbols['long64']<spans[0][0], 'caller span differs')
    prefix=bootstrap32(symbols)
    require(all(bytes_at(i,symbols['_start'],len(prefix))==prefix for i in images), '32-bit bootstrap prefix differs')
    setup=bytes.fromhex('66b810008ed88ec08ed0488d25')
    setup+=struct.pack('<i',symbols['stack64_top']-(symbols['long64']+17))
    require(all(bytes_at(i,symbols['long64'],len(setup))==setup for i in images), '64-bit stack establishment differs')
    assembly=bytes_at(images[0],symbols['long64'],spans[0][0]-symbols['long64'])
    decoded_assembly=base.decode(assembly,symbols['long64'],decoder)
    restore=objects['restore']
    restore_text=bytes_at(images[0],restore['address'],restore['bytes'])
    suffix=inspector.RAW_IRQ_ENCODING[284:]
    positions=[i for i in range(len(restore_text)) if restore_text.startswith(suffix,i)]
    require(len(positions)==1, 'restore lacks the exact qualified frame sequence')
    switch=restore['address']+positions[0]+183
    require(bytes_at(images[0],switch,len(base.ENTER_TAIL))==base.ENTER_TAIL, 'restore terminal tail differs')
    native=base.Analyzer(instructions,spans,{},switch,16384)
    irq=objects['irq']['exports']['hia_irq_entry']
    require(irq['bytes']==562 and bytes_at(images[0],irq['address'],irq['bytes'])==RF_TEXT[24:],
            'RF raw IRQ exact export differs')
    caller=CallerAnalyzer(base,decoded_assembly,symbols['long64'],spans[0][0],native,exports,symbols)
    boot=caller.function(symbols['long64']+len(setup),0,False)
    callback=caller.function(symbols['irq_dispatch'],8,True)
    tasks={str(n):caller.function(symbols['task%d_loop'%n],0,False) for n in (0,1)}
    require(callback['return_sites']==1 and boot['terminal_handoff_calls'], 'caller balanced return/handoff absent')
    require({c['target'] for c in callback['calls']}=={
        symbols[n] for n in ('hia_owner_lease_step','hia_owner_current_frame','hia_owner_lease_select_mutate','f4')},
        'callback native call inventory differs')
    require(all(c['caller_debt']==24 for c in callback['calls']), 'callback saved-register geometry differs')
    require(all(not t['calls'] and not t['return_sites'] for t in tasks.values()), 'task loops gained calls or returns')
    capacities={}
    for name,size in (('stack32',4096),('stack64',8192),('task0_stack',16384),('task1_stack',16384)):
        low,high=symbols[name],symbols[name+'_top']
        bss=images[0]['sections']['.bss']
        require(high-low==size and low%16==0 and high%16==0 and
                bss['address']<=low<high<=bss['address']+bss['size'], 'fixed stack allocation differs')
        guard=8 if name.startswith('task') else 0
        capacities[name]=dict(base=low,top=high,bytes=size,lower_guard_bytes=guard,usable_stack_bytes=size-guard)
    raw_irq_prefix=40+120+8
    irq_bound=raw_irq_prefix+callback['bytes']
    # Task diagnostic abort can PUSH one qword before CLI. Conservatively allow
    # that qword and up to eight bytes of alignment loss before a timer entry.
    task_local=max(t['local_bytes'] for t in tasks.values())
    task_irq_envelope=irq_bound+task_local+((-task_local)%16)
    require(boot['bytes']<=8192 and task_irq_envelope<=16384-8,
            'linked caller exceeds fixed stack capacity or lower guard')
    timer_eoi=native.function(symbols['f4'])
    require(native.handoff_sites=={switch}, 'terminal handoff inventory differs')
    require({p:identity(p) for p in before}==before, 'linked proof inputs changed')
    return dict(schema='heptakernel.owner-current-frame-rf-linked-stack.v1',
        status='FROZEN_CALLER_RF_LINKED_STACK_BOUNDS_ESTABLISHED',inputs=before,
        kernel_rf={k:v for k,v in rf.items() if k!='inputs'},
        old_profile_definition_changed=False,old_profile_reports_replaced=False,
        objects=objects,relocated_caller_sections=caller_binding,
        bootstrap32=dict(bytes=len(prefix),sha256=hashlib.sha256(prefix).hexdigest(),stack_bytes=0),
        bootstrap64_setup=dict(bytes=len(setup),hex=setup.hex()),capacities=capacities,
        bootstrap=boot,irq_callback=callback,tasks=tasks,
        timer_eoi=dict(symbol='f4',**timer_eoi,including_external_call_bytes=8+timer_eoi['bytes']),
        initial_restore=native.function(symbols['hia_restore_frame']),
        native_functions=sorted(native.functions.values(),key=lambda r:r['start']),
        native_reachable_instructions=len(native.decoded_reachable),
        synchronous_trap_sites=sorted(native.trap_sites),
        bounds=dict(bootstrap_bytes=boot['bytes'],bootstrap_spare_bytes=8192-boot['bytes'],
            ordinary_task_irq_bytes=irq_bound,ordinary_task_irq_spare_bytes=16384-irq_bound,
            task_diagnostic_local_bytes=task_local,
            task_irq_including_diagnostic_alignment_bytes=task_irq_envelope,
            task_irq_including_diagnostic_spare_bytes=16384-task_irq_envelope,
            task_lower_guard_bytes=8,task_irq_including_diagnostic_guard_spare_bytes=16376-task_irq_envelope,
            raw_irq_hardware_bytes=40,raw_irq_saved_gpr_bytes=120,raw_irq_callback_call_bytes=8),
        assumptions=['One BSP; the exact fixed task loops and the bound raw IRQ gate/callback',
            'Ordinary maskable interrupt admission and hardware-frame geometry as externally observed',
            'No nested fault/NMI/SMI or concurrent CPU stack use; emitted UD2 paths terminate this synchronous proof',
            'The native memory/ownership contracts continue to govern arbitrary pointers and frame lifetimes'],
        linked_images_bound=2,all_inputs_reread=True,target_executions=0,guest_executions=0,
        complete_runtime_stack_qualified=False,whole_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--rf-provider-report',type=Path,required=True)
    parser.add_argument('--checker-root',type=Path,required=True)
    parser.add_argument('--inspector',type=Path,default=Path(__file__).with_name('inspect_x86_owner_current_frame_stack.py'))
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.build_report:
        result=prove(args.build_report,args.checker_root,args.inspector,args.rf_provider_report)
    else:
        result=validate_rf_provider(args.rf_provider_report,args.checker_root,args.inspector)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],bounds=result.get('bounds'),report=identity(args.output)),sort_keys=True))


if __name__=='__main__':
    main()

