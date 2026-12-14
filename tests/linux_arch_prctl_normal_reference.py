#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal FS/GS Linux observations compared with original HIA plan bytes.

No malformed address, fault, protected-memory, or modified-machine-code tests.
Only the private freestanding reference process changes its own FS/GS bases.
"""
from __future__ import annotations
import argparse,gzip,hashlib,json,shutil,stat,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import bootstrap_hia_kernel_segments as binary
import hia_kernel_segments_overlay as selectors
SOURCE=ROOT/'tests/linux_reference/arch_prctl_normal_init.c'
sha,identity=binary.sha,binary.identity
U64=(1<<64)-1
def pack(*values):return struct.pack('<'+'Q'*len(values),*values)
def save(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def cases():
    out=[]
    for high in (0,1<<32,1<<63,0xffffffff00000000):
        for set_option,get_option in ((0x1002,0x1003),(0x1001,0x1004)):
            for base in (0,1,4095,0x123456789,0x7fffffffefff):
                out.extend(((high|set_option,base),(high|get_option,0)))
    assert len(out)==80
    return out
def newc(entries):
    out=bytearray()
    for inode,(name,mode,data,major,minor) in enumerate([*entries,('TRAILER!!!',0,b'',0,0)],1):
        name=name.encode()+b'\0'
        fields=(inode,mode,0,0,1,0,len(data),0,0,major,minor,len(name),0)
        out.extend(b'070701'+''.join(f'{x:08x}' for x in fields).encode()+name)
        out.extend(b'\0'*(-len(out)%4));out.extend(data);out.extend(b'\0'*(-len(out)%4))
    return bytes(out)
def decode(raw,inputs):
    assert raw[:8]==b'TLSOBS01'
    header=struct.unpack_from('<8Q',raw,8)
    assert header==(1,80,840,144,160,288,136,390)
    at=72;uts=raw[at:at+390];at+=390
    release=uts[130:195].split(b'\0',1)[0].decode()
    initial=list(struct.unpack_from('<4Q',raw,at));at+=32
    rows=[];guard=b'\xa5'*64;copy_unchanged=b'\xa5'*136
    for i,(option,input_argument) in enumerate(inputs):
        block=raw[at:at+840];assert len(block)==840;at+=840
        meta=struct.unpack_from('<10Q',block);index,raw_option,argument=meta[:3]
        old=list(meta[3:7]);assert (index,raw_option)==(i,option)
        assert meta[7:]==(0,0,0),(i,'normal-return-results',meta[7:])
        req=block[80:224];snapshot=block[224:384];plan=block[384:672]
        destination=block[672:808];after=list(struct.unpack_from('<4Q',block,808))
        assert req==guard+pack(option,argument)+guard
        assert snapshot==guard+pack(*old)+guard
        assert plan[:64]==guard and plan[-64:]==guard
        assert destination[:64]==guard and destination[-64:]==guard
        assert all(x<=65535 for x in (*old[2:],*after[2:]))
        low=option&0xffffffff;get=low in (0x1003,0x1004)
        which=0 if low in (0x1002,0x1003) else 1
        action={0x1002:1,0x1001:2,0x1003:3,0x1004:4}[low]
        target=value=count=msr=apply=copyout=0
        if get:
            assert input_argument==0 and argument!=0 and after==old
            assert destination[64:72]==pack(old[which])
            target,value,count,copyout=argument,old[which],8,1
        else:
            assert argument==input_argument and argument<0x7ffffffff000
            expected_after=old.copy();expected_after[which]=argument;expected_after[which+2]=0
            assert after==expected_after
            assert destination==copy_unchanged
            msr=0xc0000100 if which==0 else 0xc0000102;apply=1
        # Next state and result are bound to observed Linux execution, not to
        # an independently invented success receipt for the HIA runtime.
        words=(1,low,action,meta[9],option,argument,*old,*after,target,value,count,msr,apply,copyout)
        assert len(words)==20 and plan[64:224]==pack(*words),(i,'full-plan')
        rows.append(dict(index=i,raw_option=option,argument=argument,before=old,after=after,
            linux_result=meta[9],native_plan_result=meta[7],native_validate_result=meta[8],
            plan_sha256=sha(plan[64:224]),complete_record_sha256=sha(block),get_copy_bytes=8 if get else 0))
    final=list(struct.unpack_from('<4Q',raw,at));at+=32
    counts=struct.unpack_from('<4Q',raw,at);at+=32
    assert counts==(406,324,80,80)
    assert raw[at:]==b'TLSEND01' and final[:2]==initial[:2]
    assert all(x<=65535 for x in (*initial[2:],*final[2:]))
    return dict(status='PASS',kernel_release=release,cases=80,linux_arch_prctl_calls=counts[0],
        hia_selector_calls=counts[1],hia_planner_calls=counts[2],hia_validator_calls=counts[3],
        complete_case_payload_bytes=80*328,complete_case_guard_bytes=80*512,
        actual_linux_set_get_cases_only=True,initial_snapshot=initial,final_snapshot=final,
        actual_get_destinations_allocated=True,all_four_roots_and_guards_compared=True,rows=rows)

def run_command(argv,out,label,*,input=None,timeout=55,env=None):
    r=subprocess.run(list(map(str,argv)),input=input,capture_output=True,timeout=timeout,env=env)
    (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
    save(out/(label+'.command.json'),dict(argv=list(map(str,argv)),returncode=r.returncode,
        stdout=identity(out/(label+'.stdout')),stderr=identity(out/(label+'.stderr'))))
    return r

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('plan-native-report','plan-host-report','selector-report','kernel-build','qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    for k,v in vars(a).items():setattr(a,k,v.resolve())
    out=a.output;out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.linux-arch-prctl-normal-reference.v1',status='FAIL',campaigns={},
        linux_baseline='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',runtime_qualified=False,
        heptakernel_guest_executions=0,default_syscall158_qualified=False,full_linux_acceptance='HOLD',
        linux_reference_only=True,invalid_memory_probes=0,protected_memory_probes=0,
        deliberate_fault_cases=0,machine_code_mutations=0,host_parent_tls_changes=0)
    def checkpoint():save(out/'report.json',report)
    try:
        plan_report=json.loads(a.plan_native_report.read_bytes())
        plan_host=json.loads(a.plan_host_report.read_bytes())
        selector_report=json.loads(a.selector_report.read_bytes())
        experiment_path=ROOT/'compatibility/hia-kernel-segments-experiment.json'
        experiment=json.loads(experiment_path.read_bytes())
        lock_path=ROOT/'compatibility/linux-shmem-reference-lock.json';lock=json.loads(lock_path.read_bytes())
        kernel=a.kernel_build/'arch/x86/boot/bzImage';config=a.kernel_build/'.config'
        build_report_path=a.kernel_build/'reference-build-report.json';built=json.loads(build_report_path.read_bytes())
        assert built['status']=='PASS' and built['linux_source']['commit']==report['linux_baseline']
        assert built['kernel_release']==lock['kernel_release']=='7.3.4'
        assert identity(kernel)['sha256']==lock['bzImage_sha256']==built['bzImage']['sha256']
        assert identity(config)['sha256']==lock['configuration_sha256']==built['resolved_config_sha256']
        retained={}
        for name,meta in built['retained_artifacts'].items():
            p=a.kernel_build/name;v=identity(p);assert (v['bytes'],v['sha256'])==(meta['bytes'],meta['sha256']);retained[name]=v
        assert len(retained)==15
        assert plan_report['status']=='COMPILED' and selector_report['status']=='PASS'
        assert plan_host['status']=='PASS' and plan_host['ordinary_native_calls']==2780
        assert plan_host['native_report']==identity(a.plan_native_report)
        gate=plan_report['graph']['prelink']
        assert (gate['code'],gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'])==(0,1,2,0,24)
        plan_object=Path(plan_report['caller']['path']);plan_id=identity(plan_object)
        assert plan_id['sha256']==plan_report['caller']['object_sha256']
        plan_source=ROOT/'src/disk_init_arch_prctl_plan.hepta'
        assert identity(plan_source)['sha256']==plan_report['caller']['source_sha256']
        plan_abi_path=ROOT/'compatibility/disk-init-arch-prctl-plan-abi.json';plan_abi=json.loads(plan_abi_path.read_bytes())
        assert plan_abi['source_sha256']==plan_report['caller']['source_sha256']
        assert plan_abi['exact_root_bytes']==[16,32,160] and plan_abi['linux_baseline']==report['linux_baseline']
        producer=Path(selector_report['compiler']['path']);producer_id=identity(producer)
        assert producer_id==selector_report['compiler'] and producer_id['sha256']==experiment['compiler_sha256']
        assert identity(ROOT/experiment['compiler_source'])['sha256']==experiment['compiler_source_sha256']
        tools={n:identity(Path(shutil.which(n))) for n in ('gcc','nm','readelf')}
        tools.update(python=identity(Path(sys.executable)),qemu=identity(a.qemu),qemu_binary=identity(a.qemu_binary))
        assert tools['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        source_paths={Path(__file__).resolve(),SOURCE,Path(binary.__file__).resolve(),Path(selectors.__file__).resolve(),
            plan_source,plan_abi_path,experiment_path,ROOT/experiment['compiler_source'],lock_path,
            *(ROOT/row['path'] for row in plan_abi['primary_sources'])}
        source_inputs={}
        for p in sorted(source_paths):
            target=out/'sources'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(p.read_bytes());source_inputs[str(p.relative_to(ROOT))]=dict(original=identity(p),snapshot=identity(target))
        for row in plan_abi['primary_sources']:
            v=identity(ROOT/row['path']);assert (v['bytes'],v['sha256'])==(row['bytes'],row['sha256'])
        report.update(tools=tools,source_inputs=source_inputs,plan_report=identity(a.plan_native_report),plan_host_report=identity(a.plan_host_report),
            selector_report=identity(a.selector_report),original_plan_object=plan_id,selector_compiler=producer_id,
            reference_kernel=identity(kernel),reference_configuration=identity(config),reference_build_report=identity(build_report_path),
            retained_reference_artifacts=retained)
        objects=[plan_object];export_names=['native_disk_init_arch_prctl_plan']
        for segment in ('fs','gs'):
            name='native_reference_'+segment+'_selector'
            source=selectors.program(segment).replace(b'f0',name.encode())
            obj=binary.compile_cli(producer,source,out,segment+'-1')
            assert obj==binary.compile_cli(producer,source,out,segment+'-2')
            assert sha(binary.sections(obj)['.text']['data'])==selector_report['selector_reads'][segment]['text_sha256']
            p=out/(segment+'.o');p.write_bytes(obj);objects.append(p);export_names.append(name)
        init=out/'init'
        argv=[tools['gcc']['path'],'-std=c11','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie','-nostdlib','-static',
            '-Wl,--build-id=none','-Wl,-z,noexecstack','-Wl,-e,_start',SOURCE,*objects,'-o',init]
        r=run_command(argv,out,'compile');assert r.returncode==0,r.stderr
        r=run_command([tools['nm']['path'],'-u',init],out,'undefined');assert r.returncode==0 and not r.stdout.strip()
        r=run_command([tools['readelf']['path'],'-l',init],out,'program-headers');assert r.returncode==0 and b'INTERP' not in r.stdout
        linked=init.read_bytes();text=binary.sections(linked)['.text'];bindings=[]
        for p,name in zip(objects,export_names,strict=True):
            raw=p.read_bytes();part=binary.sections(raw)['.text']['data']
            address=binary.symbol_value(linked,name)-binary.symbol_value(raw,name)
            offset=address-text['address'];assert offset>=0 and text['data'][offset:offset+len(part)]==part
            bindings.append(dict(object=identity(p),original_text_bytes=len(part),original_text_sha256=sha(part),
                linked_text_address=address,complete_static_text_identical=True))
        report['native_object_bindings']=bindings
        inputs=cases();payload=b'TLSREQ01'+pack(1,len(inputs),16,0)+b''.join(pack(*x) for x in inputs)
        (out/'cases.bin').write_bytes(payload);save(out/'case-inventory.json',inputs)
        entries=[('dev',stat.S_IFDIR|0o755,b'',0,0),('dev/console',stat.S_IFCHR|0o600,b'',5,1),
            ('init',stat.S_IFREG|0o755,init.read_bytes(),0,0),('cases.bin',stat.S_IFREG|0o400,payload,0,0)]
        initrd=out/'initramfs.cpio.gz';initrd.write_bytes(gzip.compress(newc(entries),mtime=0))
        report.update(init=identity(init),inputs=identity(out/'cases.bin'),initramfs=identity(initrd),
            cases_per_execution=len(inputs),original_plan_object_is_reused_unchanged=True)
        checkpoint()
        r=run_command([init],out,'host',input=payload)
        assert r.returncode==0 and b'HEPTAKERNEL_TLS_NORMAL COMPLETE' in r.stderr,(r.returncode,r.stderr)
        report['campaigns']['host']=dict(decode(r.stdout,inputs),raw=identity(out/'host.stdout'),
            pinned_linux_execution=False,scope='separate freestanding child; parent TLS unchanged')
        checkpoint()
        version=run_command([a.qemu,'--version'],out,'qemu-version')
        assert version.returncode==0 and b'10.0.13' in version.stdout
        for board in ('pc','q35'):
            records=out/(board+'-records.bin')
            argv=[a.qemu,'-machine',board,'-cpu','qemu64,la57=off','-m','128M','-smp','1','-accel','tcg',
                '-nodefaults','-display','none','-serial','stdio','-monitor','none','-no-reboot',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x4','-chardev','file,id=records,path='+str(records),
                '-device','isa-debugcon,iobase=0xe8,chardev=records','-kernel',kernel,'-initrd',initrd,
                '-append','console=ttyS0 panic=-1 rdinit=/init no5lvl']
            r=run_command(argv,out,'linux-'+board);checkpoint()
            assert r.returncode==33 and b'HEPTAKERNEL_TLS_NORMAL COMPLETE' in r.stdout,(board,r.returncode,r.stdout[-2000:])
            observed=decode(records.read_bytes(),inputs);assert observed['kernel_release']=='7.3.4'
            report['campaigns'][board]=dict(observed,raw=identity(records),pinned_linux_execution=True)
            checkpoint()
        assert report['campaigns']['pc']['rows']==report['campaigns']['q35']['rows']
        for meta in source_inputs.values():
            assert identity(meta['original']['path'])==meta['original']
            assert identity(meta['snapshot']['path'])==meta['snapshot']
        for meta in retained.values():assert identity(meta['path'])==meta
        for meta in tools.values():assert identity(meta['path'])==meta
        assert identity(producer)==producer_id and identity(plan_object)==plan_id
        for name in ('plan_report','plan_host_report','selector_report','reference_build_report','reference_kernel','reference_configuration','init','inputs','initramfs'):
            assert identity(report[name]['path'])==report[name]
        for binding in bindings:assert identity(binding['object']['path'])==binding['object']
        for name,campaign in report['campaigns'].items():
            assert identity(campaign['raw']['path'])==campaign['raw']
            replay=decode(Path(campaign['raw']['path']).read_bytes(),inputs)
            assert all(campaign[k]==v for k,v in replay.items())
        report.update(status='PASS',pinned_linux_boots=2,pinned_linux_arch_prctl_calls=812,
            pinned_linux_hia_planner_calls=160,pinned_linux_hia_validator_calls=160,
            pinned_linux_hia_selector_calls=648,host_linux_arch_prctl_calls=406,
            host_hia_planner_calls=80,host_hia_validator_calls=80,host_hia_selector_calls=324,
            complete_static_native_text_bound=True,complete_saved_observation_readback=True,
            readback_added_native_calls=0,complete_retained_reference_files_reread=15,
            set_limit_denial_semantics_not_exercised=True,nonzero_selector_clear_not_exercised=True,
            actual_heptakernel_tls_backend_calls=0)
        artifacts={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p.name!='report.json'}
        save(out/'artifacts.json',artifacts)
        for name,meta in artifacts.items():assert identity(out/name)==meta
        report['artifact_manifest']=identity(out/'artifacts.json');report['artifact_files_reread']=len(artifacts)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:checkpoint()
    print(json.dumps({k:report[k] for k in ('schema','status','cases_per_execution','pinned_linux_boots',
        'pinned_linux_arch_prctl_calls','pinned_linux_hia_planner_calls','pinned_linux_hia_validator_calls',
        'pinned_linux_hia_selector_calls','host_linux_arch_prctl_calls','complete_saved_observation_readback',
        'artifact_files_reread','runtime_qualified','full_linux_acceptance')},sort_keys=True))

if __name__=='__main__':main()
