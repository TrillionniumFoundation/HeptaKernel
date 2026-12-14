#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record normal wait4 lifecycle on a host child and two pinned Linux guests."""
from __future__ import annotations
import argparse,gzip,json,shutil,stat,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_arch_prctl_normal_reference as common
sha,identity,pack,save,run_command=common.sha,common.identity,common.pack,common.save,common.run_command
SOURCE=ROOT/'tests/linux_reference/process_wait_normal_init.c'
PIN='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
U64=(1<<64)-1

def cases():
    return [(code,selector,high) for high in (0,1<<32,1<<63,0xffffffff00000000)
        for selector in (0,1) for code in (0,1,127,128,255,256,0x80000001,0xffffffffffffffab)]

def decode(raw,inputs):
    assert raw[:8]==b'WTOBS001'
    assert struct.unpack_from('<5Q',raw,8)==(1,64,480,136,390)
    uts=raw[48:438];release=uts[130:195].split(b'\0',1)[0].decode();at=438
    rows=[];guard=b'\xa5'*64;unchanged=b'\xa5'*136;parents=set();children=set()
    for i,q in enumerate(inputs):
        record=raw[at:at+480];assert len(record)==480;at+=480
        index,code,selector,high,child,parent,live,terminal,reaped=struct.unpack_from('<9Q',record)
        assert (index,code,selector,high)==(i,*q)
        assert child>0 and parent>0 and child!=parent
        assert (live,terminal,reaped)==(0,child,(-10)&U64)
        before,finished,again=record[72:208],record[208:344],record[344:480]
        assert before==again==unchanged
        expected_status=(code&255)<<8
        assert finished==guard+struct.pack('<I',expected_status)+b'\xa5'*4+guard
        parents.add(parent);children.add(child)
        rows.append(dict(index=i,raw_exit_code=code,select_any_child=selector==0,
            raw_option_high=high,parent_pid=parent,child_pid=child,live_wait_result=live,
            terminal_wait_result=terminal,after_reap_result=-10,observed_wait_status=expected_status,
            live_status_unchanged=True,after_reap_status_unchanged=True,
            complete_record_sha256=sha(record)))
    assert len(parents)==1 and len(children)==64
    assert struct.unpack_from('<3Q',raw,at)==(64,192,64);at+=24
    assert raw[at:]==b'WTEND001'
    return dict(status='PASS',kernel_release=release,cases=64,actual_fork_calls=64,
        actual_wait4_calls=192,normal_child_terminations_observed=64,
        live_child_wnohang_observations=64,blocking_reap_observations=64,
        already_reaped_echild_observations=64,complete_case_payload_bytes=64*96,
        complete_case_guard_bytes=64*384,rows=rows,
        blocking_child_release_via_owned_pipe=True,all_status_destinations_allocated=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel-build','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    for k,v in vars(a).items():setattr(a,k,v.resolve())
    out=a.output;out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.linux-process-wait-normal-reference.v1',status='FAIL',campaigns={},
        linux_baseline=PIN,linux_reference_only=True,native_hia_calls=0,heptakernel_guest_executions=0,
        runtime_qualified=False,default_wait4_qualified=False,default_process_lifecycle_qualified=False,
        full_hia_rewrite_complete=False,full_linux_acceptance='HOLD',invalid_memory_probes=0,
        protected_memory_probes=0,deliberate_fault_cases=0,machine_code_mutations=0)
    def checkpoint():save(out/'report.json',report)
    try:
        lock_path=ROOT/'compatibility/linux-shmem-reference-lock.json';lock=json.loads(lock_path.read_bytes())
        built_path=a.kernel_build/'reference-build-report.json';built=json.loads(built_path.read_bytes())
        kernel=a.kernel_build/'arch/x86/boot/bzImage';config=a.kernel_build/'.config'
        assert built['status']=='PASS' and built['linux_source']['commit']==PIN
        assert built['kernel_release']==lock['kernel_release']=='7.3.4'
        assert identity(kernel)['sha256']==lock['bzImage_sha256']==built['bzImage']['sha256']
        assert identity(config)['sha256']==lock['configuration_sha256']==built['resolved_config_sha256']
        retained={}
        for name,meta in built['retained_artifacts'].items():
            v=identity(a.kernel_build/name);assert (v['bytes'],v['sha256'])==(meta['bytes'],meta['sha256']);retained[name]=v
        assert len(retained)==15
        tools={n:identity(Path(shutil.which(n))) for n in ('gcc','nm','readelf')}
        tools.update(python=identity(Path(sys.executable)),qemu=identity(a.qemu),qemu_binary=identity(a.qemu_binary))
        assert tools['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        paths={Path(__file__).resolve(),SOURCE,lock_path,Path(common.__file__).resolve(),
            Path(common.binary.__file__).resolve(),Path(common.selectors.__file__).resolve()}
        source_inputs={}
        for p in sorted(paths):
            target=out/'sources'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(p.read_bytes());source_inputs[str(p.relative_to(ROOT))]=dict(original=identity(p),snapshot=identity(target))
        report.update(tools=tools,source_inputs=source_inputs,reference_kernel=identity(kernel),
            reference_configuration=identity(config),reference_build_report=identity(built_path),retained_reference_artifacts=retained)
        init=out/'init'
        argv=[tools['gcc']['path'],'-std=c11','-Os','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin',
            '-fno-stack-protector','-fno-tree-loop-distribute-patterns','-fno-strict-aliasing',
            '-fno-pie','-no-pie','-nostdlib','-static','-Wl,--build-id=none','-Wl,-z,noexecstack',
            '-Wl,-e,_start',SOURCE,'-o',init]
        r=run_command(argv,out,'compile');assert r.returncode==0,r.stderr
        r=run_command([tools['nm']['path'],'-u',init],out,'undefined');assert r.returncode==0 and not r.stdout.strip()
        r=run_command([tools['readelf']['path'],'-l',init],out,'program-headers');assert r.returncode==0 and b'INTERP' not in r.stdout
        inputs=cases();assert len(inputs)==64
        payload=b'WTREQ001'+pack(1,64,24,0)+b''.join(pack(*q) for q in inputs)
        (out/'cases.bin').write_bytes(payload);save(out/'case-inventory.json',inputs)
        entries=[('dev',stat.S_IFDIR|0o755,b'',0,0),('dev/console',stat.S_IFCHR|0o600,b'',5,1),
            ('init',stat.S_IFREG|0o755,init.read_bytes(),0,0),('cases.bin',stat.S_IFREG|0o400,payload,0,0)]
        initrd=out/'initramfs.cpio.gz';initrd.write_bytes(gzip.compress(common.newc(entries),mtime=0))
        report.update(init=identity(init),inputs=identity(out/'cases.bin'),initramfs=identity(initrd));checkpoint()
        r=run_command([init],out,'host',input=payload)
        assert r.returncode==0 and b'HEPTAKERNEL_WAIT_NORMAL COMPLETE' in r.stderr,(r.returncode,r.stderr)
        report['campaigns']['host']=dict(decode(r.stdout,inputs),raw=identity(out/'host.stdout'),pinned_linux_execution=False)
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
            assert r.returncode==33 and b'HEPTAKERNEL_WAIT_NORMAL COMPLETE' in r.stdout,(board,r.returncode,r.stdout[-2000:])
            observed=decode(records.read_bytes(),inputs);assert observed['kernel_release']=='7.3.4'
            report['campaigns'][board]=dict(observed,raw=identity(records),pinned_linux_execution=True);checkpoint()
        assert report['campaigns']['pc']['rows']==report['campaigns']['q35']['rows']
        for metas in source_inputs.values():
            for meta in metas.values():assert identity(meta['path'])==meta
        for meta in (*retained.values(),*tools.values()):assert identity(meta['path'])==meta
        for name in ('reference_kernel','reference_configuration','reference_build_report','init','inputs','initramfs'):
            assert identity(report[name]['path'])==report[name]
        for campaign in report['campaigns'].values():
            assert identity(campaign['raw']['path'])==campaign['raw']
            replay=decode(Path(campaign['raw']['path']).read_bytes(),inputs)
            assert all(campaign[k]==v for k,v in replay.items())
        report.update(status='PASS',cases_per_execution=64,pinned_linux_boots=2,pinned_linux_fork_calls=128,
            pinned_linux_wait4_calls=384,pinned_normal_terminations_observed=128,
            host_fork_calls=64,host_wait4_calls=192,host_normal_terminations_observed=64,
            complete_saved_observation_readback=True,readback_added_calls=0,
            complete_retained_reference_files_reread=15,waitid_or_wnowait_exercised=False,
            process_groups_or_thread_groups_exercised=False,signals_or_stop_continue_exercised=False,
            linux_high_option_words_ignored_observed=True)
        artifacts={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p.name!='report.json'}
        save(out/'artifacts.json',artifacts)
        for name,meta in artifacts.items():assert identity(out/name)==meta
        report['artifact_manifest']=identity(out/'artifacts.json');report['artifact_files_reread']=len(artifacts)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:checkpoint()
    print(json.dumps({k:report[k] for k in ('schema','status','cases_per_execution','pinned_linux_boots',
        'pinned_linux_fork_calls','pinned_linux_wait4_calls','pinned_normal_terminations_observed',
        'host_wait4_calls','native_hia_calls','artifact_files_reread','runtime_qualified','full_linux_acceptance')},sort_keys=True))

if __name__=='__main__':main()
