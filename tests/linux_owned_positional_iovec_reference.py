#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw x86-64 preadv/pwritev references on host and pinned Linux kernels.

The independent collector receives no expected results. Complete controlled
memory, file bytes and cursor observations are checked outside the guest.
These selected Linux controls do not qualify a HeptaKernel image. One explicit
capacity counterexample is outside the resident 4 KiB profile's write policy.
"""
from __future__ import annotations
import argparse,gzip,hashlib,json,os,shutil,stat,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Linux positional iovec reference checks require assertions')
PAGE=4096;TABLE=0x40200000;DATA=0x40210000;SIGNED_MAX=(1<<63)-1;RW_MAX=0x7ffff000;INPUT_BYTES=16496
SOURCE=Path(__file__).resolve().parent/'linux_reference/owned_positional_iovec_init.c'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def full(rows=(),last=None):
    rows=list(rows)+[(0,0)]*(1024-len(rows))
    if last is not None:rows[-1]=last
    return rows
def cases():
    for write in (False,True):
        def row(name,vectors,result,**kw):
            return dict(label=('pwritev-' if write else 'preadv-')+name,nr=296 if write else 295,
                vectors=vectors,expected=result,cursor=kw.pop('cursor',37),position=kw.pop('position',3),
                comparison_scope=kw.pop('comparison_scope','selected-shared-semantics'),**kw)
        yield row('separate-offset-and-shared-cursor',[(DATA+32,3),(DATA+64,4)],7)
        yield row('ignored-r8-all-ones',[(DATA+32,3)],3,position_high=(1<<64)-1)
        yield row('ignored-r8-sign-bit',[(DATA+32,3)],3,position_high=1<<63)
        yield row('fd-low32-alias',[(DATA+32,3)],3,fd_high=1<<32)
        yield row('zero-count-unreadable-table',[],0,table_hole=1)
        yield row('low32-count-2pow32',[],0,count=1<<32,table_hole=1)
        yield row('low32-count-2pow32-plus1',[(DATA+32,2)],2,count=(1<<32)+1)
        yield row('low32-count-2pow32-plus1024',full(last=(DATA+32,3)),3,count=(1<<32)+1024)
        yield row('complete-1024-zero',full(),0)
        yield row('complete-1024-last',full(last=(DATA+32,3)),3)
        yield row('complete-1024-one-byte',[(DATA+32,1)]*1024,1024)
        yield row('unaligned-1024-five-pages',full(last=(DATA+32,3)),3,offset=7)
        yield row('readonly-1024-table',full(last=(DATA+32,3)),3,flags=2)
        yield row('late-table-hole-before-first-data',full([(DATA+32,3)]),-14,table_hole=4)
        negative=full();negative[767]=(DATA+32,1<<63)
        yield row('negative-before-later-table-hole',negative,-22,table_hole=4)
        yield row('negative-final-length',full(last=(DATA+32,1<<63)),-22)
        yield row('later-negative-before-earlier-data-range',[(1<<63,1),(DATA+32,1<<63)],-22)
        yield row('earlier-negative-before-later-data-range',[(DATA+32,1<<63),(1<<63,1)],-22)
        yield row('invalid-final-range-before-first-data',full([(DATA+32,3)],last=(1<<63,1)),-14)
        yield row('alias-overwrites-final-iovec',full([(TABLE+1023*16,16)],last=(DATA+32,3)),19)
        yield row('first-segment-page-prefix',full([(DATA+PAGE-3,8)],last=(DATA+2*PAGE+32,5)),3,data_hole=2)
        yield row('later-segment-page-fault',full([(DATA+32,7)],last=(DATA+PAGE,11)),7,data_hole=2)
        yield row('zero-length-guard-skipped',full([(DATA+PAGE,0)],last=(DATA+32,5)),5,data_hole=2)
        yield row('readonly-payload',full(last=(DATA+32,8)),8 if write else -14,data_readonly=1)
        yield row('single-max-clamp-before-range',[(DATA+PAGE-3,SIGNED_MAX)],3,data_hole=2)
        yield row('multi-max-range-before-payload',[(DATA+PAGE-3,SIGNED_MAX),(0,0)],-14,data_hole=2)
        yield row('multi-max-total-clamp',[(DATA+PAGE-3,RW_MAX),(DATA+2*PAGE+32,RW_MAX)],3,data_hole=2)
        yield row('later-range-checked-after-total-cap',[(DATA+PAGE-3,RW_MAX),(DATA+32,SIGNED_MAX)],-14,data_hole=2)
        for count in (0,1024,1025,(1<<32)+1024):
            yield row('bad-fd-before-large-table-'+str(count),full(),-9,count=count,fd_kind=2,table_hole=1)
            yield row('wrong-mode-before-large-table-'+str(count),full(),-9,count=count,fd_kind=1,table_hole=1)
        for count in (1025,1<<31,(1<<64)-1):
            yield row('invalid-low32-count-before-table-'+str(count),full(),-22,count=count,table_hole=1)
        for position in ((1<<64)-1,1<<63,(1<<64)-(1<<32)+1):
            suffix=hex(position)
            yield row('negative-r10-before-bad-fd-'+suffix,[], -22,position=position,count=1025,fd_kind=2,table_hole=1)
            yield row('negative-r10-before-mode-'+suffix,[], -22,position=position,count=1025,fd_kind=1,table_hole=1)
            yield row('negative-r10-before-table-'+suffix,[], -22,position=position,count=1,table_hole=1)
            yield row('negative-r10-before-zero-count-'+suffix,[], -22,position=position,count=0,table_hole=1)
        yield row('zero-total-skips-positive-offset-overflow',[(DATA+PAGE,0)],0,
            position=SIGNED_MAX,data_hole=2)
        yield row('zero-count-skips-positive-offset-overflow',[],0,position=SIGNED_MAX,table_hole=1)
        yield row('full-total-offset-overflow',[(DATA+32,3),(DATA+64,2)],-22,position=SIGNED_MAX-4)
        yield row('logical-total-before-resident-bound',[(DATA+32,1),(DATA+PAGE,4096)],-22,
            position=SIGNED_MAX-4096,data_hole=2)
        yield row('capped-total-offset-overflow',[(DATA+PAGE-3,RW_MAX),(DATA+2*PAGE+32,RW_MAX)],-22,
            position=SIGNED_MAX-RW_MAX+1,data_hole=2)
        yield row('single-clamped-total-offset-overflow',[(DATA+PAGE-3,SIGNED_MAX)],-22,
            position=SIGNED_MAX-RW_MAX+1,data_hole=2)
        yield row('invalid-range-before-offset-overflow',[(DATA+32,1),(1<<63,1)],-14,position=SIGNED_MAX)
        yield row('table-fault-before-offset-overflow',full(last=(DATA+32,3)),-14,
            position=SIGNED_MAX,table_hole=4)
        if write:
            yield row('sparse-zero-prefix-fault',full(last=(DATA+PAGE,8)),-14,
                data_hole=2,size=8,cursor=2,position=64,sparse_fault=True)
            yield row('sparse-partial-before-fault',full([(DATA+32,3)],last=(DATA+PAGE,8)),3,
                data_hole=2,size=8,cursor=2,position=64)
            yield row('sparse-zero-length-no-growth',full(last=(DATA+PAGE,0)),0,
                data_hole=2,size=8,cursor=2,position=64)
            yield row('append-uses-eof-cursor-unchanged',[(DATA+32,3)],3,size=8,cursor=2,position=64,flags=1)
            yield row('append-high-full64-offset',[(DATA+32,3)],3,size=8,cursor=2,position=(1<<32)+1,flags=1)
            yield row('append-positive-bit31-offset',[(DATA+32,3)],3,size=8,cursor=2,position=1<<31,flags=1)
            yield row('append-ignores-r8',[(DATA+32,3)],3,size=8,cursor=2,position=64,position_high=(1<<64)-1,flags=1)
            yield row('append-full-logical-overflow-before-eof',[(DATA+32,3),(DATA+64,2)],-22,
                size=8,cursor=2,position=SIGNED_MAX-4,flags=1)
            yield row('append-clamped-total-boundary',[(DATA+PAGE-3,SIGNED_MAX)],3,
                size=8,cursor=2,position=SIGNED_MAX-RW_MAX,flags=1,data_hole=2)
            yield row('append-partial-prefix',full([(DATA+32,3)],last=(DATA+PAGE,8)),3,
                data_hole=2,size=8,cursor=2,position=64,flags=1)
            yield row('append-first-fault-no-growth',full(last=(DATA+PAGE,8)),-14,
                data_hole=2,size=8,cursor=2,position=64,flags=1)
            yield row('append-zero-no-cursor-change',full(),0,size=8,cursor=2,position=SIGNED_MAX,flags=1)
            yield row('linux-shmem-beyond-resident-4k-capacity',[(DATA+32,3)],3,
                size=8,cursor=2,position=4096,comparison_scope='linux-only-outside-resident-profile')
        else:
            yield row('eof-after-complete-import',full(last=(DATA+PAGE,8)),0,data_hole=2,size=8,position=8)
            yield row('eof-still-imports-four-pages',full(last=(DATA+32,1)),-14,table_hole=4,size=8,position=8)
            yield row('high-full64-offset-eof',[(DATA+32,3)],0,size=8,position=(1<<32)+1)
            yield row('positive-bit31-offset-eof',[(DATA+32,3)],0,size=8,position=1<<31)
            yield row('last-nonoverflowing-offset-eof',[(DATA+32,1)],0,size=8,position=SIGNED_MAX-1)
            yield row('single-clamped-total-boundary-eof',[(DATA+PAGE-3,SIGNED_MAX)],0,
                size=8,position=SIGNED_MAX-RW_MAX,data_hole=2)
            yield row('append-does-not-change-read-offset',[(DATA+32,3)],3,size=8,cursor=5,position=2,flags=1)
            yield row('partial-at-file-eof',[(DATA+32,8)],2,size=8,cursor=5,position=6)

def encode(rows):
    raw=bytearray(struct.pack('<8s4Q',b'PIOREQ01',1,len(rows),INPUT_BYTES,0))
    for r in rows:
        fields=[r['nr'],r.get('fd_kind',0),r.get('offset',0),r.get('count',len(r['vectors'])),r.get('cursor',0),
            r.get('size',2048),r.get('flags',0),r.get('table_hole',0),r.get('data_hole',0),r.get('data_readonly',0),
            r['position'],r.get('position_high',0),r.get('fd_high',0),len(r['vectors'])]
        raw+=struct.pack('<14Q',*fields)+b''.join(struct.pack('<QQ',*v) for v in r['vectors'])+bytes((1024-len(r['vectors']))*16)
    assert len(raw)==40+len(rows)*INPUT_BYTES
    return bytes(raw)
def newc(entries):
    raw=bytearray()
    for ino,(name,mode,data,major,minor) in enumerate(entries+[('TRAILER!!!',0,b'',0,0)],1):
        name=name.encode()+b'\0';fields=(ino,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,major,minor,len(name),0)
        raw+=b'070701'+b''.join(f'{n:08x}'.encode() for n in fields)+name
        raw+=bytes(-len(raw)%4)+data;raw+=bytes(-len(raw)%4)
    return bytes(raw+bytes(-len(raw)%512))
def expected(r):
    table=bytearray((0xa5+29*i)&255 for i in range(6*PAGE));data=bytearray((0x35+29*i)&255 for i in range(3*PAGE))
    encoded=b''.join(struct.pack('<QQ',*v) for v in r['vectors']);off=r.get('offset',0);table[off:off+len(encoded)]=encoded
    original=bytes((97+13*i)&255 for i in range(r.get('size',2048)));file=bytearray(original);cursor=r['cursor']
    position=len(file) if r['nr']==296 and r.get('flags',0)&1 else r['position']
    amount=max(r['expected'],0);left=amount;done=0;parts=[]
    for address,length in r['vectors']:
        count=min(length,left)
        if count:
            if TABLE<=address<=address+count<=TABLE+len(table):target,at=table,address-TABLE
            else:
                assert DATA<=address<=address+count<=DATA+len(data);target,at=data,address-DATA
            if r['nr']==296:parts.append(bytes(target[at:at+count]))
            else:
                assert position+done+count<=len(original)
                target[at:at+count]=original[position+done:position+done+count]
            left-=count;done+=count
        if not left:break
    assert not left
    if amount:
        if r['nr']==296:
            if position>len(file):file.extend(bytes(position-len(file)))
            file[position:position+amount]=b''.join(parts)
    elif r.get('sparse_fault'):file.extend(bytes(position-len(file)))
    return bytes(table),bytes(data),bytes(file),cursor
def decode(raw,rows):
    assert raw[:8]==b'PIOOBS01'
    assert struct.unpack_from('<6Q',raw,8)==(1,len(rows),INPUT_BYTES,6*PAGE,3*PAGE,390)
    uts=raw[56:446];uname={n:uts[i*65:(i+1)*65].split(b'\0',1)[0].decode() for i,n in enumerate(('sysname','nodename','release','version','machine','domainname'))}
    at=446;results=[];mismatches=[]
    for index,r in enumerate(rows):
        v=struct.unpack_from('<15Q',raw,at);at+=120
        assert v[:6]==(index,r['nr'],r.get('fd_kind',0),r.get('count',len(r['vectors'])),r.get('cursor',0),r.get('size',2048))
        assert v[6:9]==(r['position'],r.get('position_high',0),r.get('fd_high',0))
        assert v[12:]==(0x01021994,6*PAGE,3*PAGE)
        value=v[9] if v[9]<(1<<63) else v[9]-(1<<64)
        table=raw[at:at+6*PAGE];at+=6*PAGE;data=raw[at:at+3*PAGE];at+=3*PAGE;content=raw[at:at+v[11]];at+=v[11]
        wt,wd,wf,wcursor=expected(r);checks=dict(result=value==r['expected'],table=table==wt,data=data==wd,file=content==wf,cursor=v[10]==wcursor)
        row=dict(index=index,label=r['label'],status='PASS' if all(checks.values()) else 'FAIL',result=value,expected_result=r['expected'],
            raw_r10=r['position'],raw_r8=r.get('position_high',0),comparison_scope=r['comparison_scope'],
            cursor=v[10],expected_cursor=wcursor,size=v[11],expected_size=len(wf),filesystem_type=v[12],checks=checks,
            table_sha256=sha(table),data_sha256=sha(data),file_sha256=sha(content),complete_memory_bytes_compared=9*PAGE)
        results.append(row)
        if row['status']!='PASS':mismatches.append(row)
    assert raw[at:]==b'PIOEND01'
    return dict(status='PASS' if not mismatches else 'FAIL',kernel=uname,calls=len(rows),rows=results,mismatches=mismatches,
        complete_memory_bytes_compared=len(rows)*9*PAGE,input_expected_results_serialized=False)
def run(command,output,label,*,input=None,timeout=40):
    process=subprocess.run(list(map(str,command)),input=input,capture_output=True,timeout=timeout)
    (output/(label+'.stdout')).write_bytes(process.stdout);(output/(label+'.stderr')).write_bytes(process.stderr)
    return process,dict(argv=list(map(str,command)),returncode=process.returncode,stdout=identity(output/(label+'.stdout')),stderr=identity(output/(label+'.stderr')))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('repository','kernel-build','qemu','qemu-binary','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for key,value in vars(a).items():setattr(a,key,value.resolve())
    out=a.output;out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.linux-owned-positional-iovec-reference.v1',status='FAIL',runtime_qualified=False,heptakernel_guest_executions=0,
        native_hia_calls=0,target_linux_release='7.3.4',selected_pinned_reference_controls_qualified=False,
        full_linux_acceptance='HOLD',commands=[],campaigns={},all_sources_tools_and_inputs_reread=False,
        reviewed_repository_parent='bad35e5b4c4edd9b95ba25c509eb23291392d9db',
        scope='Selected raw x86-64 preadv/pwritev (295/296) shmem semantics; no preadv2/pwritev2 or whole-kernel parity.',
        resident_profile_limit='The Linux-only write at offset 4096 is a capacity counterexample, not a required HIA match.',
        reference_kernel_archive=dict(path='validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz',
            git_blob_sha1='b1a500d98396bc0ca04055c5284c32faa68cc2bc',
            sha256='6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3'))
    def checkpoint():save(out/'report.json',report)
    try:
        lock_path=a.repository/'compatibility/linux-shmem-reference-lock.json';lock=json.loads(lock_path.read_bytes())
        kernel=a.kernel_build/'bzImage';config=a.kernel_build/'config';build_report=a.kernel_build/'reference-build-report.json'
        built=json.loads(build_report.read_bytes())
        assert identity(kernel)['sha256']==lock['bzImage_sha256']==built['bzImage']['sha256']
        assert identity(config)['sha256']==lock['configuration_sha256']==built['resolved_config_sha256']
        assert built['status']=='PASS' and built['kernel_release']==lock['kernel_release']=='7.3.4'
        sources=[Path(__file__).resolve(),SOURCE,lock_path];source_identities={}
        for name in ('preadv_locked','preadv2_locked'):
            upstream=a.repository/'tests/linux_reference'/name
            source_identity=json.loads((upstream/'identity.json').read_bytes())
            assert source_identity['version']=='7.3.4' and source_identity['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
            source_identities[name]=source_identity;sources.append(upstream/'identity.json')
            for item in source_identity['files']:
                path=upstream/item['path'];actual=identity(path)
                assert (actual['bytes'],actual['sha256'])==(item['bytes'],item['sha256']);sources.append(path)
        report['source_inputs']={}
        for index,path in enumerate(sources):
            record=identity(path);snapshot=out/'sources'/f'{index:02d}-{path.name}';snapshot.parent.mkdir(exist_ok=True);snapshot.write_bytes(path.read_bytes())
            record['snapshot']=identity(snapshot);report['source_inputs'][str(path)]=record
        tools={name:identity(Path(shutil.which(name))) for name in ('gcc','nm','readelf')}
        tools.update(python=identity(Path(sys.executable)),qemu=identity(a.qemu),qemu_binary=identity(a.qemu_binary))
        assert tools['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        report.update(tools=tools,reference_kernel=identity(kernel),reference_configuration=identity(config),
            reference_build_report=identity(build_report),reference_sources=source_identities)
        version,command=run([a.qemu,'--version'],out,'qemu-version');report['commands'].append(command)
        assert version.returncode==0 and b'10.0.13' in version.stdout
        init=out/'init'
        argv=[tools['gcc']['path'],'-std=c11','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie','-nostdlib','-static',
            '-Wl,--build-id=none','-Wl,-e,_start',SOURCE,'-o',init]
        compiled,command=run(argv,out,'compile');report['commands'].append(command);assert compiled.returncode==0,compiled.stderr
        undefined,command=run([tools['nm']['path'],'-u',init],out,'undefined');report['commands'].append(command)
        assert undefined.returncode==0 and not undefined.stdout.strip()
        headers,command=run([tools['readelf']['path'],'-l',init],out,'program-headers');report['commands'].append(command)
        assert headers.returncode==0 and b'INTERP' not in headers.stdout
        rows=list(cases());assert len(rows)<=256 and len({r['label'] for r in rows})==len(rows)
        for row in rows:expected(row)
        payload=encode(rows);(out/'cases.bin').write_bytes(payload);save(out/'expected-controls.json',rows)
        entries=[(name,stat.S_IFDIR|0o755,b'',0,0) for name in ('dev','proc')]
        entries += [('dev/console',stat.S_IFCHR|0o600,b'',5,1),('init',stat.S_IFREG|0o755,init.read_bytes(),0,0),
                    ('cases.bin',stat.S_IFREG|0o400,payload,0,0)]
        initrd=out/'initramfs.cpio.gz';initrd.write_bytes(gzip.compress(newc(entries),mtime=0))
        report.update(init=identity(init),inputs=identity(out/'cases.bin'),expected_controls=identity(out/'expected-controls.json'),
            initramfs=identity(initrd),all_inputs_frozen_monotonic_ns=time.monotonic_ns(),expected_results_in_guest_inputs=False,
            source_compilation_and_inputs_before_any_probe=True,
            controls_by_syscall={str(nr):sum(r['nr']==nr for r in rows) for nr in (295,296)},
            linux_only_capacity_controls=sum(r['comparison_scope']=='linux-only-outside-resident-profile' for r in rows))
        checkpoint()
        host,command=run([init],out,'host',input=payload);report['commands'].append(command)
        assert host.returncode==0 and b'HEPTAKERNEL_POSITIONAL_IOVEC_REFERENCE COMPLETE' in host.stderr
        report['campaigns']['host']=decode(host.stdout,rows)
        report['campaigns']['host'].update(target_kernel_execution=False,qualification_role='Separately labeled host observation; not pinned target evidence.')
        checkpoint()
        for board in ('pc','q35'):
            records=out/(board+'-records.bin')
            argv=[a.qemu,'-machine',board,'-cpu','qemu64,la57=off','-m','128M','-smp','1','-accel','tcg',
                '-nodefaults','-display','none','-serial','stdio','-monitor','none','-no-reboot',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x4','-chardev','file,id=records,path='+str(records),
                '-device','isa-debugcon,iobase=0xe8,chardev=records','-kernel',kernel,'-initrd',initrd,
                '-append','console=ttyS0 panic=-1 rdinit=/init no5lvl']
            machine,command=run(argv,out,'linux-'+board,timeout=55);report['commands'].append(command);checkpoint()
            assert machine.returncode==33 and b'HEPTAKERNEL_POSITIONAL_IOVEC_REFERENCE COMPLETE' in machine.stdout,(board,machine.returncode)
            result=decode(records.read_bytes(),rows);assert result['kernel']['release']==lock['kernel_release']
            result.update(target_kernel_execution=True,records=identity(records));report['campaigns'][board]=result;checkpoint()
        for path,row in report['source_inputs'].items():
            assert identity(path)=={k:row[k] for k in ('path','bytes','sha256')}
            assert identity(row['snapshot']['path'])==row['snapshot']
        for row in (*tools.values(),report['reference_kernel'],report['reference_configuration'],report['reference_build_report'],
                    report['init'],report['inputs'],report['expected_controls'],report['initramfs']):
            assert identity(row['path'])==row
        assert all(r['status']=='PASS' for r in report['campaigns'].values()),'One or more authored controls differ'
        report.update(status='PASS',selected_pinned_reference_controls_qualified=True,all_sources_tools_and_inputs_reread=True,
            calls_per_execution=len(rows),pinned_kernel_boots=2,pinned_kernel_calls=2*len(rows),host_reference_calls=len(rows),
            complete_memory_bytes_compared=sum(r['complete_memory_bytes_compared'] for r in report['campaigns'].values()))
    except BaseException as error:
        report.update(status='FAIL',selected_pinned_reference_controls_qualified=False,all_sources_tools_and_inputs_reread=False,error=repr(error));raise
    finally:checkpoint()
    print(json.dumps({k:report[k] for k in ('status','calls_per_execution','pinned_kernel_boots','pinned_kernel_calls',
        'host_reference_calls','complete_memory_bytes_compared','selected_pinned_reference_controls_qualified','full_linux_acceptance')}))
if __name__=='__main__':main()
