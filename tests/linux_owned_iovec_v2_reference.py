#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw x86-64 preadv2/pwritev2 references on host and pinned Linux kernels.

The independent collector receives no expected results. Complete controlled
memory, file bytes and cursor observations are checked outside the guest.
These selected Linux controls do not qualify a HeptaKernel image. One explicit
capacity counterexample is outside the resident 4 KiB profile's write policy.
"""
from __future__ import annotations
import argparse,gzip,hashlib,json,os,shutil,stat,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Linux iovec v2 reference checks require assertions')
PAGE=4096;TABLE=0x40200000;DATA=0x40210000;SIGNED_MAX=(1<<63)-1;RW_MAX=0x7ffff000;INPUT_BYTES=16504
SOURCE=Path(__file__).resolve().parent/'linux_reference/owned_iovec_v2_init.c'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def full(rows=(),last=None):
    rows=list(rows)+[(0,0)]*(1024-len(rows))
    if last is not None:rows[-1]=last
    return rows
def cases():
    """Authored controls; outcomes are not supplied to the syscall collector."""
    U64=(1<<64)-1
    for write in (False,True):
        def row(name,vectors,result,**kw):
            return dict(label=('pwritev2-' if write else 'preadv2-')+name,nr=328 if write else 327,
                vectors=vectors,expected=result,cursor=kw.pop('cursor',37),position=kw.pop('position',3),
                comparison_scope=kw.pop('comparison_scope','selected-shared-semantics'),**kw)
        yield row('explicit-position-leaves-shared-cursor',[(DATA+32,3),(DATA+64,4)],7)
        yield row('full-r10-minus1-selects-shared-cursor',[(DATA+32,3),(DATA+64,4)],7,position=U64)
        yield row('ignored-r8-all-ones-explicit',[(DATA+32,3)],3,position_high=U64)
        yield row('ignored-r8-all-ones-sequential',[(DATA+32,3)],3,position=U64,position_high=U64)
        yield row('r9-low32-high32-zero',[(DATA+32,3)],3,rw_flags=1<<32)
        yield row('r9-low32-high-sign-bit-hipri',[(DATA+32,3)],3,rw_flags=(1<<63)|1)
        yield row('r9-low32-high32-nosignal',[(DATA+32,3)],3,rw_flags=(1<<32)|256)
        yield row('fd-low32-alias',[(DATA+32,3)],3,fd_high=1<<32)
        yield row('low32-count-2pow32-skips-table-and-flags',[],0,count=1<<32,table_hole=1,rw_flags=512)
        yield row('low32-count-2pow32-plus1',[(DATA+32,2)],2,count=(1<<32)+1)
        yield row('low32-count-2pow32-plus1024',full(last=(DATA+32,3)),3,count=(1<<32)+1024)
        yield row('zero-count-skips-table-and-unknown-flags',[],0,table_hole=1,rw_flags=512)
        yield row('zero-count-sequential-skips-conflicting-flags',[],0,table_hole=1,rw_flags=48,position=U64)
        yield row('complete-1024-zero-skips-flags',full(),0,rw_flags=512)
        yield row('complete-1024-last',full(last=(DATA+32,3)),3)
        yield row('unaligned-1024-five-pages',full(last=(DATA+32,3)),3,offset=7)
        yield row('readonly-1024-table',full(last=(DATA+32,3)),3,flags=2)
        yield row('alias-overwrites-final-iovec',full([(TABLE+1023*16,16)],last=(DATA+32,3)),19)
        yield row('sequential-alias-keeps-imported-final-iovec',full([(TABLE+1023*16,16)],last=(DATA+32,3)),19,position=U64)
        yield row('late-table-hole-before-flags-and-first-data',full([(DATA+32,3)]),-14,table_hole=4,rw_flags=512)
        negative=full();negative[767]=(DATA+32,1<<63)
        yield row('negative-before-later-table-hole-and-flags',negative,-22,table_hole=4,rw_flags=512)
        yield row('invalid-final-range-before-conflicting-flags',full([(DATA+32,3)],last=(1<<63,1)),-14,rw_flags=48)
        yield row('later-negative-before-earlier-range-and-flags',[(1<<63,1),(DATA+32,1<<63)],-22,rw_flags=512)
        yield row('negative-first-before-later-range-and-flags',[(DATA+32,1<<63),(1<<63,1)],-22,rw_flags=512)
        # The last negative position has low32 == -1, but is not full64 == -1.
        for position in (U64-1,1<<63,(1<<64)-(1<<32)-1):
            suffix=hex(position)
            yield row('negative-r10-before-bad-fd-'+suffix,[],-22,position=position,count=1025,fd_kind=2,table_hole=1,rw_flags=512)
            yield row('negative-r10-before-mode-'+suffix,[],-22,position=position,count=1025,fd_kind=1,table_hole=1,rw_flags=512)
            yield row('negative-r10-before-table-'+suffix,[],-22,position=position,count=1,table_hole=1,rw_flags=512)
            yield row('negative-r10-before-zero-total-'+suffix,[],-22,position=position,count=0,table_hole=1,rw_flags=512)
        for position in (3,U64):
            for kind in (1,2):
                for count in (0,1025):
                    yield row('fd-mode-before-import-and-flags-'+str(position)+'-'+str(kind)+'-'+str(count),[],
                        -9,position=position,fd_kind=kind,count=count,table_hole=1,rw_flags=512)
        for count in (1025,1<<31,U64):
            yield row('invalid-low32-count-before-table-and-flags-'+str(count),full(),-22,count=count,table_hole=1,rw_flags=512)
        yield row('sequential-table-fault-before-flags',[],-14,position=U64,count=1,table_hole=1,rw_flags=512)
        # kiocb_set_rw_flags: unknown bits, then APPEND/NOAPPEND conflict,
        # then unsupported shmem capability bits. These checks follow import/area.
        for flags,result in ((1,3),(2,3),(4,3),(8,-95),(16,3),(32,3),(64,-95),(128,-95),
                             (256,3),(512,-95),(48,-22),(56,-22),(560,-95),(1<<31,-95)):
            yield row('flags-'+hex(flags),[(DATA+32,3)],result,rw_flags=flags)
        for flags in (512,48,200):
            yield row('zero-length-skips-flags-'+hex(flags),[(DATA+PAGE,0)],0,
                position=SIGNED_MAX,data_hole=2,rw_flags=flags)
        yield row('zero-length-sequential-at-max-cursor-skips-flags',[(DATA+PAGE,0)],0,
            position=U64,cursor=SIGNED_MAX,data_hole=2,rw_flags=512)
        yield row('zero-length-invalid-address-before-flags',[(1<<63,0)],-14,rw_flags=512)
        for flags,result in ((512,-95),(48,-22),(8,-95)):
            yield row('flags-before-payload-fault-'+hex(flags),[(DATA+PAGE,3)],result,data_hole=2,rw_flags=flags)
        yield row('range-fault-before-flags',[(DATA+32,1),(1<<63,1)],-14,rw_flags=512)
        yield row('explicit-full-total-overflow-before-flags',[(DATA+32,3),(DATA+64,2)],-22,
            position=SIGNED_MAX-4,rw_flags=512)
        yield row('selected-shared-cursor-overflow-before-flags',[(DATA+32,3),(DATA+64,2)],-22,
            position=U64,cursor=SIGNED_MAX-4,rw_flags=512)
        yield row('logical-total-before-resident-bound-and-flags',[(DATA+32,1),(DATA+PAGE,4096)],-22,
            position=SIGNED_MAX-4096,data_hole=2,rw_flags=512)
        yield row('capped-total-overflow-before-flags',[(DATA+PAGE-3,RW_MAX),(DATA+2*PAGE+32,RW_MAX)],-22,
            position=SIGNED_MAX-RW_MAX+1,data_hole=2,rw_flags=512)
        yield row('single-clamped-total-overflow-before-flags',[(DATA+PAGE-3,SIGNED_MAX)],-22,
            position=SIGNED_MAX-RW_MAX+1,data_hole=2,rw_flags=512)
        yield row('single-clamped-total-boundary-reaches-flags',[(DATA+PAGE-3,SIGNED_MAX)],-95,
            position=SIGNED_MAX-RW_MAX,data_hole=2,rw_flags=512)
        yield row('single-max-clamp-before-range',[(DATA+PAGE-3,SIGNED_MAX)],3,data_hole=2,rw_flags=1)
        yield row('multi-max-range-before-flags',[(DATA+PAGE-3,SIGNED_MAX),(0,0)],-14,data_hole=2,rw_flags=512)
        yield row('multi-max-total-clamp',[(DATA+PAGE-3,RW_MAX),(DATA+2*PAGE+32,RW_MAX)],3,data_hole=2,rw_flags=1)
        yield row('later-range-after-total-cap-before-flags',[(DATA+PAGE-3,RW_MAX),(DATA+32,SIGNED_MAX)],-14,data_hole=2,rw_flags=512)
        yield row('first-segment-page-prefix',full([(DATA+PAGE-3,8)],last=(DATA+2*PAGE+32,5)),3,data_hole=2)
        yield row('sequential-first-segment-page-prefix',[(DATA+PAGE-3,8),(DATA+2*PAGE+32,5)],3,data_hole=2,position=U64)
        yield row('later-segment-page-fault',full([(DATA+32,7)],last=(DATA+PAGE,11)),7,data_hole=2)
        yield row('zero-length-guard-skipped',full([(DATA+PAGE,0)],last=(DATA+32,5)),5,data_hole=2)
        yield row('readonly-payload',full(last=(DATA+32,8)),8 if write else -14,data_readonly=1)
        for flags in (0x107,0x117,0x127):
            yield row('combined-accepted-flags-'+hex(flags),[(DATA+32,3)],3,rw_flags=flags)
        if write:
            yield row('explicit-rwf-append-uses-eof',[(DATA+32,3)],3,size=8,cursor=2,position=64,rw_flags=16)
            yield row('explicit-ofd-append-uses-eof',[(DATA+32,3)],3,size=8,cursor=2,position=64,flags=1)
            yield row('explicit-rwf-noappend-overrides-ofd',[(DATA+32,3)],3,size=8,cursor=2,position=3,flags=1,rw_flags=32)
            yield row('sequential-rwf-append-advances-to-eof',[(DATA+32,3)],3,size=8,cursor=2,position=U64,rw_flags=16)
            yield row('sequential-ofd-append-advances-to-eof',[(DATA+32,3)],3,size=8,cursor=2,position=U64,flags=1)
            yield row('sequential-noappend-preserves-ofd-flag',[(DATA+32,3)],3,size=8,cursor=2,position=U64,flags=1,rw_flags=32)
            yield row('low32-minus1-positive-r10-is-explicit',[(DATA+32,3)],3,size=8,cursor=2,position=(1<<32)-1,rw_flags=16)
            yield row('high-full64-offset-with-append',[(DATA+32,3)],3,size=8,cursor=2,position=(1<<32)+1,rw_flags=16)
            yield row('original-explicit-overflow-before-append',[(DATA+32,3),(DATA+64,2)],-22,
                size=8,cursor=2,position=SIGNED_MAX-4,rw_flags=16)
            yield row('original-shared-cursor-overflow-before-append',[(DATA+32,3),(DATA+64,2)],-22,
                size=8,cursor=SIGNED_MAX-4,position=U64,rw_flags=16)
            yield row('append-clamped-total-boundary',[(DATA+PAGE-3,SIGNED_MAX)],3,
                size=8,cursor=2,position=SIGNED_MAX-RW_MAX,rw_flags=16,data_hole=2)
            yield row('explicit-noappend-sparse-zero-prefix',[(DATA+PAGE,8)],-14,
                size=8,cursor=2,position=64,flags=1,rw_flags=32,data_hole=2,sparse_fault=True)
            yield row('sequential-noappend-sparse-zero-prefix',[(DATA+PAGE,8)],-14,
                size=8,cursor=64,position=U64,flags=1,rw_flags=32,data_hole=2,sparse_fault=True)
            yield row('sequential-append-first-fault-keeps-earlier-cursor',[(DATA+PAGE,8)],-14,
                size=8,cursor=2,position=U64,rw_flags=16,data_hole=2)
            yield row('sequential-ofd-append-first-fault-keeps-earlier-cursor',[(DATA+PAGE,8)],-14,
                size=8,cursor=2,position=U64,flags=1,data_hole=2)
            yield row('explicit-append-partial-keeps-cursor',[(DATA+32,3),(DATA+PAGE,8)],3,
                size=8,cursor=2,position=64,rw_flags=16,data_hole=2)
            yield row('sequential-append-partial-advances-cursor',[(DATA+32,3),(DATA+PAGE,8)],3,
                size=8,cursor=2,position=U64,rw_flags=16,data_hole=2)
            yield row('explicit-noappend-sparse-partial',[(DATA+32,3),(DATA+PAGE,8)],3,
                size=8,cursor=2,position=64,flags=1,rw_flags=32,data_hole=2)
            yield row('sequential-noappend-sparse-partial',[(DATA+32,3),(DATA+PAGE,8)],3,
                size=8,cursor=64,position=U64,flags=1,rw_flags=32,data_hole=2)
            yield row('zero-total-append-keeps-earlier-cursor',[(DATA+PAGE,0)],0,
                size=8,cursor=2,position=U64,rw_flags=16,data_hole=2)
            yield row('zero-total-noappend-no-hole-publication',[(DATA+PAGE,0)],0,
                size=8,cursor=64,position=U64,flags=1,rw_flags=32,data_hole=2)
            yield row('linux-shmem-beyond-resident-4k-capacity',[(DATA+32,3)],3,
                size=8,cursor=2,position=4096,comparison_scope='linux-only-outside-resident-profile')
        else:
            yield row('read-append-flags-leave-explicit-position',[(DATA+32,3)],3,
                size=8,cursor=5,position=2,flags=1,rw_flags=16)
            yield row('read-noappend-flags-leave-explicit-position',[(DATA+32,3)],3,
                size=8,cursor=5,position=2,flags=1,rw_flags=32)
            yield row('read-append-flags-use-selected-cursor',[(DATA+32,3)],3,
                size=8,cursor=2,position=U64,flags=1,rw_flags=16)
            yield row('read-noappend-flags-use-selected-cursor',[(DATA+32,3)],3,
                size=8,cursor=2,position=U64,flags=1,rw_flags=32)
            yield row('low32-minus1-positive-r10-is-eof',[(DATA+32,3)],0,size=8,position=(1<<32)-1)
            yield row('high-full64-offset-eof',[(DATA+32,3)],0,size=8,position=(1<<32)+1)
            yield row('eof-positive-total-still-checks-unknown-flags',[(DATA+PAGE,8)],-95,
                size=8,position=8,rw_flags=512,data_hole=2)
            yield row('eof-positive-total-still-checks-nowait',[(DATA+PAGE,8)],-95,
                size=8,position=8,rw_flags=8,data_hole=2)
            yield row('eof-with-accepted-flags-skips-payload',[(DATA+PAGE,8)],0,
                size=8,position=8,rw_flags=256,data_hole=2)
            yield row('sequential-eof-with-accepted-flags-keeps-cursor',[(DATA+PAGE,8)],0,
                size=8,cursor=8,position=U64,rw_flags=1,data_hole=2)
            yield row('partial-at-file-eof-keeps-explicit-cursor',[(DATA+32,8)],2,size=8,cursor=5,position=6)
            yield row('partial-at-file-eof-advances-sequential-cursor',[(DATA+32,8)],2,size=8,cursor=6,position=U64)

def encode(rows):
    raw=bytearray(struct.pack('<8s4Q',b'PV2REQ01',1,len(rows),INPUT_BYTES,0))
    for r in rows:
        fields=[r['nr'],r.get('fd_kind',0),r.get('offset',0),r.get('count',len(r['vectors'])),r.get('cursor',0),
            r.get('size',2048),r.get('flags',0),r.get('table_hole',0),r.get('data_hole',0),r.get('data_readonly',0),
            r['position'],r.get('position_high',0),r.get('rw_flags',0),r.get('fd_high',0),len(r['vectors'])]
        raw+=struct.pack('<15Q',*fields)+b''.join(struct.pack('<QQ',*v) for v in r['vectors'])+bytes((1024-len(r['vectors']))*16)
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
    sequential=r['position']==(1<<64)-1;position=cursor if sequential else r['position'];flags=r.get('rw_flags',0)&0xffffffff
    append=bool(flags&16 or (r.get('flags',0)&1 and not flags&32))
    if r['nr']==328 and append:position=len(original)
    amount=max(r['expected'],0);left=amount;done=0;parts=[]
    for address,length in r['vectors']:
        count=min(length,left)
        if count:
            if TABLE<=address<=address+count<=TABLE+len(table):target,at=table,address-TABLE
            else:
                assert DATA<=address<=address+count<=DATA+len(data);target,at=data,address-DATA
            if r['nr']==328:parts.append(bytes(target[at:at+count]))
            else:
                assert position+done+count<=len(original)
                target[at:at+count]=original[position+done:position+done+count]
            left-=count;done+=count
        if not left:break
    assert not left
    if amount:
        if r['nr']==328:
            if position>len(file):file.extend(bytes(position-len(file)))
            file[position:position+amount]=b''.join(parts)
        if sequential:cursor=position+amount
    elif r.get('sparse_fault'):
        assert r['nr']==328 and r['expected']==-14 and position>=len(file)
        file.extend(bytes(position-len(file)))
    return bytes(table),bytes(data),bytes(file),cursor

def decode(raw,rows):
    assert raw[:8]==b'PV2OBS01'
    assert struct.unpack_from('<6Q',raw,8)==(1,len(rows),INPUT_BYTES,6*PAGE,3*PAGE,390)
    uts=raw[56:446];uname={n:uts[i*65:(i+1)*65].split(b'\0',1)[0].decode() for i,n in enumerate(('sysname','nodename','release','version','machine','domainname'))}
    at=446;results=[];mismatches=[]
    for index,r in enumerate(rows):
        v=struct.unpack_from('<18Q',raw,at);at+=144
        assert v[:6]==(index,r['nr'],r.get('fd_kind',0),r.get('count',len(r['vectors'])),r.get('cursor',0),r.get('size',2048))
        assert v[6:10]==(r['position'],r.get('position_high',0),r.get('rw_flags',0),r.get('fd_high',0))
        assert v[13:16]==(0x01021994,6*PAGE,3*PAGE)
        value=v[10] if v[10]<(1<<63) else v[10]-(1<<64)
        table=raw[at:at+6*PAGE];at+=6*PAGE;data=raw[at:at+3*PAGE];at+=3*PAGE;content=raw[at:at+v[12]];at+=v[12]
        wt,wd,wf,wcursor=expected(r)
        mode=(1 if r['nr']==327 else 0) if r.get('fd_kind',0)==1 else 2
        checks=dict(result=value==r['expected'],table=table==wt,data=data==wd,file=content==wf,cursor=v[11]==wcursor,
            ofd_flags_unchanged=v[16]==v[17],initial_access_mode=v[16]&3==mode,initial_append=bool(v[16]&1024)==bool(r.get('flags',0)&1))
        row=dict(index=index,label=r['label'],status='PASS' if all(checks.values()) else 'FAIL',result=value,expected_result=r['expected'],
            raw_r10=r['position'],raw_r8=r.get('position_high',0),raw_r9=r.get('rw_flags',0),comparison_scope=r['comparison_scope'],
            cursor=v[11],expected_cursor=wcursor,size=v[12],expected_size=len(wf),filesystem_type=v[13],checks=checks,
            ofd_flags_before=v[16],ofd_flags_after=v[17],
            table_sha256=sha(table),data_sha256=sha(data),file_sha256=sha(content),complete_memory_bytes_compared=9*PAGE)
        results.append(row)
        if row['status']!='PASS':mismatches.append(row)
    assert raw[at:]==b'PV2END01'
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
    report=dict(schema='heptakernel.linux-owned-iovec-v2-reference.v1',status='FAIL',runtime_qualified=False,heptakernel_guest_executions=0,
        native_hia_calls=0,target_linux_release='7.3.4',selected_pinned_reference_controls_qualified=False,
        full_linux_acceptance='HOLD',commands=[],campaigns={},all_sources_tools_and_inputs_reread=False,
        reviewed_repository_parent='128a9cc43aa57d6522d5bf11edc3766a266128a4',
        scope='Selected raw x86-64 preadv2/pwritev2 (327/328) shmem semantics; no whole-kernel parity.',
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
            controls_by_syscall={str(nr):sum(r['nr']==nr for r in rows) for nr in (327,328)},
            linux_only_capacity_controls=sum(r['comparison_scope']=='linux-only-outside-resident-profile' for r in rows))
        checkpoint()
        host,command=run([init],out,'host',input=payload);report['commands'].append(command)
        assert host.returncode==0 and b'HEPTAKERNEL_IOVEC_V2_REFERENCE COMPLETE' in host.stderr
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
            assert machine.returncode==33 and b'HEPTAKERNEL_IOVEC_V2_REFERENCE COMPLETE' in machine.stdout,(board,machine.returncode)
            result=decode(records.read_bytes(),rows);assert result['kernel']['release']==lock['kernel_release']
            result.update(target_kernel_execution=True,records=identity(records));report['campaigns'][board]=result;checkpoint()
        for path,row in report['source_inputs'].items():
            assert identity(path)=={k:row[k] for k in ('path','bytes','sha256')}
            assert identity(row['snapshot']['path'])==row['snapshot']
        for row in (*tools.values(),report['reference_kernel'],report['reference_configuration'],report['reference_build_report'],
                    report['init'],report['inputs'],report['expected_controls'],report['initramfs']):
            assert identity(row['path'])==row
        assert all(report['campaigns'][board]['status']=='PASS' for board in ('pc','q35')),'One or more pinned authored controls differ'
        report['host_reference_matches_pinned_controls']=report['campaigns']['host']['status']=='PASS'
        report.update(status='PASS',selected_pinned_reference_controls_qualified=True,all_sources_tools_and_inputs_reread=True,
            calls_per_execution=len(rows),pinned_kernel_boots=2,pinned_kernel_calls=2*len(rows),host_reference_calls=len(rows),
            complete_memory_bytes_compared=sum(r['complete_memory_bytes_compared'] for r in report['campaigns'].values()))
    except BaseException as error:
        report.update(status='FAIL',selected_pinned_reference_controls_qualified=False,all_sources_tools_and_inputs_reread=False,error=repr(error));raise
    finally:checkpoint()
    print(json.dumps({k:report[k] for k in ('status','calls_per_execution','pinned_kernel_boots','pinned_kernel_calls',
        'host_reference_calls','complete_memory_bytes_compared','selected_pinned_reference_controls_qualified','full_linux_acceptance')}))
if __name__=='__main__':main()
