#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back preadv2/pwritev2 Linux reference originals without executing saved code."""
from __future__ import annotations
import argparse,gzip,hashlib,json,struct,sys,tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Reference readback requires assertions')
PAGE=4096;TABLE=0x40200000;DATA=0x40210000;INPUT_BYTES=16504;CONTROLS=212


def sha(raw):return hashlib.sha256(raw).hexdigest()
def check(raw,row):assert len(raw)==row['bytes'] and sha(raw)==row['sha256']


def expected(control):
    """Reconstruct full expected bytes from authored input and expected count."""
    table=bytearray((0xa5+29*i)&255 for i in range(6*PAGE))
    data=bytearray((0x35+29*i)&255 for i in range(3*PAGE))
    encoded=b''.join(struct.pack('<QQ',*entry) for entry in control['vectors'])
    at=control.get('offset',0);table[at:at+len(encoded)]=encoded
    original=bytes((97+13*i)&255 for i in range(control.get('size',2048)))
    content=bytearray(original);write=control['nr']==328
    sequential=control['position']==(1<<64)-1
    position=control['cursor'] if sequential else control['position']
    flags=control.get('rw_flags',0)&0xffffffff
    if write and (flags&16 or (control.get('flags',0)&1 and not flags&32)):position=len(original)
    amount=max(control['expected'],0);done=0;parts=[]
    for address,length in control['vectors']:
        count=min(length,amount-done)
        if count:
            if TABLE<=address<=address+count<=TABLE+len(table):target,offset=table,address-TABLE
            else:
                assert DATA<=address<=address+count<=DATA+len(data)
                target,offset=data,address-DATA
            if write:parts.append(bytes(target[offset:offset+count]))
            else:
                assert position+done+count<=len(original)
                target[offset:offset+count]=original[position+done:position+done+count]
            done+=count
        if done==amount:break
    assert done==amount
    if write and amount:
        if position>len(content):content.extend(bytes(position-len(content)))
        content[position:position+amount]=b''.join(parts)
    elif control.get('sparse_fault'):content.extend(bytes(position-len(content)))
    cursor=position+amount if sequential and amount else control['cursor']
    return bytes(table),bytes(data),bytes(content),cursor


def verify_input(raw,controls):
    # Only the collector's fifteen operation fields and vector rows are sent.
    assert raw[:40]==struct.pack('<8s4Q',b'PV2REQ01',1,len(controls),INPUT_BYTES,0)
    at=40
    for row in controls:
        fields=(row['nr'],row.get('fd_kind',0),row.get('offset',0),row.get('count',len(row['vectors'])),
            row['cursor'],row.get('size',2048),row.get('flags',0),row.get('table_hole',0),
            row.get('data_hole',0),row.get('data_readonly',0),row['position'],row.get('position_high',0),
            row.get('rw_flags',0),row.get('fd_high',0),len(row['vectors']))
        payload=struct.pack('<15Q',*fields)+b''.join(struct.pack('<QQ',*v) for v in row['vectors'])
        payload+=bytes((1024-len(row['vectors']))*16)
        assert raw[at:at+INPUT_BYTES]==payload;at+=INPUT_BYTES
    assert at==len(raw)


def verify_initramfs(raw,init,inputs):
    content=gzip.decompress(raw);at=0;entries={}
    while True:
        assert content[at:at+6]==b'070701'
        fields=[int(content[at+6+i*8:at+14+i*8],16) for i in range(13)]
        at+=110;name=content[at:at+fields[11]];at=(at+fields[11]+3)&~3
        assert name.endswith(b'\0');name=name[:-1].decode()
        value=content[at:at+fields[6]];at=(at+fields[6]+3)&~3
        if name=='TRAILER!!!':break
        assert name not in entries;entries[name]=value
    assert not any(content[at:])
    assert set(entries)=={'dev','proc','dev/console','init','cases.bin'}
    assert entries['init']==init and entries['cases.bin']==inputs
    assert not entries['dev'] and not entries['proc'] and not entries['dev/console']


def verify_stream(raw,campaign,controls):
    assert raw[:8]==b'PV2OBS01'
    assert struct.unpack_from('<6Q',raw,8)==(1,CONTROLS,INPUT_BYTES,6*PAGE,3*PAGE,390)
    names=('sysname','nodename','release','version','machine','domainname');uts=raw[56:446]
    assert {name:uts[i*65:(i+1)*65].split(b'\0',1)[0].decode() for i,name in enumerate(names)}==campaign['kernel']
    assert campaign['status']=='PASS' and not campaign['mismatches']
    assert campaign['calls']==len(campaign['rows'])==len(controls)==CONTROLS
    assert campaign['complete_memory_bytes_compared']==CONTROLS*9*PAGE
    assert campaign['input_expected_results_serialized'] is False
    at=446
    for index,(row,control) in enumerate(zip(campaign['rows'],controls)):
        values=struct.unpack_from('<18Q',raw,at);at+=144
        assert values[:10]==(index,control['nr'],control.get('fd_kind',0),control.get('count',len(control['vectors'])),
            control['cursor'],control.get('size',2048),control['position'],control.get('position_high',0),
            control.get('rw_flags',0),control.get('fd_high',0))
        result=values[10] if values[10]<(1<<63) else values[10]-(1<<64)
        assert row['index']==index and row['label']==control['label']
        assert result==row['result']==row['expected_result']==control['expected']
        assert row['raw_r10']==values[6] and row['raw_r8']==values[7] and row['raw_r9']==values[8]
        assert row['comparison_scope']==control['comparison_scope']
        wanted=expected(control)
        assert values[11]==row['cursor']==row['expected_cursor']==wanted[3]
        assert values[12]==row['size']==row['expected_size']
        assert values[13:16]==(0x01021994,6*PAGE,3*PAGE) and row['filesystem_type']==0x01021994
        mode=(1 if control['nr']==327 else 0) if control.get('fd_kind',0)==1 else 2
        assert values[16]==values[17]==row['ofd_flags_before']==row['ofd_flags_after']
        assert values[16]&3==mode and bool(values[16]&1024)==bool(control.get('flags',0)&1)
        assert row['status']=='PASS' and set(row['checks'])=={'result','table','data','file','cursor',
            'ofd_flags_unchanged','initial_access_mode','initial_append'}
        assert all(row['checks'].values()) and row['complete_memory_bytes_compared']==9*PAGE
        for i,(name,size) in enumerate((('table',6*PAGE),('data',3*PAGE),('file',values[12]))):
            content=raw[at:at+size];at+=size
            assert len(content)==size and sha(content)==row[name+'_sha256'] and content==wanted[i]
    assert raw[at:]==b'PV2END01'


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--repository',type=Path);args=parser.parse_args()
    base=Path(__file__).resolve().parent;checkpoint=json.loads((base/'report.json').read_bytes())
    assert checkpoint['status']=='PASS' and checkpoint['runtime_qualified'] is False
    assert checkpoint['heptakernel_guest_executions']==checkpoint['native_hia_calls']==0
    assert checkpoint['full_linux_acceptance']=='HOLD' and checkpoint['target_version']=='7.3.4'
    assert checkpoint['host_version']=='6.18.64'
    archive=base/checkpoint['archive']['file'];check(archive.read_bytes(),checkpoint['archive'])
    rawindex=(base/checkpoint['index']['file']).read_bytes();check(rawindex,checkpoint['index'])
    index=json.loads(gzip.decompress(rawindex));original={}
    with tarfile.open(archive,'r:xz') as saved:
        members=saved.getmembers();assert len(members)==len(index)==checkpoint['archived_files']
        assert len({member.name for member in members})==len(members)
        for member in members:
            assert member.isfile() and member.name in index
            assert not member.name.startswith('/') and '..' not in Path(member.name).parts
            raw=saved.extractfile(member).read();check(raw,index[member.name]);original[member.name]=raw
    assert sum(map(len,original.values()))==checkpoint['original_bytes']
    check(original['report.json'],checkpoint['original_report']);run=json.loads(original['report.json'])
    assert run['status']=='PASS' and run['selected_pinned_reference_controls_qualified']
    assert run['all_sources_tools_and_inputs_reread'] and run['source_compilation_and_inputs_before_any_probe']
    assert run['runtime_qualified'] is False and run['native_hia_calls']==run['heptakernel_guest_executions']==0
    assert run['full_linux_acceptance']=='HOLD' and run['calls_per_execution']==checkpoint['controls_per_execution']==CONTROLS
    assert run['pinned_kernel_boots']==checkpoint['target_boots']==2
    assert run['pinned_kernel_calls']==checkpoint['target_iovec_v2_probes']==424
    assert run['host_reference_calls']==checkpoint['host_iovec_v2_probes']==212
    assert run['complete_memory_bytes_compared']==checkpoint['complete_table_and_payload_bytes_compared']==23445504
    assert run['expected_results_in_guest_inputs'] is checkpoint['expected_results_in_guest_inputs'] is False
    assert set(run['campaigns'])=={'host','pc','q35'} and len(run['source_inputs'])==14
    assert run['host_reference_matches_pinned_controls'] is checkpoint['host_reference_matches_pinned_controls'] is True
    assert run['reviewed_repository_parent']==checkpoint['reviewed_repository_parent']=='128a9cc43aa57d6522d5bf11edc3766a266128a4'
    for key in ('reference_sources','reference_kernel','reference_configuration','reference_kernel_archive','controls_by_syscall'):
        assert run[key]==checkpoint[key]
    assert run['reference_kernel']['sha256']=='52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88'
    check(original['external-reference/config'],run['reference_configuration'])
    check(original['external-reference/reference-build-report.json'],run['reference_build_report'])
    built=json.loads(original['external-reference/reference-build-report.json'])
    assert built['status']=='PASS' and built['kernel_release']=='7.3.4'
    assert built['bzImage']['sha256']==run['reference_kernel']['sha256']
    assert built['resolved_config_sha256']==run['reference_configuration']['sha256']
    by_path={row['path']:name for name,row in index.items()};frozen={}
    for path,row in run['source_inputs'].items():
        raw=original[by_path[row['snapshot']['path']]];check(raw,row);check(raw,row['snapshot']);frozen[path]=raw
    locks=[raw for path,raw in frozen.items() if path.endswith('/compatibility/linux-shmem-reference-lock.json')]
    assert len(locks)==1;lock=json.loads(locks[0])
    assert lock['kernel_release']=='7.3.4' and lock['bzImage_sha256']==run['reference_kernel']['sha256']
    assert lock['configuration_sha256']==run['reference_configuration']['sha256']
    for name,identity in run['reference_sources'].items():
        matches=[raw for path,raw in frozen.items() if path.endswith('/'+name+'/identity.json')]
        assert len(matches)==1 and json.loads(matches[0])==identity
        assert identity['version']=='7.3.4' and identity['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
        for row in identity['files']:
            matches=[raw for path,raw in frozen.items() if path.endswith('/'+name+'/'+row['path'])]
            assert len(matches)==1;check(matches[0],row)
    for key in ('init','inputs','expected_controls','initramfs'):check(original[by_path[run[key]['path']]],run[key])
    assert len(run['commands'])==7
    for i,command in enumerate(run['commands']):
        for key in ('stdout','stderr'):check(original[by_path[command[key]['path']]],command[key])
        assert command['returncode']==(33 if i in (5,6) else 0)
    tools=run['tools']
    assert set(tools)=={'gcc','nm','readelf','python','qemu','qemu_binary'}
    assert tools['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
    assert run['commands'][0]['argv']==[tools['qemu']['path'],'--version']
    assert b'10.0.13' in original['qemu-version.stdout']
    collectors=[path for path in frozen if path.endswith('/tests/linux_reference/owned_iovec_v2_init.c')]
    assert len(collectors)==1
    assert run['commands'][1]['argv']==[tools['gcc']['path'],'-std=c11','-Os','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie',
        '-nostdlib','-static','-Wl,--build-id=none','-Wl,-e,_start',collectors[0],'-o',run['init']['path']]
    assert run['commands'][2]['argv']==[tools['nm']['path'],'-u',run['init']['path']]
    assert run['commands'][3]['argv']==[tools['readelf']['path'],'-l',run['init']['path']]
    assert run['commands'][4]['argv']==[run['init']['path']]
    assert not original['undefined.stdout'].strip() and b'INTERP' not in original['program-headers.stdout']
    init=original['init'];assert init[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<H',init,18)[0]==62
    phoff=struct.unpack_from('<Q',init,32)[0];phsize,phnum=struct.unpack_from('<HH',init,54)
    assert phsize==56 and 0<phnum<64
    assert all(struct.unpack_from('<I',init,phoff+i*phsize)[0]!=3 for i in range(phnum))
    for i,board in enumerate(('pc','q35'),5):
        records=run['campaigns'][board]['records']['path']
        assert run['commands'][i]['argv']==[tools['qemu']['path'],'-machine',board,'-cpu','qemu64,la57=off',
            '-m','128M','-smp','1','-accel','tcg','-nodefaults','-display','none','-serial','stdio','-monitor',
            'none','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x4','-chardev','file,id=records,path='+records,
            '-device','isa-debugcon,iobase=0xe8,chardev=records','-kernel',run['reference_kernel']['path'],
            '-initrd',run['initramfs']['path'],'-append','console=ttyS0 panic=-1 rdinit=/init no5lvl']
    for filename in ('host.stderr','linux-pc.stdout','linux-q35.stdout'):
        assert b'HEPTAKERNEL_IOVEC_V2_REFERENCE COMPLETE' in original[filename]
        assert b'HEPTAKERNEL_IOVEC_V2_REFERENCE FAIL' not in original[filename]
    controls=json.loads(original['expected-controls.json']);verify_input(original['cases.bin'],controls)
    verify_initramfs(original['initramfs.cpio.gz'],original['init'],original['cases.bin'])
    assert {str(nr):sum(row['nr']==nr for row in controls) for nr in (327,328)}=={'327':101,'328':111}==run['controls_by_syscall']
    assert sum(row['comparison_scope']=='linux-only-outside-resident-profile' for row in controls)==run['linux_only_capacity_controls']==1
    for name,filename in {'host':'host.stdout','pc':'pc-records.bin','q35':'q35-records.bin'}.items():
        campaign=run['campaigns'][name]
        assert campaign['kernel']['release']==('6.18.64' if name=='host' else '7.3.4')
        assert campaign['target_kernel_execution'] is (name!='host');verify_stream(original[filename],campaign,controls)
        if name!='host':check(original[filename],campaign['records'])
    assert original['host.stdout'][446:]==original['pc-records.bin'][446:]==original['q35-records.bin'][446:]
    assert checkpoint['controlled_observation_streams_byte_identical_after_kernel_identity']
    for path,row in checkpoint['source_files'].items():
        matches=[raw for key,raw in frozen.items() if key.endswith('/'+path)];assert len(matches)==1;check(matches[0],row)
        if args.repository is not None:check((args.repository/path).read_bytes(),row)
    print(json.dumps(dict(status='VERIFIED',original_files=len(original),pinned_kernel_boots=2,pinned_kernel_probes=424,
        host_probes=212,complete_memory_bytes_compared=23445504,complete_expected_bytes_reconstructed=True,
        runtime_qualified=False,full_linux_acceptance='HOLD')))


if __name__=='__main__':main()
