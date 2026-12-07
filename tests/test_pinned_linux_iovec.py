#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual pinned Linux 7.3.4 ramfs readv/writev reference, never a HIA target.

Only input pages/files/ABI arguments enter the VM. Model outputs stay on the
host. Every actual return, full page/file and all live FD attributes are retained.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import vfs_iovec_model as iov
import guest_open_iov_scenario as sequence
BASE=0x600000
LINUX_COMMIT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
QEMU_SHA='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
KERNEL_SHA='501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b'
CONFIG_SHA='97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449'
C_SOURCE=ROOT/'tests/linux_reference/iovec_init.c'
MARKER=b'HEPTAKERNEL_LINUX_IOV '
RECORD_BYTES=12672


def digest(data):return hashlib.sha256(data).hexdigest()
def sha(path):return digest(Path(path).read_bytes())
def command(argv,**kw):return subprocess.run([str(x) for x in argv],capture_output=True,check=True,timeout=40,**kw)
def git(root,*args):return command(['git','-C',root,*args]).stdout

def json_bytes(value):
    if isinstance(value,bytes):return {'bytes_hex':value.hex()}
    raise TypeError(type(value).__name__)


def fd_expectations(model):
    rows=[]
    for _,obj,clo in model.fds:
        if obj is None:rows.append(None)
        else:
            desc=model.ofds[obj]
            rows.append(dict(cursor=desc[2],cloexec=int(clo),status_mask=(desc[3]-1)|desc[4]))
    return rows


def export_inputs(output):
    specs=iov.cases();selected=[(i,s) for i,s in enumerate(specs) if s.get('oracle',True)]
    assert len(specs)==95 and len(selected)==82 and sequence.LINUX_PREFIX==87
    packed=bytearray(struct.pack('<8sQQ',b'HIOV734I',82,87));expected=[]
    for index,spec in selected:
        before=iov.initial(spec);model=deepcopy(before)
        page,pointer,count=iov.materialize(spec,BASE)
        result,after_page=iov.operate(model,spec['op'],spec.get('fd',0),page,pointer,count,BASE)
        fields=(index,spec['op'],spec.get('fd',0),pointer,count,spec.get('cursor',0),before.inodes[0][1],
                spec.get('mode',3),spec.get('flags',0))
        packed+=struct.pack('<9Q',*(v&iov.U64 for v in fields))+page+bytes(before.inodes[0][2])
        expected.append(dict(kind=1,index=index,name=spec['name'],spec=spec,nr=19+spec['op'],
            arguments=[spec.get('fd',0)&iov.U64,pointer,count&iov.U64],result=result,
            initial_file_hex=bytes(before.inodes[0][2][:before.inodes[0][1]]).hex(),
            initial_cursor=spec.get('cursor',0),initial_size=before.inodes[0][1],
            user_before_hex=page.hex(),user_after_hex=after_page.hex(),cursor=model.ofds[0][2],
            file_hex=[bytes(model.inodes[0][2][:model.inodes[0][1]]).hex(), ''],fds=fd_expectations(model)))
    model=sequence.Model()
    for index,original in enumerate(sequence.SCENARIO[:sequence.LINUX_PREFIX]):
        row=deepcopy(original)
        if row['kind']=='iov':
            row['vectors']=[(iov.rel(iov.PAGE) if address==0x700000 else address,length)
                            for address,length in row.get('vectors',())]
        page=sequence.before_page(row,BASE)
        result,model,after_page=sequence.advance(model,row,page,BASE)
        nr,a1,a2,a3=sequence.abi(row,BASE)
        packed+=struct.pack('<5Q',*(v&iov.U64 for v in (index,nr,a1,a2,a3)))+page
        expected.append(dict(kind=2,index=index,name=row['name'],spec=row,nr=nr,
            arguments=[v&iov.U64 for v in (a1,a2,a3)],result=result,
            user_before_hex=page.hex(),user_after_hex=after_page.hex(),
            file_hex=[bytes(inode[2][:inode[1]]).hex() for inode in model.inodes],fds=fd_expectations(model)))
    assert len(expected)==169
    metadata=dict(directed_total=95,directed_included=82,mixed_prefix=87,mixed_total=len(sequence.SCENARIO),
        directed_excluded=[dict(index=i,name=s['name']) for i,s in enumerate(specs) if not s.get('oracle',True)],
        mixed_excluded=list(range(sequence.LINUX_PREFIX,len(sequence.SCENARIO))),base=BASE,
        mixed_unavailable_pointer_translation='0x700000 becomes the real PROT_NONE page at BASE+4096',
        expected=expected)
    (output/'inputs.bin').write_bytes(packed)
    (output/'expected.json.gz').write_bytes(gzip.compress(json.dumps(metadata,default=json_bytes,sort_keys=True).encode(),mtime=0))
    return metadata


def newc(entries):
    out=bytearray()
    for inode,(name,mode,body,major,minor) in enumerate(entries+[('TRAILER!!!',0,b'',0,0)],1):
        encoded=name.encode()+b'\0'
        fields=[inode,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(body),0,0,major,minor,len(encoded),0]
        out+=b'070701'+b''.join(f'{n:08x}'.encode() for n in fields)+encoded
        out+=bytes(-len(out)%4);out+=body;out+=bytes(-len(out)%4)
    return bytes(out+bytes(-len(out)%512))


def build_init(output):
    cc=Path(shutil.which('gcc')).resolve();init=output/'init'
    argv=[cc,'-std=c11','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie','-nostdlib','-static',
        '-Wl,--build-id=none','-Wl,-e,_start',C_SOURCE,'-o',init]
    p=command(argv);(output/'compile.stdout').write_bytes(p.stdout);(output/'compile.stderr').write_bytes(p.stderr)
    assert not command(['nm','-u',init]).stdout.strip()
    assert b'INTERP' not in command(['readelf','-l',init]).stdout
    guard=subprocess.run([str(init)],capture_output=True)
    assert guard.returncode==78 and not guard.stdout and not guard.stderr
    entries=[('dev',stat.S_IFDIR|0o755,b'',0,0),('dev/console',stat.S_IFCHR|0o600,b'',5,1),
        ('sequence',stat.S_IFDIR|0o755,b'',0,0),('init',stat.S_IFREG|0o755,init.read_bytes(),0,0),
        ('inputs.bin',stat.S_IFREG|0o400,(output/'inputs.bin').read_bytes(),0,0)]
    initrd=output/'initramfs.cpio.gz';initrd.write_bytes(gzip.compress(newc(entries),mtime=0))
    return initrd,dict(command=[str(x) for x in argv],cc_sha256=sha(cc),init_sha256=sha(init),
        initramfs_sha256=sha(initrd),host_guard_exit=78)


def signed(value):return value if value<1<<63 else value-(1<<64)


def check_original(raw,metadata):
    assert raw[:8]==b'LIOV734\0'
    assert struct.unpack_from('<4Q',raw,8)==(1,82,87,RECORD_BYTES)
    complete=len(raw)>=56 and raw[-16:-8]==b'LIOVDONE'
    count=min((len(raw)-40)//RECORD_BYTES,169)
    observations=[];failures=[];fd_map={}
    for order,wanted in enumerate(metadata['expected'][:count]):
        offset=40+order*RECORD_BYTES;chunk=raw[offset:offset+RECORD_BYTES]
        words=struct.unpack_from('<48Q',chunk)
        kind,index,nr,logical,actual,pointer,nvec=words[:7]
        actual_result,normalized,cursor=(signed(v) for v in words[7:10]);lengths=words[10:12]
        attrs=[tuple(signed(x) for x in words[16+4*i:20+4*i]) for i in range(8)]
        page=chunk[384:4480];files=[chunk[4480:8576],chunk[8576:12672]]
        problems=[]
        if (kind,index,nr,logical,pointer,nvec)!=(wanted['kind'],wanted['index'],wanted['nr'],*wanted['arguments']):problems.append('original-ABI')
        if normalized!=wanted['result']:problems.append('result')
        if kind==1:
            actual_open=signed(words[14]);wanted_fd=actual_open|(logical&0xffffffff00000000) if logical&0xffffffff==0 else iov.U64
            if actual!=wanted_fd:problems.append('actual-fd-argument')
            if words[12]!=wanted['initial_size'] or words[13]!=wanted['initial_cursor']:problems.append('setup-write-or-seek')
            if actual_result!=normalized:problems.append('directed-normalization')
            if cursor!=wanted['cursor']:problems.append('cursor')
            if attrs[0][0]!=actual_open:problems.append('directed-descriptor')
        else:
            argfd=-100 if nr==257 else fd_map.get(logical&0xffffffff,-1)
            if argfd>=0:argfd|=logical&0xffffffff00000000
            if actual!=(argfd&iov.U64):problems.append('actual-fd-argument')
            if nr in (257,32) and actual_result>=0:
                slot=next((i for i in range(8) if i not in fd_map),None)
                if normalized!=slot:problems.append('logical-fd-allocation')
                if slot is not None:fd_map[slot]=actual_result
            elif actual_result!=normalized:problems.append('unexpected-normalization')
            if nr==3 and actual_result==0:fd_map.pop(logical&0xffffffff,None)
        if page!=bytes.fromhex(wanted['user_after_hex']):problems.append('full-user-page')
        for which in range(2):
            expected_file=bytes.fromhex(wanted['file_hex'][which])
            if lengths[which]!=len(expected_file) or files[which]!=expected_file+bytes(4096-len(expected_file)):
                problems.append('full-file-'+str(which))
        for logical_fd,expected_fd in enumerate(wanted['fds']):
            a_fd,a_cursor,a_clo,a_flags=attrs[logical_fd]
            if expected_fd is None:
                if attrs[logical_fd]!=(-1,-1,-1,-1):problems.append('unexpected-live-fd-'+str(logical_fd))
            else:
                if a_fd<0 or (kind==2 and fd_map.get(logical_fd)!=a_fd) or a_cursor!=expected_fd['cursor'] or a_clo!=expected_fd['cloexec'] or a_flags&1027!=expected_fd['status_mask']:
                    problems.append('live-fd-state-'+str(logical_fd))
        row=dict(order=order,kind=kind,index=index,name=wanted['name'],syscall=nr,
            original_arguments=[actual,pointer,nvec],raw_result=actual_result,normalized_result=normalized,
            expected_result=wanted['result'],cursor=cursor,file_lengths=lengths,
            file_sha256=[digest(f[:n]) for f,n in zip(files,lengths)],user_sha256=digest(page),
            live_fd_observations=attrs,full_file_and_page_equal=not any(p.startswith('full-') for p in problems),
            status='FAIL' if problems else 'PASS',mismatches=problems)
        observations.append(row)
        if problems:failures.append(dict(order=order,name=wanted['name'],mismatches=problems,
            raw_result=actual_result,expected_result=wanted['result']))
    structural=complete and count==169 and len(raw)==40+169*RECORD_BYTES+16 and struct.unpack_from('<Q',raw,len(raw)-8)[0]==169
    return dict(observations=observations,failures=failures,complete_original_stream=structural,
        raw_sha256=digest(raw),raw_bytes=len(raw),directed_records=sum(r['kind']==1 for r in observations),
        mixed_records=sum(r['kind']==2 for r in observations),matching_records=sum(r['status']=='PASS' for r in observations))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--linux-root',required=True,type=Path);ap.add_argument('--kernel-build',required=True,type=Path)
    ap.add_argument('--qemu',required=True,type=Path);ap.add_argument('--qemu-binary',required=True,type=Path)
    ap.add_argument('--output',required=True,type=Path);ap.add_argument('--archive',required=True,type=Path)
    ap.add_argument('--board',action='append',choices=('pc','q35'))
    args=ap.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.pinned-linux-iovec.v1',status='FAIL',full_linux_acceptance='HOLD',
        reference_only=True,backend='initramfs-ramfs',memfd_or_tmpfs_equivalence=False,
        actual_kernel='7.3.4',candidate='6cae234277f3614f6ffb2d42eeffaf5c824d9734',runs=[])
    dependencies=[C_SOURCE,Path(__file__).resolve(),ROOT/'tests/vfs_iovec_model.py',ROOT/'tests/guest_open_iov_scenario.py',
        ROOT/'tests/test_vfs_iovec_native.py',ROOT/'tests/test_guest_open_iov.py',ROOT/'tests/test_guest_open_native.py',
        ROOT/'tests/test_guest_open_seek_native.py',ROOT/'tests/test_guest_pio_native.py',ROOT/'tests/test_guest_io_native.py',
        ROOT/'src/vfs_iovec.hepta',ROOT/'compatibility/linux-source-lock.json']
    # Include every project module actually imported by the expectation models.
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.suffix=='.py' and path.is_relative_to(ROOT):dependencies.append(path)
    dependencies=sorted(set(dependencies))
    frozen={str(p.relative_to(ROOT)):sha(p) for p in dependencies};report['frozen_sources']=frozen
    def save():(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    try:
        assert git(args.linux_root,'rev-parse','HEAD').decode().strip()==LINUX_COMMIT
        table_bytes=git(args.linux_root,'show',LINUX_COMMIT+':arch/x86/entry/syscalls/syscall_64.tbl')
        table={f[2]:int(f[0]) for line in table_bytes.decode().splitlines()
            if len(f:=line.split())>=3 and f[0].isdigit() and f[1] in ('64','common')}
        numbers=dict(read=0,write=1,close=3,lseek=8,mmap=9,mprotect=10,munmap=11,readv=19,writev=20,
            dup=32,dup2=33,pause=34,getpid=39,exit=60,uname=63,fcntl=72,chdir=80,statfs=137,ioperm=173,openat=257,memfd_create=319)
        assert all(table[k]==v for k,v in numbers.items())
        report.update(linux_commit=LINUX_COMMIT,linux_tree=git(args.linux_root,'rev-parse','HEAD^{tree}').decode().strip(),
            syscall_numbers=numbers,syscall_table_sha256=digest(table_bytes))
        (out/'syscall_64.tbl').write_bytes(table_bytes)
        kernel=args.kernel_build/'arch/x86/boot/bzImage';config=args.kernel_build/'.config'
        assert sha(kernel)==KERNEL_SHA and sha(config)==CONFIG_SHA and sha(args.qemu_binary)==QEMU_SHA
        report['frozen_executables']={str(p.resolve()):sha(p) for p in (kernel,config,args.qemu,args.qemu_binary)}
        report['reference_config']={'CONFIG_SHMEM':False,'CONFIG_MEMFD_CREATE':False,'CONFIG_MMU':True}
        config_text=config.read_text()
        assert all(s in config_text for s in ('# CONFIG_SHMEM is not set','# CONFIG_MEMFD_CREATE is not set','CONFIG_MMU=y'))
        (out/'kernel.config').write_bytes(config.read_bytes())
        metadata=export_inputs(out)
        report['input_export']={k:v for k,v in metadata.items() if k!='expected'}
        report['input_sha256']=sha(out/'inputs.bin');report['expected_sha256']=sha(out/'expected.json.gz')
        initrd,report['init']=build_init(out)
        for board in args.board or ('pc','q35'):
            raw=out/(board+'.records.bin');stdout=out/(board+'.stdout');stderr=out/(board+'.stderr')
            argv=[str(args.qemu),'-machine',board,'-cpu','qemu64','-m','128M','-smp','1','-accel','tcg',
                '-nodefaults','-display','none','-serial','stdio','-monitor','none','-no-reboot',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x4','-chardev','file,id=records,path='+str(raw),
                '-device','isa-debugcon,iobase=0xe8,chardev=records','-kernel',str(kernel),'-initrd',str(initrd),
                '-append','console=ttyS0 panic=-1 rdinit=/init']
            row=dict(board=board,status='FAIL',command=argv);report['runs'].append(row);save()
            started=time.monotonic()
            try:
                p=subprocess.run(argv,capture_output=True,timeout=55)
                stdout.write_bytes(p.stdout);stderr.write_bytes(p.stderr);row['exit']=p.returncode
                guest=[json.loads(line.split(MARKER,1)[1]) for line in p.stdout.splitlines() if MARKER in line]
                row['guest_observations']=guest
                if raw.exists():row.update(check_original(raw.read_bytes(),metadata))
                setup={v['name']:v['result'] for v in guest if v.get('kind')=='setup'}
                assert setup['memfd_create-feature']==-38 and setup['statfs-root-f_type']==0x858458f6
                assert setup['mmap-private-anonymous']==BASE-iov.PAGE
                assert setup['mprotect-leading-PROT_NONE']==setup['mprotect-trailing-PROT_NONE']==0
                assert p.returncode==33 and row['complete_original_stream'] and not row['failures']
                assert guest[-1]==dict(kind='summary',status='COMPLETE',directed=82,mixed=87,records=169)
                # Mutate retained copies only, never inputs or running subjects.
                original=raw.read_bytes();controls={}
                for name,where in (('raw-result',40+56),('cursor',40+72),('user-page',40+384+768),
                                   ('file-byte',40+4480),('fd-cloexec',40+144)):
                    altered=bytearray(original);altered[where]^=1
                    checked=check_original(bytes(altered),metadata)
                    assert checked['failures'],name
                    controls[name]=checked['failures'][0]
                truncated=check_original(original[:-8],metadata)
                assert not truncated['complete_original_stream']
                controls['missing-footer']='rejected incomplete original stream'
                assert raw.read_bytes()==original
                row['retained_copy_checker_controls']=controls
                row['status']='PASS'
            except subprocess.TimeoutExpired as exc:
                stdout.write_bytes(exc.stdout or b'');stderr.write_bytes(exc.stderr or b'');row['error']='QEMU timeout is a failure'
                if raw.exists():row.update(check_original(raw.read_bytes(),metadata))
            except Exception as exc:row['error']=repr(exc)
            row['seconds']=time.monotonic()-started;save()
            print(board,row['status'],row.get('exit'),row.get('matching_records'),row.get('failures',[])[:4],row.get('error'),flush=True)
        assert all(row['status']=='PASS' for row in report['runs'])
        assert {str(p.relative_to(ROOT)):sha(p) for p in dependencies}==frozen
        assert all(sha(p)==h for p,h in report['frozen_executables'].items())
        report.update(status='PASS',inputs_reread_unchanged=True)
    except Exception as exc:report['error']=repr(exc)
    finally:
        save()
        args.archive.parent.mkdir(parents=True,exist_ok=True)
        with tarfile.open(args.archive,'w:xz',preset=6) as tar:
            tar.add(out,arcname=out.name)
            for path in dependencies:tar.add(path,arcname='source/'+str(path.relative_to(ROOT)))
        print('originals archived',str(args.archive),args.archive.stat().st_size,sha(args.archive),flush=True)
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
