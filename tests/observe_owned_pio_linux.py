#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe bounded positional I/O semantics on the actual ordinary Linux host.

This executes no HIA code and does not boot the pinned Linux reference. It
records its actual host identity, complete file/user bytes and shared cursors.
"""
from __future__ import annotations
import argparse,ctypes as C,fcntl,hashlib,json,mmap,os,platform,sys
from pathlib import Path

PAGE=4096
MASK=(1<<64)-1
MAX_OFFSET=(1<<63)-1
LIBC=C.CDLL(None,use_errno=True)
LIBC.syscall.restype=C.c_long
LIBC.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
LIBC.mprotect.restype=C.c_int


def digest(data):return hashlib.sha256(data).hexdigest()


def cases():
    rows=[]
    def add(name,nr,location,count,offset,result,*,initial=32,append=False,readonly=False,invalid_fd=False,sparse_fault=False):
        rows.append(dict(name=name,nr=nr,location=location,count=count,offset=offset,
            expected_result=result,initial=initial,append=append,readonly=readonly,
            invalid_fd=invalid_fd,sparse_fault=sparse_fault))
    for nr,operation in ((17,'pread'),(18,'pwrite')):
        add(operation+'-complete',nr,'first',16,3,16)
        add(operation+'-partial-before-none',nr,'boundary',16,3,8)
        add(operation+'-first-byte-none',nr,'none',16,3,-14)
        add(operation+'-zero-count-none',nr,'none',0,3,0)
        add(operation+'-readonly-page',nr,'first',16,3,-14 if nr==17 else 16,readonly=True)
        add(operation+'-negative-offset-before-fd',nr,'null',16,MASK,-22,invalid_fd=True)
        add(operation+'-bad-fd-before-address',nr,'null',16,0,-9,invalid_fd=True)
        add(operation+'-positive-offset-overflow',nr,'first',1,MAX_OFFSET,-22)
    add('pread-eof-before-none',17,'none',16,64,0)
    add('pwrite-sparse-zero-prefix',18,'none',16,64,-14,initial=8,sparse_fault=True)
    add('pwrite-sparse-partial-prefix',18,'boundary',16,64,8,initial=8)
    add('pwrite-append-placement',18,'first',8,0,8,initial=16,append=True)
    add('pwrite-append-partial',18,'boundary',16,0,8,initial=16,append=True)
    add('pwrite-append-zero-prefix',18,'none',16,0,-14,initial=16,append=True)
    add('pwrite-append-offset-overflow',18,'first',1,MAX_OFFSET,-22,initial=16,append=True)
    return rows


def observe(case,output):
    output.mkdir()
    initial=bytes((17+37*i)&255 for i in range(case['initial']))
    before=bytes((0x53+29*i)&255 for i in range(PAGE*2))
    memory=mmap.mmap(-1,PAGE*2,prot=mmap.PROT_READ|mmap.PROT_WRITE)
    memory[:]=before
    owner=(C.c_char*(PAGE*2)).from_buffer(memory);base=C.addressof(owner)
    positions=dict(first=32,boundary=PAGE-8,none=PAGE+32)
    pointer=0 if case['location']=='null' else base+positions[case['location']]
    fd=os.memfd_create('heptakernel-owned-pio-reference',os.MFD_CLOEXEC)
    alias=os.dup(fd)
    try:
        assert os.pwrite(fd,initial,0)==len(initial)
        assert os.lseek(fd,37,os.SEEK_SET)==37
        if case['append']:fcntl.fcntl(fd,fcntl.F_SETFL,fcntl.fcntl(fd,fcntl.F_GETFL)|os.O_APPEND)
        assert LIBC.mprotect(base+PAGE,PAGE,0)==0
        if case['readonly']:assert LIBC.mprotect(base,PAGE,mmap.PROT_READ)==0
        C.set_errno(0)
        raw=LIBC.syscall(C.c_long(case['nr']),C.c_long(-1 if case['invalid_fd'] else fd),
            C.c_void_p(pointer),C.c_ulonglong(case['count']),C.c_ulonglong(case['offset']),C.c_long(0),C.c_long(0))
        error=C.get_errno();result=-error if raw==-1 else int(raw)
        assert LIBC.mprotect(base,PAGE*2,mmap.PROT_READ|mmap.PROT_WRITE)==0
        after=memory[:];file_after=os.pread(fd,os.fstat(fd).st_size,0)
        cursor=os.lseek(fd,0,os.SEEK_CUR);alias_cursor=os.lseek(alias,0,os.SEEK_CUR)
        for name,data in (('user-before.bin',before),('user-after.bin',after),
                          ('file-before.bin',initial),('file-after.bin',file_after)):
            (output/name).write_bytes(data)
        record=dict(case=case,result=result,raw_libc_result=int(raw),errno=error,
            cursor=cursor,alias_cursor=alias_cursor,
            user_before_sha256=digest(before),user_after_sha256=digest(after),
            file_before_sha256=digest(initial),file_after_sha256=digest(file_after),
            user_bytes=len(before),file_before_bytes=len(initial),file_after_bytes=len(file_after))
        (output/'observation.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
        assert result==case['expected_result'],record
        assert cursor==alias_cursor==37,record
        wanted_user=bytearray(before);wanted_file=bytearray(initial)
        position=len(initial) if case['append'] and case['nr']==18 else case['offset']
        if result>0:
            at=positions[case['location']]
            if case['nr']==17:wanted_user[at:at+result]=initial[position:position+result]
            else:
                if position>len(wanted_file):wanted_file.extend(bytes(position-len(wanted_file)))
                if position+result>len(wanted_file):wanted_file.extend(bytes(position+result-len(wanted_file)))
                wanted_file[position:position+result]=before[at:at+result]
        elif case['sparse_fault']:
            assert result==-14 and case['nr']==18 and position>len(wanted_file)
            wanted_file.extend(bytes(position-len(wanted_file)))
        assert after==wanted_user and file_after==wanted_file,record
        record.update(status='PASS',complete_user_and_file_bytes_compared=True,
            original_and_aliased_cursor_preserved=True)
        (output/'observation.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
        return record
    finally:
        LIBC.mprotect(base,PAGE*2,mmap.PROT_READ|mmap.PROT_WRITE)
        os.close(alias);os.close(fd);del owner;memory.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if sys.flags.optimize or not __debug__:raise SystemExit('Linux observation requires assertions')
    assert sys.platform=='linux' and platform.machine()=='x86_64'
    source=Path(__file__).resolve();source_bytes=source.read_bytes()
    report=dict(schema='heptakernel.owned-pio-linux-host-observation.v1',status='FAIL',
        host=dict(system=platform.system(),release=platform.release(),machine=platform.machine(),version=platform.version()),
        source=dict(path=str(source),bytes=len(source_bytes),sha256=digest(source_bytes)),
        executes_hia=False,boots_pinned_linux=False,general_linux_equivalence_claimed=False,
        full_linux_acceptance='HOLD',results=[])
    (output/'source.py').write_bytes(source_bytes)
    try:
        for case in cases():
            report['results'].append(observe(case,output/case['name']))
        assert source.read_bytes()==source_bytes
        report.update(status='PASS',raw_positional_calls=len(report['results']),
            complete_user_bytes_compared=PAGE*2*len(report['results']),
            shared_cursor_observations=2*len(report['results']),sources_reread=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status=report['status'],calls=report['raw_positional_calls'],
        host=report['host'],report=str(output/'report.json'))))


if __name__=='__main__':main()
