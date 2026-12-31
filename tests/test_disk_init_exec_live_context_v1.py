#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the read-only context boundary on explicit synthetic owned buffers.

These fixtures test equality and refusal order. They are not a claim of real
ELF preparation, PMM ownership, lease handoff or a live exec transaction.
"""
from __future__ import annotations
import argparse, ctypes as C, hashlib, json, mmap, os, struct, subprocess, sys, traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native live-context checks require assertions')
U64=(1<<64)-1
EXPORT='native_disk_init_exec_live_context_v1'
CONTEXT=122880
WORK=522800
PACKET=132096
BEFORE=276416
AFTER=399296
KEEP=((0,70112),(70880,79112),(79136,119040),(119104,122880))
ALLOWED=((70112,70880),(79112,79136),(119040,119104))
def sha(raw):return hashlib.sha256(raw).hexdigest()
def ident(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def word(raw,at,value):struct.pack_into('<Q',raw,at,value)
def header():
    rows={0:int.from_bytes(b'HKXRS001','little'),8:1,16:6,24:4096,64:1,72:3,80:0xc01000,88:0x4000000,96:1,
          20480:int.from_bytes(b'HKXFB001','little'),20488:1,20496:57344,20504:390704,20512:20480,
          20528:6,20536:4096,20544:1,20552:0,20560:0,20704:1,
          57344:int.from_bytes(b'HKXTC001','little'),57352:1,57360:7,57368:0,57376:0,57384:0,
          57392:U64,57400:0}
    for at,val in {0:int.from_bytes(b'HKEXCP01','little'),8:1,16:390704,24:CONTEXT,32:160,40:65440,
                   96:0,104:0,112:0,120:0,128:0,136:0,144:0,152:7}.items():rows[PACKET+at]=val
    return rows
def fixtures():
    old=bytes(((i*29+(i>>7)*11+17)&255) for i in range(CONTEXT))
    after=bytearray(old)
    for start,end in ALLOWED:
        for i in range(start,end):after[i]^=0x6d
    newmeta=bytes(v^0xa7 for v in old[4096:8192])
    live=bytearray(old);live[4096:8192]=newmeta
    work=bytearray(WORK)
    work[BEFORE:BEFORE+CONTEXT]=old;work[AFTER:AFTER+CONTEXT]=after
    for a in (12288,49152):work[a:a+4096]=old[4096:8192]
    for a in (16384,53248):work[a:a+4096]=newmeta
    for at,val in header().items():word(work,at,val)
    return bytes(live),bytes(work)
def reference(status,context,work,cl,wl):
    if (cl,wl)!=(CONTEXT,WORK):return (-22)&U64
    if status:return status if status>>63 else (-71)&U64
    if int.from_bytes(work[96:104],'little')!=1:return (-16)&U64
    if any(int.from_bytes(work[p:p+8],'little')!=v for p,v in header().items()):return (-5)&U64
    if work[12288:16384]!=work[BEFORE+4096:BEFORE+8192] or work[12288:16384]!=work[49152:53248] or work[16384:20480]!=work[53248:57344]:return (-5)&U64
    if any(work[BEFORE+a:BEFORE+b]!=work[AFTER+a:AFTER+b] for a,b in KEEP):return (-5)&U64
    expected=bytearray(work[BEFORE:BEFORE+CONTEXT]);expected[4096:8192]=work[16384:20480]
    return 0 if context[:CONTEXT]==expected else (-11)&U64
class Owned:
    def __init__(self,size):
        self.size=size;self.extent=((size+64+4095)//4096)*4096
        self.map=mmap.mmap(-1,self.extent,prot=mmap.PROT_READ|mmap.PROT_WRITE)
        self.anchor=(C.c_ubyte*self.extent).from_buffer(self.map)
        self.base=C.addressof(self.anchor);self.address=self.base+32
        self.libc=C.CDLL(None,use_errno=True);self.libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];self.libc.mprotect.restype=C.c_int
    def protection(self,mode):
        assert self.libc.mprotect(self.base,self.extent,mode)==0,C.get_errno()
    def write(self,raw):
        assert len(raw)==self.size
        self.protection(3);C.memset(self.base,0xa5,self.extent);C.memmove(self.address,raw,self.size);self.protection(1)
    def read(self):return C.string_at(self.address,self.size)
    def guards(self):
        assert C.string_at(self.base,32)==b'\xa5'*32
        assert C.string_at(self.address+self.size,self.extent-32-self.size)==b'\xa5'*(self.extent-32-self.size)
def execute(library,output):
    lib=C.CDLL(str(library));fn=getattr(lib,EXPORT)
    fn.argtypes=[C.c_uint64,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64];fn.restype=C.c_uint64
    live,work=fixtures()
    for name,data in [('synthetic-context.bin',live),('synthetic-workspace.bin',work)]: (output/name).write_bytes(data)
    co,wo=Owned(CONTEXT+1),Owned(WORK+1)
    rows=[];result=dict(status='FAIL',native_subject_calls=0,native_call_count_known=True,cases=rows,
       synthetic_context_boundary_fixtures=True,full_prepare_or_pmm_executions=0,guest_executions=0,
       hardware_publications=0,read_only_mprotect_on_every_normal_call=True)
    def case(name,status=0,ops=(),cl=CONTEXT,wl=WORK,unreadable=False):
        c=bytearray(live);w=bytearray(work)
        for root,at,value in ops:(c if root=='context' else w)[at]^=value
        expected=reference(status,c,w,cl,wl)
        c=bytes(c)+b'\x91';w=bytes(w)+b'\x92';co.write(c);wo.write(w)
        row=dict(name=name,status_argument=status,context_length=cl,workspace_length=wl,
          operations=list(ops),expected=expected,unreadable_status_control=unreadable,
          input_context_sha256=sha(c),input_workspace_sha256=sha(w),native_call_started=True)
        rows.append(row)
        (output/'pending-case.json').write_text(json.dumps(row,sort_keys=True)+'\n')
        if unreadable:co.protection(0);wo.protection(0)
        actual=int(fn(status,co.address,cl,wo.address,wl));result['native_subject_calls']+=1
        if unreadable:co.protection(1);wo.protection(1)
        ac,aw=co.read(),wo.read();co.guards();wo.guards()
        row.update(actual=actual,context_after_sha256=sha(ac),workspace_after_sha256=sha(aw))
        assert ac==c and aw==w,(name,'read-only roots modified')
        assert actual==expected,(name,actual,expected)
        row['status']='PASS'
    try:
        case('synthetic-current-pmm-is-accepted')
        rollback=[('context',i,0xa7) for i in range(4096,8192)]
        case('old-pmm-snapshot-is-stale',ops=rollback)
        for status in (U64,U64-4,U64-10,1<<63,(1<<63)+0x12345678,(-1<<32)&U64,1,32,1<<32,(1<<63)-1):
            case('current-status-'+str(status),status,unreadable=True)
        for cl,wl in [(0,WORK),(CONTEXT-1,WORK),(CONTEXT+1,WORK),(CONTEXT,0),(CONTEXT,WORK-1),(CONTEXT,WORK+1)]:
            for status in (0,U64,1):case('shape-'+str(cl)+'-'+str(wl)+'-'+str(status),status,cl=cl,wl=wl,unreadable=True)
        for at in header():
            for lane in (0,7):case('header-byte-'+str(at+lane),ops=[('workspace',at+lane,1)])
        for stage in (0,2,255):
            case('lease-phase-'+str(stage),ops=[('workspace',96,1^stage)])
        points=set(range(0,CONTEXT,251))
        for b in (0,4096,8192,70112,70880,79112,79136,119040,119104,CONTEXT):
            points.update(x for x in range(b-8,b+8) if 0<=x<CONTEXT)
        for at in sorted(points):case('live-byte-'+str(at),ops=[('context',at,1)])
        for base in (12288,16384,49152,53248,BEFORE+4096):
            for at in (0,1,7,8,2047,2048,4088,4095):
                case('snapshot-byte-'+str(base+at),ops=[('workspace',base+at,1)])
        for a,b in KEEP:
            for at in sorted({a,a+1,a+7,a+8,(a+b)//2,b-8,b-1}):
                case('forbidden-staged-byte-'+str(at),ops=[('workspace',AFTER+at,1)])
        for a,b in ALLOWED:
            for at in sorted({a,a+1,a+7,(a+b)//2,b-8,b-1}):
                case('allowed-private-staged-byte-'+str(at),ops=[('workspace',AFTER+at,1)])
        case('original-fixture-reuse')
        result['status']='PASS'
    except BaseException as e:result.update(error=repr(e),traceback=traceback.format_exc())
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--library',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);library=a.library.resolve(strict=True)
    report=dict(schema='heptakernel.exec-live-context-native.v1',status='FAIL',library=ident(library),test_driver=ident(__file__),
       native_call_count_known=False,hia_compiler_invocations=0,guest_executions=0,hardware_publications=0,
       default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    args=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--worker',str(library),str(out)]
    report['worker']=dict(argv=args,timeout_seconds=240,exit_code=None)
    try:
        proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:stdout,stderr=proc.communicate(timeout=240)
        except subprocess.TimeoutExpired:proc.kill();stdout,stderr=proc.communicate();report['worker']['timed_out']=True
        report['worker']['exit_code']=proc.returncode
        for name,raw in [('stdout',stdout),('stderr',stderr)]:
            q=out/('worker.'+name);q.write_bytes(raw);report['worker'][name]=ident(q)
        if stdout:
            report['execution']=json.loads(stdout);report['native_call_count_known']=report['execution']['native_call_count_known']
            report['native_subject_calls']=report['execution']['native_subject_calls']
        assert proc.returncode==0 and not report['worker'].get('timed_out')
        assert report['execution']['status']=='PASS'
        assert ident(library)==report['library'] and ident(__file__)==report['test_driver']
        report['status']='PASS'
    except BaseException as e:report['error']=repr(e)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],native_subject_calls=report.get('native_subject_calls'),report=str(out/'report.json'))))
    return 0 if report['status']=='PASS' else 1
if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--worker':
        result=execute(Path(sys.argv[2]),Path(sys.argv[3]));print(json.dumps(result,sort_keys=True));sys.exit(0 if result['status']=='PASS' else 1)
    sys.exit(main())
