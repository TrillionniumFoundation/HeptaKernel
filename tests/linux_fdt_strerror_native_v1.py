#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned numeric error label only; no device tree read, parsing or mutation."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_errname_native_v1 as err
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_fdt_strerror_v1.hepta';BASE=ROOT/'tests/linux_reference/fdt_strerror_locked'
LOCK={'lib/fdt_strerror.c':('9d470b7773c1d5258509506dde64cad6ef10fff9ffca688873dd6234167e3897','8713e3ff4707b98237f922aae7209597cf1ec1e6'),'scripts/dtc/libfdt/fdt_strerror.c':('4a1de9eb7eadefe07cfe53c238785aa9bdd54e5387903c2faa7e42006027c137','d852b77e81e77ef171ddbedcbcfea9d4ed67746c'),'scripts/dtc/libfdt/libfdt.h':('f590bcb2d4fd6bfdd95af31f90aa4967a7a5bef9e9953f01ffb3f587c782ba1b','81aaf7cbae13e1675f7d8d8045f5e191efac6a96')}
def original():return {p:locked(BASE/p,s,b) for p,(s,b) in LOCK.items()}
def table(t):
    raw=t['scripts/dtc/libfdt/fdt_strerror.c'];head=t['scripts/dtc/libfdt/libfdt.h'];codes=dict((n,int(v)) for n,v in re.findall(r'^#define\s+(FDT_ERR_\w+)\s+(\d+)',head,re.M));names=re.findall(r'FDT_ERRTABENT\((FDT_ERR_\w+)\)',raw);q={codes[n]:n.encode() for n in names};assert set(q)==set(range(1,20))
    labels=[v.encode() for v in re.findall(r'return "([^"]+)";',raw)];assert labels==[b'<valid offset/length>',b'<no error>',b'<unknown error>'];q.update({20:labels[0],21:labels[1],0:labels[2]});return q
def gen(q):
    # Reuse ordinary static string word-packing code generator, not the errno semantics.
    template=err.gen(q).decode();suffix=template[template.index('block capacity('):];suffix=suffix.replace('block missing()\n  absent:u64 = const() {"value":18446744073709551615}\n  ret(absent)\n','');suffix=suffix.replace('  c_skip:u64 = select(c_negative,c_zero,c_one)','  c_skip:u64 = const() {"value":0}')
    prefix='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_fdt_strerror_v1)
fn native_linux_fdt_strerror_v1(raw:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(raw:u64,output:mutbuf)
  mask:u64 = const() {"value":4294967295}
  signbit:u64 = const() {"value":2147483648}
  code:u64 = bit.and(raw,mask)
  invalidmin:bool = compare.eq(code,signbit)
  branch invalidmin invalid() classify(output,code)
block classify(cl_output:mutbuf,cl_code:u64)
  cl_mask:u64 = const() {"value":4294967295}
  cl_signbit:u64 = const() {"value":2147483648}
  cl_zero:u64 = const() {"value":0}
  cl_twenty:u64 = const() {"value":20}
  cl_zero_label:u64 = const() {"value":21}
  cl_negative:bool = compare.ge(cl_code,cl_signbit)
  cl_iszero:bool = compare.eq(cl_code,cl_zero)
  cl_inverse:u64 = int.sub.wrap(cl_zero,cl_code)
  cl_magnitude:u64 = bit.and(cl_inverse,cl_mask)
  cl_known:bool = compare.lt(cl_magnitude,cl_twenty)
  cl_negcode:u64 = select(cl_known,cl_magnitude,cl_zero)
  cl_poscode:u64 = select(cl_iszero,cl_zero_label,cl_twenty)
  cl_label:u64 = select(cl_negative,cl_negcode,cl_poscode)
  cl_size:u64 = call(cl_label,cl_zero) {"function":"lookup"}
  jump capacity(cl_output,cl_label,cl_negative,cl_size)
'''
    return (prefix+suffix).encode()
def cbuild(d,t):
    raw=t['scripts/dtc/libfdt/fdt_strerror.c'];head=t['scripts/dtc/libfdt/libfdt.h'];macros='\n'.join(re.findall(r'^#define\s+FDT_ERR_\w+\s+\d+[^\n]*',head,re.M));body=raw[raw.index('struct fdt_errtabent {'):];p=d/'ref.c';p.write_text(macros+'\n'+body);refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'ref{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.fdt_strerror;f.argtypes=[C.c_int];f.restype=P;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,source):
    row=dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)));f,r=build_graph(comp,[row],d,1,0);return f['native_linux_fdt_strerror_v1'],r
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path,nargs='?');p.add_argument('output',type=Path,nargs='?');p.add_argument('--generate',action='store_true');a=p.parse_args();t=original();q=table(t);source=gen(q)
    if a.generate:SRC.write_bytes(source);return
    assert SRC.read_bytes()==source;comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;rng=random.Random(24122508);n=short=invalid=0;labels=set();stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/'c';cd.mkdir();gd=d/'g';gd.mkdir();refs,creport,csha=cbuild(cd,t);f,g=hbuild(comp,gd,source)
        def expected(raw):
            val=C.c_int(raw&0xffffffff).value
            if val==-(1<<31):return None
            return q[20 if val>0 else 21 if val==0 else -val if -val<20 else 0]
        values=list(range(-1024,1025))+[(1<<31)-1,-(1<<31)+1]+[rng.getrandbits(64) for _ in range(4096)]+[(rng.getrandbits(32)<<32)|(i&0xffffffff) for i in range(-22,3)]
        for i,raw in enumerate(values):
            want=expected(raw);assert want is not None;b=WriteGuard(b'\x91'*32,bool(i&1),i%8)
            try:
                got=f(raw&MASK,b.pointer,32);assert got==len(want);out=want+b'\0'+b'\x91'*(31-len(want));b.check(out)
                for r in refs:assert C.string_at(r(C.c_int(raw&0xffffffff).value))==want
                labels.add(want);n+=1;stream.update(struct.pack('<Q',got)+out)
            finally:b.close()
        for raw in [0,1,-1,-20]+list(range(-19,0)):
            want=expected(raw)
            for size in range(len(want)+1):
                b=WriteGuard(b'\x91'*size,True)
                try:assert f(raw&MASK,b.base if not size else b.pointer,size)==INVALID;b.check(b'\x91'*size);short+=1
                finally:b.close()
        for raw in (1<<31,(1<<63)|(1<<31)):
            b=WriteGuard(b'\x91'*32,True)
            try:assert f(raw,b.base,32)==INVALID;b.check(b'\x91'*32);invalid+=1
            finally:b.close()
        md=d/'wrong';md.mkdir();needle=b'cl_twenty:u64 = const() {"value":20}';assert source.count(needle)==1;mf,mr=hbuild(comp,md,source.replace(needle,b'cl_twenty:u64 = const() {"value":19}'));b=WriteGuard(b'\x91'*32,True)
        try:want=q[19];assert mf(1,b.pointer,32)==len(want);b.check(want+b'\0'+b'\x91'*(31-len(want)))
        finally:b.close()
    assert len(labels)==22;report=dict(status='PASS',scope='only caller supplied integer to static label copy; no device tree read/parse/write, no real state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',original_locks={p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},compiler_sha256=COMPILER_SHA,source_sha256=sha(source),original_builds=creport,original_tu_sha256=csha,valid_rows=n,original_c_comparisons=3*n,distinct_labels=len(labels),short_output_no_write=short,original_int_min_outside_defined_C_domain_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_positive_label_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,short,invalid)
if __name__=='__main__':main()
