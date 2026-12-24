#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual shared decimal/hex ordinary output sequence, original local state only."""
from linux_string_native_v1 import C,P,U,MASK,Guard,ROOT,COMPILER_SHA,sha
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import linux_seq_decimal_values_native_v1 as dec
import linux_seq_hex_values_native_v1 as hx
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
OPS=('ull_width','hex_ll','ll','ull')
def graph(comp,d,reverse=False,mutation=None):
    pins={}
    for name in ('native-linux-seq-decimal-values-v1','native-linux-seq-hex-values-v1'):
        for r in json.loads((ROOT/'compatibility'/(name+'-linux-source-lock.json')).read_text())['native_modules']:
            n=r['module'];assert n not in pins or pins[n]==r;pins[n]=r
    rows=[dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n in sorted(pins,reverse=reverse)]
    return build_graph(comp,rows,d,16,7,mutation)
def corpus():
    rng=random.Random(24122507);dels=(b'\0',b':\0',b' -- \0',None)
    for size in range(66):
        for count in sorted({0,size//2,max(0,size-1),size}):
            for i in range(4):
                base=rng.randbytes(size);ops=[(OPS[(i+j)%4],(0,0xf,1<<63,MASK)[(i+j)%4],(0,7,16,0xffffffff)[(size+j)%4],dels[(count+j)%4]) for j in range(4)]
                yield base,count,ops
    for i in range(300):
        size=rng.randrange(256);yield rng.randbytes(size),rng.randrange(size+1),[(OPS[j],rng.getrandbits(64),rng.randrange(32),dels[rng.randrange(4)]) for j in range(4)]
    yield b'\x91'*32,0,[('ull_width',42,4,b'x\0'),('hex_ll',0xaf,2,b':\0'),('ll',1<<63,0,b' \0'),('ull',0,0,b'\0')]
def refs(d):
    hx.cbuild(d);out=[]
    for i in range(3):
        lib=C.CDLL(str(d/f'hex{i}.so'));fns={}
        for op in OPS:
            f=getattr(lib,'seq_put_'+('hex_ll' if op=='hex_ll' else 'decimal_'+op));f.argtypes=[C.POINTER(dec.State),P,C.c_int64 if op=='ll' else U]+([C.c_uint] if op in ('hex_ll','ull_width') else []);f.restype=None;fns[op]=f
        out.append(fns)
    return out
def native_name(n):return 'native_linux_seq_put_'+('hex_ll' if n=='hex_ll' else 'decimal_'+n)+'_v1'
def run(f,original):
    digest=hashlib.sha256();rows=steps=checks=0
    for old,initial,ops in corpus():
        b=WriteGuard(old,True);z=[WriteGuard(old,False) for r in original];states=[dec.State(y.pointer,len(old),0,initial) for y in z];used=initial;native_count=initial;want=old
        try:
            for op,num,width,delimiter in ops:
                null=delimiter is None;g=Guard(b'' if null else delimiter,True);ptr=g.base if null else g.pointer
                try:
                    used,want=(hx.model(want,used,b'' if null else delimiter,num,width,null) if op=='hex_ll' else dec.model(op,want,used,b'' if null else delimiter,num,width,null))
                    got=f[native_name(op)](b.pointer,len(old),ptr,0 if null else len(delimiter),num,dec.config(native_count,width,null));assert got==used;native_count=got;b.check(want)
                    for r,y,s in zip(original,z,states):
                        r[op](C.byref(s),None if null else ptr,C.c_int64(num).value if op=='ll' else num,*([width] if op in ('hex_ll','ull_width') else []));assert s.count==used;y.check(want);checks+=1
                    digest.update(struct.pack('<Q',got)+want);steps+=1
                finally:g.close()
        finally:b.close();[y.close() for y in z]
        rows+=1
    return dict(sequence_rows=rows,native_steps=steps,original_C_comparisons=checks,stream_sha256=digest.hexdigest())
def negative(f,expected):
    b=WriteGuard(b'\x91'*16,True);g=Guard(b':\0',True)
    try:
        rc=f[native_name('ull')](b.pointer,16,g.pointer,2,42,dec.config(0,0,False));assert rc==3
        rc=f[native_name('hex_ll')](b.pointer,16,g.pointer,2,0xaf,dec.config(rc,0,False));assert rc==6;b.check(expected+b'\x91'*10)
    finally:b.close();g.close()
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);c=d/'c';c.mkdir();original=refs(c);graphs=[];runs=[]
        for reverse in (False,True):
            g=d/str(reverse);g.mkdir();f,r=graph(comp,g,reverse);graphs.append(r);runs.append(run(f,original));negative(f,b':42:af')
        assert runs[0]==runs[1];good={r['module']:r['object_sha256'] for r in graphs[0]['modules']};controls={}
        for n,needle,repl,expected in (('linux_num_to_str_v1',b'b_ascii:u64 = const() {"value":48}',b'b_ascii:u64 = const() {"value":49}',b':53:af'),('linux_hex_nibble_pack_v1',b'lower:u64 = const() {"value":87}',b'lower:u64 = const() {"value":88}',b':42:bg')):
            s=(ROOT/'src'/(n+'.hepta')).read_bytes();assert s.count(needle)==1;g=d/n;g.mkdir();f,r=graph(comp,g,mutation={n:s.replace(needle,repl)});negative(f,expected);bad={v['module']:v['object_sha256'] for v in r['modules']};assert [k for k in good if good[k]!=bad[k]]==[n];controls[n]=dict(linked_sha256=r['linked_sha256'],other_objects_unchanged=5)
    report=dict(status='PASS',scope='ordinary supplied decimal and hex numeric sequence with caller-owned bytes and count only',compiler_sha256=COMPILER_SHA,linked_orders=graphs,observations_per_order=runs[0],compiled_shared_provider_controls=controls,production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(runs[0])
if __name__=='__main__':main()
