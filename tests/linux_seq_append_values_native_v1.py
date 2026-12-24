#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original local count append/pad ordinary supplied byte profile, not real seq_file."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run,extract
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_seq_decimal_values_native_v1 as dec
import linux_string_native_v1 as strings
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_seq_append_values_v1.hepta'
class State(C.Structure):_fields_=[('buf',P),('size',U),('from_',U),('count',U),('pad_until',U)]
def cbuild(d):
    raw=locked(dec.BASE/'fs/seq_file.c',*dec.LOCK['fs/seq_file.c']);head=locked(dec.BASE/'include/linux/seq_file.h',*dec.LOCK['include/linux/seq_file.h']);st=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB);prefix=head[head.index('struct seq_file {'):head.index('\tloff_t index;')]+'};\n'
    def get(s,sig):a=s.index(sig);return s[a:s.index('\n}',a)+2]
    defs=[get(raw,s) for s in ('static void seq_set_overflow(','void seq_putc(','int seq_write(','void __seq_puts(','void seq_pad(')];p=d/'original.c';p.write_text('#include <stddef.h>\n#include <stdint.h>\n#define memcpy original_memcpy\n#define memset original_memset\n#define strlen original_strlen\n'+prefix+'\n'+get(st,'size_t strlen(')+'\n'+extract(st,'memcpy')+'\n'+extract(st,'memset')+'\n'+'\n'.join(defs));refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'ref{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));fns={}
        for n,args,ret in (('putc',[C.c_byte],None),('write',[P,U],C.c_int),('puts',[P],None),('pad',[C.c_byte],None)):
            f=getattr(lib,'__seq_puts' if n=='puts' else 'seq_'+n);f.argtypes=[C.POINTER(State)]+args;f.restype=ret;fns[n]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();pins=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v5.json').read_text())['selected_modules'];p=next(r for r in pins if r['module']=='linux_string_cstr_v1');provider=(ROOT/'src/linux_string_cstr_v1.hepta').read_bytes();needle=b'compare.eq';# compile wrong original strict write capacity in new object, not provider
    target=b'c_room:bool = compare.lt(c_end,c_size)';assert source.count(target)==1
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(p,source=provider)];f,g=build_graph(comp,rows,d,8,1,{SRC.stem:source.replace(target,b'c_room:bool = compare.le(c_end,c_size)')} if wrong else None);return {n:f['native_linux_seq_'+n+'_values_v1'] for n in ('putc','write','puts','pad')},g

def model(old,count,op,data,num,pad):
    size=len(old);out=bytearray(old);status=0
    if op=='write' or op=='puts':
        length=num if op=='write' else data.index(0)
        if count+length>=size:count=size;status=-1
        else:out[count:count+length]=data[:length];count+=length
    else:
        if op=='pad' and pad>count:
            if pad>size:return size,old,0
            out[count:pad]=b' '*(pad-count);count=pad
        if count<size and (op=='putc' or num&255):out[count]=num&255;count+=1
    return count,bytes(out),status

def corpus():
    rng=random.Random(24122514)
    for size in range(65):
        data=b'abcdefghijklmnopqrstuvwxyz\0'
        for count in sorted({0,size//2,max(0,size-1),size}):
            old=rng.randbytes(size)
            for num in (0,1,0x80,0xff,0x100):yield old,count,'putc',b'',num,0,True,0
            for n in (0,1,2,7,len(data),size-count,size-count+1):
                d=rng.randbytes(n);yield old,count,'write',d,n,0,True,0
            for text in (b'\0',b':\0',b'hello\0',b'\xff\0tail',data):yield old,count,'puts',text,0,0,True,0
            for pad in sorted({0,count,max(0,count-1),count+1,size,size+1}):
                for num in (0,1,0xff):yield old,count,'pad',b'',num,pad,True,0
    for i in range(1500):
        size=rng.randrange(128);count=rng.randrange(size+1);op=('putc','write','puts','pad')[i%4];n=rng.randrange(128);data=rng.randbytes(n)+(b'\0' if op=='puts' else b'');yield rng.randbytes(size),count,op,data,n,rng.randrange(128),bool(i&1),i%8
    for size in (0,65536):
        for count in (0,size):
            for pad in (0,65535,65536):yield b'\x91'*size,count,'pad',b'',0xff,pad,True,0

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    n=full=changed=write_noaccess=invalid=0;counts={op:0 for op in ('putc','write','puts','pad')};stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c);f,g=hbuild(comp,h)
        for orig,count,op,data,num,pad,end,offset in corpus():
            size=len(orig);rc,want,status=model(orig,count,op,data,num,pad);b=WriteGuard(orig,end,offset);inp=Guard(data,not end,offset);noaccess=op=='write' and (not num or count+num>=size);ptr=inp.base if noaccess else inp.pointer
            def args_native():return (b.pointer,size,count,num) if op=='putc' else (b.pointer,size,ptr,len(data),count,num) if op=='write' else (b.pointer,size,ptr,len(data),count) if op=='puts' else (b.pointer,size,count,pad,num)
            try:
                got=f[op](*args_native());packed=(rc<<32)|(status&0xffffffff) if op=='write' else rc;assert got==packed,(op,size,count,num,pad,got,packed);b.check(want)
                for r in refs:
                    z=WriteGuard(orig,end,offset);s=State(z.pointer,size,0,count,pad)
                    try:
                        args=[C.c_byte(num&255).value] if op in ('putc','pad') else [ptr,num] if op=='write' else [ptr];origrc=r[op](C.byref(s),*args);assert s.count==rc and (op!='write' or origrc==status);z.check(want)
                    finally:z.close()
                n+=1;counts[op]+=1;full+=rc==size;changed+=rc==size and want!=orig;write_noaccess+=noaccess;stream.update(struct.pack('<Q',got)+want)
            finally:b.close();inp.close()
        b=WriteGuard(b'\x91'*8,True);inp=Guard(b'abc',True)
        try:
            for op,args in (('putc',(b.base,8,9,1)),('write',(b.base,8,inp.base,0,9,0)),('write',(b.base,8,inp.pointer,3,0,4)),('write',(b.base,8,inp.base,0,0,65537)),('puts',(b.base,8,inp.pointer,3,0)),('pad',(b.base,8,0,65537,1)),('pad',(b.base,65537,0,0,1))):assert f[op](*args)==INVALID;b.check(b.data);invalid+=1
        finally:b.close();inp.close()
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);b=WriteGuard(b'\x91'*3,True);inp=Guard(b'abc\0',True)
        try:assert mf['write'](b.pointer,3,inp.pointer,4,0,3)==3<<32;b.check(b'abc');assert mf['puts'](b.pointer,3,inp.pointer,4,0)==3;b.check(b'abc')
        finally:b.close();inp.close()
    report=dict(status='PASS',scope='only ordinary local caller byte append/pad and supplied count; no actual seq_file/proc/file/kernel state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',original_locks={**{p:dict(sha256=s,git_blob=b) for p,(s,b) in dec.LOCK.items()},'lib/string.c':dict(sha256=strings.ORIGINAL_SHA,git_blob=strings.ORIGINAL_BLOB)},compiler_sha256=COMPILER_SHA,source_sha256=sha(SRC.read_bytes()),original_builds=creport,original_tu_sha256=csha,valid_rows=n,valid_rows_by_export=counts,original_C_comparisons=3*n,count_at_size_rows=full,changed_bytes_when_count_at_size=changed,write_noaccess_rows=write_noaccess,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_strict_capacity_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,counts,full,changed,write_noaccess,invalid)
if __name__=='__main__':main()
