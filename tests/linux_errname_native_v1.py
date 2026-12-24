#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary x86 errno display label profile, not error handling policy."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT,COMPILER_SHA,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import argparse,json,hashlib,re,random,struct,tempfile
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_errname_v1.hepta";BASE=ROOT/"tests/linux_reference/errname_locked"
LOCK={
"lib/errname.c":("14f855c60e73b31a11fca27cfe151ba56d1ccf1743ebdc8af230a42231fefe15","4f9112b38f3ad67dc02c4dedb539f13b6e0830e1"),
"include/linux/errno.h":("e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6","8b0c754bab02562b28ac7e7a539c7652764cdbb7"),
"include/linux/math.h":("e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1","1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"),
"include/uapi/linux/errno.h":("a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261","70f2bd34e3354bc551ae6d0481f752c642ad6a40"),
"include/uapi/asm-generic/errno-base.h":("2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c","9653140bff92dd2ee5a261a66dfe6c5687c3e956"),
"include/uapi/asm-generic/errno.h":("66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be","bd78e69e0a43f190dffb9870e9cc68d5391f2b8d")}
def original():
    return {p:locked(BASE/p,s,b) for p,(s,b) in LOCK.items()}
def model_table(text):
    macros={}
    for p in ("include/uapi/asm-generic/errno-base.h","include/uapi/asm-generic/errno.h","include/linux/errno.h"):
        macros.update(re.findall(r"^#define\s+(E\w+)\s+(\w+)",text[p],re.M))
    def value(n):
        while not n.isdecimal():n=macros[n]
        return int(n)
    names=re.findall(r"^\s*E\((E\w+)\),",text["lib/errname.c"],re.M)
    table={}
    for n in names:
        if n not in macros:continue
        x=value(n)
        if n=="EDEADLOCK" and x==value("EDEADLK"):continue
        assert x not in table
        table[x]=("-"+n).encode()
    assert table[11]==b"-EAGAIN" and table[35]==b"-EDEADLK" and table[95]==b"-EOPNOTSUPP" and 531 not in table
    return table
def gen(table):
    s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_errname_v1)
fn native_linux_errname_v1(raw:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(raw:u64,output:mutbuf)
  mask:u64 = const() {"value":4294967295}
  signbit:u64 = const() {"value":2147483648}
  zero:u64 = const() {"value":0}
  code:u64 = bit.and(raw,mask)
  sign:u64 = bit.and(code,signbit)
  negative:bool = compare.ne(sign,zero)
  inverse:u64 = int.sub.wrap(zero,code)
  magnitude0:u64 = select(negative,inverse,code)
  magnitude:u64 = bit.and(magnitude0,mask)
  size:u64 = call(magnitude,zero) {"function":"lookup"}
  known:bool = compare.ne(size,zero)
  branch known capacity(output,magnitude,negative,size) missing()
block capacity(c_output:mutbuf,c_magnitude:u64,c_negative:bool,c_size:u64)
  c_zero:u64 = const() {"value":0}
  c_one:u64 = const() {"value":1}
  c_skip:u64 = select(c_negative,c_zero,c_one)
  c_len:u64 = int.sub.wrap(c_size,c_skip)
  c_need:u64 = int.add.wrap(c_len,c_one)
  c_extent0:usize = buffer.len(c_output)
  c_extent:u64 = int.cast(c_extent0) {"mode":"wrap"}
  c_ok:bool = compare.ge(c_extent,c_need)
  branch c_ok words(c_output,c_magnitude,c_skip,c_len) invalid()
block words(w_output:mutbuf,w_code:u64,w_skip:u64,w_len:u64)
  w_one:u64 = const() {"value":1}
  w_two:u64 = const() {"value":2}
  w_three:u64 = const() {"value":3}
  w_zero:u64 = const() {"value":0}
  w_a:u64 = call(w_code,w_one) {"function":"lookup"}
  w_b:u64 = call(w_code,w_two) {"function":"lookup"}
  w_c:u64 = call(w_code,w_three) {"function":"lookup"}
  jump scan(w_output,w_skip,w_len,w_zero,w_a,w_b,w_c)
block scan(s_output:mutbuf,s_skip:u64,s_len:u64,s_index:u64,s_a:u64,s_b:u64,s_c:u64)
  s_more:bool = compare.le(s_index,s_len)
  branch s_more emit(s_output,s_skip,s_len,s_index,s_a,s_b,s_c) done(s_len)
block emit(e_output:mutbuf,e_skip:u64,e_len:u64,e_index:u64,e_a:u64,e_b:u64,e_c:u64)
  e_8:u64 = const() {"value":8}
  e_16:u64 = const() {"value":16}
  e_7:u64 = const() {"value":7}
  e_one:u64 = const() {"value":1}
  e_pos:u64 = int.add.wrap(e_index,e_skip)
  e_low:bool = compare.lt(e_pos,e_8)
  e_mid:bool = compare.lt(e_pos,e_16)
  e_bc:u64 = select(e_mid,e_b,e_c)
  e_word:u64 = select(e_low,e_a,e_bc)
  e_inword:u64 = bit.and(e_pos,e_7)
  e_shift:u64 = int.mul.wrap(e_inword,e_8)
  e_raw:u64 = int.shr.checked(e_word,e_shift)
  e_byte:u8 = int.cast(e_raw) {"mode":"wrap"}
  e_at:usize = int.cast(e_index) {"mode":"wrap"}
  _ = buffer.store(e_output,e_at,e_byte)
  e_next:u64 = int.add.wrap(e_index,e_one)
  jump scan(e_output,e_skip,e_len,e_next,e_a,e_b,e_c)
block done(d_len:u64)
  ret(d_len)
block missing()
  absent:u64 = const() {"value":18446744073709551615}
  ret(absent)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
    groups={}
    for n,v in sorted(table.items()):groups.setdefault(n//32,[]).append((n,v))
    s+='fn lookup(code:u64,part:u64) -> (u64) effects(trap) entry(start)\nblock start(code:u64,part:u64)\n  shift:u64 = const() {"value":5}\n  group:u64 = int.shr.checked(code,shift)\n  jump g0(code,part,group)\n'
    for i,g in enumerate(groups):
        dest=f'g{i+1}(g{i}_code,g{i}_part,g{i}_group)' if i+1<len(groups) else "miss()"
        s+=f'block g{i}(g{i}_code:u64,g{i}_part:u64,g{i}_group:u64)\n  g{i}_id:u64 = const() {{"value":{g}}}\n  g{i}_ok:bool = compare.eq(g{i}_group,g{i}_id)\n  branch g{i}_ok call{i}(g{i}_code,g{i}_part) {dest}\n'
        s+=f'block call{i}(c{i}_code:u64,c{i}_part:u64)\n  c{i}_result:u64 = call(c{i}_code,c{i}_part) {{"function":"lookup_{g}"}}\n  ret(c{i}_result)\n'
    s+='block miss()\n  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n'
    for g,entries in groups.items():
        s+=f'fn lookup_{g}(code:u64,part:u64) -> (u64) effects(trap) entry(start)\nblock start(code:u64,part:u64)\n  jump b0(code,part)\n'
        for i,(n,v) in enumerate(entries):
            dest=f'b{i+1}(b{i}_code,b{i}_part)' if i+1<len(entries) else "miss()"
            s+=f'block b{i}(b{i}_code:u64,b{i}_part:u64)\n  b{i}_id:u64 = const() {{"value":{n}}}\n  b{i}_ok:bool = compare.eq(b{i}_code,b{i}_id)\n  branch b{i}_ok v{i}(b{i}_part) {dest}\n'
            words=struct.unpack("<3Q",v.ljust(24,b"\0"));assert len(v)<24
            s+=f'block v{i}(v{i}_part:u64)\n  v{i}_n:u64 = const() {{"value":{len(v)}}}\n'
            for k,w in enumerate(words):s+=f'  v{i}_w{k}:u64 = const() {{"value":{w}}}\n'
            s+=f'  jump select_part(v{i}_part,v{i}_n,v{i}_w0,v{i}_w1,v{i}_w2)\n'
        s+='''block select_part(p_part:u64,p_n:u64,p_a:u64,p_b:u64,p_c:u64)
  p_zero:u64 = const() {"value":0}
  p_one:u64 = const() {"value":1}
  p_two:u64 = const() {"value":2}
  p_len:bool = compare.eq(p_part,p_zero)
  p_first:bool = compare.eq(p_part,p_one)
  p_second:bool = compare.eq(p_part,p_two)
  p_bc:u64 = select(p_second,p_b,p_c)
  p_word:u64 = select(p_first,p_a,p_bc)
  p_result:u64 = select(p_len,p_n,p_word)
  ret(p_result)
block miss()
  zero:u64 = const() {"value":0}
  ret(zero)
end
'''
    return s.encode()
def cbuild(d,text):
    for sub in ("linux","asm"):(d/sub).mkdir()
    (d/"linux/build_bug.h").write_text("#define BUILD_BUG_ON_ZERO(e) (0*sizeof(char[1-2*!!(e)]))\n#define static_assert _Static_assert\n")
    (d/"linux/kernel.h").write_text("#include <stddef.h>\n#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define IS_ENABLED(x) 0\n#define EXPORT_SYMBOL(x)\n")
    (d/"linux/errname.h").write_text("const char *errname(int err);\n")
    (d/"asm/errno.h").write_text("#include <asm-generic/errno.h>\n")
    math=text["include/linux/math.h"];defs=[]
    for name in ("abs(x)","__abs_choose_expr(x, type, other)"):
        at=math.index("#define "+name);end=math.index("\n\n",at);defs.append(math[at:end])
    (d/"linux/math.h").write_text("\n".join(defs)+"\n")
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/("original"+opt[2:]+".so");run("cc","-shared","-fPIC","-fno-strict-overflow",opt,"-I"+str(d),"-I"+str(BASE/"include"),"-I"+str(BASE/"include/uapi"),str(BASE/"lib/errname.c"),"-o",str(so))
        lib=C.CDLL(str(so));f=lib.errname;f.argtypes=[C.c_int];f.restype=P;refs.append(f);reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports
def hbuild(comp,d,source):
    row=dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))
    f,report=build_graph(comp,[row],d,1,0);return f["native_linux_errname_v1"],report
def test(comp,output,text,table):
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=gen(table);assert SRC.read_bytes()==source
    rng=random.Random(24122491);count=known=missing=short=deadmiss=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/"c";c.mkdir();g=d/"g";g.mkdir();refs,creport=cbuild(c,text);f,hreport=hbuild(comp,g,source)
        def expect(raw):
            val=C.c_int(raw&0xffffffff).value
            name=table.get(abs(val));return (name if val<0 else name[1:]) if name is not None else None
        values=list(range(-2048,2049))+[-(1<<31),(1<<31)-1]
        values += [rng.getrandbits(64) for _ in range(8192)]
        values += [((rng.getrandbits(32)<<32)|(n&0xffffffff)) for n in list(table)+[-x for x in table]]
        for raw in values:
            want=expect(raw);old=b"\x91"*32;b=WriteGuard(old,True)
            try:
                got=f(raw&MASK,b.pointer,len(old));assert got==(MASK if want is None else len(want)),(raw,got,want)
                expected=old if want is None else want+b"\0"+old[len(want)+1:];b.check(expected)
                for r in refs:
                    p=r(C.c_int(raw&0xffffffff).value)
                    assert (C.string_at(p) if p else None)==want
                count+=1;known+=want is not None;missing+=want is None;stream.update(struct.pack("<Q",got)+expected)
            finally:b.close()
        for n in sorted(table):
            for raw in (n,-n):
                want=expect(raw);assert want is not None
                for width in (0,len(want),len(want)+1):
                    old=b"\x91"*width;b=WriteGuard(old,True)
                    try:
                        got=f(raw&MASK,b.base if width==0 else b.pointer,width)
                        assert got==(INVALID if width<=len(want) else len(want))
                        b.check(old if width<=len(want) else want+b"\0")
                        short+=width<=len(want);count+=width>len(want)
                        if width>len(want):
                            known+=1;stream.update(struct.pack("<Q",got)+want+b"\0")
                            for r in refs:assert C.string_at(r(raw))==want
                    finally:b.close()
        b=Guard(b"",True)
        try:
            for raw in (0,41,58,134,511,520,531,-134,-(1<<31),(1<<31)-1):
                assert expect(raw) is None and f(raw&MASK,b.base,0)==MASK and all(not r(raw) for r in refs);deadmiss+=1
        finally:b.close()
        mt=dict(table);mt[5]=b"-EJO";md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,gen(mt));b=WriteGuard(b"\x91"*4,True)
        try:
            assert mf(5,b.pointer,4)==3;b.check(b"EJO\0")
            assert expect(5)==b"EIO"
        finally:b.close()
    report={"status":"PASS","scope":"ordinary x86-64 errno integer to text label/null; caller-owned output, not kernel error policy/logging","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(source),"labels":len(table),"valid_rows":count,"known_rows":known,"unknown_rows":missing,"adapter_short_no_write":short,"original_noaccess_unknown_rows":deadmiss,"original_c_comparisons":3*(count+deadmiss),"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"graph":hreport,"compiled_wrong_eio_label_negative":mreport["linked_sha256"],"full_linux":"HOLD","production_symbols_replaced":0}
    output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("status","labels","valid_rows","original_c_comparisons","adapter_short_no_write")}))
def main():
    p=argparse.ArgumentParser();p.add_argument("--generate",action="store_true");p.add_argument("--compiler",type=Path);p.add_argument("--report",type=Path);a=p.parse_args()
    text=original();table=model_table(text)
    if a.generate:SRC.write_bytes(gen(table))
    else:test(a.compiler.resolve(),a.report,text,table)
if __name__=="__main__":main()
