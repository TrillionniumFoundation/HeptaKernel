#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary fixed CP437 source-table generation and exact original C parity."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_default_values_native_v1 as default
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,re,json,struct,hashlib,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_nls_cp437_values_v1.hepta";ORIGINAL=ROOT/"tests/linux_reference/nls_cp437_locked/fs/nls/nls_cp437.c"
ORIGINAL_SHA="b7f79558ec75ed778332271a17ff8d56d60f42487d58ad814316ba166aa7e4db";ORIGINAL_BLOB="ab880499ea3212c026ef02617adfbcab7d8e48ac"
EINVAL=(-22)&MASK;ENAMETOOLONG=(-36)&MASK
OPS=default.OPS
def read_tables(raw):
    def body(n):return re.sub(r"/\*.*?\*/","",re.search(r"\b"+n+r"\[256\]\s*=\s*\{(.*?)\};",raw,re.S).group(1),flags=re.S)
    pages=re.findall(r"^static const unsigned char (page[0-9a-f]+)\[256\]",raw,re.M);assert len(pages)==7
    tables={}
    for n in ("charset2uni","charset2lower","charset2upper",*pages):
        vals=[int(x,16) for x in re.findall(r"0x[0-9a-fA-F]+",body(n))];assert len(vals)<=256;tables[n]=vals+[0]*(256-len(vals))
    ptrs=re.findall(r"page[0-9a-f]+|NULL",body("page_uni2charset"))
    reverse={}
    for i,n in enumerate(ptrs):
        if n!="NULL":
            assert n in tables and int(n[4:],16)==i
            reverse[i]=n
    assert len(reverse)==7 and tables[reverse[0]][0]==0
    return tables,reverse
def lookupgen(name,vals,width):
    stride=64//width;shift=3 if width==8 else 2
    words=[sum(vals[i+j]<<(width*j) for j in range(stride)) for i in range(0,256,stride)]
    s=f'''fn lookup_{name}(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  mask:u64 = const() {{"value":255}}
  step:u64 = const() {{"value":{shift}}}
  lowmask:u64 = const() {{"value":{stride-1}}}
  width:u64 = const() {{"value":{width}}}
  value_mask:u64 = const() {{"value":{(1<<width)-1}}}
  index:u64 = bit.and(raw,mask)
  wordindex:u64 = int.shr.checked(index,step)
  low:u64 = bit.and(index,lowmask)
  bitoff:u64 = int.mul.wrap(low,width)
  word:u64 = call(wordindex) {{"function":"word_{name}"}}
  shifted:u64 = int.shr.checked(word,bitoff)
  result:u64 = bit.and(shifted,value_mask)
  ret(result)
end
fn word_{name}(index:u64) -> (u64) effects(trap) entry(start)
block start(index:u64)
'''
    indices=[i for i,v in enumerate(words) if v];assert indices
    s+=f"  jump c{indices[0]}(index)\n"
    for j,i in enumerate(indices):
        dest=f"c{indices[j+1]}(c{i}_index)" if j+1<len(indices) else "missing()"
        s+=f'''block c{i}(c{i}_index:u64)
  c{i}_id:u64 = const() {{"value":{i}}}
  c{i}_ok:bool = compare.eq(c{i}_index,c{i}_id)
  branch c{i}_ok v{i}() {dest}
block v{i}()
  v{i}_word:u64 = const() {{"value":{words[i]}}}
  ret(v{i}_word)
'''
    s+='block missing()\n  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n'
    return s
def generate(tables,reverse):
    template=default.SRC.read_bytes()
    lock=json.loads((ROOT/"compatibility/native-linux-nls-default-values-v1-linux-source-lock.json").read_text())
    expected=next(r["source_sha256"] for r in lock["native_modules"] if r["module"]==default.SRC.stem);assert sha(template)==expected
    s=template.decode().replace("native_linux_nls_default_","native_linux_nls_cp437_")
    a=s.index("block code(c_output");b=s.index("block fit(",a)
    s=s[:a]+'''block code(c_output:mutbuf,c_raw:u64)
  c_mask:u64 = const() {"value":65535}
  c_zero:u64 = const() {"value":0}
  c_uni:u64 = bit.and(c_raw,c_mask)
  c_byte:u64 = call(c_uni) {"function":"lookup_uni"}
  c_ok:bool = compare.ne(c_byte,c_zero)
  branch c_ok fit(c_output,c_byte) einval()
'''+s[b:]
    s=s.replace('  r_value:u64 = int.cast(r_raw) {"mode":"wrap"}','  r_index:u64 = int.cast(r_raw) {"mode":"wrap"}\n  r_value:u64 = call(r_index) {"function":"lookup_charset2uni"}')
    for name,table in (("native_linux_nls_cp437_toupper_v1","charset2upper"),("lower","charset2lower")):
        a=s.index("fn "+name+"(");b=s.index("\nend\n",a)+len("\nend\n")
        s=s[:a]+f'''fn {name}(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  mask:u64 = const() {{"value":255}}
  zero:u64 = const() {{"value":0}}
  value:u64 = bit.and(raw,mask)
  mapped:u64 = call(value) {{"function":"lookup_{table}"}}
  nonzero:bool = compare.ne(mapped,zero)
  result:u64 = select(nonzero,mapped,value)
  ret(result)
end
'''+s[b:]
    for name,vals in tables.items():s+=lookupgen(name,vals,16 if name=="charset2uni" else 8)
    pages=sorted(reverse)
    s+='''fn lookup_uni(code:u64) -> (u64) effects(trap) entry(start)
block start(code:u64)
  shift:u64 = const() {"value":8}
  mask:u64 = const() {"value":255}
  page:u64 = int.shr.checked(code,shift)
  low:u64 = bit.and(code,mask)
'''
    s+=f"  jump page{pages[0]}(page,low)\n"
    for j,i in enumerate(pages):
        dest=f"page{pages[j+1]}(p{i}_page,p{i}_low)" if j+1<len(pages) else "missing()"
        s+=f'''block page{i}(p{i}_page:u64,p{i}_low:u64)
  p{i}_id:u64 = const() {{"value":{i}}}
  p{i}_ok:bool = compare.eq(p{i}_page,p{i}_id)
  branch p{i}_ok entry{i}(p{i}_low) {dest}
block entry{i}(e{i}_low:u64)
  e{i}_value:u64 = call(e{i}_low) {{"function":"lookup_{reverse[i]}"}}
  ret(e{i}_value)
'''
    s+='block missing()\n  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n'
    return s.encode()
def cbuild(d,raw):
    head=locked(scalar.BASE/"include/linux/nls.h",*scalar.LOCK["include/linux/nls.h"])
    body=raw[raw.index("static const wchar_t charset2uni[256]"):raw.index("static int __init init_nls_cp437(")]
    st=re.search(r"^struct nls_table \{.*?\};",head,re.M|re.S).group()
    inline=head[head.index("static inline unsigned char nls_tolower("):head.index("#define MODULE_ALIAS_NLS(")]
    c=d/"original.c";c.write_text('''#include <stdint.h>
#include <stddef.h>
#include <errno.h>
_Static_assert(EINVAL==22 && ENAMETOOLONG==36,"x86 errno");
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define NLS_MAX_CHARSET_SIZE 6
'''+st+"\n"+body+"\n"+inline+'''
int wrapped_uni2char(wchar_t u,unsigned char *out,int n){return table.uni2char(u,out,n);}
int wrapped_char2uni(const unsigned char *s,int n,wchar_t *out){return table.char2uni(s,n,out);}
unsigned char wrapped_tolower(unsigned char c){return nls_tolower(&table,c);}
unsigned char wrapped_toupper(unsigned char c){return nls_toupper(&table,c);}
int wrapped_strnicmp(const unsigned char *a,const unsigned char *b,int n){return nls_strnicmp(&table,a,b,n);}
int wrapped_nullsize(void){return nls_nullsize(&table);}
''')
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/(opt[2:]+".so");run("cc","-shared","-fPIC",opt,str(c),"-o",str(so));lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"wrapped_"+op);f.argtypes=[C.c_uint16,P,C.c_int] if op=="uni2char" else [P,C.c_int,P] if op=="char2uni" else [C.c_ubyte] if op in ("tolower","toupper") else [P,P,C.c_int] if op=="strnicmp" else []
            f.restype=C.c_ubyte if op in ("tolower","toupper") else C.c_int;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,sha256=sha(so.read_bytes())))
    return refs,reports,sha(c.read_bytes())
def hbuild(comp,d,source,wrong=False):
    pin=json.loads((ROOT/"compatibility/native-linux-unaligned-fixed-v1-linux-source-lock.json").read_text())["native_modules"][0]
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=unaligned.SRC.read_bytes())]
    # Mutate a real packed lower-table word for ASCII A..G, not the caller.
    start=source.index(b"fn word_charset2lower(");end=source.index(b"\nend\n",start);section=source[start:end];m=re.search(rb"  v8_word:u64 = const\(\) \{\"value\":([0-9]+)\}",section);assert m
    word=int(m.group(1));wrongword=word^(1<<8);mut=source[:start]+section.replace(m.group(0),m.group(0).replace(str(word).encode(),str(wrongword).encode()))+source[end:]
    f,r=build_graph(comp,rows,d,26,1,{SRC.stem:mut} if wrong else None);return {op:f["native_linux_nls_cp437_"+op+"_v1"] for op in OPS},r
def main():
    p=argparse.ArgumentParser();p.add_argument("--generate",action="store_true");p.add_argument("--compiler",type=Path);p.add_argument("--report",type=Path);args=p.parse_args()
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);tables,reverse=read_tables(raw);source=generate(tables,reverse)
    if args.generate:SRC.write_bytes(source);return
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and SRC.read_bytes()==source
    counts={op:0 for op in OPS};stream=hashlib.sha256();nulwrite=0;noaccess=0;wrong_roundtrip=0;fallback=0;invalid=0
    def byte_for(u):return tables[reverse[u>>8]][u&255] if u>>8 in reverse else 0
    def lower(x):return tables["charset2lower"][x] or x
    def upper(x):return tables["charset2upper"][x] or x
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd,raw);f,hreport=hbuild(comp,gd,source)
        def note(op,rc,data=b""):counts[op]+=1;stream.update(op.encode()+b"\0"+struct.pack("<Q",rc&MASK)+data)
        def unirow(code,bound):
            nonlocal noaccess
            u=code&0xffff;n=C.c_int(bound&0xffffffff).value;x=byte_for(u);rc=ENAMETOOLONG if n<=0 else 1 if x else EINVAL
            b=WriteGuard(b"\x91"*2,True);ptr=b.pointer if rc==1 else b.base;want=bytes([x])+b"\x91" if rc==1 else b.data
            try:
                got=f["uni2char"](ptr,2,code&MASK,bound&MASK);assert got==rc;b.check(want)
                for r in refs:
                    z=WriteGuard(b"\x91"*2,True)
                    try:assert r["uni2char"](u,z.pointer if rc==1 else z.base,n)&MASK==rc;z.check(want)
                    finally:z.close()
                note("uni2char",got,want);noaccess+=rc!=1
            finally:b.close()
        for u in range(65536):unirow(u,1)
        for u in (0,1,255,256,0x2500,0x2320,0xffff,0x100000001,MASK):
            for bound in (-2147483648,-1,0,1,2,0x100000000):unirow(u,bound)
        for x in range(256):
            mapped=tables["charset2uni"][x];wrong_roundtrip+=bool(x and byte_for(mapped)!=x)
            for bound in (-1,0,1,2,0x100000000):
                g=Guard(bytes([x]),True);b=WriteGuard(b"\x91"*4,True)
                try:
                    want=1 if mapped else EINVAL;got=f["char2uni"](g.pointer,1,b.pointer,4,bound&MASK);assert got==want;expected=struct.pack("<H",mapped)+b"\x91"*2;b.check(expected)
                    for r in refs:
                        z=WriteGuard(b"\x91"*4,True)
                        try:assert r["char2uni"](g.pointer,C.c_int(bound&0xffffffff).value,z.pointer)&MASK==want;z.check(expected)
                        finally:z.close()
                    note("char2uni",got,expected);nulwrite+=mapped==0
                finally:g.close();b.close()
            for raw8 in (x,x|0xff00,x|0xffffffffffffff00):
                for op,model,table in (("tolower",lower(x),"charset2lower"),("toupper",upper(x),"charset2upper")):
                    got=f[op](raw8);assert got==model and all(r[op](x)==model for r in refs);note(op,got);fallback+=tables[table][x]==0 and x!=0
        def cmprow(a,b,n):
            nonlocal noaccess
            want=int(any(lower(x)!=lower(y) for x,y in zip(a[:n],b[:n])));g=Guard(a,True);h=Guard(b,True)
            try:
                gp=g.pointer if n else g.base;hp=h.pointer if n else h.base
                got=f["strnicmp"](gp,len(a),hp,len(b),n);assert got==want
                for r in refs:assert r["strnicmp"](gp,hp,n)==want
                note("strnicmp",got);noaccess+=not n
            finally:g.close();h.close()
        for x in range(256):
            for y in range(256):cmprow(bytes([x]),bytes([y]),1)
        rng=random.Random(24122503)
        for i in range(2000):
            n=rng.randrange(65);a=rng.randbytes(n);b=bytes(upper(x) for x in a) if i%2 else rng.randbytes(n);cmprow(a,b,n)
        cmprow(b"\0A",b"\0z",2);cmprow(b"A",b"z",65536);cmprow(b"",b"",0)
        got=f["nullsize"]();assert got==1 and all(r["nullsize"]()==1 for r in refs);note("nullsize",got)
        dead=Guard(b"",True);b=WriteGuard(b"\x91"*2,True);g=Guard(b"A",True)
        try:
            assert f["uni2char"](dead.base,0,1,1)==INVALID;invalid+=1
            assert f["char2uni"](dead.base,0,b.pointer,2,0)==INVALID;b.check(b.data);invalid+=1
            assert f["char2uni"](g.pointer,1,b.pointer,1,0)==INVALID;b.check(b.data);invalid+=1
            assert f["strnicmp"](dead.base,0,dead.base,0,MASK)==INVALID;invalid+=1
            assert f["strnicmp"](g.pointer,1,g.pointer,1,2)==INVALID;invalid+=1
        finally:dead.close();b.close();g.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,source,True);g=Guard(b"A",True);h=Guard(b"a",True)
        try:assert mf["tolower"](65)!=lower(65) and mf["strnicmp"](g.pointer,1,h.pointer,1,1)==1
        finally:g.close();h.close()
        assert hreport["modules"][1]["object_sha256"]==mreport["modules"][1]["object_sha256"]
    table_hash={n:sha(struct.pack("<256H",*v) if n=="charset2uni" else bytes(v)) for n,v in tables.items()}
    report={"status":"PASS","scope":"ordinary exact fixed CP437 Unicode/byte/case tables; no registry, loading or actual filesystem","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_source_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,"compiler_sha256":COMPILER_SHA,"source_sha256":sha(source),"original_table_sha256":table_hash,"original_reverse_pages":reverse,"valid_rows_by_profile":counts,"original_c_comparisons":3*sum(counts.values()),"original_zero_char_written_before_EINVAL":nulwrite,"original_noaccess_rows":noaccess,"original_zero_case_table_fallback_rows":fallback,"original_nonroundtrip_forward_byte_count":wrong_roundtrip,"adapter_refusals":invalid,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_packed_table_negative":{"linked_sha256":mreport["linked_sha256"],"shared_provider_unchanged":True},"full_linux":"HOLD","production_symbols_replaced":0}
    args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows_by_profile","original_c_comparisons","original_noaccess_rows","original_zero_case_table_fallback_rows","original_nonroundtrip_forward_byte_count")}))
if __name__=="__main__":main()
