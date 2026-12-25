#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reusable pinned ordinary single-byte codepage generation and C parity."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_default_values_native_v1 as default
import linux_nls_cp437_native_v1 as generator
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,re,json,struct,hashlib,tempfile,random
from pathlib import Path
assert __debug__
BASE=ROOT/"tests/linux_reference/nls_singlebyte_locked/fs/nls"
PROFILES={
 "iso8859_1":("nls_iso8859-1.c","f80e9e8d92976dfac2a287c79a269415236df6a3a946be5a1ee1081c5b55ad95","a181be488f7d86235a2184b38db1ea5bf2cf6673",1),
 "cp1251":("nls_cp1251.c","8a5cae0af0cbbc7fc0bc5f5eadc8c73161b0ab2c76f702fbceeb6d756e96e008","6f46d339f23c783e829562b47c2d1c5eea0d8500",4),
}
SRC=None;TAG=None;PAGES=None
EINVAL=(-22)&MASK;ENAMETOOLONG=(-36)&MASK
OPS=default.OPS
def read_tables(raw):
    def body(n):return re.sub(r"/\*.*?\*/","",re.search(r"\b"+n+r"\[256\]\s*=\s*\{(.*?)\};",raw,re.S).group(1),flags=re.S)
    pages=re.findall(r"^static const unsigned char (page[0-9a-f]+)\[256\]",raw,re.M);assert len(pages)==PAGES
    tables={}
    for n in ("charset2uni","charset2lower","charset2upper",*pages):
        vals=[int(x,16) for x in re.findall(r"0x[0-9a-fA-F]+",body(n))];assert len(vals)<=256;tables[n]=vals+[0]*(256-len(vals))
    ptrs=re.findall(r"page[0-9a-f]+|NULL",body("page_uni2charset"))
    reverse={}
    for i,n in enumerate(ptrs):
        if n!="NULL":
            assert n in tables and int(n[4:],16)==i
            reverse[i]=n
    assert len(reverse)==PAGES and tables[reverse[0]][0]==0
    return tables,reverse
def generate(tables,reverse):
    source=generator.generate(tables,reverse)
    return source.replace(b"native_linux_nls_cp437_",("native_linux_nls_"+TAG+"_").encode())
def cbuild(d,raw):
    head=locked(scalar.BASE/"include/linux/nls.h",*scalar.LOCK["include/linux/nls.h"])
    body=raw[raw.index("static const wchar_t charset2uni[256]"):raw.index("static int __init init_nls_")]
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
    f,r=build_graph(comp,rows,d,26,1,{SRC.stem:mut} if wrong else None);return {op:f["native_linux_nls_"+TAG+"_"+op+"_v1"] for op in OPS},r
def main():
    global SRC,TAG,PAGES
    p=argparse.ArgumentParser();p.add_argument("--profile",required=True,choices=sorted(PROFILES));p.add_argument("--generate",action="store_true");p.add_argument("--compiler",type=Path);p.add_argument("--report",type=Path);args=p.parse_args()
    TAG=args.profile;filename,ORIGINAL_SHA,ORIGINAL_BLOB,PAGES=PROFILES[TAG];ORIGINAL=BASE/filename;SRC=ROOT/"src"/("linux_nls_"+TAG+"_values_v1.hepta")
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
        cmprow(b"\0A",b"\0z",2)
        # Historical profiles differ at A/z and safely return on the first byte.
        # Some original Mac tables collapse every byte to 0xff: an oversized
        # equal one-byte comparison is outside original C's accessible domain.
        # Use a legal one-byte original comparison and keep the adapter refusal.
        early_pair=(65,122) if lower(65)!=lower(122) else next(((0,x) for x in range(1,256) if lower(0)!=lower(x)),None)
        if early_pair is not None:cmprow(bytes([early_pair[0]]),bytes([early_pair[1]]),65536)
        else:cmprow(b"A",b"z",1)
        cmprow(b"",b"",0)
        got=f["nullsize"]();assert got==1 and all(r["nullsize"]()==1 for r in refs);note("nullsize",got)
        dead=Guard(b"",True);b=WriteGuard(b"\x91"*2,True);g=Guard(b"A",True)
        try:
            assert f["uni2char"](dead.base,0,1,1)==INVALID;invalid+=1
            assert f["char2uni"](dead.base,0,b.pointer,2,0)==INVALID;b.check(b.data);invalid+=1
            assert f["char2uni"](g.pointer,1,b.pointer,1,0)==INVALID;b.check(b.data);invalid+=1
            assert f["strnicmp"](dead.base,0,dead.base,0,MASK)==INVALID;invalid+=1
            assert f["strnicmp"](g.pointer,1,g.pointer,1,2)==INVALID;invalid+=1
            if early_pair is None:
                h=Guard(b"z",True)
                try:assert f["strnicmp"](g.pointer,1,h.pointer,1,65536)==INVALID;invalid+=1
                finally:h.close()
        finally:dead.close();b.close();g.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,source,True);g=Guard(b"A",True);h=Guard(b"a",True)
        try:assert mf["tolower"](65)!=lower(65) and mf["strnicmp"](g.pointer,1,h.pointer,1,1)==1
        finally:g.close();h.close()
        assert hreport["modules"][1]["object_sha256"]==mreport["modules"][1]["object_sha256"]
    table_hash={n:sha(struct.pack("<256H",*v) if n=="charset2uni" else bytes(v)) for n,v in tables.items()}
    report={"status":"PASS","scope":"ordinary exact fixed single-byte Unicode/byte/case tables; no registry, loading or actual filesystem","profile":TAG,"linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_source_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,"compiler_sha256":COMPILER_SHA,"source_sha256":sha(source),"original_table_sha256":table_hash,"original_reverse_pages":reverse,"valid_rows_by_profile":counts,"original_c_comparisons":3*sum(counts.values()),"original_zero_char_written_before_EINVAL":nulwrite,"original_noaccess_rows":noaccess,"original_zero_case_table_fallback_rows":fallback,"original_nonroundtrip_forward_byte_count":wrong_roundtrip,"adapter_refusals":invalid,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_packed_table_negative":{"linked_sha256":mreport["linked_sha256"],"shared_provider_unchanged":True},"full_linux":"HOLD","production_symbols_replaced":0}
    args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows_by_profile","original_c_comparisons","original_noaccess_rows","original_zero_case_table_fallback_rows","original_nonroundtrip_forward_byte_count")}))
if __name__=="__main__":main()
