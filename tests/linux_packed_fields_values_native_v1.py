#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed ordinary field descriptors for copied scalar byte values, exact public field fixtures."""
import argparse,ctypes,hashlib,json,random,re,struct,subprocess,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];LINUX="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d";PARENT="523681e3622978fe0607d2ab345011c685e3af08"
BASE=ROOT/"tests/linux_reference/packing_values_locked";HOST=ROOT/"tests/fixtures/linux_packed_fields_values_v1/host.c"
ORIG={"impl":("lib/packing.c","bb1643d9e64d762bc7dd226487d75dc7c879b763","eb22a3ef106f5898b7f2691f10e8c1dda6ac99dad3e4465f66115b07e2016795"),"header":("include/linux/packing.h","20ae4d452c7bb4069eb625ba332d617c2a840193","2040e03dd6a72ac3a103f9e3b91c2ccf15a7a5348b448af7e917c55b2319dae8"),"test":("lib/packing_test.c","ce3b83d33b0417a2be8172dbf59056e8d0879b46","09365e8091407164d042a07e7d6ea49d35d47a26443ef3656eab54527636836c")}
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
FIELD_SHA="1ce73ea43ed69e342c3605f575648de09adfaa04f617078bac9b0f12be177bb6";FIELD_OBJ="e7f6f566e7af9109da4e81b7a67a25431f47718598722d3eef5dfa20f8b7cc12"
PACK_SHA="06ae6d08f581a0c12764261986ce04e1af86d9ed6fce4231e6b52393eea28e01";PACK_OBJ="027d6607774c2ca97316f12a4f30c6eb467b3be546e94b1f4fa4ca86955e5cf3";INVALID=1<<63
P,U,Z,B=ctypes.c_void_p,ctypes.c_uint64,ctypes.c_size_t,ctypes.c_uint8

def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:5000]}")
    return p.stdout
def orig(k):
    path,b,s=ORIG[k];d=(BASE/path).read_bytes();assert blob(d)==b and sha(d)==s;return d
def compiled(comp,src,d,name,expected=None):
    b=run(comp,input=src,env={"PATH":""});assert b==run(comp,input=src,env={"PATH":""});assert expected is None or sha(b)==expected
    obj=d/(name+".o");obj.write_bytes(b);return obj
def link(d,name,objs):
    so=d/(name+".so");run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",*objs,"-o",so)
    assert not run("nm","-u",so).strip() and b"NEEDED" not in run("readelf","-d",so) and b"There are no relocations" in run("readelf","-Wr",so)
    lib=ctypes.CDLL(str(so));p=lib.native_linux_pack_fields_values_v1;u=lib.native_linux_unpack_fields_values_v1
    for f in (p,u):f.argtypes=[P,U,P,U,P,U];f.restype=U
    return so,p,u
class Field(ctypes.Structure):_fields_=[("startbit",ctypes.c_uint16),("endbit",ctypes.c_uint16),("offset",ctypes.c_uint16),("size",ctypes.c_uint16)]
class Owned:
    def __init__(self,data):self.raw=b"\x91"*16+data+b"\x83"*16;self.b=ctypes.create_string_buffer(self.raw,len(self.raw));self.ptr=ctypes.addressof(self.b)+16
    def check(self,data):assert self.b.raw==b"\x91"*16+data+b"\x83"*16
def descriptor(q,fields):return struct.pack("<Q",len(fields)|(q<<16))+b"".join(struct.pack("<HHHH",*f) for f in fields)
def addr(i,len_,q):
    box,bit=divmod(i,8);group,inner=divmod(box,4);offset=group*4 if q&4 else len_-(group+1)*4
    return offset+(inner if q&2 else 3-inner),7-bit if q&1 else bit
def pack_model(data,values,fields,q):
    out=bytearray(data)
    for start,end,off,size in fields:
        v=int.from_bytes(values[off:off+size],"little")
        for i in range(start-end+1):p,b=addr(end+i,len(out),q);out[p]=(out[p]&~(1<<b))|(((v>>i)&1)<<b)
    return bytes(out)
def unpack_model(data,values,fields,q):
    out=bytearray(values)
    for start,end,off,size in fields:
        v=0
        for i in range(start-end+1):p,b=addr(end+i,len(data),q);v|=((data[p]>>b)&1)<<i
        out[off:off+size]=v.to_bytes(size,"little")
    return bytes(out)

def main():
    assert __debug__ and ctypes.sizeof(Field)==8
    a=argparse.ArgumentParser();a.add_argument("--compiler",required=True,type=Path);a.add_argument("--report",required=True,type=Path);a=a.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    field=(ROOT/"src/linux_packed_fields_values_v1.hepta").read_bytes();pack=(ROOT/"src/linux_packing_u64_values_v1.hepta").read_bytes();assert sha(field)==FIELD_SHA and sha(pack)==PACK_SHA
    # Generic mapping and bit-position helper source is unchanged from the exact existing pack provider.
    assert field[field.index(b"fn box_addr("):]==pack[pack.index(b"fn box_addr("):]
    original,header,test=orig("impl"),orig("header"),orig("test")
    markers=(b"static size_t calculate_box_addr(",b"static void __pack(",b"int pack(",b"static void __unpack(",b"int unpack(",b"static u64 ustruct_field_to_u64(",b"static void u64_to_ustruct_field(",b"void pack_fields_u8(",b"void pack_fields_u16(",b"void unpack_fields_u8(",b"void unpack_fields_u16(")
    defs=[]
    for marker in markers:
        i=original.index(marker);j=original.index(b"\n}",i)+2;defs.append(original[i:j])
    mac=original[original.index(b"#define __pack_fields("):original.index(b"/**\n * calculate_box_addr")]
    fields=header[header.index(b"#define GEN_PACKED_FIELD_STRUCT"):header.index(b"#define CHECK_PACKED_FIELD_OVERLAP")]
    flags=b"#define BIT(n) (1UL<<(n))\n"+b"\n".join(x for x in header.splitlines() if x.startswith(b"#define QUIRK_"))+b"\n"
    body=test[test.index(b"#define PACKED_BUF_SIZE 8"):test.index(b"static struct kunit_case packing_test_cases[] = {")]
    assert test.count(b"KUNIT_CASE(")==2 and test.count(b"KUNIT_CASE_PARAM(")==2
    prelude=b'''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;typedef uint64_t u64;
#define BITS_PER_BYTE 8
#define EINVAL 22
#define ERANGE 34
#define unlikely(x) (x)
#define min(a,b) ((a)<(b)?(a):(b))
#define WARN(cond,...) ((void)(cond))
#define GENMASK_ULL(h,l) ((~0ULL<<(l))&(~0ULL>>(63-(h))))
#define GENMASK(h,l) ((~0UL<<(l))&(~0UL>>(63-(h))))
static u8 bitrev8(u8 x){u8 y=0;for(unsigned i=0;i<8;i++)y|=((x>>i)&1)<<(7-i);return y;}
#define sizeof_field(t,f) sizeof(((t*)0)->f)
#include "fields_compat.inc"
#define pack_fields_u8 original_pack_fields_u8
#define pack_fields_u16 original_pack_fields_u16
#define unpack_fields_u8 original_unpack_fields_u8
#define unpack_fields_u16 original_unpack_fields_u16
'''
    extracted=mac+b"\n".join(defs)+b"\n"
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/"fields_compat.inc").write_bytes(flags+fields);(d/"packing_fields_kunit_body.inc").write_bytes(body);(d/"host.c").write_bytes(HOST.read_bytes());(d/"original.c").write_bytes(prelude+extracted)
        po=compiled(comp,pack,d,"pack",PACK_OBJ);fo=compiled(comp,field,d,"fields",FIELD_OBJ)
        rel=run("readelf","-Wr",fo);assert rel.count(b"R_X86_64_PLT32")==1 and b"native_linux_pack_u64_values_v1" in rel
        abi=d/"field.abi";run("objcopy","--dump-section",".hia.abi="+str(abi),fo,d/"field-copy.o");ar=abi.read_bytes();assert ar[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",ar,8)==(1,3,320)
        records=[]
        for i,(name,k,params) in enumerate((("native_linux_pack_fields_values_v1",2,[7,6,6]),("native_linux_unpack_fields_values_v1",2,[6,7,6]),("native_linux_pack_u64_values_v1",1,[7,1,1,1,1]))):
            at=32+320*i;kk,l,n,r,e=struct.unpack_from("<5Q",ar,at);rec={"name":ar[at+168:at+168+l].decode(),"kind":kk,"parameters":list(struct.unpack_from("<"+"Q"*n,ar,at+40)),"result":r,"effects":e};assert rec=={"name":name,"kind":k,"parameters":params,"result":1,"effects":14};records.append(rec)
        missing=subprocess.run(["ld","-shared","--no-undefined",str(fo),"-o",str(d/"missing.so")],capture_output=True);assert missing.returncode!=0
        native=[link(d,"fields-forward",[po,fo]),link(d,"fields-reverse",[fo,po])];base=["cc","-std=gnu11","-fno-builtin","-fno-strict-aliasing","-I.","-ffile-prefix-map="+str(d)+"=."];san=["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]
        refs=[];profiles=[];canonical=None
        for name,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",san)):
            libname="original-"+name+".so";run(*base,*flags,"-shared","-fPIC","original.c","-o",libname,cwd=d)
            lib=ctypes.CDLL(str(d/libname));p=lib.original_pack_fields_u16;u=lib.original_unpack_fields_u16
            for f in (p,u):f.argtypes=[P,Z,P,ctypes.POINTER(Field),Z,B];f.restype=None
            refs.append((p,u))
            for profile,h,name_so in [("original-"+name,False,libname)]+[("native-"+order+"-"+name,True,lib[0].name) for order,lib in zip(("forward","reverse"),native)]:
                run(*base,*flags,"-DHOST_NATIVE="+str(int(h)),"host.c","-L.","-Wl,-rpath,$ORIGIN","-l:"+name_so,"-o",profile,cwd=d)
                if h:assert all(re.search(rb"\bU native_linux_"+x+rb"_fields_values_v1$",run("nm","-D",d/profile),flags=re.M) for x in (b"pack",b"unpack"))
                actual=run(d/profile);assert actual.rstrip().endswith(b"SUMMARY 1 1 7 0"),actual.splitlines()[-1:]
                if canonical is None:canonical=actual
                else:assert actual==canonical,profile
                profiles.append({"profile":profile,"transcript_sha256":sha(actual),"consumer_sha256":sha((d/profile).read_bytes()),"exit":0})
        rng=random.Random(20261224);stream=hashlib.sha256();shapes=512;asc=desc=0
        for i in range(shapes):
            length=(rng.randrange(16)+1)*4;bit=rng.randrange(4);offset=0;fields=[]
            for j in range(rng.randrange(1,9)):
                if bit>=length*8:break
                width=min(rng.randrange(1,65),length*8-bit);size=next(s for s in (1,2,4,8) if s*8>=width);offset=(offset+size-1)&~(size-1)
                fields.append((bit+width-1,bit,offset,size));bit+=width+rng.randrange(4);offset+=size+rng.randrange(3)
            if i%2:fields.reverse();desc+=1
            else:asc+=1
            values=rng.randbytes(offset+8);initial=rng.randbytes(length);q=i%8;table=descriptor(q,fields);f=(Field*len(fields))(*(Field(*x) for x in fields))
            want=pack_model(initial,values,fields,q);unpack_initial=rng.randbytes(len(values));unpacked=unpack_model(want,unpack_initial,fields,q)
            for _,p,u in native:
                dest=Owned(initial);v=Owned(values);dsc=Owned(table);assert p(dest.ptr,length,v.ptr,len(values),dsc.ptr,len(table))==0;dest.check(want);v.check(values);dsc.check(table)
                out=Owned(unpack_initial);assert u(dest.ptr,length,out.ptr,len(values),dsc.ptr,len(table))==0;out.check(unpacked);dest.check(want);dsc.check(table)
            for p,u in refs:
                dest=Owned(initial);v=Owned(values);p(dest.ptr,length,v.ptr,f,len(fields),q);dest.check(want);v.check(values)
                out=Owned(unpack_initial);u(dest.ptr,length,out.ptr,f,len(fields),q);out.check(unpacked)
            stream.update(table+initial+values+want+unpack_initial+unpacked)
        bad=[("truncated",8,16,descriptor(0,[(7,0,0,1)])[:-1]),("unknown_quirks",8,16,descriptor(8,[(7,0,0,1)])),("nonmultiple4",7,16,descriptor(0,[(7,0,0,1)])),("reverse_bits",8,16,descriptor(0,[(0,7,0,1)])),("outside_pbuf",8,16,descriptor(0,[(64,64,0,1)])),("field_width",8,16,descriptor(0,[(8,0,0,1)])),("unsupported_size",8,16,descriptor(0,[(7,0,0,3)])),("outside_values",8,16,descriptor(0,[(7,0,16,1)])),("late_overlap",8,16,descriptor(0,[(7,0,0,1),(9,7,1,1)])),("direction_flip",8,16,descriptor(0,[(7,0,0,1),(31,24,1,1),(15,8,2,1)])),("reserved_header",8,16,struct.pack("<Q",1|(1<<24))+struct.pack("<HHHH",7,0,0,1)),("count_cap",8,16,struct.pack("<Q",65)+bytes(520))]
        for name,pn,vn,table in bad:
            for _,pk,up in native:
                pd=bytes([0x55])*pn;vd=bytes([0x66])*vn;p=Owned(pd);v=Owned(vd);dsc=Owned(table)
                assert pk(p.ptr,pn,v.ptr,vn,dsc.ptr,len(table))==INVALID,name
                assert up(p.ptr,pn,v.ptr,vn,dsc.ptr,len(table))==INVALID,name
                p.check(pd);v.check(vd);dsc.check(table)
        needle=b"select(right,reverse,bit)";assert pack.count(needle)==1
        wrongpack=compiled(comp,pack.replace(needle,b"select(right,bit,bit)"),d,"wrong-pack");_,wrong,_=link(d,"wrong-field-provider",[wrongpack,fo])
        dsc=Owned(descriptor(1,[(0,0,0,1)]));p=Owned(bytes(4));v=Owned(b"\1");assert wrong(p.ptr,4,v.ptr,1,dsc.ptr,16)==0;p.check(bytes([0,0,0,1]));assert pack_model(bytes(4),b"\1",[(0,0,0,1)],1)==bytes([0,0,0,128])
        out={"schema":"hepta-packed-fields-ordinary-copied-v1","status":"PASS","linux_commit":LINUX,"baseline_pack_parent":PARENT,"source_sha256":FIELD_SHA,"object_sha256":FIELD_OBJ,"provider_source_sha256":PACK_SHA,"provider_object_sha256":PACK_OBJ,"compiler_sha256":COMPILER_SHA,"host_adapter_sha256":sha(HOST.read_bytes()),"original_files":{k:{"path":v[0],"git_blob":v[1],"sha256":v[2]} for k,v in ORIG.items()},"original_extracted_field_and_pack_functions_sha256":sha(extracted),"original_two_field_test_bodies_sha256":sha(body),"original_field_test_bodies":2,"original_assertions_per_profile":7,"profiles":profiles,"native_graph":{"objects":2,"field_abi":records,"typed_import_PLT32":1,"final_relocations":0,"missing_pack_provider_exit":missing.returncode,"two_linked_sha256":[sha(x[0].read_bytes()) for x in native]},"additional_defined_rows":shapes,"ascending_rows":asc,"descending_rows":desc,"original_C_additional_calls":shapes*6,"native_additional_calls":shapes*4,"extra_transcript_sha256":stream.hexdigest(),"invalid_descriptor_no_write": [x[0] for x in bad],"compiled_wrong_provider":{"actual_output":[0,0,0,1],"expected_output":[0,0,0,128],"wrong_pack_object_sha256":sha(wrongpack.read_bytes()),"field_object_unchanged":True},"scope":"Copied byte/number records only: header count/quirks plus explicit LE u16 start,end,offset,size descriptors, count≤64, pbuf length multiple4≤4096, full runtime preflight of field extent/order/nonoverlap before any writes; validated provider exact. Original public field U8 bodies use host low-level macro adapter, not original compile-time pointer/struct inference. Additional original U16 field C bodies with actual aligned local values. No actual hardware/register/packet/driver, native kernel, production or stock KUnit.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","original_fields_assertions_per_profile":7,"additional_defined_rows":shapes,"original_C_calls":shapes*6,"native_calls":shapes*4,"invalid_no_write":len(bad),"wrong_provider_executed":True}))
if __name__=="__main__":main()
