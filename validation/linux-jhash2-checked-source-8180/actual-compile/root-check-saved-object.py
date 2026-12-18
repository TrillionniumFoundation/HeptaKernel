import hashlib,json,stat,struct
from pathlib import Path
p=Path("/tmp/heptakernel-jhash2-checked-8180-01/compile-01/jhash2-checked.o")
def ident(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
b=p.read_bytes()
assert ident(b)=={"bytes":8184,"sha256":"d1c0977b5ec14789d93d8ff504ee1f1733f8ba9b3671f6911bf1bbd1beb8b3d0","git_blob":"fbd0aee0838c49837158940ef78b9dc39e60d362"}
assert b[:16]==b"\x7fELF\x02\x01\x01"+b"\0"*9
h=struct.unpack_from("<HHIQQQIHHHHHH",b,16)
assert h[0:3]==(1,62,1) and h[3]==h[4]==h[6]==h[8]==h[9]==0 and h[7]==64 and h[10]==64
so,n,ni=h[5],h[11],h[12]
assert so+n*64==len(b)
sh=[struct.unpack_from("<IIQQQQIIQQ",b,so+i*64) for i in range(n)]
def body(s): return b[s[4]:s[4]+s[5]]
st=body(sh[ni])
def name(s,o): return s[o:s.index(b"\0",o)].decode("ascii")
sections=[{"name":name(st,s[0]),"kind":s[1],"flags":s[2],"offset":s[4],"bytes":s[5],"link":s[6],"info":s[7],"align":s[8],"entry_size":s[9]} for s in sh]
by={x["name"]:(x,s) for x,s in zip(sections,sh)}
assert set(by)=={"",".text",".symtab",".strtab",".shstrtab",".rela.text",".note.GNU-stack",".hia.abi"}
textbytes=body(by[".text"][1]);metadata=body(by[".hia.abi"][1]);syms=body(by[".symtab"][1]);strings=body(by[".strtab"][1]);rel=body(by[".rela.text"][1])
assert len(syms)%24==0 and rel==b"" and by[".note.GNU-stack"][0]["flags"]==0
symbols=[]
for i in range(len(syms)//24):
 sn,info,other,ndx,value,size=struct.unpack_from("<IBBHQQ",syms,i*24)
 symbols.append({"index":i,"name":name(strings,sn),"info":info,"other":other,"section":ndx,"offset":value,"bytes":size})
assert len(symbols)==3 and symbols[2]["index"]==2 and symbols[2]["name"]=="native_linux_jhash2_checked" and symbols[2]["info"]==18 and symbols[2]["section"]==1 and symbols[2]["offset"]+symbols[2]["bytes"]==len(textbytes)
expected=bytes.fromhex("4849414c5657303101000000000000000100000000000000400100000000000002000000000000001b00000000000000030000000000000001000000000000000a0000000000000006000000000000000300000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e61746976655f6c696e75785f6a68617368325f636865636b65640000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000100000000000000")
assert metadata==expected and len(metadata)==352
for stream in ("compile-1.stdout","compile-2.stdout"): assert p.with_name(stream).read_bytes()==b
for stream in ("compile-1.stderr","compile-2.stderr"): assert p.with_name(stream).read_bytes()==b""
print(json.dumps({"status":"ROOT_COMPLETE_SAVED_JHASH2_OBJECT_PASS","object":ident(b),"text":ident(textbytes),"metadata":ident(metadata),"sections":sections,"symbols":symbols,"metadata_all_bytes_equal":True,"both_original_stdout_equal":True,"imports":0,"external_relocations":0,"subject_calls":0},sort_keys=True))
