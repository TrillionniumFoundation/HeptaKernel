from pathlib import Path
import ast,base64,hashlib,json,stat,struct
ROOT=Path("/tmp/heptakernel-reciprocal-8180-01")
FRAME=ROOT/"inputs/original-frame.py"
OUT=ROOT/"object-review"
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
 before=path.lstat();assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
 raw=path.read_bytes();after=path.lstat()
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 return raw
def write(path,raw):
 with path.open("xb") as f:assert f.write(raw)==len(raw)
 path.chmod(0o600);assert read(path)==raw
def main():
 frame=read(FRAME);assert identity(frame)["git_blob"]=="9db079c9cea596c818119c425f3d9ce5ee15a585"
 tree=ast.parse(frame,filename=str(FRAME));names={"need","identity","canonical_object"}
 selected=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
 assert len(selected)==3 and {node.name for node in selected}==names
 ns={"struct":struct,"hashlib":hashlib,"ELF_HEADER":struct.Struct("<16sHHIQQQIHHHHHH"),"SECTION":struct.Struct("<IIQQQQIIQQ"),"SYMBOL":struct.Struct("<IBBHQQ")}
 exec(compile(ast.Module(body=selected,type_ignores=[]),str(FRAME),"exec"),ns)
 report_raw=read(ROOT/"compile-01/report.json");report=json.loads(report_raw)
 obj=read(ROOT/"compile-01/reciprocal.o")
 assert identity(obj)==report["object"] and identity(obj)["git_blob"]=="cc141ae072cc46a4cc88fa4b33abed5ab6a738db"
 assert report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2
 for i,row in enumerate(report["commands"],1):
  stdout=read(ROOT/("compile-01/compile-"+str(i)+".stdout"));stderr=read(ROOT/("compile-01/compile-"+str(i)+".stderr"))
  assert stdout==obj and stderr==b"" and row["exit_code"]==0
  assert identity(stdout)==row["stdout"] and identity(stderr)==row["stderr"]
 exports=["native_linux_reciprocal_value_packed","native_linux_reciprocal_divide_packed"]
 metadata={"source_export_order":exports,"source_import_order":[],"imports":{},"exports":{exports[0]:{"parameters":[3],"result":1,"effects":8,"call_sites":0},exports[1]:{"parameters":[3,1],"result":3,"effects":8,"call_sites":0}}}
 profile={"section":".hia.abi","magic":"HIALVW01","records":2,"external_calls":0,"contract":1}
 canonical=ns["canonical_object"](obj,metadata,profile)
 h=struct.Struct("<16sHHIQQQIHHHHHH").unpack_from(obj)
 table=[struct.Struct("<IIQQQQIIQQ").unpack_from(obj,h[6]+i*64) for i in range(h[12])]
 names_section=table[h[13]];strings=obj[names_section[4]:names_section[4]+names_section[5]]
 sections={}
 for entry in table:
  end=strings.index(0,entry[0]);name=strings[entry[0]:end].decode("ascii");sections[name]=obj[entry[4]:entry[4]+entry[5]]
 expected_hex=read(ROOT/"source/validation/linux-reciprocal-source-8180/expected-metadata.hex")
 assert identity(expected_hex)["git_blob"]=="c9e7e99d4a6f12efed28b3ce56b7828c6af10c5b"
 assert sections[".hia.abi"]==bytes.fromhex(expected_hex.decode("ascii")) and len(sections[".hia.abi"])==672
 assert identity(sections[".text"])==canonical["text"] and identity(sections[".hia.abi"])==canonical["metadata"]
 OUT.mkdir(mode=0o700)
 for name,raw in (("reciprocal.o.b64",obj),("text.b64",sections[".text"]),("metadata.b64",sections[".hia.abi"])):
  write(OUT/name,base64.b64encode(raw)+b"\n")
 result={"schema":"heptakernel.linux-reciprocal-original-object-data-review.v1","status":"COMPLETE_CANONICAL_OBJECT_AND_PREDICTED_METADATA_PASS",
  "original_report":identity(report_raw),"original_object":identity(obj),"frame":identity(frame),"canonical":canonical,"metadata":metadata,"profile":profile,
  "all672_predicted_metadata_bytes_equal":True,"whole_original_stdout_equal":True,"both_stderr_empty":True,
  "exports":exports,"actual_original_compiler_calls":2,"new_compiler_calls_in_this_reader":0,"native_calls":0,"GCC_calls":0,"guest_calls":0,
  "scope":"Saved original byte parsing only. Original need/identity/canonical_object definitions were selected from the complete fixed frame source. No candidate object or C source was executed."}
 raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();write(OUT/"report.json",raw)
 assert read(ROOT/"compile-01/reciprocal.o")==obj and read(ROOT/"compile-01/report.json")==report_raw and read(FRAME)==frame
 print(json.dumps({"status":result["status"],"report":identity(raw),"object":identity(obj),"canonical":canonical,"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
