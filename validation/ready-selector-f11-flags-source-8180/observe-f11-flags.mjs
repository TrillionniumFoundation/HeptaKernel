// SPDX-License-Identifier: GPL-2.0-only
// First-observation wrapper for a fixed new pure-data flags checker.
// This file and recipe are SOURCE_ONLY_NOT_RUN until an original terminal exists.
import * as fs from "node:fs";
import * as crypto from "node:crypto";
import * as path from "node:path";
import {fileURLToPath} from "node:url";
const ROOT = "/tmp/heptakernel-8180-f11-flags-r-01";
const OUT = ROOT+"/data-01";
const SELF = ROOT+"/observe-f11-flags.mjs";
const CHECKER = {
  "bytes": 39098,
  "sha256": "8d744e2805d371b2f6e863b7a947b88fd400d85133a04af975f47057cea5f830",
  "git_blob": "6118ffa9f7062842333d5415e585ad342abad82f"
};
const PINS = {
  "decoder": {
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "execution": {
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "stdout": {
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "launch": {
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "decoder_source": {
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  }
};
const NAMES = {
  "decoder": "f11-decoded-report.json",
  "execution": "f11-decoder-original-execution.json",
  "stdout": "f11-decoder.stdout",
  "stderr": "f11-decoder.stderr",
  "launch": "f11-decoder-frozen-launch.json",
  "decoder_source": "f11-decoder-source.py.txt"
};
const RAW_FUNCTION = {bytes:1919,sha256:"23bd392902baed5b883f7a2aa84a5eceaaedfaf07efda19ec08ea581d430c8ae",git_blob:"718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0"};
const MAX_INPUT=2097152,MAX_OUTPUT=8388608;
const NO_OLD_SUBJECTS={old_decoder_or_flags_calls:0,compiler_calls:0,target_or_CPU_calls:0,guest_calls:0,git_ref_updates:0};
let checkerCalls=0,moduleImportStarted=false;
function scope(){return {new_data_checker_invocations:checkerCalls,new_module_import_started:moduleImportStarted,...NO_OLD_SUBJECTS};}
function need(ok,message){if(!ok)throw new Error(message);}
function ident(raw){return {bytes:raw.length,sha256:crypto.createHash("sha256").update(raw).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+raw.length+"\0")).update(raw).digest("hex")};}
function same(a,b){
  if(a===b)return true;if(a===null||b===null||typeof a!==typeof b||typeof a!=="object")return false;
  if(Array.isArray(a)||Array.isArray(b))return Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((v,i)=>same(v,b[i]));
  const ka=Object.keys(a).sort(),kb=Object.keys(b).sort();return same(ka,kb)&&ka.every(k=>same(a[k],b[k]));
}
function stamp(s){return {dev:String(s.dev),ino:String(s.ino),size:String(s.size),mode:String(s.mode),mtime_ns:String(s.mtimeNs),ctime_ns:String(s.ctimeNs)};}
function whole(file,pin=null,limit=MAX_INPUT){
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);let before,after,raw;
  try{
    before=fs.fstatSync(fd,{bigint:true});need(before.isFile()&&before.size>=0n&&before.size<=BigInt(limit)&&(before.mode&0o777n)===0o600n,"bounded regular mode-0600 file: "+file);
    if(pin)need(before.size===BigInt(pin.bytes),"whole expected input size: "+file);
    const n=Number(before.size);raw=Buffer.alloc(n);let off=0;
    while(off<n){const got=fs.readSync(fd,raw,off,n-off,null);need(got>0,"short original read");off+=got;}
    const more=Buffer.alloc(1);need(fs.readSync(fd,more,0,1,null)===0,"file grew during whole read");
    after=fs.fstatSync(fd,{bigint:true});need(same(stamp(before),stamp(after)),"stable whole file: "+file);
  }finally{fs.closeSync(fd);}
  const id=ident(raw);if(pin)need(same(id,pin),"complete SHA/size/Git identity: "+file);
  return {raw,identity:id,stamp:stamp(after),path:file};
}
function ascii(raw){
  for(const b of raw)need(b<128,"exact ASCII source/data only");
  const text=raw.toString("ascii");need(Buffer.from(text,"ascii").equals(raw),"complete ASCII byte round trip");return text;
}
function writeNew(name,raw){
  need(Buffer.isBuffer(raw)&&raw.length<=MAX_OUTPUT,"bounded output bytes");
  const file=path.join(OUT,name),fd=fs.openSync(file,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
  try{let off=0;while(off<raw.length){const got=fs.writeSync(fd,raw,off,raw.length-off);need(got>0,"output write progress");off+=got;}fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  const back=whole(file,ident(raw),MAX_OUTPUT);need(back.raw.equals(raw),"whole output readback");return back.identity;
}
function jsonBytes(value){return Buffer.from(JSON.stringify(value,null,2)+"\n","utf8");}
function writeStream(fd,text){const raw=Buffer.from(text,"utf8");let off=0;while(off<raw.length){const n=fs.writeSync(fd,raw,off,raw.length-off);need(n>0,"full stream write");off+=n;}}
function sameRead(before,after){need(before.raw.equals(after.raw)&&same(before.identity,after.identity)&&same(before.stamp,after.stamp),"complete source/input postread: "+before.path);}
let outputCreated=false;
const started=process.hrtime.bigint();
try{
  need(process.platform==="linux"&&typeof process.versions.v8==="string"&&Number.parseInt(process.versions.node.split(".")[0],10)>=18,"Linux Node/V8 >= 18 required");
  need(same(process.execArgv,["--max-old-space-size=384"])&&process.argv.length===2,"fixed engine budget and no extra program arguments");
  need(fileURLToPath(import.meta.url)===SELF&&path.resolve(process.argv[1])===SELF,"exact frozen observer location");
  need(same(Object.keys(process.env).sort(),["LC_ALL","PATH"])&&process.env.PATH==="/usr/local/bin:/usr/bin:/bin"&&process.env.LC_ALL==="C","exact cleared environment");
  need(process.umask()===0o077,"restrictive inherited umask");
  const own=whole(SELF),checker=whole(ROOT+"/check-f11-flags.mjs",CHECKER);
  const records=Object.create(null),texts=Object.create(null);
  for(const [role,pin] of Object.entries(PINS)){records[role]=whole(ROOT+"/inputs/"+NAMES[role],pin);texts[role]=ascii(records[role].raw);}
  const checkerText=ascii(checker.raw);
  fs.mkdirSync(OUT,{mode:0o700});outputCreated=true;
  need((fs.lstatSync(OUT).mode&0o777)===0o700,"fresh private output directory");
  moduleImportStarted=true;
  const module=await import("data:text/javascript;base64,"+Buffer.from(checkerText,"ascii").toString("base64"));
  need(same(Object.keys(module).sort(),["PINS","SCOPE","checkF11FlagOrigins","parseExactJSON"].sort())&&same(module.PINS,PINS)&&typeof module.checkF11FlagOrigins==="function","fixed pure checker export surface");
  checkerCalls++;
  const result=module.checkF11FlagOrigins(texts);
  need(checkerCalls===1&&result&&typeof result==="object"&&typeof result.passed==="boolean"&&!Object.hasOwn(result,"observer"),"one new result object");
  need(result.schema==="heptakernel.ready-f11-CF-ZF-flags-reaching-definitions.v1"&&same(result.fixed_inputs,PINS),"result schema and exact input set");
  need(typeof result.function.raw_hex==="string"&&/^(?:[0-9a-f]{2}){1919}$/.test(result.function.raw_hex),"whole fixed raw fragment returned as data");
  const rawFunction=Buffer.from(result.function.raw_hex,"hex"),rawIdentity=ident(rawFunction);
  need(rawFunction.toString("hex")===result.function.raw_hex&&same(rawIdentity,RAW_FUNCTION)&&same(result.function.raw_identity_declared_in_fixed_decoder,RAW_FUNCTION),"independent whole saved raw-byte hash join");
  const after=[];
  for(const [role,pin] of Object.entries(PINS)){const r=whole(records[role].path,pin);sameRead(records[role],r);after.push({role,path:r.path,...r.identity,stat:r.stamp});}
  const checkerAfter=whole(checker.path,CHECKER),ownAfter=whole(SELF,own.identity);
  sameRead(checker,checkerAfter);sameRead(own,ownAfter);
  after.push({role:"checker",path:checkerAfter.path,...checkerAfter.identity,stat:checkerAfter.stamp});
  after.push({role:"observer",path:ownAfter.path,...ownAfter.identity,stat:ownAfter.stamp});
  need(after.length===8,"six originals plus two complete new source postreads");
  result.observer={
    identity:own.identity,checker:CHECKER,original_inputs:PINS,elapsed_nanoseconds:(process.hrtime.bigint()-started).toString(),
    engine:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,exec_path:process.execPath,exec_argv:process.execArgv},
    original_input_and_source_files:8,whole_postreads:after,whole_postreads_equal:true,
    captured_checker_bytes_imported:true,project_or_original_method_imports:0,complete_raw_fragment_hash_join:rawIdentity,
    requires_original_successful_process_terminal_and_complete_stderr:true,scope:scope()
  };
  const reportIdentity=writeNew("flags-report.json",jsonBytes(result));
  const summary={schema:"heptakernel.ready-f11-CF-ZF-flags-terminal.v1",status:result.status,passed:result.passed,report:reportIdentity,
    counts:result.counts,whole_postreads_equal:true,complete_raw_fragment_identity:rawIdentity,
    requires_original_exit_zero_and_no_failure_marker:true,scope:scope(),exit_code:result.passed?0:2};
  writeStream(1,JSON.stringify(summary)+"\n");
  process.exitCode=result.passed?0:2;
}catch(error){
  const failure={schema:"heptakernel.ready-f11-CF-ZF-flags-failure.v1",status:"FAIL",error_type:error?.name||"Error",
    message:String(error?.message||error),stack:String(error?.stack||""),scope:scope(),any_success_file_is_not_authoritative:true};
  try{
    if(!outputCreated){fs.mkdirSync(OUT,{mode:0o700});outputCreated=true;}
    writeNew("failure.json",jsonBytes(failure));
  }catch(retention){
    try{writeStream(2,"failure-retention-error: "+String(retention?.message||retention)+"\n");}catch{}
  }
  try{writeStream(2,String(error?.stack||error)+"\n");}catch{}
  process.exitCode=1;
}
