// SPDX-License-Identifier: MIT
// New data-only copy/preflight. No project module, decoder or proof is imported.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
const ROOT="/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01";
const ROWS=[
  {
    "role": "baseline",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/c225-decoder-source.py.txt",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1",
    "existing_new_source": false
  },
  {
    "role": "disassembly",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/disassembly.stdout",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99",
    "existing_new_source": false
  },
  {
    "role": "object",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-object.data",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
    "existing_new_source": false
  },
  {
    "role": "source",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-source.hepta",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a",
    "existing_new_source": false
  },
  {
    "role": "stack",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-delta-report.json",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-delta-report.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485",
    "existing_new_source": false
  },
  {
    "role": "decoder",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/data-01/f11-decoded-report.json",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928",
    "existing_new_source": false
  },
  {
    "role": "decoder_source",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/decode_ready_f11.py",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode_ready_f11.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8",
    "existing_new_source": false
  },
  {
    "role": "decoder_execution",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/original-execution.json",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4",
    "existing_new_source": false
  },
  {
    "role": "decoder_stdout",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/decode-01.stdout",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f",
    "existing_new_source": false
  },
  {
    "role": "decoder_stderr",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/decode-01.stderr",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
    "existing_new_source": false
  },
  {
    "role": "decoder_launch",
    "source": "/tmp/heptakernel-8180-f11-full-decode-r-01/frozen-launch.json",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c",
    "existing_new_source": false
  },
  {
    "role": "checker",
    "source": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e",
    "existing_new_source": true
  },
  {
    "role": "observer",
    "source": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/observe-f11-pre-atomic.mjs",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/observe-f11-pre-atomic.mjs",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335",
    "existing_new_source": true
  }
];
const need=(x,m)=>{if(!x)throw Error(m);};
const identity=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
function read(p,pin){
 need(path.isAbsolute(p)&&path.normalize(p)===p,"absolute normalized path");
 let current="/";for(const s of p.split("/").filter(Boolean)){current=path.join(current,s);need(!fs.lstatSync(current).isSymbolicLink(),"no symlink");}
 const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const a=fs.fstatSync(fd,{bigint:true});need(a.isFile()&&a.size<=4194304n,"bounded regular input");const b=fs.readFileSync(fd),z=fs.fstatSync(fd,{bigint:true}),named=fs.lstatSync(p,{bigint:true});
  for(const k of["dev","ino","mode","size","mtimeNs","ctimeNs","nlink"])need(a[k]===z[k]&&a[k]===named[k],"stable complete read");
  const id=identity(b);for(const k of["bytes","sha256","git_blob"])need(id[k]===pin[k],"whole fixed "+k+" "+p);return b;
 }finally{fs.closeSync(fd);}
}
function write(p,b){const fd=fs.openSync(p,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(fd,b);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
const original=new Map(),out=path.join(ROOT,"preparation.json");
need(!fs.existsSync(out)&&!fs.existsSync(path.join(ROOT,"inputs"))&&!fs.existsSync(path.join(ROOT,"data-01"))&&!fs.existsSync(path.join(ROOT,"proof-01.stdout"))&&!fs.existsSync(path.join(ROOT,"proof-01.stderr")),"all new destinations fresh");
for(const row of ROWS)original.set(row.role,read(row.source,row));
fs.mkdirSync(path.join(ROOT,"inputs"),{mode:0o700});
for(const row of ROWS){
 if(row.existing_new_source){need(row.source===row.destination&&["checker","observer"].includes(row.role),"only own new tool file mode change");fs.chmodSync(row.destination,0o600);}
 else write(row.destination,original.get(row.role));
}
const files=[];
for(const row of ROWS){
 const back=read(row.destination,row),current=read(row.source,row);need(back.equals(original.get(row.role))&&current.equals(original.get(row.role)),"full original and copied bytes equal");
 const st=fs.lstatSync(row.destination);need((st.mode&0o777)===0o600,"nonexecutable data/source mode");files.push({...row,mode:"0600",complete_source_postread_equal:true,complete_copy_readback_equal:true});
}
const report={schema:"heptakernel.ready-f11-pre-atomic-new-input-preparation.v1",status:"PREPARED_NOT_INVOKED",files:files.length,bytes:files.reduce((n,r)=>n+r.bytes,0),inputs:files,all_originals_read_before_first_copy:true,all_complete_postreads_equal:true,future_output_fresh:true,proof_invocations:0,decoder_invocations:0,compiler_calls:0,target_calls:0};
const bytes=Buffer.from(JSON.stringify(report,null,2)+"\n");write(out,bytes);need(fs.readFileSync(out).equals(bytes),"preparation report readback");process.stdout.write(JSON.stringify({status:report.status,files:report.files,bytes:report.bytes,report:identity(bytes),proof_invocations:0})+"\n");
