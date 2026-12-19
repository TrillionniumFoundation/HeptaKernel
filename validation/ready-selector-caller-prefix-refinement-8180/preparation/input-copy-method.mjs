// SPDX-License-Identifier: MIT
// First data-copy materialization only. Never imports project or object code.
import fs from "node:fs";
import crypto from "node:crypto";
const ROOT="/tmp/heptakernel-8180-caller-prefix-proof-r-01";
const PINS=[
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/prove-prefix-relations.mjs",
    "bytes": 51189,
    "sha256": "7908882871a57b43f77e842011f2e569ac57a8ca576e1faad0f4c5c861f075c0",
    "git_blob": "413f5f0252b0c37bcb11cb40bba01771b78c9689"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/observe-prefix-proof-once.mjs",
    "bytes": 12778,
    "sha256": "687b2f0ddb0fbf98c1386d60ebf9195d662ae062b8a1afafd5c3a40f08eed3f8",
    "git_blob": "257360a45081ab54ce749e6f8efa9298fe1f77ab"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/prefix-decoded-report.json",
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/decode-caller-prefixes.py",
    "bytes": 53756,
    "sha256": "5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349",
    "git_blob": "e50502bd71132f7e8d4d973bb912dc99105fb20c"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/prefix-scope-hint.json",
    "bytes": 3005,
    "sha256": "d6f621e746c0f4a854e9237a4df53350c30f0ce5e110ce2b392a6b457cfe1d93",
    "git_blob": "fb8dc75b2bbca83554a722080b31b707d641e96e"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/decoder-original-executions.json",
    "bytes": 11264,
    "sha256": "1430b91d325cef20f99fb3be7785d59965d5971eb4a8b70f3992068e85d9efc0",
    "git_blob": "6edb18d1d22be6c58f84b9bb83906a0b42f92b8f"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/decoder.stdout",
    "bytes": 1202,
    "sha256": "8f3a547da53c3d46fdec90165515b9a7f1b79309f3f07137e29466bab7f0533e",
    "git_blob": "a6747fbda0185e375c17e69799b7771abe4f7274"
  },
  {
    "path": "/tmp/heptakernel-8180-caller-prefix-proof-r-01/inputs/stack-object.data.base64",
    "bytes": 97497,
    "sha256": "6fc25f7bb7c623a1f9f6258f29cfe96a9f8ec0a51c9227d552e7293edb324f7f",
    "git_blob": "b61e2cbbba307fad7fbd8456acbb0571dfbb1c48"
  }
];

const need=(b,s)=>{if(!b)throw Error(s);};
const id=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update("blob "+b.length+"\0").update(b).digest("hex")});
const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
const inputs=[];
for(const p of PINS){const st=fs.lstatSync(p.path);need(st.isFile()&&!st.isSymbolicLink(),"regular input");const bytes=fs.readFileSync(p.path);need(same(id(bytes),p),"complete fixed text identity "+p.path);fs.chmodSync(p.path,0o600);inputs.push({path:p.path,...id(bytes)});}
const raw=fs.readFileSync(ROOT+"/inputs/stack-object.data.base64","ascii");need(/^[A-Za-z0-9+/]*={0,2}\n$/.test(raw),"canonical one-line base64");
const object=Buffer.from(raw.trim(),"base64");need(object.toString("base64")+"\n"===raw,"canonical base64 readback");
const objectID={bytes:73120,sha256:"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",git_blob:"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"};need(same(id(object),objectID),"complete original object data identity");
const outputs=[];
for(const [name,bytes]of[["stack-object.data",object],["decoder.stderr",Buffer.alloc(0)]]){
 const file=ROOT+"/inputs/"+name;fs.writeFileSync(file,bytes,{flag:"wx",mode:0o600});const back=fs.readFileSync(file),st=fs.lstatSync(file);
 need(back.equals(bytes)&&st.isFile()&&(st.mode&0o777)===0o600,"complete copied data readback");outputs.push({path:file,...id(back)});
}
const report={schema:"heptakernel.ready-caller-prefix-input-copy.v1",status:"FIXED_DATA_COPIES_READY",inputs,outputs,decoded_object:objectID,object_execution:0,proof_invocations:0,decoder_invocations:0,compiler_invocations:0};
const bytes=Buffer.from(JSON.stringify(report,null,2)+"\n");fs.writeFileSync(ROOT+"/input-copy-report.json",bytes,{flag:"wx",mode:0o600});
need(fs.readFileSync(ROOT+"/input-copy-report.json").equals(bytes),"report readback");process.stdout.write(JSON.stringify({status:report.status,report:id(bytes),inputs:inputs.length,outputs:outputs.length,object_execution:0})+"\n");
