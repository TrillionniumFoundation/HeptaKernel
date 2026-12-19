import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const ROOT="/tmp/heptakernel-8180-f11-full-decode-r-01";
const INPUTS=[
  {
    "role": "object",
    "source": "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/stack-object.data",
    "relative": "inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  {
    "role": "disassembly",
    "source": "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/disassembly.stdout",
    "relative": "inputs/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  {
    "role": "source",
    "source": "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/stack-source.hepta",
    "relative": "inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  {
    "role": "stack",
    "source": "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/stack-delta-report.json",
    "relative": "inputs/stack-delta-report.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  {
    "role": "baseline",
    "source": "/tmp/heptakernel-8180-f12-suffix-decode-k-02/decode_ready_f12_suffix.py",
    "relative": "inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  {
    "role": "method",
    "source": "/tmp/heptakernel-8180-f11-raw-source-r-01/decode_ready_f11.py",
    "relative": "decode_ready_f11.py",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  }
];
const id=b=>({bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex'),git_blob:crypto.createHash('sha1').update(Buffer.concat([Buffer.from('blob '+b.length+'\0'),b])).digest('hex')});
const need=(c,m)=>{if(!c)throw Error(m)};
const stamp=s=>[s.dev,s.ino,s.mode,s.size,s.mtimeNs,s.ctimeNs,s.nlink].map(String).join(':');
function read(p){
 const a=fs.lstatSync(p,{bigint:true});need(a.isFile()&&a.nlink===1n&&a.size<=4194304n,'regular bounded input');
 const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{need(stamp(fs.fstatSync(fd,{bigint:true}))===stamp(a),'open stat');const b=fs.readFileSync(fd);need(BigInt(b.length)===a.size&&stamp(fs.fstatSync(fd,{bigint:true}))===stamp(a)&&stamp(fs.lstatSync(p,{bigint:true}))===stamp(a),'whole read stat');return b;}finally{fs.closeSync(fd);}
}
function pin(b,row){need(JSON.stringify(id(b))===JSON.stringify({bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob}),'whole identity '+row.role);}
function write(p,b){const fd=fs.openSync(p,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(fd,b);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}need(read(p).equals(b),'copy bytes');need((Number(fs.lstatSync(p).mode)&0o777)===0o600,'copy mode');}
need(!fs.existsSync(ROOT),'fresh root required');
const held=INPUTS.map(row=>{const b=read(row.source);pin(b,row);return b;});
fs.mkdirSync(ROOT,{mode:0o700});fs.mkdirSync(path.join(ROOT,'inputs'),{mode:0o700});
try{
 for(let i=0;i<INPUTS.length;i++)write(path.join(ROOT,INPUTS[i].relative),held[i]);
 for(let i=0;i<INPUTS.length;i++){need(read(INPUTS[i].source).equals(held[i]),'original postread');need(read(path.join(ROOT,INPUTS[i].relative)).equals(held[i]),'copy postread');}
 const self=read(new URL(import.meta.url));const report={schema:'heptakernel.ready-f11-new-input-copy-result.v1',status:'FIXED_INPUTS_PREPARED_NOT_EXECUTED',method:id(self),files:INPUTS.map(r=>({...r,destination:path.join(ROOT,r.relative),copy_mode:'0600',original_postread_equal:true,copy_postread_equal:true})),bytes:held.reduce((n,b)=>n+b.length,0),all_inputs_verified_before_first_write:true,all_original_and_copy_postreads_equal:true,new_decoder_calls:0,old_method_calls:0,compiler_calls:0,target_calls:0,guest_calls:0};
 const raw=Buffer.from(JSON.stringify(report,null,2)+'\n');write(path.join(ROOT,'preparation.json'),raw);
 console.log(JSON.stringify({status:report.status,files:INPUTS.length,bytes:report.bytes,report:id(raw),new_decoder_calls:0,target_calls:0}));
}catch(error){try{write(path.join(ROOT,'preparation-failure.json'),Buffer.from(JSON.stringify({status:'FAIL',name:error.name,message:error.message,stack:error.stack,new_decoder_calls:0})+'\n'));}catch{}throw error;}
