'use strict';
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const root = '/tmp/heptakernel-8180-vm-linked99-recovery';
function identity(b) {
  return {bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex'),
    git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+b.length+'\0')).update(b).digest('hex')};
}
function need(ok, why) {if (!ok) throw Error(why);}
function pinned(relative, sha) {
  const b=fs.readFileSync(path.join(root,relative));
  need(identity(b).git_blob===sha,'full pinned source '+relative);
  return b.toString('utf8');
}
const byteSource=pinned('source-blobs/8cdd750096410928facad2c5b9c70dba5d21f880','8cdd750096410928facad2c5b9c70dba5d21f880');
const elfSource=pinned('source-blobs/a9c1ba89a60e2c9dcb61eb8602fcf4130eb6af2f','a9c1ba89a60e2c9dcb61eb8602fcf4130eb6af2f');
const original=pinned('source-blobs/0748e2713e49b25f8bcf800bede34836ce7ca4e5','0748e2713e49b25f8bcf800bede34836ce7ca4e5');
const binding=JSON.parse(fs.readFileSync(path.join(root,'actual-binding.json'),'utf8'));
const bound=fs.readFileSync(path.join(root,'compare-original99-graph-data-bound.js'),'utf8');
const old='const LINKED99_ACTUAL_BINDING = null;';
const replacement='const LINKED99_ACTUAL_BINDING = '+JSON.stringify(binding,null,2)+';';
need(original.split(old).length===2 && original.replace(old,()=>replacement)===bound,'only exact actual-binding literal');
need(bound.replace(replacement,()=>old)===original,'complete binding inverse');
const custody=JSON.parse(pinned('complete-zip-custody.json','22f070281bc3b557791f126f8d6d0fe145747818'));
const selected=custody.saved_selected_members.filter(r=>r.local_path.startsWith('original-graph/'));
need(selected.length===159,'all original graph rows');
const files=new Map();
for(const r of selected) {
  const name=r.local_path.slice('original-graph/'.length),p=path.join(root,r.local_path),st=fs.lstatSync(p);
  need(st.isFile() && !st.isSymbolicLink() && (st.mode&4095)===r.mode,'original member type/mode');
  const b=fs.readFileSync(p),id=identity(b);
  need(['bytes','sha256','git_blob'].every(k=>id[k]===r[k]),'complete saved original file '+name);
  files.set(name,{bytes:new Uint8Array(b),mode:r.mode});
}
const byteHelpers=new Function(byteSource+'\nreturn {identityData};')();
const readers=new Function(elfSource)()(byteHelpers.identityData);
const compare=new Function(bound)();
const result=compare(files,readers,byteHelpers.identityData);
need(result.status==='PASS' && result.blocking_findings.length===0,'independent whole-image result');
const serialized=JSON.stringify(result,null,2)+'\n';
fs.writeFileSync(path.join(root,'independent-image-review.json'),serialized,{flag:'wx',mode:384});
console.log(JSON.stringify({status:result.status,output:identity(Buffer.from(serialized)),objects:result.candidate_objects,
  exports:result.unique_exports,imports:result.typed_import_records,CALLs:result.external_CALL_relocations,
  all_original_files:result.original_output_files_including_report,original_payload_bytes:result.original_graph_file_payload_bytes,
  original_parent_CI_conclusion:'failure',new_linker_calls:0,new_compiler_calls:0,ELF_instructions_executed:false}));
