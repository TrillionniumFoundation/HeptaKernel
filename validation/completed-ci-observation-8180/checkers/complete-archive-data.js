function verifySavedCIArchive(parts,manifest,H){
 const need=(v,m)=>{if(!v)throw Error(m);};
 const equal=(raw,id)=>{const actual=H.identityData(raw);for(const k of ["bytes","sha256","git_blob"])need(actual[k]===id[k],"complete identity "+k);return actual;};
 const decode=(text,bytes)=>{need(typeof text==="string"&&text.endsWith("\n")&&!text.slice(0,-1).includes("\n"),"canonical part text");const b=text.slice(0,-1),raw=new Uint8Array(bytes);let offset=0;for(let i=0;i<b.length;i+=480000){const c=H.decode64Data(b.slice(i,i+480000));raw.set(c,offset);offset+=c.length;}need(offset===bytes,"complete decoded part");return raw;};
 const txt=(raw)=>{let s="";for(let i=0;i<raw.length;i+=16384)s+=String.fromCharCode(...raw.subarray(i,i+16384));return decodeURIComponent(escape(s));};
 need(parts.length>0&&parts.length<=16,"bounded complete partition");
 const gzip=new Uint8Array(manifest.archive.bytes);let offset=0;
 for(let i=0;i<parts.length;i++){const p=parts[i];need(p.meta.index===i&&p.meta.offset===offset,"consecutive parts");equal(H.utf8Data(p.text),p.meta.transport);const raw=decode(p.text,p.meta.raw.bytes);equal(raw,p.meta.raw);gzip.set(raw,offset);offset+=raw.length;}
 need(offset===gzip.length,"whole original archive coverage");
 const nodes=[],leaves=[];let physicalMembers=0;
 function node(packed,expected,label){
  need(nodes.length<32&&packed.length>=18&&packed.length<=12*1024*1024,"bounded archive node");
  const packedId=equal(packed,expected.archive),end=packed.length-4;
  const size=(packed[end]+packed[end+1]*256+packed[end+2]*65536+packed[end+3]*16777216)>>>0;
  need(size<=128*1024*1024,"bounded original uncompressed tar");
  const inflated=H.gunzipData(packed),tar=H.tarData(inflated.data);
  need(expected.members&&typeof expected.members==="object"&&!Array.isArray(expected.members),"explicit member table");
  const names=Object.keys(expected.members);need(tar.size===names.length&&tar.size<=1000,"exact complete member set");
  const nested=new Set(),children=[];
  for(const name of names){const row=tar.get(name),want=expected.members[name];need(row&&row.mode===want.mode,"exact member mode");equal(row.bytes,want);
   if(name.endsWith("evidence.tar.gz")){const prefix=name.slice(0,-"evidence.tar.gz".length),manifestName=prefix+"archive-manifest.json";if(tar.has(manifestName)){nested.add(name);nested.add(manifestName);children.push({name,manifestName});}}}
  for(const name of names)if(!nested.has(name)){const row=tar.get(name);leaves.push({path:label+name,...H.identityData(row.bytes),mode:row.mode});}
  physicalMembers+=tar.size;nodes.push({path:label||".",archive:packedId,gzip_crc32:inflated.crc32,tar_bytes:inflated.size,members:tar.size,children:children.length});
  for(const child of children)node(tar.get(child.name).bytes,JSON.parse(txt(tar.get(child.manifestName).bytes)),label+child.name.slice(0,-"evidence.tar.gz".length));
 }
 node(gzip,manifest,"");
 return {schema:"heptakernel.complete-saved-CI-archive-independent-data-review.v1",status:"ALL_ORIGINAL_ARCHIVE_BYTES_AND_MEMBERS_VERIFIED",archive:H.identityData(gzip),archive_nodes:nodes,physical_tar_members:physicalMembers,logical_leaf_members:leaves.length,logical_leaf_bytes:leaves.reduce((n,r)=>n+r.bytes,0),logical_files:leaves,original_compiler_calls:0,original_solver_calls:0,original_native_calls:0};
}
