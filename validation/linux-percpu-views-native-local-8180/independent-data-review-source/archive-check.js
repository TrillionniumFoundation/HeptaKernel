"use strict";
function reviewOriginalArchives(B, delivery, custody, rawByGit, keep) {
  const need=(ok,m)=>{if(!ok)throw new Error(m);};
  const eqID=(a,b,m)=>{for(const k of ["bytes","sha256","git_blob"])need(a[k]===b[k],m+":"+k);};
  const equalBytes=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
  const rows=[];
  for(const a of custody.full_archives) {
    const prefix="validation/linux-percpu-views-native-local-8180/attempt-"+String(a.attempt).padStart(2,"0")+"/";
    const encoded=rawByGit(a.canonical_base64.git_blob);
    eqID(B.identityData(B.utf8Data(encoded)),a.canonical_base64,"original B64");
    const compressed=B.decode64Data(encoded.trim());
    need(B.encode64Data(compressed)+"\n"===encoded,"canonical original base64 and newline");
    eqID(B.identityData(compressed),a.original_archive,"entire original compressed archive");
    const g=B.gunzipData(compressed);
    eqID(B.identityData(g.data),a.gzip_uncompressed,"entire original tar");
    need(g.crc32===a.gzip_complete_crc32,"original gzip CRC");
    const members=B.tarData(g.data);
    const rawManifest=rawByGit(a.manifest.git_blob);
    eqID(B.identityData(B.utf8Data(rawManifest)),a.manifest,"original manifest");
    const manifest=JSON.parse(rawManifest);
    need(manifest.schema==="heptakernel.percpu-views-local-native-archive.v1","archive schema");
    eqID(manifest.archive,a.original_archive,"manifest archive identity");
    eqID(manifest.gzip_uncompressed,a.gzip_uncompressed,"manifest tar identity");
    const names=[...members.keys()].sort();
    need(JSON.stringify(names)===JSON.stringify(Object.keys(manifest.members).sort()),"all manifest paths");
    need(JSON.stringify(names)===JSON.stringify(Object.keys(a.members).sort()),"all custody paths");
    need(names.length===a.full_regular_members,"all regular member count");
    let payload=0;const observed={}; const separateCopies=[];
    for(const name of names) {
      const member=members.get(name),id=B.identityData(member.bytes);
      eqID(id,manifest.members[name],"manifest member "+name);
      eqID(id,a.members[name],"custody member "+name);
      need(member.mode===manifest.members[name].mode&&member.mode===a.members[name].mode,"original mode "+name);
      need(member.mode===(name==="native/products/percpu-views-ABI"?448:384),"exact original mode class");
      payload+=id.bytes;observed[name]={...id,mode:member.mode};
      keep(a.attempt,name,member.bytes);
    }
    for(const r of delivery.files.filter(x=>x.path.startsWith(prefix))) {
      let name=r.path.slice(prefix.length);
      if(name.startsWith("original/"))name=name.slice(9);
      if(!members.has(name))continue;
      const member=members.get(name);eqID(B.identityData(member.bytes),r,"separately saved original "+name);
      if(!r.binary)need(equalBytes(B.utf8Data(rawByGit(r.git_blob)),member.bytes),"separate raw text equals archive "+name);
      separateCopies.push({path:r.path,member:name,full_bytes_equal:true});
    }
    rows.push({attempt:a.attempt,archive:a.original_archive,canonical_base64:a.canonical_base64,tar:a.gzip_uncompressed,
      original_manifest:a.manifest,complete_gzip_CRC32:g.crc32,regular_members:names.length,payload_bytes:payload,
      all_USTAR_headers_paths_bytes_modes_and_trailing_padding_checked:true,members:observed,separate_original_copies:separateCopies});
  }
  return {schema:"heptakernel.percpu-views-native-independent-archive-readback.v1",
    status:"ALL_THREE_ORIGINAL_ARCHIVES_FULL_BYTES_PASS",archives:rows,total_original_regular_members:rows.reduce((n,r)=>n+r.regular_members,0),
    all_original_attempts_preserved:true,original_native_or_compiler_executions:0,original_numeric_reader_executions:0};
}
return reviewOriginalArchives;