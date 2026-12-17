/* Data-only reconstruction of the fixed 96-object evidence archive.
 * Takes already fetched strings as arguments. It performs no I/O or subprocess.
 * Requires byte utilities 8cdd750096410928facad2c5b9c70dba5d21f880.
 */
function inspectOriginalLinkerArchive(manifestRaw, partTexts) {
  const sameIdentity=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;
  const manifestIdentity=identityData(utf8Data(manifestRaw));
  requireData(manifestIdentity.git_blob==="55b6eb2f070298b390d842f1197790a3ccf125e0"&&manifestIdentity.sha256==="5b8d1faa637a15331e50526afe3d2111c4922f610194e56e7fd8baa812282add","fixed archive manifest");
  const manifest=JSON.parse(manifestRaw),archive=new Uint8Array(manifest.archive.bytes),parts=[];
  let at=0;
  for(const part of manifest.parts) {
    const raw=partTexts[part.sha];
    requireData(typeof raw==="string"&&raw.endsWith("\n")&&!raw.slice(0,-1).includes("\n"),"one-line original base64");
    const outer=identityData(utf8Data(raw));
    requireData(outer.bytes===part.bytes&&outer.sha256===part.sha256&&outer.git_blob===part.sha,"complete raw transport identity");
    const chunk=decode64Data(raw.slice(0,-1)),id=identityData(chunk);
    requireData(sameIdentity(id,part.raw_chunk)&&part.raw_offset===at,"original chunk and ordered offset");
    requireData(at+chunk.length<=archive.length,"archive append bounds");
    archive.set(chunk,at);at+=chunk.length;parts.push({path:part.path,transport:outer,raw_offset:part.raw_offset,chunk:id});
  }
  const archiveIdentity=identityData(archive);
  requireData(at===archive.length&&sameIdentity(archiveIdentity,manifest.archive),"complete original archive");
  const decompressed=gunzipData(archive),members=tarData(decompressed.data);
  const expected=new Set(manifest.files.map(row=>row.archive_member));expected.add("custody.json");
  requireData(expected.size===manifest.archive_members&&members.size===expected.size,"all regular member names");
  for(const name of members.keys())requireData(expected.has(name),"no undeclared member");
  const identities=new Map();
  for(const [name,row] of members)identities.set(name,identityData(row.bytes));
  for(const row of manifest.files)requireData(sameIdentity(identities.get(row.archive_member),row),"original logical file full identity");
  const custody=members.get("custody.json");
  requireData(sameIdentity(identities.get("custody.json"),manifest.custody),"complete original custody");
  const custodyJson=JSON.parse(asciiData(custody.bytes,0,custody.bytes.length));
  requireData(Array.isArray(custodyJson.original_files)&&custodyJson.original_files.length===manifest.files.length,"custody row count");
  const fields=["archive_member","bytes","git_blob","logical_path","original_mode","original_path","sha256"];
  for(let i=0;i<manifest.files.length;i++) {
    const a=manifest.files[i],b=custodyJson.original_files[i];
    requireData(Object.keys(a).length===fields.length&&Object.keys(b).length===fields.length,"custody field set");
    for(const k of fields)requireData(a[k]===b[k],"custody row complete field equality");
  }
  const hash="d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b";
  const linker=members.get("raw/"+hash);
  requireData(linker&&linker.bytes.length===1861256&&identities.get("raw/"+hash).git_blob==="6d18c4bf72892c9c4b92ffa368da1353b696878a","exact original linker");
  const dependencyEvidence=manifest.files.filter(row=>/(?:^|\/)(?:lib|lib64)\/|ld-linux|libbfd|libctf|libsframe|libzstd|libz\.so|libc\.so/.test(row.original_path+" "+row.logical_path));
  return {
    original_linker_base64:encode64Data(linker.bytes),
    inspection:{
      schema:"heptakernel.exact-original-ld-archive-static-inspection.v1",
      status:"ARCHIVE_AND_ELF_DATA_READ_PASS",
      manifest:manifestIdentity,archive:archiveIdentity,parts,
      gzip_uncompressed_bytes:decompressed.size,gzip_crc32:decompressed.crc32,gzip_blocks:decompressed.blocks,
      original_files:manifest.files.length,regular_tar_members:members.size,
      complete_raw_member_identities:Object.fromEntries(identities),
      custody:identities.get("custody.json"),custody_all_fields_match_manifest:true,
      original_linker:identities.get("raw/"+hash),ELF:elfDependenciesData(linker.bytes),
      original_mode_rows:manifest.files.filter(row=>row.archive_member==="raw/"+hash).map(row=>({logical_path:row.logical_path,original_path:row.original_path,original_mode:row.original_mode})),
      dependency_library_files_in_this_archive:dependencyEvidence,
      scope:{files_written:false,linker_executed:false,ldd_executed:false,dynamic_loader_executed:false,project_code_executed:false,HIA_or_model_executed:false,compiler_executed:false,CI_triggered:false},
      limitation:"This statically reads the exact archived linker. DT_NEEDED/version requirements describe requirements, not current runner availability or an observed successful launch."
    }
  };
}
