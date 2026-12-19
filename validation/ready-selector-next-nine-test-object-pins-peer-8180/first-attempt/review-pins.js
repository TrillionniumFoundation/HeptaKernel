// SPDX-License-Identifier: MIT
// Pure data entry point: reviewPinChanges(input). No file, network or project execution.
const HASH = (()=>{const utf8Data=s=>Uint8Array.from(encodeURIComponent(s).replace(/%([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))),c=>c.charCodeAt(0));
const rotl=(x,n)=>(x<<n)|(x>>>(32-n)),rotr=(x,n)=>(x>>>n)|(x<<(32-n));
function padded(b){const p=new Uint8Array(Math.ceil((b.length+9)/64)*64);p.set(b);p[b.length]=128;const d=new DataView(p.buffer);d.setUint32(p.length-8,Math.floor(b.length/0x20000000),false);d.setUint32(p.length-4,(b.length*8)>>>0,false);return p;}
const hex=a=>Array.from(a,x=>(x>>>0).toString(16).padStart(8,"0")).join("");
function sha1(b){const p=padded(b),d=new DataView(p.buffer),h=new Uint32Array([0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0]),w=new Uint32Array(80);for(let at=0;at<p.length;at+=64){for(let i=0;i<16;i++)w[i]=d.getUint32(at+i*4,false);for(let i=16;i<80;i++)w[i]=rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);let[a,c,e,f,g]=h;for(let i=0;i<80;i++){let z,k;if(i<20){z=(c&e)|(~c&f);k=0x5a827999;}else if(i<40){z=c^e^f;k=0x6ed9eba1;}else if(i<60){z=(c&e)|(c&f)|(e&f);k=0x8f1bbcdc;}else{z=c^e^f;k=0xca62c1d6;}const t=(rotl(a,5)+z+g+k+w[i])>>>0;g=f;f=e;e=rotl(c,30);c=a;a=t;}const v=[a,c,e,f,g];for(let i=0;i<5;i++)h[i]=(h[i]+v[i])>>>0;}return hex(h);}
const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(b){const p=padded(b),d=new DataView(p.buffer),h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]),w=new Uint32Array(64);for(let at=0;at<p.length;at+=64){for(let i=0;i<16;i++)w[i]=d.getUint32(at+i*4,false);for(let i=16;i<64;i++){let a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(rotr(a,7)^rotr(a,18)^(a>>>3))+w[i-7]+(rotr(b,17)^rotr(b,19)^(b>>>10)))>>>0;}let[a,b,c,e,f,g,i,j]=h;for(let n=0;n<64;n++){const t=(j+(rotr(f,6)^rotr(f,11)^rotr(f,25))+((f&g)^(~f&i))+K[n]+w[n])>>>0,u=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;j=i;i=g;g=f;f=(e+t)>>>0;e=c;c=b;b=a;a=(t+u)>>>0;}const z=[a,b,c,e,f,g,i,j];for(let n=0;n<8;n++)h[n]=(h[n]+z[n])>>>0;}return hex(h);}
function identityData(b){b=Uint8Array.from(b);const prefix=utf8Data("blob "+b.length+"\0"),whole=new Uint8Array(prefix.length+b.length);whole.set(prefix);whole.set(b,prefix.length);return{bytes:b.length,sha256:sha256(b),git_blob:sha1(whole)};}
const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function encode64Data(b){let out="";for(let i=0;i<b.length;i+=3){const v=(b[i]<<16)|((b[i+1]||0)<<8)|(b[i+2]||0);out+=alphabet[(v>>>18)&63]+alphabet[(v>>>12)&63]+(i+1<b.length?alphabet[(v>>>6)&63]:"=")+(i+2<b.length?alphabet[v&63]:"=");}return out;}
function decode64Data(s){s=s.replace(/\s/g,"");if(s.length%4||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error("Invalid base64");const out=[];for(let i=0;i<s.length;i+=4){const v=(alphabet.indexOf(s[i])<<18)|(alphabet.indexOf(s[i+1])<<12)|((s[i+2]==="="?0:alphabet.indexOf(s[i+2]))<<6)|(s[i+3]==="="?0:alphabet.indexOf(s[i+3]));out.push((v>>>16)&255);if(s[i+2]!=="=")out.push((v>>>8)&255);if(s[i+3]!=="=")out.push(v&255);}const b=Uint8Array.from(out);if(encode64Data(b)!==s)throw Error("Noncanonical base64");return b;}
return{identityData,utf8Data,encode64Data,decode64Data};})();
function reviewPinChanges(input) {
  const H = HASH;
  let checks = 0;
  const need = (condition, message) => { checks++; if (!condition) throw new Error(message); };
  const sameId = (a,b,label) => {
    for (const key of ["bytes","sha256","git_blob"]) need(a[key] === b[key], label + ":" + key);
  };
  const identity = raw => H.identityData(H.utf8Data(raw));
  const fixedJSON = (raw, gitBlob) => {
    const id = identity(raw);
    need(id.git_blob === gitBlob, "fixed whole JSON " + gitBlob);
    return JSON.parse(raw);
  };
  const ready = fixedJSON(input.ready_raw,"af41f438d397b60dada2f8350e97568195a77aea");
  const changes = fixedJSON(input.changes_raw,"ffc74383a46218613cb063b07f372eefde1c8434");
  const table = fixedJSON(input.table_raw,"3048d8cf6c03fa19575f60bb1dedd97a39c1383e");
  const candidates = fixedJSON(input.candidates_raw,"6f465bd24303b1810e411f3917b417cd0e8539a8");
  const byBlob = new Map();
  const receipts = [];
  need(input.files.length === 29,"29 complete files");
  for (const file of input.files) {
    sameId(identity(file.text),file,file.path);
    need(!byBlob.has(file.git_blob),"unique complete file " + file.git_blob);
    byBlob.set(file.git_blob,file.text);
    receipts.push({path:file.path,phase:file.phase,...identity(file.text)});
  }
  const raw = id => { need(byBlob.has(id),"whole blob present " + id); return byBlob.get(id); };
  const packet = name => {
    const leaf=ready.leaves.find(x=>x.path.endsWith("/"+name));
    need(!!leaf,"packet leaf "+name);
    return JSON.parse(raw(leaf.git_blob));
  };
  need(ready.leaves.length === 19 && ready.file_count === 19,"19 author leaves");
  need(ready.leaves.reduce((n,x)=>n+x.bytes,0) === ready.file_bytes && ready.file_bytes === 524321,"author leaf bytes");
  for (const leaf of ready.leaves) sameId(identity(raw(leaf.git_blob)),leaf,"READY leaf "+leaf.path);
  need(changes.files.length === 10 && ready.changed_tests === 10,"ten files");
  need(changes.changed_digest_count === 23 && ready.changed_digest_literals === 23,"23 declared changes");
  need(changes.source_snapshot === "1761dd96dd48ee26d458c50600ce304d2628f401","original snapshot");
  need(ready.base_source_snapshot === changes.source_snapshot,"READY snapshot");
  need(table.original_compiler_calls === 18 && table.module_count === 9 && table.target_object_executions === 0,"saved original compiler table");
  need(table.original_campaign_report.git_blob === "f449e73160bef2534e1fdb025e6e75f2cace8a4c","original campaign identity");
  need(table.original_execution.git_blob === "7de0a8956adbb063e8bd65fcde3d79c74f4c18f3","original outer terminal identity");
  const expected = {
    "src/x86_native_idle_compensation.hepta": {name:"idle_compensation", count:10, prior:"c4975cb6f2b4af844e25c01d9d8b35e7d23fd7872a52bb86f98812ed2a842509", next:"9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627"},
    "src/x86_native_reserved_compensation.hepta": {name:"reserved_compensation", count:7, prior:"31f3b97d3d07837e095a403261c18f5151e84774652dd8123892551d4baff1d0", next:"2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5"},
    "src/x86_native_rollback_compose.hepta": {name:"rollback_compose", count:6, prior:"330e79fd27b989148661d451e5d396b0758134c659c97ccddf9f2d8463e55d04", next:"8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a"}
  };
  const authorInputs=packet("input-manifest.json"), readback=packet("pair-readback.json"), readerExecution=packet("original-data-read-execution.json");
  need(readback.status === "THREE_COMPLETE_ORIGINAL_OBJECT_PAIRS_BOUND" && readback.all_complete_inputs_postread_equal === true,"saved readback status");
  need(readback.old_test_executions === 0 && readback.reader_compiler_calls === 0 && readback.reader_object_executions === 0,"saved reader scope");
  need(readerExecution.original_terminal.chunk_id === "0205c6" && readerExecution.original_terminal.exit_code === 0 && readerExecution.original_terminal.output === "","saved reader terminal");
  for (const out of readerExecution.outputs) sameId(identity(raw(out.git_blob)),out,"saved reader output");
  need(raw(ready.leaves.find(x=>x.path.endsWith("/readback.stderr")).git_blob) === "","saved reader empty stderr");
  const targets=[];
  for (const [path,want] of Object.entries(expected)) {
    const actual=table.modules.find(x=>x.module_path === path), author=authorInputs.targets[path], originalRead=readback.pairs.find(x=>x.name === want.name);
    need(!!actual && !!author && !!originalRead,"three target joins "+path);
    need(actual.output.sha256 === want.next && author.prior_sha256 === want.prior && originalRead.old_test_expected_digest === want.prior,"fixed old/new digest "+path);
    sameId(author.object,actual.output,"author object "+path);
    sameId(author.source,actual.source,"author source "+path);
    sameId(originalRead.output,actual.output,"saved second reader object "+path);
    sameId(originalRead.source,actual.source,"saved second reader source "+path);
    need(actual.paired_outputs.length===2 && actual.whole_pair_equal===true && originalRead.complete_pair_bytes_equal===true,"complete pair relation "+path);
    for (const pair of actual.paired_outputs) sameId(pair,actual.output,"paired whole identity "+path);
    const candidate=candidates.modules.find(x=>x.path===path);
    need(!!candidate,"candidate present "+path);
    sameId(candidate,actual.source,"actual source candidate "+path);
    targets.push({path,name:want.name,prior_sha256:want.prior,actual_object:actual.output,actual_source:{bytes:actual.source.bytes,sha256:actual.source.sha256,git_blob:actual.source.git_blob},expected_replacements:want.count});
  }
  const actualCounts=Object.fromEntries(Object.keys(expected).map(x=>[x,0]));
  const resultFiles=[];
  for (const changeFile of changes.files) {
    const before=raw(changeFile.before.git_blob), after=raw(changeFile.after.git_blob);
    need(/^[\x00-\x7f]*$/.test(before) && /^[\x00-\x7f]*$/.test(after),"ASCII byte offsets "+changeFile.path);
    sameId(identity(before),changeFile.before,"whole before");
    sameId(identity(after),changeFile.after,"whole after");
    need(before.length===after.length,"same complete byte count");
    const discovered=[];
    for (const [path,want] of Object.entries(expected)) {
      for (let p=0;(p=before.indexOf('"'+want.prior+'"',p))!==-1;p+=66) discovered.push({offset:p+1,path,...want});
    }
    discovered.sort((a,b)=>a.offset-b.offset);
    const declared=[...changeFile.changes].sort((a,b)=>a.byte_offset-b.byte_offset);
    need(discovered.length===declared.length && discovered.length>0,"independent all quoted-token discovery "+changeFile.path);
    let forward=before,reverse=after,maskedBefore=before,maskedAfter=after;
    const locations=[];
    for (let j=discovered.length-1;j>=0;j--) {
      const d=discovered[j],c=declared[j],t=targets.find(x=>x.path===d.path);
      need(c.byte_offset===d.offset && c.source===d.path && c.old_sha256===d.prior && c.new_sha256===d.next,"exact independently found replacement");
      need(before.slice(d.offset,d.offset+64)===d.prior && after.slice(d.offset,d.offset+64)===d.next,"digest-only 64 byte span");
      need(before[d.offset-1]==='"' && before[d.offset+64]==='"' && after[d.offset-1]==='"' && after[d.offset+64]==='"',"literal quotes preserved");
      const lineStart=before.lastIndexOf("\n",d.offset)+1, lineEnd=before.indexOf("\n",d.offset);
      const end=lineEnd<0?before.length:lineEnd;
      const originalLine=before.slice(lineStart,end), replacementLine=after.slice(lineStart,end), line=before.slice(0,d.offset).split("\n").length;
      need(c.line===line && c.original_line===originalLine && c.replacement_line===replacementLine,"exact line/byte receipt");
      need(originalLine.includes(d.path.split("/").pop()),"digest belongs to source files-map row");
      need(replacementLine===originalLine.replace(d.prior,d.next),"whole affected line exact");
      sameId(c.actual_source,t.actual_source,"declared actual source");
      sameId(c.actual_object,t.actual_object,"declared actual object");
      forward=forward.slice(0,d.offset)+d.next+forward.slice(d.offset+64);
      reverse=reverse.slice(0,d.offset)+d.prior+reverse.slice(d.offset+64);
      maskedBefore=maskedBefore.slice(0,d.offset)+"@".repeat(64)+maskedBefore.slice(d.offset+64);
      maskedAfter=maskedAfter.slice(0,d.offset)+"@".repeat(64)+maskedAfter.slice(d.offset+64);
      actualCounts[d.path]++;
      locations.push({source:d.path,line,byte_offset:d.offset,old_sha256:d.prior,new_sha256:d.next});
    }
    need(forward===after,"entire source forward equality "+changeFile.path);
    need(reverse===before,"entire source inverse equality "+changeFile.path);
    need(maskedBefore===maskedAfter,"all bytes outside 64 byte spans identical "+changeFile.path);
    for(const want of Object.values(expected)) need(!after.includes('"'+want.prior+'"'),"no old object literal remains in edited file");
    const declaredCandidate=ready.candidate_sources.find(x=>x.path===changeFile.path);
    need(!!declaredCandidate && declaredCandidate.literal_changes===discovered.length,"READY candidate join");
    sameId(declaredCandidate.before,changeFile.before,"READY before");
    sameId(declaredCandidate.after,changeFile.after,"READY after");
    resultFiles.push({path:changeFile.path,before:changeFile.before,after:changeFile.after,changes:locations.reverse(),full_forward_equal:true,full_inverse_equal:true,all_other_bytes_identical:true});
  }
  for(const [path,want] of Object.entries(expected)) need(actualCounts[path]===want.count,"independent per-source replacement count "+path);
  need(resultFiles.reduce((n,x)=>n+x.after.bytes,0)===426430,"complete candidate bytes");
  const trees=input.trees;
  need(trees.before_tests.sha==="64a7636f88e564545abdbc4f572a854c3a830105" && trees.adopted_tests.sha==="ef647e0bf7f1febfd66ac1c79ea41b09e51d2c1e" && trees.adopted_src.sha==="f57fb63b71d5f156d5877e1e4dfb0bca76d21927","fixed observed complete Git tree responses");
  for(const tr of Object.values(trees)) need(!tr.truncated,"untruncated Git tree response");
  const entry=(tree,path)=>tree.tree.find(x=>x.path===path.split("/").pop());
  for(const file of resultFiles) {
    need(entry(trees.before_tests,file.path)?.sha===file.before.git_blob,"whole original at fixed tree");
    need(entry(trees.adopted_tests,file.path)?.sha===file.after.git_blob,"whole candidate at adopted tree");
  }
  need(entry(trees.adopted_tests,"tests/x86_ready_caller_source_support.py")?.sha==="61fd56f663db8070446e30f72b422f32931f6d01","adopted helper exact");
  need(entry(trees.before_tests,"tests/test_x86_native_stack_bounded_dispatch.py")?.sha===entry(trees.adopted_tests,"tests/test_x86_native_stack_bounded_dispatch.py")?.sha && !!entry(trees.before_tests,"tests/test_x86_native_stack_bounded_dispatch.py"),"stack test unchanged");
  for(const candidate of candidates.modules) need(entry(trees.adopted_src,candidate.path)?.sha===candidate.git_blob,"all nine adopted source contents");
  return {
    schema:"heptakernel.next-nine-object-pin-independent-source-review.v1",
    status:"SOURCE_AND_SAVED_OBJECT_BINDING_PASS",
    method_scope:"Fresh V8 whole-source data comparisons; no author method, Python, test, compiler, object, native or guest invocation.",
    author_READY:identity(input.ready_raw),source_changes:identity(input.changes_raw),actual_output_table:identity(input.table_raw),candidate_manifest:identity(input.candidates_raw),
    before_commit:"1761dd96dd48ee26d458c50600ce304d2628f401",
    adopted_commit:"57031d4eb1fe9dcb3199d850dfcc03eda973fb8a",
    observed_trees:Object.fromEntries(Object.entries(trees).map(([k,t])=>[k,{sha:t.sha,entries:t.tree.length,truncated:t.truncated||false}])),
    files:resultFiles,targets,full_input_file_receipts:receipts,
    changed_files:10,changed_quoted_SHA256_literals:23,per_source_counts:actualCounts,whole_candidate_bytes:426430,
    all_nonliteral_source_bytes_identical:true,stack_test_unchanged:true,production_matches_candidates:true,
    source_findings:[],checks_passed:checks,
    old_test_executions:0,author_method_invocations:0,compiler_calls:0,object_executions:0,native_units:0,guest_boots:0,refs_written:0,
    runtime_qualification_added:false,
    limitations:["Saved actual objects are bound through the already completed whole-object data review 3048d8cf; this peer does not rerun or reparse target ELF.","Unchanged native and guest tests remain unexecuted by this peer.","This is source expectation maintenance, not a new runtime correctness or whole-kernel qualification."]
  };
}
