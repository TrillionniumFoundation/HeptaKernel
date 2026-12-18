/* SOURCE_ONLY independent saved-byte review. No file, network, process, HIA,
 * compiler, original-controller import, or native execution. Requires the
 * unchanged 8cdd750096410928facad2c5b9c70dba5d21f880 ordinary byte utilities. */
const VMAN_ACTUAL_BINDING = {
  "schema": "heptakernel.vm-account-component-native-saved-actual-binding.v1",
  "head": "80a2582ceb3283b67723af49a1aeddf2e81b0714",
  "run_id": "50186489685",
  "job_id": "154772462267",
  "archive": {
    "bytes": 2670251,
    "sha256": "6f154c265e19b8f1becb518822de4ceee39d137a4a883e81d6ec5485e7f4b3a0",
    "git_blob": "4e8be71da82e815ca42682e5847d750f0bff5758"
  },
  "manifest": {
    "bytes": 20080,
    "sha256": "30b55404ddd61cfd1e96764051c72859e7981c4d8e1ea8f01578fb9b7d70bb26",
    "git_blob": "ca73b0a936e3e947689829f025c920a201d0e471"
  },
  "parent": {
    "bytes": 56778,
    "sha256": "bd4dbf4a88ce924906ebd61295a9632d74fe49d5b38a5c9a3326495300b380eb",
    "git_blob": "1f41f6254e3563d807b7a26ae44c8a615a8e1d83"
  },
  "native_stdout": {
    "bytes": 422,
    "git_blob": "2d70006662f117a66235983c15eebc70c8f69858",
    "sha256": "008bd8a825746fe41df2b85f7f0b91e52d864176613c01cbeed184dd51a33e9d"
  },
  "data_review": {
    "bytes": 4716,
    "sha256": "dcbe66eef8279b9c2dda8dc9da1e5c066eab9abea09220c9174e7d0d929f580c",
    "git_blob": "af0955bbec1ec4a6ebfac5e1299c5580d006611b"
  },
  "preparation": {
    "bytes": 3005,
    "sha256": "355b06a4983db6da54b729852da7311ab7d852b1cd9a3c7b56f2fede1af06756",
    "git_blob": "60aea9cd96b24d7558783cf660635362de9bdaab"
  }
};
const VMAN = Object.freeze({size:40960,region:45056,page:4096,max:0xffffffffffffffffn,
  heap:0x40008000,heapEnd:0x40048000,anon:0x40200000,anonEnd:0x40240000,
  reset:0,patch:1,stage:2,commit:3,marker:4,absent:0xffffffff});
function vmanNeed(ok, message) { if (!ok) throw new Error("VM-account saved data: "+message); }
function vmanInt(x) {
  if(typeof x==="bigint") return x;
  if(typeof x==="number"){vmanNeed(Number.isSafeInteger(x),"safe integer");return BigInt(x);}
  vmanNeed(typeof x==="string"&&/^(?:0x[0-9a-f]+|[0-9]+)$/.test(x),"integer string");
  return BigInt(x);
}
function vmanU64(x) { x=vmanInt(x);vmanNeed(x>=0n&&x<=VMAN.max,"u64");return x; }
function vmanNumber(x) { x=vmanInt(x);vmanNeed(x>=0n&&x<=BigInt(Number.MAX_SAFE_INTEGER),"bounded index");return Number(x); }
function vmanBytes(a) { vmanNeed(a instanceof Uint8Array,"raw Uint8Array");return a; }
function vmanEqual(a,b) { if(a.length!==b.length)return false;for(let i=0;i<a.length;i++)if(a[i]!==b[i])return false;return true; }
function vmanWhole(a,b,label) { vmanNeed(vmanEqual(a,b),label+" complete byte equality"); }
function vmanText(a) {
  vmanBytes(a);let s="";
  for(let p=0;p<a.length;p+=16384){let part="";for(let j=p;j<Math.min(p+16384,a.length);j++){vmanNeed(a[j]<128,"original ASCII JSON/text");part+=String.fromCharCode(a[j]);}s+=part;}
  return s;
}
function vmanJSON(a) { return JSON.parse(vmanText(a)); }
function vmanSorted(x) {
  if(Array.isArray(x))return x.map(vmanSorted);
  if(x!==null&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,vmanSorted(x[k])]));
  return x;
}
function vmanJSONEqual(a,b,label) { vmanNeed(JSON.stringify(vmanSorted(a))===JSON.stringify(vmanSorted(b)),label+" whole JSON"); }
function vmanCanonical(x) { return utf8Data(JSON.stringify(vmanSorted(x))+"\n"); }
function vmanHex(a) { let s="";for(const b of a)s+=b.toString(16).padStart(2,"0");return s; }
function vmanUnhex(s) { vmanNeed(typeof s==="string"&&s.length%2===0&&/^[0-9a-f]*$/.test(s),"canonical hex");const a=new Uint8Array(s.length/2);for(let i=0;i<a.length;i++)a[i]=parseInt(s.slice(2*i,2*i+2),16);return a; }
function vmanU32(a,p) { vmanNeed(Number.isSafeInteger(p)&&p>=0&&p+4<=a.length,"u32 range");return (a[p]+a[p+1]*256+a[p+2]*65536+a[p+3]*16777216)>>>0; }
function vmanWord(a,p) { vmanNeed(Number.isSafeInteger(p)&&p>=0&&p+8<=a.length,"u64 range");let v=0n;for(let i=7;i>=0;i--)v=(v<<8n)|BigInt(a[p+i]);return v; }
function vmanPut(a,p,v) {v=vmanU64(v);vmanNeed(p>=0&&p+8<=a.length,"u64 store range");for(let i=0;i<8;i++){a[p+i]=Number(v&255n);v>>=8n;}}
function vmanWords(values) { const a=new Uint8Array(values.length*8);values.forEach((x,i)=>vmanPut(a,8*i,x));return a; }
function vmanConcat(parts) {const a=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let at=0;for(const p of parts){a.set(p,at);at+=p.length;}return a;}
function vmanId(a) { return identityData(vmanBytes(a)); }
function vmanCheckId(a,w,label) {vmanNeed(w&&Object.keys(w).includes("git_blob"),label+" identity");vmanJSONEqual(vmanId(a),{bytes:w.bytes,sha256:w.sha256,git_blob:w.git_blob},label);}
function vmanCategory(flags) {
  const f=vmanU64(flags);
  const executable=(f&4n)!==0n,writable=(f&2n)!==0n,grows=(f&256n)!==0n,shared=(f&8n)!==0n;
  if(executable&&!writable&&!grows)return "exec";
  if(grows)return "stack";
  if(writable&&!shared)return "data";
  return "none";
}
function vmanBase() {
  return new Map([[0x40000000,["code",5]],[0x40002000,["stack",259]],
    [0x40004000,["data0",3]],[0x40005000,["data1",3]],[0x40006000,["data2",3]],
    [0x40007000,["data3",3]],[0x600000,["copy0",3]],[0x601000,["copy1",3]]]);
}
function vmanCounts(pages) {
  const partition={exec:new Set(),stack:new Set(),data:new Set(),none:new Set()},all=new Set();
  for(const [address,[role,flags]] of pages){vmanNeed(Number.isSafeInteger(address)&&address%4096===0&&typeof role==="string","page member");all.add(address);partition[vmanCategory(flags)].add(address);}
  vmanNeed(all.size<=136&&Object.values(partition).reduce((n,s)=>n+s.size,0)===all.size,"disjoint mapping partition");
  return [all.size,partition.exec.size,partition.stack.size,partition.data.size];
}
function vmanRows(pages) {return [...pages].sort((a,b)=>a[0]-b[0]).map(([a,[r,f]])=>["0x"+a.toString(16),r,f]);}
function vmanFromRows(rows) {
  vmanNeed(Array.isArray(rows)&&rows.length<=136,"bounded membership rows");const p=new Map();
  for(const row of rows){vmanNeed(Array.isArray(row)&&row.length===3,"member triple");const a=vmanNumber(row[0]);vmanNeed(!p.has(a),"unique mapping");p.set(a,[row[1],vmanNumber(row[2])]);}return p;
}
function vmanMapEqual(a,b,label) {
  const normalize=p=>vmanRows(p).map(([x,r,f])=>[x,r,r==="anon"&&f===2?3:f]);
  vmanJSONEqual(normalize(a),normalize(b),label);
}
function vmanValid(pages,initialized) {
  if(!initialized){vmanNeed(pages.size===0,"fresh mapping empty");return;}
  const base=vmanBase();for(const [a,v] of base)vmanJSONEqual(pages.get(a),v,"fixed mapping");
  for(const [a,[r,f]] of pages){if(base.has(a))continue;vmanNeed(a%4096===0,"page alignment");
    if(r==="heap")vmanNeed(a>=VMAN.heap&&a<VMAN.heapEnd&&f===3,"heap domain");
    else vmanNeed(r==="anon"&&a>=VMAN.anon&&a<VMAN.anonEnd&&[0,1,2,3].includes(f),"anon domain");}
  vmanCounts(pages);
}
function vmanOfficial(pages,epoch,initialized=true) {
  if(!initialized){vmanNeed(pages.size===0&&epoch===0n,"fresh accounting");return new Uint8Array(64);}
  vmanNeed(epoch>=1n&&epoch<=VMAN.max,"official epoch");
  return vmanConcat([vmanWords(vmanCounts(pages)),utf8Data("HKMMAC03"),vmanWords([epoch,0,3])]);
}
function vmanCaptured(context,initialized,kind=null) {
  vmanNeed(context.length===VMAN.size,"full context");if(!initialized&&kind===null)return new Map();
  vmanNeed(kind===null||[0,1,2].includes(kind),"projection mode");
  const active=vmanNumber(vmanWord(context,280));vmanNeed(active===0||active===1,"active table");
  let ab=8192,hb=8736,ti=active;
  if(kind===1){ab=16384;hb=16928;ti=1-active;}else if(kind===2)hb=16928;else if(kind===0){ab=16384;hb=16928;}
  const pages=vmanBase();
  for(let n=0;n<64;n++){
    if(vmanWord(context,ab+32+8*n)!==0n){const pte=vmanWord(context,32768+4096*ti+8*n),bits=Number(pte&3n);vmanNeed([0,1,3].includes(bits)&&(pte&(1n<<63n))!==0n,"NX present/NONE classification");pages.set(VMAN.anon+4096*n,["anon",bits]);}
    if(vmanWord(context,hb+32+8*n)!==0n)pages.set(VMAN.heap+4096*n,["heap",3]);
  }
  if(kind===0)vmanNeed(pages.size===8,"seed has no dynamic membership");vmanValid(pages,true);return pages;
}
function vmanAdmit(official,staged,oldProjection,newProjection,global) {
  const source=vmanWord(staged,32),target=vmanWord(staged,40),ready=vmanWord(staged,48),kind=vmanWord(staged,56);
  if(ready!==1n||source===VMAN.max||target!==source+1n||global!==target||kind>2n)return false;
  if(kind===0n){if(source!==0n||official.some(x=>x!==0))return false;}
  else if(source===0n||!vmanEqual(official.subarray(32,40),utf8Data("HKMMAC03"))||vmanWord(official,40)!==source||vmanWord(official,48)!==0n||vmanWord(official,56)!==3n||!vmanEqual(official.subarray(0,32),oldProjection))return false;
  return vmanEqual(staged.subarray(0,32),newProjection);
}

function vmanInitial(initial) {
  const initialized=(initial.kind||"fresh")==="seeded";vmanNeed(["fresh","seeded"].includes(initial.kind||"fresh"),"initial kind");
  const s={initialized,pages:initialized?vmanBase():new Map(),epoch:vmanU64(initial.epoch||(initialized?"1":"0")),
    brk:initial.heap_bytes||0,staged:new Uint8Array(64),old:new Uint8Array(32),next:new Uint8Array(32)};
  vmanNeed(Number.isSafeInteger(s.brk)&&s.brk>=0&&s.brk<=64*4096,"initial heap");
  vmanNeed(initialized||(s.epoch===0n&&s.brk===0&&!(initial.anon||[]).length),"fresh initial data");
  if(initialized){for(let n=0;n<Math.ceil(s.brk/4096);n++)s.pages.set(VMAN.heap+n*4096,["heap",3]);
    const seen=new Set();for(const [n,f] of initial.anon||[]){vmanNeed(Number.isInteger(n)&&n>=0&&n<64&&!seen.has(n)&&[0,1,2,3].includes(f),"initial anonymous set");seen.add(n);s.pages.set(VMAN.anon+n*4096,["anon",f]);}}
  vmanValid(s.pages,initialized);s.global=s.epoch;s.official=vmanOfficial(s.pages,s.epoch,initialized);
  if(initial.official_fault){const z=initial.official_fault;vmanNeed(Number.isInteger(z.word)&&z.word>=0&&z.word<8,"official initial fault");vmanPut(s.official,z.word*8,z.value);}
  return s;
}
function vmanSnapshot(s) {return {counts:vmanCounts(s.pages),epoch:String(s.epoch),brk_offset:s.brk,initialized:s.initialized,
  official64_hex:vmanHex(s.official),members:vmanRows(s.pages),global_epoch:String(s.global)};}
function vmanCommitState(s) {
  if(!vmanAdmit(s.official,s.staged,s.old,s.next,s.global))return 2;
  s.official=vmanConcat([s.staged.slice(0,32),utf8Data("HKMMAC03"),vmanWords([vmanWord(s.staged,40),0,3])]);
  s.staged=s.staged.slice();s.staged.fill(0,48,56);return 0;
}
function vmanOperation(s,action) {
  const op=action.op;
  if(op==="seed")return s.initialized?{route:"already_initialized",result:-16}:
    {route:"mapping",kind:0,pages:vmanBase(),brk:0,result:0};
  vmanNeed(s.initialized,"non-seed requires initialized map");
  if(op==="brk"){
    const requested=vmanNumber(action.requested),current=VMAN.heap+s.brk;
    if(requested===0)return {route:"query",result:current};
    if(requested<VMAN.heap||requested>VMAN.heapEnd)return {route:"policy_refusal",result:current};
    const offset=requested-VMAN.heap;
    if(offset===s.brk)return {route:"no_change",result:current};
    const old=new Set([...s.pages].filter(([a,[r]])=>r==="heap").map(([a])=>a));
    const desired=new Set(Array.from({length:Math.ceil(offset/4096)},(_,n)=>VMAN.heap+4096*n));
    if(old.size===desired.size&&[...old].every(a=>desired.has(a)))return {route:"byte_only",result:requested,brk:offset};
    const proposed=new Map([...s.pages].filter(([a,[r]])=>r!=="heap"));
    for(const a of desired)proposed.set(a,["heap",3]);
    return {route:"mapping",kind:2,pages:proposed,brk:offset,result:requested};
  }
  if(op==="mmap"){
    const length=action.length;vmanNeed(Number.isSafeInteger(length)&&length>=0,"mmap length");
    if([["hint",0],["prot",3],["flags",34],["offset",0]].some(([k,v])=>(action[k]===undefined?v:action[k])!==v))return {route:"unsupported_policy",result:-95};
    if(length===0)return {route:"empty_mmap",result:-22};
    const count=Math.ceil(length/4096);let chosen=-1;
    if(count<=64)for(let n=0;n+count<=64;n++){let free=true;for(let j=0;j<count;j++)if(s.pages.has(VMAN.anon+(n+j)*4096))free=false;if(free){chosen=n;break;}}
    if(chosen<0)return {route:"capacity_refusal",result:-12};
    const proposed=new Map(s.pages);for(let n=0;n<count;n++)proposed.set(VMAN.anon+(chosen+n)*4096,["anon",3]);
    return {route:"mapping",kind:1,pages:proposed,brk:s.brk,result:VMAN.anon+chosen*4096};
  }
  vmanNeed(op==="mprotect"||op==="munmap","known mapping operation");
  const address=vmanNumber(action.address),length=action.length;
  vmanNeed(Number.isSafeInteger(length)&&length>=0,"range length");
  if(op==="mprotect"&&![0,1,2,3].includes(action.prot))return {route:"unsupported_policy",result:-95};
  if(address%4096!==0)return {route:"unaligned_refusal",result:-22};
  if(length===0)return {route:"empty",result:0};
  const count=Math.ceil(length/4096);
  if(!(address>=VMAN.anon&&address<VMAN.anonEnd&&count<=64&&address+count*4096<=VMAN.anonEnd))return {route:"outside_dynamic_window",result:-22};
  const proposed=new Map(s.pages);let touched=0;
  for(let n=0;n<count;n++){const a=address+n*4096;
    if(op==="mprotect"){if(!s.pages.has(a))break;vmanNeed(s.pages.get(a)[0]==="anon","protect only anonymous");proposed.set(a,["anon",action.prot]);touched++;}
    else if(s.pages.has(a)){vmanNeed(s.pages.get(a)[0]==="anon","unmap only anonymous");proposed.delete(a);touched++;}}
  if(!touched)return {route:op==="mprotect"?"zero_mapped_prefix":"empty_unmap",result:op==="mprotect"?-12:0};
  return {route:"mapping",kind:1,pages:proposed,brk:s.brk,result:op==="mprotect"&&touched<count?-12:0};
}
function vmanTransition(s,action,literal) {
  const before=vmanSnapshot(s),row={operation:action,before,stage:false,stage_success:false,publish:false,publish_success:false,
    commit:false,commit_status:null,kind:null,candidate_counts:null,candidate_members:null,staged64_after_stage_hex:null,
    old32_hex:null,new32_hex:null,official_after_stage_hex:null,official_before_commit_hex:null};
  if(action.op==="commit"){
    vmanNeed(Object.keys(action).length===1,"negative direct commit has no injected event");
    row.commit=true;row.commit_status=vmanCommitState(s);vmanNeed(row.commit_status===2,"direct fixture commit must refuse");
    Object.assign(row,{route:"commit_refused",result:2,result_kind:"component_status",official_before_commit_hex:before.official64_hex});
  }else{
    const failure=action.failure===undefined?null:action.failure;
    vmanNeed([null,"allocation","zero","ownership","shadow","account_stage","publisher"].includes(failure),"named simulated failure");
    const p=vmanOperation(s,action);Object.assign(row,{route:p.route,result:p.result,result_kind:"linux_result"});
    if(p.route==="byte_only"){vmanNeed(failure===null,"byte-only has no simulated provider");s.brk=p.brk;}
    else if(p.route!=="mapping")vmanNeed(failure===null,"skipped route has no simulated provider");
    else if(s.initialized&&s.epoch===VMAN.max)Object.assign(row,{route:"epoch_exhausted",result:action.op==="brk"?VMAN.heap+s.brk:-75});
    else if(["allocation","zero","ownership","shadow"].includes(failure))Object.assign(row,{route:"pre_stage_"+failure,result:action.op==="brk"?VMAN.heap+s.brk:failure==="allocation"?-12:-5});
    else{
      s.staged=s.staged.slice();s.staged.fill(0,48,56);
      Object.assign(row,{stage:true,kind:p.kind,official_after_stage_hex:vmanHex(s.official)});
      if(failure==="account_stage"||!vmanEqual(s.official,vmanOfficial(s.pages,s.epoch,s.initialized)))Object.assign(row,{route:"stage_refused",result:action.op==="brk"?VMAN.heap+s.brk:-5});
      else{
        vmanValid(p.pages,true);const target=p.kind===0?1n:s.epoch+1n;
        s.old=vmanWords(vmanCounts(s.pages));s.next=vmanWords(vmanCounts(p.pages));
        s.staged=vmanConcat([s.next,vmanWords([s.epoch,target,1,p.kind])]);
        Object.assign(row,{stage_success:true,candidate_counts:vmanCounts(p.pages),candidate_members:vmanRows(p.pages),
          staged64_after_stage_hex:vmanHex(s.staged),old32_hex:vmanHex(s.old),new32_hex:vmanHex(s.next)});
        if(action.stop_after_stage===true){vmanNeed(failure===null,"stage-only no simulated failure");Object.assign(row,{route:"stage_only",result:null,result_kind:"incomplete_component_sequence"});}
        else{
          row.publish=true;
          if(failure==="publisher")Object.assign(row,{route:"publisher_refused",result:action.op==="brk"?VMAN.heap+s.brk:-5});
          else{
            s.global=target;Object.assign(row,{publish_success:true,commit:true,official_before_commit_hex:vmanHex(s.official)});
            row.commit_status=vmanCommitState(s);vmanNeed(row.commit_status===0,"logical successful publication admitted");
            s.pages=new Map(p.pages);s.epoch=target;s.brk=p.brk;s.initialized=true;
            vmanWhole(s.official,vmanOfficial(s.pages,s.epoch),"committed whole mapping set");
            row.route=p.result===-12?"committed_prefix_error":"committed";
          }
        }
      }
    }
  }
  vmanValid(s.pages,s.initialized);row.after=vmanSnapshot(s);
  row.official64_unchanged=row.after.official64_hex===before.official64_hex;
  row.official32_unchanged=row.after.official64_hex.slice(0,64)===before.official64_hex.slice(0,64);
  const values={counts:row.after.counts,epoch:row.after.epoch,brk_offset:row.after.brk_offset,route:row.route,
    result:row.result,stage:row.stage,publish:row.publish,commit:row.commit,commit_status:row.commit_status,
    candidate_counts:row.candidate_counts,official64_unchanged:row.official64_unchanged,official32_unchanged:row.official32_unchanged};
  vmanNeed(literal&&Object.keys(literal).length>0,"manual expected fields");
  for(const [key,value] of Object.entries(literal)){vmanNeed(Object.hasOwn(values,key),"known literal expectation");vmanJSONEqual(values[key],value,"independent literal "+key);}
  return row;
}

function vmanBook(pages,role) {
  const a=new Uint8Array(544),base=role==="anon"?VMAN.anon:VMAN.heap,frame=role==="anon"?0xc01000:0xd01000;
  for(const [address,[r]] of pages)if(r===role){const n=(address-base)/4096;vmanNeed(Number.isInteger(n)&&n>=0&&n<64,"book slot");vmanPut(a,32+8*n,frame+4096*n);}
  return a;
}
function vmanTable(pages) {
  const a=new Uint8Array(4096);
  for(const [address,[role,flags]] of pages)if(role==="anon"){const n=(address-VMAN.anon)/4096;vmanNeed(Number.isInteger(n)&&n>=0&&n<64&&[0,1,2,3].includes(flags),"anonymous PTE input");const pair=flags===0?0:(flags&2)?3:1;vmanPut(a,8*n,(1n<<63n)|BigInt(0xc01000+4096*n)|4n|BigInt(pair));}
  return a;
}
function vmanContext(s,active=0) {
  vmanNeed(active===0||active===1,"initial table index");
  const a=new Uint8Array(VMAN.size);a.fill(0xa5);a.set(utf8Data("HKVMC002"));
  vmanPut(a,8,2);vmanPut(a,280,active);vmanPut(a,360,s.global);
  a.set(s.official,1280);a.set(s.staged,1344);a.set(s.old,1488);a.set(s.next,1520);
  a.set(vmanBook(s.pages,"anon"),8192);a.set(vmanBook(s.pages,"heap"),8736);
  a.fill(0,16384,17472);a.fill(0,32768,40960);a.set(vmanTable(s.pages),32768+4096*active);return a;
}
function vmanLE32(x) {vmanNeed(Number.isInteger(x)&&x>=0&&x<=0xffffffff,"u32 value");return new Uint8Array([x&255,(x>>>8)&255,(x>>>16)&255,(x>>>24)&255]);}
function vmanPatch(parts) {
  const ranges=[[280,288],[360,368],[8192,9280],[16384,17472],[32768,40960]],sorted=[...parts].sort((a,b)=>a[0]-b[0]);
  vmanNeed(sorted.length>0&&sorted.length<=16,"patch count");const data=[vmanLE32(sorted.length)];let end=0;
  for(const [off,bytes] of sorted){vmanNeed(bytes.length>0&&off>=end&&ranges.some(([a,b])=>off>=a&&off+bytes.length<=b),"controller allowed patch extent");data.push(vmanLE32(off),vmanLE32(bytes.length),bytes);end=off+bytes.length;}
  return vmanConcat(data);
}
function vmanApplyPatch(context,payload) {
  const a=context.slice(),count=vmanU32(payload,0),ranges=[[280,288],[360,368],[8192,9280],[16384,17472],[32768,40960]];
  vmanNeed(count>0&&count<=16,"binary patch count");let at=4,end=0;
  for(let n=0;n<count;n++){const off=vmanU32(payload,at),len=vmanU32(payload,at+4);at+=8;
    vmanNeed(len>0&&off>=end&&at+len<=payload.length&&ranges.some(([s,e])=>off>=s&&off+len<=e),"binary patch extent");
    a.set(payload.subarray(at,at+len),off);at+=len;end=off+len;}
  vmanNeed(at===payload.length,"binary patch complete EOF");return a;
}
function vmanAdd(commands,operation,case_id,step_id,view_bytes=0,kind=0,payload=new Uint8Array(),check={}) {
  vmanNeed([0,1,2,3,4].includes(operation)&&case_id>=0&&case_id<256&&step_id>=0&&step_id<128,"command bounded fields");
  commands.push({operation,case_id,step_id,view_bytes,kind:vmanU64(kind),payload,check});
}
function vmanHistories(fixture,commands,cases,steps) {
  for(const scenario of fixture.scenarios){
    const case_id=cases.length;cases.push({case_id,name:scenario.name,scope:"simulated_mapping_history"});
    const state=vmanInitial(scenario.initial);let active=0;
    vmanAdd(commands,0,case_id,0,VMAN.size,0,vmanContext(state,active),
      {controller_input:"initial_fixture",after_state:vmanSnapshot(state)});
    scenario.steps.forEach((item,step_id)=>{
      const row=vmanTransition(state,item.action,item.expected),first=commands.length;
      vmanNeed(!row.stage||row.stage_success,"fixed histories cannot invent provider failure");
      if(row.stage){
        const kind=row.kind,proposed=vmanFromRows(row.candidate_members);let parts=[];
        if(kind===1)parts=[[16384,vmanConcat([vmanBook(proposed,"anon"),vmanBook(proposed,"heap")])],[32768+4096*(1-active),vmanTable(proposed)]];
        else if(kind===2)parts=[[16928,vmanBook(proposed,"heap")]];
        else vmanNeed(kind===0,"known stage kind");
        if(parts.length)vmanAdd(commands,1,case_id,step_id,0,0,vmanPatch(parts),{controller_input:"simulated_prepared_books_and_PTE_data"});
        else vmanAdd(commands,4,case_id,step_id,0,0,new Uint8Array(),{controller_input:"initial_stage_has_no_mapping_prepatch"});
        const want={};for(const k of ["kind","staged64_after_stage_hex","old32_hex","new32_hex","official_after_stage_hex","candidate_members","candidate_counts"])want[k]=row[k];
        vmanAdd(commands,2,case_id,step_id,VMAN.size,kind,new Uint8Array(),{expected_status:0,stage_expected:want});
        if(row.publish_success){
          const staged=vmanUnhex(row.staged64_after_stage_hex),parts2=[[360,vmanWords([vmanWord(staged,40)])]];
          if(kind===1){active=1-active;parts2.push([280,vmanWords([active])],[8192,vmanConcat([vmanBook(proposed,"anon"),vmanBook(proposed,"heap")])]);}
          else if(kind===2)parts2.push([8736,vmanBook(proposed,"heap")]);
          vmanAdd(commands,1,case_id,step_id,0,0,vmanPatch(parts2),{controller_input:"simulated_publisher_success_and_original_metadata_event"});
        }
      }
      if(row.commit)vmanAdd(commands,3,case_id,step_id,VMAN.size,0,new Uint8Array(),
        {expected_status:row.commit_status,expected_official_after:row.after.official64_hex,commit_admission:true});
      if(commands.length===first)vmanAdd(commands,4,case_id,step_id,0,0,new Uint8Array(),{controller_input:"logical_route_with_no_account_entry"});
      commands[first].check.before_state=row.before;commands[commands.length-1].check.after_state=row.after;
      steps.push({case_id,step:step_id,operation:row.operation,route:row.route,Linux_result_simulated_input:row.result,
        result_kind:row.result_kind,stage_planned:row.stage,publisher_event_planned:row.publish,
        publisher_success_simulated_input:row.publish_success,commit_planned:row.commit,before:row.before,after:row.after,
        first_command:first,last_command:commands.length-1,
        scope:"No privileged coordinator, real publisher, allocator or syscall is executed."});
    });
  }
}
function vmanCommitControl(control) {
  const live=control.initial==="live";vmanNeed(live||control.initial==="fresh","commit fixture initial");
  const prior=live?vmanBase():new Map(),proposed=vmanBase();proposed.set(VMAN.anon,["anon",3]);
  const official=vmanOfficial(prior,live?1n:0n,live),old=vmanWords(vmanCounts(prior)),next=vmanWords(vmanCounts(proposed));
  const staged=vmanConcat([next,vmanWords([control.source,control.target,control.ready,control.kind])]);
  for(const [key,buffer,limit] of [["official_words",official,8],["old_words",old,4],["staged_words",staged,8],["new_words",next,4]])
    for(const [index,value] of control[key]){vmanNeed(Number.isInteger(index)&&index>=0&&index<limit,"commit fault word");vmanPut(buffer,index*8,value);}
  const accepted=vmanAdmit(official,staged,old,next,vmanU64(control.global_epoch)),status=accepted?0:2;
  vmanNeed(status===control.expected_status,"independent commit-control expected status");
  const after=accepted?vmanConcat([staged.slice(0,32),utf8Data("HKMMAC03"),vmanWords([vmanWord(staged,40),0,3])]):official;
  const want={name:control.name,status,official_before_hex:vmanHex(official),official_after_hex:vmanHex(after),
    staged64_hex:vmanHex(staged),old32_hex:vmanHex(old),new32_hex:vmanHex(next)};
  const context=vmanContext(vmanInitial({kind:"seeded"}));context.set(official,1280);context.set(staged,1344);context.set(old,1488);context.set(next,1520);vmanPut(context,360,control.global_epoch);
  return {want,context};
}
function vmanProjectionControl(spec) {
  vmanNeed([0,1,2].includes(spec.kind)&&[0,1].includes(spec.active),"projection fixture mode");
  const members=(anon,heap)=>{const p=vmanBase(),seen=new Set();for(const [n,f] of anon){vmanNeed(Number.isInteger(n)&&n>=0&&n<64&&!seen.has(n)&&[0,1,2,3].includes(f),"projection anon");seen.add(n);p.set(VMAN.anon+4096*n,["anon",f]);}
    vmanNeed(Number.isInteger(heap)&&heap>=0&&heap<=64,"projection heap");for(let n=0;n<heap;n++)p.set(VMAN.heap+4096*n,["heap",3]);return p;};
  const prior=spec.kind?members(spec.live_anon,spec.live_heap):new Map();
  const proposed=spec.kind?members(spec.kind===1?spec.staged_anon:spec.live_anon,spec.staged_heap):vmanBase();
  vmanJSONEqual(vmanCounts(proposed),spec.expected_counts,"manual projection cardinality");
  const a=new Uint8Array(VMAN.size);a.set(utf8Data("HKVMC002"));vmanPut(a,8,2);vmanPut(a,280,spec.active);vmanPut(a,360,spec.kind?1:0);
  a.set(vmanOfficial(prior,spec.kind?1n:0n,!!spec.kind),1280);vmanPut(a,1392,7);
  for(const [base,rows] of [[8192,spec.live_anon],[16384,spec.staged_anon]])for(const [n] of rows)vmanPut(a,base+32+8*n,0xc01000+4096*n);
  for(const [base,count] of [[8736,spec.live_heap],[16928,spec.staged_heap]])for(let n=0;n<count;n++)vmanPut(a,base+32+8*n,0xd01000+4096*n);
  for(const [index,key] of [[spec.active,"active_permissions"],[1-spec.active,"inactive_permissions"]])for(const [n,f] of spec[key]){
    vmanNeed(Number.isInteger(n)&&n>=0&&n<64&&[0,1,2,3].includes(f),"projection PTE");
    vmanPut(a,32768+4096*index+8*n,(1n<<63n)|BigInt(0xc01000+4096*n)|4n|BigInt(f===0?0:(f&2)?3:1));}
  vmanMapEqual(vmanCaptured(a,!!spec.kind),prior,"projection old set");
  vmanMapEqual(vmanCaptured(a,!!spec.kind,spec.kind),proposed,"projection new set");
  const source=spec.kind?1:0;
  return {context:a,want:{name:spec.name,kind:spec.kind,official64_hex:vmanHex(a.subarray(1280,1344)),
    old32_hex:vmanHex(vmanWords(vmanCounts(prior))),new32_hex:vmanHex(vmanWords(vmanCounts(proposed))),
    staged64_hex:vmanHex(vmanConcat([vmanWords(vmanCounts(proposed)),vmanWords([source,source+1,1,spec.kind])]))}};
}

function vmanRecipe(fixture,refusals) {
  vmanNeed(fixture.schema==="heptakernel.shared-vm-accounting-set-cases.v1"&&refusals.schema==="heptakernel.vm-account-native-stage-refusal-fixtures.v1","fixed fixture schemas");
  vmanNeed(fixture.scenarios.length===15&&fixture.commit_guard_controls.length===21&&fixture.projection_controls.length===5&&fixture.shape_controls.length===6&&refusals.cases.length===15,"complete fixed fixture categories");
  for(const row of fixture.classification_controls)vmanNeed(vmanCategory(row.flags)===row.expected,"original Linux classifier control");
  const commands=[],cases=[],logical_steps=[];vmanHistories(fixture,commands,cases,logical_steps);
  for(const control of fixture.commit_guard_controls){
    const case_id=cases.length,{context,want}=vmanCommitControl(control);cases.push({case_id,name:control.name,scope:"standalone_synthetic_guard_records"});
    vmanAdd(commands,0,case_id,0,VMAN.size,0,context,{controller_input:"initial_synthetic_commit_guard_fixture"});
    vmanAdd(commands,3,case_id,0,VMAN.size,0,new Uint8Array(),{expected_status:want.status,expected_official_after:want.official_after_hex,commit_admission:true,guard_control:control,want_guard:want});
  }
  for(const control of fixture.projection_controls){
    const case_id=cases.length,{context,want}=vmanProjectionControl(control);cases.push({case_id,name:control.name,scope:"standalone_projection"});
    vmanAdd(commands,0,case_id,0,VMAN.size,0,context,{controller_input:"initial_standalone_projection_fixture"});
    vmanAdd(commands,2,case_id,0,VMAN.size,control.kind,new Uint8Array(),{expected_status:0,projection_expected:want});
  }
  for(const control of fixture.shape_controls){
    const case_id=cases.length,span=Math.max(VMAN.size,control.view_bytes);cases.push({case_id,name:control.name,scope:"backed_wrong_shape"});
    vmanNeed(span<=VMAN.size+1&&["stage","commit"].includes(control.op),"fixed backed shape");
    vmanAdd(commands,0,case_id,0,span,0,vmanContext(vmanInitial({kind:"seeded"})),{controller_input:"initial_shape_fixture"});
    vmanAdd(commands,control.op==="stage"?2:3,case_id,0,control.view_bytes,control.op==="stage"?1:0,new Uint8Array(),{expected_status:1,shape:true});
  }
  for(const control of refusals.cases){
    const case_id=cases.length;cases.push({case_id,name:control.name,scope:"standalone_initial_admission_fault"});
    const context=vmanContext(vmanInitial({kind:control.initial}));
    for(const [off,val] of control.words)vmanPut(context,off,val);vmanPut(context,1392,control.ready_before);
    vmanAdd(commands,0,case_id,0,VMAN.size,0,context,{controller_input:"initial_admission_fault_only"});
    vmanAdd(commands,2,case_id,0,VMAN.size,control.kind,new Uint8Array(),{expected_status:control.expected_status,stage_refusal:true});
  }
  vmanNeed(commands.length===326&&cases.length===62&&logical_steps.length===93,"entire fixed recipe retained");
  const stages=commands.filter(c=>c.operation===2).length,commits=commands.filter(c=>c.operation===3).length;
  vmanNeed(stages===69&&commits===74,"all fixed stage and commit calls");
  return {commands,cases,logical_steps,derived_recipe_counts:{commands_per_placement:commands.length,cases:cases.length,logical_steps:logical_steps.length,
    stage_calls_per_placement:stages,commit_calls_per_placement:commits,planned_total_target_entries:3*(stages+commits),
    planned_raw_capture_bytes:3*(32+commands.length*(64+2*VMAN.region))}};
}
function vmanFixture(raw,commands) {
  vmanNeed(raw.length<=4*1024*1024&&raw.length>=32,"whole bounded binary fixture");
  vmanWhole(raw.subarray(0,8),utf8Data("HKACTF01"),"fixture magic");
  vmanJSONEqual([8,12,16,20,24,28].map(p=>vmanU32(raw,p)),[1,commands.length,VMAN.size,VMAN.region,3,0],"fixture header");
  let at=32;
  for(const c of commands){
    vmanNeed(at+32<=raw.length,"complete fixture command header");
    vmanJSONEqual([0,4,8,12].map(p=>vmanU32(raw,at+p)),[c.operation,c.case_id,c.step_id,c.payload.length],"binary command fields");
    vmanNeed(vmanWord(raw,at+16)===BigInt(c.view_bytes)&&vmanWord(raw,at+24)===c.kind,"whole unsigned64 command arguments");
    at+=32;vmanNeed(at+c.payload.length<=raw.length,"complete command payload");
    vmanWhole(raw.subarray(at,at+c.payload.length),c.payload,"independent full command payload");at+=c.payload.length;
  }
  vmanNeed(at===raw.length,"whole fixture EOF");
}
function vmanStateCapture(context,state) {
  vmanNeed(context.length===VMAN.size,"whole state byte extent");
  vmanNeed(vmanHex(context.subarray(1280,1344))===state.official64_hex,"independent official64");
  vmanNeed(vmanWord(context,360)===vmanU64(state.global_epoch),"independent global epoch");
  const pages=vmanCaptured(context,state.initialized);
  vmanMapEqual(pages,vmanFromRows(state.members),"whole observed mapping set");
  vmanJSONEqual(vmanCounts(pages),state.counts,"observed category set cardinalities");
}
function vmanStageAdmitted(context,kind) {
  if(!vmanEqual(context.subarray(0,8),utf8Data("HKVMC002"))||vmanWord(context,8)!==2n||kind>2n)return false;
  const official=context.subarray(1280,1344),global=vmanWord(context,360);
  if(kind===0n)return global===0n&&official.every(x=>x===0);
  const epoch=vmanWord(official,40),active=vmanWord(context,280);
  if(!vmanEqual(official.subarray(32,40),utf8Data("HKMMAC03"))||vmanWord(official,48)!==0n||vmanWord(official,56)!==3n||epoch===0n||epoch===VMAN.max||global!==epoch||active>1n)return false;
  return vmanEqual(official.subarray(0,32),vmanWords(vmanCounts(vmanCaptured(context,true))));
}
function vmanExtent(before,after,operation,status,offset) {
  const ranges=status===1||operation===3&&status!==0?[]:operation===2?[[offset+1344,offset+1552]]:
    [[offset+1280,offset+1344],[offset+1392,offset+1400]];
  for(let i=0;i<VMAN.region;i++)if(before[i]!==after[i])
    vmanNeed(ranges.some(([a,b])=>i>=a&&i<b),"native changed byte outside permitted extent "+i);
}
function vmanNative(c,before,after,offset,status) {
  const check=c.check;vmanNeed(status===check.expected_status,"independent expected status");
  vmanExtent(before,after,c.operation,status,offset);
  const a=before.subarray(offset,offset+VMAN.size),b=after.subarray(offset,offset+VMAN.size);
  if(status===1){vmanNeed(c.view_bytes!==VMAN.size&&check.shape===true,"shape refusal");return;}
  if(c.operation===3){
    const accepted=vmanAdmit(a.subarray(1280,1344),a.subarray(1344,1408),a.subarray(1488,1520),a.subarray(1520,1552),vmanWord(a,360));
    vmanNeed(accepted===(status===0),"independent public commit admission");
    vmanNeed(vmanHex(b.subarray(1280,1344))===check.expected_official_after,"independent full official64");
    if(status===0){const expected=a.slice();expected.set(vmanUnhex(check.expected_official_after),1280);expected.fill(0,1392,1400);vmanWhole(expected,b,"entire successful commit context");}
    return;
  }
  vmanNeed(c.operation===2,"only original native entries");
  const admitted=vmanStageAdmitted(a,c.kind);vmanNeed(admitted===(status===0),"independent stage admission predicate");
  if(check.stage_refusal){vmanNeed(status===2&&vmanWord(b,1392)===0n,"stage refusal clears ready");return;}
  const want=check.projection_expected||check.stage_expected;
  vmanNeed(want&&status===0,"successful stage expectation");
  vmanNeed(vmanHex(b.subarray(1280,1344))===(want.official64_hex||want.official_after_stage_hex),"stage preserves whole official64");
  vmanNeed(vmanHex(b.subarray(1344,1408))===(want.staged64_hex||want.staged64_after_stage_hex),"independent complete staged64");
  vmanNeed(vmanHex(b.subarray(1488,1520))===want.old32_hex&&vmanHex(b.subarray(1520,1552))===want.new32_hex,"both complete projections");
  if(want.candidate_members){const pages=vmanCaptured(b,true,want.kind);vmanMapEqual(pages,vmanFromRows(want.candidate_members),"whole candidate mapping set");vmanJSONEqual(vmanCounts(pages),want.candidate_counts,"candidate category cardinalities");}
}
function vmanCapture(raw,placement,commands,entryStart,firstCapture) {
  const expectedLength=32+commands.length*(64+2*VMAN.region);
  vmanNeed(raw.length===expectedLength&&raw.length<=64*1024*1024,"whole capture exact extent");
  vmanWhole(raw.subarray(0,8),utf8Data("HKACTO01"),"capture magic");
  vmanJSONEqual([8,12,16,20,24,28].map(p=>vmanU32(raw,p)),[1,placement,commands.length,VMAN.region,VMAN.size,0],"capture header");
  let previous=new Uint8Array(VMAN.region);previous.fill(0x6d);let offset=0,span=0,entries=entryStart,at=32;
  const statuses={};
  for(let sequence=0;sequence<commands.length;sequence++){
    const c=commands[sequence],start=at;vmanWhole(raw.subarray(at,at+8),utf8Data("HKACTR01"),"record magic");
    vmanJSONEqual([8,12,16,20].map(p=>vmanU32(raw,at+p)),[sequence,c.operation,c.case_id,c.step_id],"record order");
    vmanNeed(vmanWord(raw,at+24)===BigInt(c.view_bytes)&&vmanWord(raw,at+32)===c.kind,"record original ABI arguments");
    const status=vmanU32(raw,at+40),observedOffset=vmanU32(raw,at+44),observedSpan=vmanU32(raw,at+48),region=vmanU32(raw,at+52),ordinal=vmanWord(raw,at+56);
    at+=64;const before=raw.subarray(at,at+VMAN.region);at+=VMAN.region;const after=raw.subarray(at,at+VMAN.region);at+=VMAN.region;
    vmanWhole(before,previous,"persistent full buffer continuity");
    if(c.operation===0){span=c.view_bytes;offset=placement===0?0:placement===1?VMAN.region-span:1;}
    vmanJSONEqual([observedOffset,observedSpan,region],[offset,span,VMAN.region],"backed region/placement");
    if(c.check.before_state)vmanStateCapture(before.subarray(offset,offset+VMAN.size),c.check.before_state);
    if(c.operation===0){const expected=new Uint8Array(VMAN.region);expected.fill(0x6d);expected.set(c.payload,offset);vmanWhole(after,expected,"full initial case reset");}
    else if(c.operation===1){const expected=before.slice();expected.set(vmanApplyPatch(before.subarray(offset,offset+VMAN.size),c.payload),offset);vmanWhole(after,expected,"exact simulated controller patch");}
    else if(c.operation===4)vmanWhole(after,before,"zero-effect simulated marker");
    else{vmanNeed(c.operation===2||c.operation===3,"only target records");entries++;vmanNeed(ordinal===BigInt(entries),"one exact actual target-entry ordinal");vmanNative(c,before,after,offset,status);const key=c.operation+":"+status;statuses[key]=(statuses[key]||0)+1;}
    if([0,1,4].includes(c.operation))vmanNeed(status===VMAN.absent&&ordinal===0n,"simulated events are not target entries");
    if(c.check.after_state)vmanStateCapture(after.subarray(offset,offset+VMAN.size),c.check.after_state);
    if(placement>0){const base=start+64;if(c.operation!==0)vmanWhole(before.subarray(offset,offset+VMAN.size),firstCapture.subarray(base,base+VMAN.size),"same input context across placements");vmanWhole(after.subarray(offset,offset+VMAN.size),firstCapture.subarray(base+VMAN.region,base+VMAN.region+VMAN.size),"whole output context across placements");}
    previous=after;
  }
  vmanNeed(at===raw.length,"capture complete EOF");return {entries,statuses,records:commands.length};
}

function vmanClaims(parent,files,ids,plan,receipt,review,preparation) {
  const get=name=>{vmanNeed(files.has(name),"original member "+name);return files.get(name).bytes;};
  const labels=["gcc-version","gcc-target","data-prepare","native-build","native-ABI","data-review"];
  vmanNeed(parent.schema==="heptakernel.vm-account-component-native-ci.v1"&&parent.status==="FINITE_NATIVE_RESULTS_PREPARED","original parent prepared status");
  vmanNeed(parent.source_commit===VMAN_ACTUAL_BINDING.head&&String(parent.CI_run_id)===String(VMAN_ACTUAL_BINDING.run_id)&&String(parent.CI_run_attempt)==="1","exact original source run");
  vmanNeed(parent.repository==="TrillionniumFoundation/HeptaKernel"&&parent.source_ref==="refs/heads/codex/hia-shared-vm-8180","original repository/branch");
  const expectedArtifacts={};for(const [name,id] of ids)if(name!=="report.json")expectedArtifacts[name]={...id,mode:files.get(name).mode};
  vmanJSONEqual(parent.original_artifacts_excluding_parent,expectedArtifacts,"all78 original parent inventory");
  vmanNeed(parent.original_raw_files_including_parent===79&&parent.source_count===26&&parent.direct_processes===6&&parent.invocation_ledger_rows===12,"parent original counts");
  for(const [key,value] of Object.entries({ordinary_data_processes:2,GCC_metadata_processes:2,original_HIA_compiler_processes:0,solver_processes:0,GCC_driver_build_processes:1,native_executable_processes:1,HIA_source_interpreter_entries:0,privileged_VM_entries:0,privileged_VM_object_linked:false,original_provider_recompiled:false,typed_linker_profile_compatibility_claimed:false,tested_Linux_results_and_publisher_events_are_simulated_input:true,live_CPU_CAS_lock_atomic_kernel_runtime_qualification:false,official_CI_success_observed:false,remote_artifact_custody_verified:false}))vmanNeed(parent[key]===value,"parent scope "+key);
  const sourceMap={};for(const row of VMAN_FIXED_INPUTS)sourceMap[row.path]={bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob};
  vmanJSONEqual(parent.source_inputs,sourceMap,"parent exact26 inputs");
  const links={fixed_fixture:"component/fixture.bin",fixture_plan:"component/fixture-plan.json",ordinary_preparation:"component/preparation-report.json",independent_saved_data_review:"component/data-review.json",bound_controller:"inputs/tools/check_shared_vm_account_native_bound.py.in",unbound_controller:"inputs/tools/check_shared_vm_account_native.py.in",complete_literal_relation:"inputs/validation/shared-vm-account-native-bound-8180/source-relation.json",method_contract:"inputs/compatibility/shared-vm-account-native-contract.json",ABI_confirmation:"inputs/validation/shared-vm-account-native-source-8180/actual-ABI-byte-confirmation.json",object_qualification:"inputs/compatibility/shared-vm-account-native-qualification.json",source_review:"inputs/validation/shared-vm-account-native-source-8180/root-source-review.json",whole_environment_before:"environment/before.json",whole_environment_after:"environment/after.json",measured_toolchain:"environment/measured-toolchain.json",invocation_ledger:"invocations.jsonl"};
  for(const [field,name] of Object.entries(links))vmanJSONEqual(parent[field],ids.get(name),"parent original identity "+field);
  vmanWhole(get("environment/before.json"),get("environment/after.json"),"whole original before/after environment");
  const measured=vmanJSON(get("environment/before.json")),measurement=vmanJSON(get("environment/measured-toolchain.json"));
  vmanNeed(measurement.status==="MEASURED_BEFORE_DATA_AND_NATIVE"&&measurement.actual_dynamic_loader_selection_proven===false&&measurement.OS_raw_binaries_archived===false,"measured receipts are not raw OS/loader custody");
  vmanJSONEqual(measurement.selected_tools,measured.selected_tools,"whole measured selected tools");
  vmanJSONEqual(measurement.all_installed_packages,measured.all_installed_packages,"whole measured package records");
  vmanJSONEqual(measurement.whole_environment_before,ids.get("environment/before.json"),"measured original environment identity");
  vmanJSONEqual(measurement.original_dpkg_status,ids.get("environment/dpkg-status.raw"),"whole original dpkg identity");
  const ledgerText=vmanText(get("invocations.jsonl"));vmanNeed(ledgerText.endsWith("\n"),"complete ledger LF");
  const ledger=ledgerText.slice(0,-1).split("\n").map(line=>JSON.parse(line));
  vmanNeed(ledger.length===12&&parent.invocations.length===6,"complete original twelve ledger rows");
  const prepare=parent.invocations[2].command,root=prepare.argv[6],component=prepare.argv[7];
  vmanNeed(typeof root==="string"&&root.startsWith("/")&&typeof component==="string"&&component.startsWith("/")&&component.endsWith("/heptakernel-vm-account-component-native-validation/run/component"),"exact task component suffix");
  const run=component.slice(0,-"/component".length),products=run+"/products",gcc="/usr/bin/x86_64-linux-gnu-gcc-14";
  const flags=["-std=c11","-m64","-O2","-fno-builtin","-fno-lto","-mno-popcnt","-Wall","-Wextra","-Werror","-fno-pie","-no-pie","-save-temps=obj","-v","-Wl,-z,noexecstack"];
  vmanJSONEqual(measurement.explicit_C_flags,flags,"original complete compiler flags");
  for(let i=0;i<6;i++){
    const record=parent.invocations[i],command=record.command,label=labels[i];
    vmanNeed(command.ordinal===i&&command.label===label&&record.spawn_attempts===1&&record.process_starts===1&&record.exit_code===0&&Array.isArray(record.cleanup_errors)&&record.cleanup_errors.length===0&&!Object.hasOwn(record,"error"),"single successful original direct command "+label);
    vmanNeed(Number.isInteger(record.pid)&&record.pid>0&&typeof record.elapsed_seconds==="number"&&record.elapsed_seconds>=0,"actual process fields");
    const timeout=i<2?10:120,memory=i===4?256*1024*1024:2*1024*1024*1024;
    vmanNeed(command.timeout_seconds===timeout&&command.effective_timeout_seconds>0&&command.effective_timeout_seconds<=timeout&&command.address_space_bytes===memory&&command.per_file_bytes===64*1024*1024&&command.start_new_session===true,"original process limits");
    vmanJSONEqual(command.environment,{PATH:"/usr/bin:/bin",LC_ALL:"C",LANG:"C",TZ:"UTC",TMPDIR:run+"/scratch"},"exact command environment");
    vmanJSONEqual(ledger[2*i],{event:"start",...command,process_start_not_yet_observed:true},"whole start ledger");
    vmanJSONEqual(ledger[2*i+1],{event:"result",...record},"whole result ledger");
    for(const stream of ["stdout","stderr"])vmanJSONEqual(record[stream],ids.get("streams/"+label+"."+stream),"complete original "+label+" "+stream);
    vmanNeed(command.argv[0]===command.executable.requested_path,"actual measured requested path");
    let argv,cwd;
    if(i<2){argv=[gcc,i===0?"--version":"-dumpmachine"];cwd=root;vmanJSONEqual(command.executable,measured.selected_tools.gcc,"original GCC measurement");}
    else if(i===2||i===5){argv=[command.executable.requested_path,"-I","-S","-B",root+"/tools/check_shared_vm_account_native_bound.py.in",i===2?"prepare":"review",root,component];cwd=root;vmanJSONEqual(command.executable,measured.selected_tools.python,"original Python measurement");}
    else if(i===3){argv=[gcc,...flags,component+"/sources/tests/shared_vm_account_native/harness.c",component+"/objects/adapter.o",component+"/objects/provider.o","-o",products+"/vm-account-component-ABI"];cwd=products;vmanJSONEqual(command.executable,measured.selected_tools.gcc,"build measured GCC");}
    else{argv=[products+"/vm-account-component-ABI",component+"/fixture.bin",component+"/native"];cwd=products;vmanJSONEqual({bytes:command.executable.bytes,sha256:command.executable.sha256,git_blob:command.executable.git_blob},ids.get("products/vm-account-component-ABI"),"whole built executable");}
    vmanJSONEqual(command.argv,argv,"exact original argv "+label);vmanNeed(command.cwd===cwd,"original cwd");
  }
  vmanNeed(/14\.2\.0/.test(vmanText(get("streams/gcc-version.stdout")))&&get("streams/gcc-version.stderr").length===0,"actual GCC version receipt");
  vmanNeed(/^x86_64-(?:(?:pc|unknown)-)?linux-gnu\n$/.test(vmanText(get("streams/gcc-target.stdout")))&&get("streams/gcc-target.stderr").length===0,"actual target receipt");
  vmanNeed(get("streams/native-build.stdout").length===0&&get("streams/native-build.stderr").length>0,"original GCC verbose output");
  for(const mode of ["prepare","review"]){
    vmanNeed(get("streams/data-"+mode+".stderr").length===0,"original data child stderr");
    vmanJSONEqual(vmanJSON(get("streams/data-"+mode+".stdout")),{schema:"heptakernel.vm-account-component-controller-completion.v1",status:mode==="prepare"?"FINITE_NATIVE_INPUTS_PREPARED":"FINITE_COMPONENT_NATIVE_SAVED_DATA_REVIEW_PASS",mode,report_file:mode==="prepare"?"preparation-report.json":"data-review.json",HIA_execution:0,native_execution:0,compiler_execution:0},"original data child complete receipt");
  }
  vmanWhole(get("streams/native-ABI.stdout"),get("component/harness.stdout"),"complete native stdout copy");
  vmanWhole(get("streams/native-ABI.stderr"),get("component/harness.stderr"),"complete native stderr copy");
  vmanJSONEqual(parent.native_command,parent.invocations[4],"original native command record");
  vmanJSONEqual(parent.data_preparation_command,parent.invocations[2],"original preparation command record");
  vmanJSONEqual(parent.data_review_command,parent.invocations[5],"original review command record");
  vmanJSONEqual(parent.native_C_build.command,parent.invocations[3],"original C build record");
  const actualProducts={};for(const [name,row] of files)if(name.startsWith("products/"))actualProducts[name.slice(9)]={...ids.get(name),mode:row.mode};
  vmanJSONEqual(parent.native_C_build.products,actualProducts,"all complete original C products");
  vmanJSONEqual(parent.native_C_build.original_HIA_objects,{"adapter.o":ids.get("component/objects/adapter.o"),"provider.o":ids.get("component/objects/provider.o")},"both original objects in build receipt");
  vmanNeed(parent.native_C_build.C_translation_units===1&&parent.native_C_build.original_HIA_compiler_calls===0&&parent.native_C_build.original_provider_recompiled===false&&parent.native_C_build.privileged_VM_object_linked===false,"C build scope only");
  vmanJSONEqual(parent.original_native_receipt,receipt,"parent complete native receipt");
  vmanJSONEqual(parent.original_binary_captures,review.captures,"parent complete capture identities");
  vmanJSONEqual(parent.original_objects,plan.objects,"parent two unchanged original objects");
  vmanNeed(parent.actual_native_entries===receipt.target_entries&&parent.actual_full_binary_records===receipt.records&&parent.controller_logical_steps===93,"parent original actual counts");
  const rawBytes=[...files.values()].reduce((n,row)=>n+row.bytes.length,0),checkoutBytes=VMAN_FIXED_INPUTS.reduce((n,row)=>n+row.bytes,0);
  const setupBytes=[...files].filter(([name])=>name.startsWith("setup/")).reduce((n,[name,row])=>n+row.bytes.length,0);
  const pre=parent.pre_report_physical_budget;
  vmanNeed(pre.result_files===78&&pre.result_bytes===rawBytes-get("report.json").length&&pre.tracked_checkout_files===26&&pre.tracked_checkout_bytes===checkoutBytes&&pre.external_setup_files===7&&pre.external_setup_bytes===setupBytes&&pre.global_charged_bytes===pre.result_bytes+checkoutBytes+setupBytes&&pre.global_cap_bytes===128*1024*1024,"parent exact pre-report global charge");
  return {rawBytes,checkoutBytes,setupBytes,processes:6,ledger_rows:12,root,component};
}
const VMAN_FIXED_INPUTS = [
  {
    "path": ".github/workflows/linux-percpu-views-native.yml.in",
    "bytes": 11437,
    "sha256": "c654164fdff6bd3660d750b59ecf060f00a792eb18312975f9fed216eedaed6f",
    "git_blob": "0dba0241207d0ded74787a1a85b8e509e0e7b95d"
  },
  {
    "path": ".github/workflows/shared-vm-account-native.yml",
    "bytes": 10458,
    "sha256": "2687f495effa03495af6ec6d6410a50ac39e1aafcb637b54b63ab3170f89a47b",
    "git_blob": "dcc4a6d359dab0376b60c5e518b570653c8493f6"
  },
  {
    "path": "compatibility/disk-init-vm-stat-account-linked-abi.json",
    "bytes": 8848,
    "sha256": "37f6774ac2b239fda905b958c7fe04e9965c84f3f1894316b4395495e5beff7e",
    "git_blob": "8da618c70ba4188165e294c01ec38bb0fdc914b5"
  },
  {
    "path": "compatibility/disk-init-vm-stat-account-transaction-contract.json",
    "bytes": 12739,
    "sha256": "f260eefae6911c4ee1b9d372bb68c1ed625bbdc946b311b486688f02baca5c3c",
    "git_blob": "a5ba417b5fa6262b8fa71fe841dc5f3510fb6746"
  },
  {
    "path": "compatibility/shared-vm-account-native-contract.json",
    "bytes": 7148,
    "sha256": "e5a3908b34f2e36783dd2fd030ca271e0fe754cf75d788a63170b1cfe522af42",
    "git_blob": "dde360bb9b1761db09a439722f3290483b1fc2c2"
  },
  {
    "path": "compatibility/shared-vm-account-native-inputs.json",
    "bytes": 4171,
    "sha256": "9b0000a42121cd81053083058250040b59eb44522d2bd528f5f7e064746729fb",
    "git_blob": "eca417ea05b761a2eddc18d2d99117e4687fe9e5"
  },
  {
    "path": "compatibility/shared-vm-account-native-qualification.json",
    "bytes": 11953,
    "sha256": "94e05d70b52a6b922c2b9aec092633f05f8f5cea4b7e62eb39969aa5dc6cc398",
    "git_blob": "948efb8591ad560b7b723e5ba61dde4acd6d2a45"
  },
  {
    "path": "src/disk_init_vm_account_transaction.hepta.in",
    "bytes": 30449,
    "sha256": "fb3266914da0726a6e15d088b4db87bb0a3fc898f16b29f4ab3be3d3e02aa402",
    "git_blob": "e6850b0382555fde44ed9669895bf5b385f4fdbf"
  },
  {
    "path": "tests/shared_vm_account_native/harness.c",
    "bytes": 17544,
    "sha256": "1c971dafc80cae94397dc5fee886d707e270ad611118648a202a75406e04a924",
    "git_blob": "07cd0487f97cfac3f9d9ddf92b876a2996424f0d"
  },
  {
    "path": "tools/check_linux_percpu_views_native_ci.py.in",
    "bytes": 68873,
    "sha256": "a1e68762f1a4a99edd212fd67d3d4578476d6234d3af808874ddc8c4756f8726",
    "git_blob": "412ff0bb15a6606cf4e7bc9fc88e348fd306e8a7"
  },
  {
    "path": "tools/check_shared_vm_account_native_bound.py.in",
    "bytes": 53202,
    "sha256": "a83473d4bed54d0a24f35f13ab4c8e7f1242d6d7cafd7c0cf2fc52aef5b50cd5",
    "git_blob": "97cf9fe4f1d038a4e781d88657b22bfff59c0fc4"
  },
  {
    "path": "tools/check_shared_vm_account_native_ci.py",
    "bytes": 72519,
    "sha256": "1740e05520298a7d1b705de81145f92378ca6a654af610d0e36285e3e2850997",
    "git_blob": "abb865a5f4644497a70c2aa31dce4a03e0f40456"
  },
  {
    "path": "tools/check_shared_vm_account_native.py.in",
    "bytes": 41254,
    "sha256": "a7372782c27b1932f1877c449e02a2555c329b2821005579332d839c38eafbd1",
    "git_blob": "97e15480c362401753ab61289c48fe66901733db"
  },
  {
    "path": "tools/check_shared_vm_accounting_set_reference.py.in",
    "bytes": 32895,
    "sha256": "d06d5897e393c76b86b1716547458bcc202fc2cc5643005af9c9a4d6dc5d5d46",
    "git_blob": "cd12711a3be204537ceea6b4f3dbaf4d21369ca5"
  },
  {
    "path": "validation/linux-percpu-views-native-ci-source-8180/independent-review.json",
    "bytes": 12944,
    "sha256": "ae5918c6f44b2bf9b132180d259d148f85f4bb1d47f9a32d8d52b2e15bf9a3e3",
    "git_blob": "d98cfbb78b1431db2e85451973d76397f9ee7431"
  },
  {
    "path": "validation/linux-vm-stat-account-original-compile-8180/objects/disabled.original.o.base64",
    "bytes": 9465,
    "sha256": "dbe2634db54c92f81f707720fe8ab6faf55ec30b0f755bf29683f01a3afc71a6",
    "git_blob": "c213cefab17e3bd92719f61c7efc4fe3b4c44f8a"
  },
  {
    "path": "validation/shared-vm-account-native-bound-8180/source-relation.json",
    "bytes": 14855,
    "sha256": "b51a6dcda509a5a36fc5dc8e13eb9b04c8b318d9c985ddf72aef8f18f813db33",
    "git_blob": "619d0f817ab074f89156858260fe01b89bf3fa77"
  },
  {
    "path": "validation/shared-vm-account-native-source-8180/actual-ABI-byte-confirmation.json",
    "bytes": 11731,
    "sha256": "c912e9f8bfd8b1b9e1941e91fdaef870ae44e7d0e5718d68201a616ed388d161",
    "git_blob": "55da79b9f595061de25b38199a02c1c1359ef6b2"
  },
  {
    "path": "validation/shared-vm-account-native-source-8180/root-source-review.json",
    "bytes": 6433,
    "sha256": "50d23fe39bf74426e5993d7b59967acb5b6a622dfc7151b64b47100153c51303",
    "git_blob": "58477fc204ec1089d9ecdeb5ef8c831fc049f8a1"
  },
  {
    "path": "validation/shared-vm-account-native-source-8180/source-relation.json",
    "bytes": 6739,
    "sha256": "528cb5bd396a66b41f211305e2348d6caf2499a4baf8c50f6bf451bda30eec64",
    "git_blob": "62fc61252d49dd56a6edb0e55ae1f1568d9ecc21"
  },
  {
    "path": "validation/shared-vm-account-native-source-8180/stage-refusal-cases.json",
    "bytes": 3704,
    "sha256": "6da2e6a98bf3c3564830981aeaac917ef3ff9536b863392d38f5f45019a0ed11",
    "git_blob": "58395bf72f549b799ba9a8958370800eda22ebee"
  },
  {
    "path": "validation/shared-vm-accounting-set-reference-source-8180/transaction-cases.json",
    "bytes": 58226,
    "sha256": "191624c9b997f6aff35d007d95726bd98548b3eeb2f56e37e9ebdad11ab36849",
    "git_blob": "9dc74aa686ac46b540c942b86962bdc6fa8d59e7"
  },
  {
    "path": "validation/vm-stat-account-runtime-integration-8180/adapter-ssa-repair-independent-review.json",
    "bytes": 4784,
    "sha256": "94426372d2e80ab320249415a8b9db97ff0c3475305a400cdc8520769d8846d5",
    "git_blob": "b16e979a038fdff732959c304c99f349a52cd265"
  },
  {
    "path": "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/candidate.o",
    "bytes": 24776,
    "sha256": "e3b752b21fc5d4b82c8ea3d373ecef7c8128df517bda87985b283d4667136d59",
    "git_blob": "2a3d565173de591a93e8810b51d200b9df6bf6c1"
  },
  {
    "path": "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json",
    "bytes": 9792,
    "sha256": "7490a55f74b00a200f223ef3119b3d8526960b1aeac60e89138305d53e5c938f",
    "git_blob": "083034480aed685bbe53d68226c13b50d7dccf7d"
  },
  {
    "path": "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/report.json",
    "bytes": 9939,
    "sha256": "d748053f74a90f5255fbdf34890dfd730fbe18397eab1207ca872419b999f2c1",
    "git_blob": "6526e46452b579c1656579afb547390c389ace11"
  }
];

function reviewVmAccountComponentSaved(packet) {
  vmanNeed(VMAN_ACTUAL_BINDING!==null&&VMAN_ACTUAL_BINDING.schema==="heptakernel.vm-account-component-native-saved-actual-binding.v1","PENDING complete original actual packet identities");
  vmanNeed(packet&&Object.keys(packet).sort().join(",")==="archive,manifest","two complete original transport inputs");
  const gz=vmanBytes(packet.archive),manifestRaw=vmanBytes(packet.manifest);
  vmanNeed(gz.length<=64*1024*1024&&manifestRaw.length<=64*1024*1024,"original transport bound");
  vmanCheckId(gz,VMAN_ACTUAL_BINDING.archive,"fixed complete original gzip");
  vmanCheckId(manifestRaw,VMAN_ACTUAL_BINDING.manifest,"fixed complete original manifest");
  const manifest=vmanJSON(manifestRaw);
  vmanNeed(manifest.schema==="heptakernel.vm-account-component-native-original-archive.v1"&&manifest.all_regular_members_whole_byte_readback===true,"original archive manifest schema");
  vmanJSONEqual(manifest.archive,vmanId(gz),"whole original gzip identity");
  const tar=gunzipData(gz).data,files=tarData(tar),ids=new Map(),observedMembers={};
  vmanNeed(files.size===79&&files.size<=96,"complete79 original regular members");
  let total=0;
  for(const [name,row] of files){
    vmanNeed(name.split("/").every(x=>x!==""&&x!=="."&&x!=="..")&&!name.startsWith("/")&&row.bytes.length<=64*1024*1024,"bounded original member path");
    const wantedMode=name==="products/vm-account-component-ABI"?448:384;
    vmanNeed(row.mode===wantedMode,"original file mode "+name);
    const z=vmanId(row.bytes);ids.set(name,z);observedMembers[name]={...z,mode:row.mode};total+=row.bytes.length;
  }
  vmanNeed(total<=128*1024*1024,"original raw member payload bound");
  vmanJSONEqual(manifest.members,observedMembers,"all79 original whole bytes/modes");
  const get=name=>{vmanNeed(files.has(name),"missing original member "+name);return files.get(name).bytes;};
  const q=vmanJSON(get("inputs/compatibility/shared-vm-account-native-qualification.json"));
  const catalog=vmanJSON(get("inputs/compatibility/shared-vm-account-native-inputs.json"));
  const names=new Set(["invocations.jsonl","report.json"]);
  for(const row of VMAN_FIXED_INPUTS){const name="inputs/"+row.path;names.add(name);vmanCheckId(get(name),row,"full fixed original source "+row.path);}
  vmanNeed(VMAN_FIXED_INPUTS.length===26&&VMAN_FIXED_INPUTS.reduce((n,r)=>n+r.bytes,0)===556878,"complete frozen source set");
  for(const name of ["update.argv.txt","update.stdout","update.stderr","install.argv.txt","install.stdout","install.stderr","step.exit"])names.add("setup/"+name);
  vmanNeed(vmanText(get("setup/step.exit"))==="0\n","original package setup successful");
  for(const label of ["gcc-version","gcc-target","data-prepare","native-build","native-ABI","data-review"])for(const stream of ["stdout","stderr"])names.add("streams/"+label+"."+stream);
  for(const name of ["before.json","dpkg-status.raw","measured-toolchain.json","after.json"])names.add("environment/"+name);
  const sourceInventory={};
  vmanNeed(catalog.runtime_sources.length===8&&q.confirmations.length===3,"original child source/evidence closure");
  for(const row of catalog.runtime_sources){const name="component/sources/"+row.path;names.add(name);vmanWhole(get(name),get("inputs/"+row.path),"whole child source copy");sourceInventory[row.role]=ids.get(name);}
  names.add("component/sources/controller.py.in");
  vmanWhole(get("component/sources/controller.py.in"),get("inputs/tools/check_shared_vm_account_native_bound.py.in"),"whole bound controller source copy");
  sourceInventory.controller=ids.get("component/sources/controller.py.in");
  const evidence={};let confirmationChecks=0;
  for(const row of q.confirmations){
    const name="component/qualification/"+row.role+".json";names.add(name);vmanWhole(get(name),get("inputs/"+row.path),"original qualification receipt copy");evidence[row.role]=ids.get(name);
    const value=vmanJSON(get(name));for(const check of row.checks){let item=value;for(const key of check.path){vmanNeed(item!==null&&typeof item==="object"&&Object.hasOwn(item,key),"actual qualification field");item=item[key];}vmanJSONEqual(item,check.equals,"qualification whole field");confirmationChecks++;}
  }
  vmanNeed(confirmationChecks===30,"all30 original qualification checks");
  for(const name of ["objects/adapter.o","objects/provider.o","qualification.json","fixture.bin","fixture-plan.json","preparation-report.json","harness.stdout","harness.stderr","data-review.json","native/placement-0.bin","native/placement-1.bin","native/placement-2.bin"])names.add("component/"+name);
  vmanWhole(get("component/objects/adapter.o"),get("inputs/"+q.adapter_object.path),"unchanged whole adapter object");
  const encoded=vmanText(get("inputs/validation/linux-vm-stat-account-original-compile-8180/objects/disabled.original.o.base64"));
  vmanNeed(encoded.endsWith("\n")&&encoded.indexOf("\n")===encoded.length-1,"original provider canonical base64LF");
  vmanWhole(get("component/objects/provider.o"),decode64Data(encoded.slice(0,-1)),"unchanged original provider bytes");
  vmanCheckId(get("component/objects/provider.o"),catalog.original_provider,"whole fixed provider");
  vmanWhole(get("component/qualification.json"),vmanCanonical(q),"complete bound qualification");
  const products=[...files.keys()].filter(name=>name.startsWith("products/"));
  vmanNeed(products.length===4&&products.includes("products/vm-account-component-ABI"),"one C translation unit product inventory");
  for(const suffix of [".i",".s",".o"])vmanNeed(products.filter(name=>name.endsWith("harness"+suffix)).length===1,"complete GCC intermediate "+suffix);
  for(const name of products)names.add(name);
  vmanJSONEqual([...files.keys()].sort(),[...names].sort(),"exact79 complete output roles");
  const fixture=vmanJSON(get("inputs/validation/shared-vm-accounting-set-reference-source-8180/transaction-cases.json"));
  const refusals=vmanJSON(get("inputs/validation/shared-vm-account-native-source-8180/stage-refusal-cases.json"));
  const recipe=vmanRecipe(fixture,refusals),binary=get("component/fixture.bin");vmanFixture(binary,recipe.commands);
  const planRaw=get("component/fixture-plan.json"),plan=vmanJSON(planRaw);
  const records=recipe.commands.map(c=>({operation:c.operation,case_id:c.case_id,step_id:c.step_id,view_bytes:c.view_bytes,
    payload:vmanId(c.payload),kind:String(c.kind),check:c.check}));
  const objects={adapter:ids.get("component/objects/adapter.o"),provider:ids.get("component/objects/provider.o")};
  const expectedPlan={schema:"heptakernel.vm-account-component-native-fixture-plan.v1",
    scope:"Controller Linux results/publication events are simulated inputs. Native observations are only two ordinary adapter entries and the linked original provider.",
    fixture:ids.get("component/fixture.bin"),cases:recipe.cases,commands:records,logical_steps:recipe.logical_steps,placements:3,
    derived_recipe_counts:recipe.derived_recipe_counts,actual_native_result:null,privileged_VM_execution:false,
    source_inventory:sourceInventory,objects,qualification_evidence:evidence};
  vmanJSONEqual(plan,expectedPlan,"independently derived entire original fixture plan");vmanWhole(planRaw,vmanCanonical(expectedPlan),"complete canonical original plan");
  const preparation=vmanJSON(get("component/preparation-report.json"));
  vmanNeed(preparation.schema==="heptakernel.vm-account-component-native-preparation.v1"&&preparation.status==="FINITE_NATIVE_INPUTS_PREPARED"&&preparation.actual_native_result===null,"original preparation receipt");
  for(const key of ["native_execution","compiler_execution","HIA_execution","privileged_VM_execution"])vmanNeed(preparation[key]===0,"preparation scope");
  for(const [key,value] of Object.entries({fixture:ids.get("component/fixture.bin"),planned_counts:recipe.derived_recipe_counts,source_inventory:sourceInventory,objects,qualification_evidence:evidence}))vmanJSONEqual(preparation[key],value,"original preparation "+key);
  const preparedNames=[...names].filter(name=>name.startsWith("component/")&&!name.startsWith("component/native/")&&!["component/harness.stdout","component/harness.stderr","component/data-review.json","component/preparation-report.json"].includes(name));
  vmanNeed(preparedNames.length===17&&preparation.work_bytes_before_report===preparedNames.reduce((n,name)=>n+get(name).length,0)&&preparation.reserved_execution_report_bytes===8*1024*1024,"original preparation complete work byte charge");
  const captureIds={},statusCounts={};let entries=0;
  const firstCapture=get("component/native/placement-0.bin");
  for(let placement=0;placement<3;placement++){
    const name="placement-"+placement+".bin",raw=get("component/native/"+name);
    const checked=vmanCapture(raw,placement,recipe.commands,entries,firstCapture);entries=checked.entries;captureIds[name]=ids.get("component/native/"+name);
    for(const [k,v] of Object.entries(checked.statuses))statusCounts[k]=(statusCounts[k]||0)+v;
  }
  const stdout=get("component/harness.stdout"),stderr=get("component/harness.stderr"),stdoutText=vmanText(stdout);
  vmanNeed(stderr.length===0&&stdoutText.endsWith("\n")&&stdoutText.indexOf("\n")===stdoutText.length-1,"whole successful original native streams");
  const receipt=vmanJSON(stdout),captureBytes=Object.values(captureIds).reduce((n,id)=>n+id.bytes,0);
  const expectedReceipt={schema:"heptakernel.vm-account-component-native-capture.v1",status:"NATIVE_COMPONENT_CAPTURE_COMPLETE",
    commands_per_placement:326,placements:3,records:978,target_entries:entries,stage_entries:207,commit_entries:222,
    raw_capture_bytes:captureBytes,context_bytes:40960,readable_region_bytes:45056,page_bytes:4096,
    controller_events:"simulated_input",privileged_VM_entries:0,numeric_qualification:false};
  vmanJSONEqual(receipt,expectedReceipt,"entire original native receipt");
  vmanNeed(entries===429&&captureBytes===88192224,"complete actual entries/capture byte count");
  const review=vmanJSON(get("component/data-review.json"));
  vmanNeed(review.schema==="heptakernel.vm-account-component-native-saved-data-review.v1"&&review.status==="FINITE_COMPONENT_NATIVE_SAVED_DATA_REVIEW_PASS","original controller result preserved");
  const linked={fixture:ids.get("component/fixture.bin"),original_plan:ids.get("component/fixture-plan.json"),original_native_stdout:ids.get("component/harness.stdout"),original_native_stderr:ids.get("component/harness.stderr"),original_native_receipt:receipt,captures:captureIds,status_counts:statusCounts,complete_original_records:978,target_entry_records:429,logical_controller_steps:93,cases:62,source_inventory:sourceInventory,objects,qualification_evidence:evidence,blocking_findings:[],reader_execution:{HIA:0,native:0,compiler:0,privileged_VM:0}};
  for(const [key,value] of Object.entries(linked))vmanJSONEqual(review[key],value,"independent recomputation of original child "+key);
  for(const key of ["complete_readable_regions_verified","all_context_and_guard_extents_verified","actual_buffer_continuity_verified"])vmanNeed(review[key]===true,"original child complete check");
  vmanNeed(review.original_files_modified===false,"original child no mutation");
  const originalWorkBytes=[...files].filter(([name])=>name.startsWith("component/")&&name!=="component/data-review.json").reduce((n,[name,row])=>n+row.bytes.length,0);
  vmanNeed(review.original_work_bytes===originalWorkBytes,"child complete original23-file work charge");
  const parent=vmanJSON(get("report.json"));
  for(const [field,name] of [["parent","report.json"],["native_stdout","component/harness.stdout"],["data_review","component/data-review.json"],["preparation","component/preparation-report.json"]])vmanCheckId(get(name),VMAN_ACTUAL_BINDING[field],"fixed original "+field);
  const audit=vmanClaims(parent,files,ids,plan,receipt,review,preparation);
  const charged=audit.rawBytes+gz.length+manifestRaw.length+audit.checkoutBytes+audit.setupBytes;
  vmanNeed(charged<=128*1024*1024,"independent whole114-file physical payload");
  const exported=[gz,manifestRaw,get("report.json"),get("component/data-review.json"),get("component/preparation-report.json")];
  const encodedChars=exported.reduce((n,a)=>n+4*Math.ceil(a.length/3),0);
  vmanNeed(encodedChars<=24*1024*1024,"original five complete exports fit aggregate cap");
  return {schema:"heptakernel.vm-account-component-native-independent-saved-byte-review.v1",
    status:"INDEPENDENT_FINITE_COMPONENT_NATIVE_SAVED_BYTES_PASS",blocking_findings:[],
    actual_binding:VMAN_ACTUAL_BINDING,whole_original_archive:vmanId(gz),whole_original_manifest:vmanId(manifestRaw),
    original_members:observedMembers,original_parent:ids.get("report.json"),original_child_review:ids.get("component/data-review.json"),
    original_preparation:ids.get("component/preparation-report.json"),fixture:ids.get("component/fixture.bin"),plan:ids.get("component/fixture-plan.json"),
    original_native_receipt:receipt,captures:captureIds,status_counts:statusCounts,
    complete_raw_records:978,complete_actual_target_entries:429,history_steps:93,cases:62,
    independent_mapping_set_and_classification:true,independent_commit_admission:true,whole_buffers_and_canaries:true,
    complete_before_after_continuity:true,cross_placement_full_context_equality:true,all_original_source_object_bytes_bound:true,
    original_child_report_unchanged:true,original_process_receipts_and_ledger_verified:6,whole_physical_charged_bytes:charged,
    expected_five_export_base64_chars:encodedChars,actual_log_export_and_official_API_verification:"separate original transport custody; not claimed by this byte reader",
    logical_steps:recipe.logical_steps.map(r=>({case_id:r.case_id,step:r.step,route:r.route,simulated_result:r.Linux_result_simulated_input,counts:r.after.counts,epoch:r.after.epoch,official64:r.after.official64_hex})),
    execution:{original_controller_import:0,HIA:0,original_HIA_model_interpreter:0,compiler:0,native:0,privileged_VM:0,independent_set_reference_recomputed:true},
    boundary:{publisher_and_Linux_results_are_simulated_input:true,original_native_processes_recorded:1,typed_linker_profile_qualification:false,
      live_CPU_CAS_lock_atomic_kernel_qualification:false,universal_compiler_correctness:false,original_files_modified:false}};
}
