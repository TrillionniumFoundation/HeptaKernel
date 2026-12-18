// SPDX-License-Identifier: GPL-2.0-only
// Pure saved-data transport verification. No process, HIA, compiler, native or file API.
function idText(s){
 const a=[];for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);if(c<128)a.push(c);else if(c<2048)a.push(192|(c>>6),128|(c&63));else if(c>=55296&&c<=56319){const d=s.charCodeAt(++i);const p=65536+((c-55296)<<10)+(d-56320);a.push(240|(p>>18),128|((p>>12)&63),128|((p>>6)&63),128|(p&63));}else a.push(224|(c>>12),128|((c>>6)&63),128|(c&63));}
 function hash(b,which){const z=b.slice(),n=z.length;z.push(128);while(z.length%64!==56)z.push(0);const hi=Math.floor(n/536870912),lo=(n*8)>>>0;for(let i=3;i>=0;i--)z.push((hi>>>(i*8))&255);for(let i=3;i>=0;i--)z.push((lo>>>(i*8))&255);
 const rr=(x,n)=>(x>>>n)|(x<<(32-n)),rl=(x,n)=>(x<<n)|(x>>>(32-n));let h=which===1?[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0]:[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 const k=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 for(let at=0;at<z.length;at+=64){const w=Array(which===1?80:64).fill(0);for(let j=0;j<16;j++)w[j]=((z[at+j*4]<<24)|(z[at+j*4+1]<<16)|(z[at+j*4+2]<<8)|z[at+j*4+3])>>>0;
 if(which===1){for(let j=16;j<80;j++)w[j]=rl(w[j-3]^w[j-8]^w[j-14]^w[j-16],1)>>>0;let[a,b,c,d,e]=h;for(let j=0;j<80;j++){const f=j<20?((b&c)|(~b&d)):j<40?(b^c^d):j<60?((b&c)|(b&d)|(c&d)):(b^c^d);const q=j<20?0x5a827999:j<40?0x6ed9eba1:j<60?0x8f1bbcdc:0xca62c1d6;const t=(rl(a,5)+f+e+q+w[j])>>>0;e=d;d=c;c=rl(b,30)>>>0;b=a;a=t;}const v=[a,b,c,d,e];h=h.map((x,i)=>(x+v[i])>>>0);}
 else{for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(rr(x,7)^rr(x,18)^(x>>>3))+w[j-7]+(rr(y,17)^rr(y,19)^(y>>>10)))>>>0;}let[a,b,c,d,e,f,g,hh]=h;for(let j=0;j<64;j++){const t1=(hh+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^(~e&g))+k[j]+w[j])>>>0;const t2=((rr(a,2)^rr(a,13)^rr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}const v=[a,b,c,d,e,f,g,hh];h=h.map((x,i)=>(x+v[i])>>>0);}}
 return h.map(x=>x.toString(16).padStart(8,"0")).join("");}
 const prefix=Array.from("blob "+a.length+"\0").map(x=>x.charCodeAt(0));return {bytes:a.length,sha256:hash(a,256),git_blob:hash(prefix.concat(a),1)};
}
function idBytes(a){ function hash(b,which){const z=b.slice(),n=z.length;z.push(128);while(z.length%64!==56)z.push(0);const hi=Math.floor(n/536870912),lo=(n*8)>>>0;for(let i=3;i>=0;i--)z.push((hi>>>(i*8))&255);for(let i=3;i>=0;i--)z.push((lo>>>(i*8))&255);
 const rr=(x,n)=>(x>>>n)|(x<<(32-n)),rl=(x,n)=>(x<<n)|(x>>>(32-n));let h=which===1?[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0]:[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 const k=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 for(let at=0;at<z.length;at+=64){const w=Array(which===1?80:64).fill(0);for(let j=0;j<16;j++)w[j]=((z[at+j*4]<<24)|(z[at+j*4+1]<<16)|(z[at+j*4+2]<<8)|z[at+j*4+3])>>>0;
 if(which===1){for(let j=16;j<80;j++)w[j]=rl(w[j-3]^w[j-8]^w[j-14]^w[j-16],1)>>>0;let[a,b,c,d,e]=h;for(let j=0;j<80;j++){const f=j<20?((b&c)|(~b&d)):j<40?(b^c^d):j<60?((b&c)|(b&d)|(c&d)):(b^c^d);const q=j<20?0x5a827999:j<40?0x6ed9eba1:j<60?0x8f1bbcdc:0xca62c1d6;const t=(rl(a,5)+f+e+q+w[j])>>>0;e=d;d=c;c=rl(b,30)>>>0;b=a;a=t;}const v=[a,b,c,d,e];h=h.map((x,i)=>(x+v[i])>>>0);}
 else{for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(rr(x,7)^rr(x,18)^(x>>>3))+w[j-7]+(rr(y,17)^rr(y,19)^(y>>>10)))>>>0;}let[a,b,c,d,e,f,g,hh]=h;for(let j=0;j<64;j++){const t1=(hh+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^(~e&g))+k[j]+w[j])>>>0;const t2=((rr(a,2)^rr(a,13)^rr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}const v=[a,b,c,d,e,f,g,hh];h=h.map((x,i)=>(x+v[i])>>>0);}}
 return h.map(x=>x.toString(16).padStart(8,"0")).join("");}
 const prefix=Array.from("blob "+a.length+"\0").map(x=>x.charCodeAt(0));return {bytes:a.length,sha256:hash(a,256),git_blob:hash(prefix.concat(a),1)};
}
function b64(a){const s="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";let out="";for(let i=0;i<a.length;i+=3){const v=(a[i]<<16)|((a[i+1]||0)<<8)|(a[i+2]||0);out+=s[(v>>>18)&63]+s[(v>>>12)&63]+(i+1<a.length?s[(v>>>6)&63]:"=")+(i+2<a.length?s[v&63]:"=");}return out;}
function decode64(s){if(s.length%4||!/^[A-Za-z0-9+/]*={0,2}$/.test(s))throw Error("base64");const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",out=[];for(let i=0;i<s.length;i+=4){const a=alphabet.indexOf(s[i]),b=alphabet.indexOf(s[i+1]),c=s[i+2]==="="?0:alphabet.indexOf(s[i+2]),d=s[i+3]==="="?0:alphabet.indexOf(s[i+3]);out.push((a<<2)|(b>>4));if(s[i+2]!=="=")out.push(((b&15)<<4)|(c>>2));if(s[i+3]!=="=")out.push(((c&3)<<6)|d);}return out;}
function checkSavedTransport(input) {
 const need=(ok,msg)=>{if(!ok)throw Error(msg);};
 const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
 const request=JSON.parse(input.request_raw),payload=JSON.parse(input.payload_raw);
 const receipt=JSON.parse(input.receipt_raw),log=input.responses;
 need(log.length===375,"all 375 original responses");
 need(same(idText(input.request_raw),input.request),"complete frozen request");
 need(same(idText(input.payload_raw),input.payload),"complete frozen payload");
 need(log[0].kind==="initial" && JSON.stringify(log[0].request)===JSON.stringify(request.initial),"exact single original launch");
 const session=log[0].response.session_id;
 need(session===24259,"one actual session");
 need(log[0].response.output==="BITMAP_EMPTY_FULL_SESSION_READY\r\n" ||
      log[0].response.output==="BITMAP_EMPTY_FULL_SESSION_READY\n","original ready");
 need(log[1].kind==="payload" && log[1].request.session_id===session,"payload to original session");
 need(same(log[1].request.payload,input.payload),"exact payload identity");
 need(log[1].request.decimal_length_prefix===String(input.payload.bytes)+"\n" &&
      log[1].request.chars_bytes===input.payload.bytes+String(input.payload.bytes).length+1,"complete input length");
 need(log[2].kind==="poll" && log[2].request.chars==="","single zero-input poll");
 let pending="",parts=[],acks=0,result=null,rawReceipt=null,done=null,resultCount=0,receiptCount=0,doneCount=0,readyCount=0;
 for(let i=0;i<log.length;i++){
  const item=log[i],response=item.response;
  if(i>0)need(item.request.session_id===session,"same session for every continuation");
  if(i<log.length-1)need(response.session_id===session && response.exit_code===undefined,"no replaced or terminal session before final");
  else need(response.exit_code===0 && response.chunk_id==="7bdb93","real final successful tool terminal");
  if(i>=3){
   need(item.kind==="archive-ack" && item.request.chars==="ACK\n","one exact ACK");
   need(parts.length===acks+1,"ACK only after precisely one next part");
   acks++;
  }
  pending+=response.output||"";
  const boundary=pending.lastIndexOf("\n");
  if(boundary<0)continue;
  const lines=pending.slice(0,boundary).split("\n");pending=pending.slice(boundary+1);
  for(let line of lines){
   line=line.replace(/\r$/,""); if(!line)continue;
   if(line==="BITMAP_EMPTY_FULL_SESSION_READY"){readyCount++;continue;}
   if(line.startsWith("BITMAP_EMPTY_FULL_RESULT ")){
    need(++resultCount===1,"single original result");
    result=JSON.parse(line.slice("BITMAP_EMPTY_FULL_RESULT ".length));continue;
   }
   if(line.startsWith("BITMAP_EMPTY_FULL_ARCHIVE_PART ")){
    const m=/^BITMAP_EMPTY_FULL_ARCHIVE_PART (\d+) ([A-Za-z0-9+/=]+)$/.exec(line);
    need(m && Number(m[1])===parts.length,"exact ordered archive part index");
    const bytes=decode64(m[2]);need(bytes.length>0 && bytes.length<=8190 && b64(bytes)===m[2],"canonical bounded archive part");
    if(parts.length)need(parts[parts.length-1].bytes.length===8190,"only last part can be short");
    parts.push({text:m[2],bytes});continue;
   }
   if(line.startsWith("BITMAP_EMPTY_FULL_ARCHIVE_RECEIPT ")){
    need(++receiptCount===1,"single original receipt");
    const bytes=decode64(line.slice("BITMAP_EMPTY_FULL_ARCHIVE_RECEIPT ".length));
    need(bytes.every(x=>x<128),"ASCII raw custody JSON");
    rawReceipt=bytes.map(x=>String.fromCharCode(x)).join("");continue;
   }
   if(line.startsWith("BITMAP_EMPTY_FULL_ARCHIVE_DONE ")){
    need(++doneCount===1,"single archive completion");
    done=JSON.parse(line.slice("BITMAP_EMPTY_FULL_ARCHIVE_DONE ".length));continue;
   }
   throw Error("unrecognized original protocol line");
  }
 }
 need(pending==="" && readyCount===1 && acks===372 && parts.length===372,"complete protocol boundary and counts");
 need(resultCount===1 && receiptCount===1 && doneCount===1 && rawReceipt===input.receipt_raw,"exact full receipt from original response");
 need(same(idText(rawReceipt),input.custody) && same(result.receipt,input.custody),"whole custody identity");
 const gzip=[];for(const part of parts)for(const byte of part.bytes)gzip.push(byte);
 const archive=idBytes(gzip);
 need(same(archive,receipt.archive) && same(archive,result.archive) && same(archive,done),"all archive identities agree");
 need(input.archive_base64===b64(gzip)+"\n","whole canonical base64 archive");
 need(same(idText(input.archive_base64),input.archive_transport),"whole canonical transport identity");
 need(result.observer_exit_code===0 && receipt.observer.exit_code===0,"actual observer terminal");
 need(result.status===receipt.status && result.status==="BITMAP_EMPTY_FULL_TYPED_8410_RETURNED_8_TRAPS_PASS","actual admitted recovery status");
 need(same(result.report,receipt.report),"exact report identity");
 need(receipt.observer_streams_complete===true && receipt.owned_descendants_closed===true &&
      receipt.observer.owned_group_absent===true && receipt.nested_process_closure.closed===true,"complete process and pipe closure");
 need(receipt.nested_process_closure.signals.length===0 && receipt.nested_process_closure.reaped.length===0,"no unexpected cleanup on successful path");
 need(receipt.original_local_files_deleted===false && receipt.complete_originals_retained===true,"original preservation receipt");
 const names=Object.keys(receipt.members);
 need(names.length===99 && new Set(names).size===99,"99 unique original member names");
 for(const name of names){
  need(name && !name.startsWith("/") && !name.split("/").some(x=>x===""||x==="."||x===".."),"canonical relative original member");
  const row=receipt.members[name];
  need(Number.isSafeInteger(row.bytes) && row.bytes>=0 && row.bytes<=67108864 &&
       /^[a-f0-9]{64}$/.test(row.sha256) && /^[a-f0-9]{40}$/.test(row.git_blob),"bounded complete member identity");
  need(Number.isSafeInteger(row.mode) && row.mode>=0 && row.mode<=511,"exact original mode");
 }
 const originalBytes=Object.values(receipt.members).reduce((n,row)=>n+row.bytes,0);
 need(originalBytes===6678265,"complete member byte count");
 const external=receipt.actual_external_tools;
 need(external.length===106 && new Set(external.map(x=>x.path)).size===106,"106 distinct external charged paths");
 const externalBytes=external.reduce((n,row)=>n+row.bytes,0);
 const old=external.filter(x=>x.path.startsWith(receipt.prior_campaign.original_root+"/"));
 need(old.length===100 && old.reduce((n,row)=>n+row.bytes,0)===5597833,"all 100 preserved failed-root paths charged");
 need(external.length-old.length===6,"six measured external tool files");
 const budget=receipt.budget_before_receipt;
 need(budget.physical_files===names.length+1+external.length && budget.physical_bytes===originalBytes+archive.bytes+externalBytes,
      "full pre-receipt physical path arithmetic");
 need(budget.expanded_original_TAR_conservative_charge===4812800 && budget.pending===0 &&
      budget.total_with_pending===budget.physical_bytes+4812800 && budget.maximum===134217728 &&
      budget.member_maximum===67108864,"original physical/TAR budget");
 const finalPhysical=budget.physical_bytes+input.custody.bytes, finalTotal=finalPhysical+4812800;
 need(finalTotal<=budget.maximum,"full receipt included within unchanged 128MiB cap");
 need(receipt.prior_campaign.terminal_exit_code===1 && receipt.prior_campaign.native_runs===0 &&
      receipt.prior_campaign.successful_original_HIA_compiles===2,"failed prior campaign retained separately");
 return {schema:"heptakernel.linux-bitmap-empty-full-downstream-transport-readback.v1",
  status:"COMPLETE_ORIGINAL_SESSION_AND_ARCHIVE_TRANSPORT_PASS",
  original_request:input.request,original_payload:input.payload,original_tool_responses:input.tool_responses,
  session_id:session,original_response_count:log.length,initial_launches:1,payload_writes:1,
  zero_input_polls:1,archive_parts:parts.length,acknowledgements:acks,replays:0,
  final_tool_response:{chunk_id:"7bdb93",exit_code:0},observer:receipt.observer,
  archive,archive_transport:input.archive_transport,custody:input.custody,report:receipt.report,
  original_member_count:names.length,original_member_bytes:originalBytes,
  archive_gzip_inflation_in_this_method:false,archive_member_hash_readback_in_this_method:false,
  retained_original_archive_checks:"The frozen executed launcher checked complete gzip EOF/CRC, the whole USTAR, and every member hash/mode before transport. Independent inflation is a separate ROOT check.",
  final_physical_budget:{files:budget.physical_files+1,physical_bytes:finalPhysical,
   expanded_original_TAR_conservative_charge:4812800,total_bytes:finalTotal,maximum:budget.maximum},
  process_closure:receipt.nested_process_closure,original_failure_retained:true,
  subject_calls_in_this_saved_data_method:0,scope:"Saved original response protocol and full compressed-byte identity verification only; no subject or proof invocation."};
}
