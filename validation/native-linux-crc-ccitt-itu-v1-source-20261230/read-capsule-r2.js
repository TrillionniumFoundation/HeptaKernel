function sha256Bytes(text) {
 const bytes=Array.from(text,c=>{const x=c.charCodeAt(0);if(x>255)throw Error("Byte string required");return x;});
 const bitLength=bytes.length*8;bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
 const high=Math.floor(bitLength/4294967296),low=bitLength>>>0;
 for(const part of [high,low])for(let n=24;n>=0;n-=8)bytes.push((part>>>n)&255);
 const k=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 let hash=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 const r=(x,n)=>(x>>>n)|(x<<(32-n));
 for(let offset=0;offset<bytes.length;offset+=64){
  const w=new Array(64);
  for(let i=0;i<16;i++){const p=offset+i*4;w[i]=((bytes[p]<<24)|(bytes[p+1]<<16)|(bytes[p+2]<<8)|bytes[p+3])>>>0;}
  for(let i=16;i<64;i++){const s0=r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>>3),s1=r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;}
  let [a,b,c,d,e,f,g,h]=hash;
  for(let i=0;i<64;i++){const s1=r(e,6)^r(e,11)^r(e,25),ch=(e&f)^(~e&g),t1=(h+s1+ch+k[i]+w[i])>>>0,s0=r(a,2)^r(a,13)^r(a,22),maj=(a&b)^(a&c)^(b&c),t2=(s0+maj)>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}
  hash=hash.map((x,i)=>(x+[a,b,c,d,e,f,g,h][i])>>>0);
 }
 return hash.map(x=>x.toString(16).padStart(8,"0")).join("");
}


function sha1Bytes(text) {
 const bytes=Array.from(text,c=>{const x=c.charCodeAt(0);if(x>255)throw Error("Byte string required");return x;});
 const bitLength=bytes.length*8;bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
 for(const part of [Math.floor(bitLength/4294967296),bitLength>>>0])for(let n=24;n>=0;n-=8)bytes.push((part>>>n)&255);
 const rol=(x,n)=>(x<<n)|(x>>>(32-n));let hs=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
 for(let off=0;off<bytes.length;off+=64){const w=new Array(80);for(let i=0;i<16;i++){const p=off+4*i;w[i]=((bytes[p]<<24)|(bytes[p+1]<<16)|(bytes[p+2]<<8)|bytes[p+3])>>>0;}for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1)>>>0;let[a,b,c,d,e]=hs;for(let i=0;i<80;i++){let f,k;if(i<20){f=(b&c)|(~b&d);k=0x5a827999;}else if(i<40){f=b^c^d;k=0x6ed9eba1;}else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;}else{f=b^c^d;k=0xca62c1d6;}const t=(rol(a,5)+f+e+k+w[i])>>>0;e=d;d=c;c=rol(b,30)>>>0;b=a;a=t;}hs=hs.map((v,i)=>(v+[a,b,c,d,e][i])>>>0);}
 return hs.map(x=>x.toString(16).padStart(8,"0")).join("");
}
function b64decode(s) {
 if(typeof s!=="string"||s.length%4||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error("Invalid base64");
 const chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",out=[];for(let i=0;i<s.length;i+=4){const a=chars.indexOf(s[i]),b=chars.indexOf(s[i+1]),c=s[i+2]==="="?0:chars.indexOf(s[i+2]),d=s[i+3]==="="?0:chars.indexOf(s[i+3]);if(s[i+2]==="="&&(b&15))throw Error("Noncanonical padding");if(s[i+3]==="="&&s[i+2]!=="="&&(c&3))throw Error("Noncanonical padding");out.push(String.fromCharCode((a<<2)|(b>>4)));if(s[i+2]!=="=")out.push(String.fromCharCode(((b&15)<<4)|(c>>2)));if(s[i+3]!=="=")out.push(String.fromCharCode(((c&3)<<6)|d));}return out.join("");
}
function utf8bytes(s){return unescape(encodeURIComponent(s));}
function utf8decode(s){return decodeURIComponent(escape(s));}
function gitBlob(s){return sha1Bytes("blob "+s.length+"\0"+s);}
function strictJSON(s) {
 let i=0;
 function ws(){while(i<s.length&&/[ \t\r\n]/.test(s[i]))i++;}
 function str(){const begin=i++;for(;i<s.length;i++){if(s[i]==="\\"){i++;continue;}if(s[i]==='"'){i++;return JSON.parse(s.slice(begin,i));}}throw Error("Unterminated JSON string");}
 function value(){ws();const c=s[i];if(c==='"'){str();return;}if(c==="{"){i++;ws();const seen=new Set();if(s[i]==="}"){i++;return;}while(true){ws();if(s[i]!=='"')throw Error("Object key missing");const key=str();if(seen.has(key))throw Error("Duplicate JSON key: "+key);seen.add(key);ws();if(s[i++]!==":")throw Error("Colon missing");value();ws();const end=s[i++];if(end==="}")return;if(end!==",")throw Error("Object separator missing");}}else if(c==="["){i++;ws();if(s[i]==="]"){i++;return;}while(true){value();ws();const end=s[i++];if(end==="]")return;if(end!==",")throw Error("Array separator missing");}}else{const m=/^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(s.slice(i));if(!m)throw Error("Invalid scalar");const token=m[0];if(/^-?\d/.test(token)&&(!/^-?(?:0|[1-9]\d*)$/.test(token)||token==="-0"||!Number.isSafeInteger(Number(token))))throw Error("Evidence numeric token must be an exact safe integer");i+=token.length;}}
 value();ws();if(i!==s.length)throw Error("Trailing JSON data");return JSON.parse(s);
}


function readSourceCapsule(logs, expected) {
 const need=(v,m)=>{if(!v)throw Error(m);}, marker="HEPTA_CCITT_SOURCE_CAPSULE_";
 const records=[];
 for(const raw of logs.split("\n")){
  const line=raw.replace(/\r$/,""),at=line.indexOf(marker);if(at<0)continue;
  need(/^(?:\d{4}-\d\d-\d\dT[0-9:.]+Z\s*)?$/.test(line.slice(0,at)),"Unexpected capsule line prefix");
  records.push(line.slice(at));
 }
 need(records.length>=3,"Complete capsule markers missing");
 const begin="HEPTA_CCITT_SOURCE_CAPSULE_BEGIN ",end="HEPTA_CCITT_SOURCE_CAPSULE_END ";
 need(records[0].startsWith(begin)&&records[records.length-1].startsWith(end),"Capsule boundaries invalid");
 const startText=records[0].slice(begin.length),endText=records[records.length-1].slice(end.length);
 need(startText===endText,"Capsule headers differ");const h=strictJSON(startText);
 need(h.encoding==="base64-utf8-json"&&h.capsule_id===h.sha256,"Capsule encoding or identity invalid");
 need(Number.isSafeInteger(h.bytes)&&h.bytes>0&&h.bytes<=2097152,"Capsule byte bound invalid");
 need(Number.isSafeInteger(h.parts)&&h.parts>0&&h.parts<=512&&records.length===h.parts+2,"Capsule part count invalid");
 const context={GITHUB_SHA:expected.head_sha,GITHUB_RUN_ID:String(expected.run_id),GITHUB_RUN_ATTEMPT:"1",GITHUB_EVENT_NAME:"push",GITHUB_REF:"refs/heads/hia/crc-ccitt-itu-source-v1-r1"};
 for(const[k,v]of Object.entries(context))need(h.github?.[k]===v,"Run context differs: "+k);
 const chunks=[];
 for(let i=0;i<h.parts;i++){
  const m=/^HEPTA_CCITT_SOURCE_CAPSULE_PART ([0-9a-f]{64}) ([0-9]+) ([0-9]+) ([A-Za-z0-9+/=]+)$/.exec(records[i+1]);
  need(m&&m[1]===h.capsule_id&&m[2]===String(i)&&m[3]===String(h.parts),"Missing, duplicated or unordered capsule part");
  need(m[4].length<=4096&&(i===h.parts-1||m[4].length===4096),"Capsule part length differs");chunks.push(m[4]);
 }
 const raw=b64decode(chunks.join(""));
 need(raw.length===h.bytes&&sha256Bytes(raw)===h.sha256&&gitBlob(raw)===h.git_blob_sha,"Whole capsule identity differs");
 const bundle=strictJSON(utf8decode(raw));
 need(bundle.schema==="heptakernel.ccitt-itu-source-evidence-capsule.v1"&&bundle.status===h.status,"Capsule schema or status differs");
 for(const[k,v]of Object.entries(context))need(bundle.github?.[k]===v,"Bundle run context differs");
 need(Array.isArray(bundle.files)&&bundle.file_count===bundle.files.length&&bundle.files.length<=64,"File count invalid");
 const files=new Map();let total=0;
 for(const row of bundle.files){
  need(typeof row.path==="string"&&row.path.length>0&&!row.path.startsWith("/")&&!row.path.includes("\\")&&!row.path.split("/").some(x=>x===""||x==="."||x==="..")&&!files.has(row.path),"Invalid or duplicate file path");
  need(Number.isSafeInteger(row.mode)&&row.mode>=0&&row.mode<=511,"File mode invalid");
  const bytes=b64decode(row.base64);
  need(Number.isSafeInteger(row.bytes)&&bytes.length===row.bytes&&sha256Bytes(bytes)===row.sha256&&gitBlob(bytes)===row.git_blob_sha,"File identity differs: "+row.path);
  total+=bytes.length;files.set(row.path,{...row,byte_string:bytes});
 }
 need(total===bundle.logical_bytes&&total<=1048576,"Logical byte count differs");
 const get=p=>{need(files.has(p),"Missing evidence file: "+p);return files.get(p);};
 const json=p=>strictJSON(utf8decode(get(p).byte_string));
 const campaign=json("campaign.json");
 need(campaign.schema==="heptakernel.ccitt-itu-first-source-ci.v1"&&campaign.status===h.status,"Campaign status differs");
 need(campaign.source_base==="52cff6c3cc2d6df9901c4c788975e4ee0095e1fd","Source baseline differs");
 for(const[k,v]of Object.entries(context))need(campaign.github?.[k]===v,"Campaign run context differs");
 const summary={schema:"heptakernel.ccitt-itu-source-capsule-readback.v1",status:"EXACT_CAPSULE_READBACK_PASS",campaign_status:h.status,head_sha:expected.head_sha,run_id:expected.run_id,run_attempt:1,capsule_bytes:raw.length,capsule_sha256:h.sha256,capsule_git_blob:h.git_blob_sha,capsule_parts:h.parts,file_count:files.size,logical_bytes:total,reader_target_calls:0};
 if(h.status!=="SOURCE_ONLY_PASS"){need(h.status==="FAIL","Unexpected terminal status");return{header:h,payload_byte_string:raw,bundle,files:Array.from(files.values()),campaign,summary};}
 need(get("controller.py").git_blob_sha===expected.controller_blob&&get("workflow.yml").git_blob_sha===expected.workflow_blob,"Executed orchestration identities differ");
 const orchestration=[["tools/run_linux_crc_ccitt_itu_source_ci_v1.py","controller.py"],[".github/workflows/source-linux-crc-ccitt-itu-v1.yml","workflow.yml"]];
 need(JSON.stringify(Object.keys(campaign.orchestration_inputs).sort())===JSON.stringify(orchestration.map(x=>x[0]).sort()),"Orchestration input path set differs");
 for(const[path,saved]of orchestration){const f=get(saved);need(f.mode===420,"Saved orchestration mode differs");for(const k of["bytes","sha256","git_blob_sha","mode"])need(campaign.orchestration_inputs[path]?.[k]===f[k],"Orchestration input identity differs: "+path);}
 need(campaign.source_model_only===true&&campaign.full_linux_acceptance==="HOLD","Source qualification scope differs");
 for(const key of["native_HIA_calls","original_C_calls","compiler_calls","library_loads","guest_boots"])need(campaign[key]===0,"Unexpected target execution: "+key);
 need(campaign.author_invocations_attempted===1&&campaign.source_test_invocations_attempted===1&&campaign.commands.length===2,"First execution count differs");
 need(campaign.missing_expected_files.length===0,"Successful campaign has missing evidence");

 for(const [i,label]of["author","source-tests"].entries()){
  const c=campaign.commands[i];need(c.label===label&&c.status==="COMPLETED"&&c.process_started===true&&c.terminal_observed===true&&c.returncode===0&&c.cleanup_errors.length===0,"Child process not successful: "+label);
  need(c.argv[0]===campaign.python.executable&&JSON.stringify(c.argv.slice(1,4))===JSON.stringify(["-I","-S","-B"]),"Child interpreter flags differ");
  const file=i===0?"tools/author_linux_crc_ccitt_itu_v1.py":"tests/test_linux_crc_ccitt_itu_v1_source.py";
  need(c.argv[4]===c.cwd+"/"+file&&c.cwd.endsWith("/workspace"),"Child source path differs");
  need(i===0?c.argv.length===6&&c.argv[5]==="--write":c.argv.length===7&&c.argv[5]==="--output"&&c.argv[6]===c.cwd.slice(0,-"/workspace".length)+"/source-tests","Child command arguments differ");
  for(const stream of["stdout","stderr"]){const f=get(label+"."+stream);for(const k of["bytes","sha256","git_blob_sha","mode"])need(c[stream][k]===f[k],"Raw process stream identity differs");}
 }
 const identities=Object.create(null);
 for(const row of expected.inputs){
  const f=get("workspace/"+row.destination);
  need(f.bytes===row.bytes&&f.git_blob_sha===row.git_blob_sha&&f.mode===420,"Frozen input differs: "+row.destination);
  const c=campaign.frozen_inputs[row.destination];need(c&&c.checkout_path===row.checkout_path,"Frozen input mapping differs");
  for(const k of["bytes","sha256","git_blob_sha","mode"])need(c[k]===f[k],"Frozen input metadata differs");
  identities[row.destination]=f;
 }
 need(expected.inputs.length===9&&Object.keys(campaign.frozen_inputs).length===9,"Frozen input count differs");
 for(const path of["src/linux_crc_ccitt_itu_v1.hepta","src/linux_crc_ccitt_itu_v1.LICENSE","compatibility/native-linux-crc-ccitt-itu-v1-abi.json"])identities[path]=get("workspace/"+path);
 need(Object.keys(campaign.source_campaign_inputs).length===12,"Campaign input count differs");
 for(const[path,f]of Object.entries(identities))for(const k of["bytes","sha256","git_blob_sha","mode"])need(campaign.source_campaign_inputs[path]?.[k]===f[k],"Campaign source identity differs");
 const author=json("author.stdout"),tests=json("source-tests/report.json"),printed=json("source-tests.stdout");
 need(author.status==="SOURCE_PASS"&&author.hia_functions===4&&author.exports===4&&author.original_table_entries_checked===512&&author.source_sha256===identities["src/linux_crc_ccitt_itu_v1.hepta"].sha256,"Author result differs");
 need(author.source_bytes===identities["src/linux_crc_ccitt_itu_v1.hepta"].bytes&&JSON.stringify(author.physical_argument_words)===JSON.stringify([4,2,4,2]),"Author byte count or ABI word declaration differs");
 for(const key of["compiler_calls","native_calls","actual_original_C_calls"])need(author[key]===0,"Author report contains target execution: "+key);
 need(author.full_linux_acceptance==="HOLD","Author acceptance scope differs");
 const counts=(object,keys,label)=>{for(const key of keys)need(Number.isSafeInteger(object[key])&&object[key]>=0,"Invalid nonnegative safe integer: "+label+"."+key);};
 counts(author,["actual_original_C_calls","compiler_calls","exports","hia_functions","native_calls","original_table_entries_checked","source_bytes"],"author");
 counts(tests,["admitted_data_bytes","bulk_calls","byte_calls","compiler_calls","duration_monotonic_ns","empty_calls","library_loads","native_HIA_calls","original_C_calls","refusal_calls"],"VM");
 counts(tests.interpreter_counters,Object.keys(tests.interpreter_counters),"VM.interpreter_counters");
 const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
 const stable=value=>JSON.stringify(canonical(value));
 need(stable(author)===stable(campaign.author_result),"Author report binding differs");
 need(tests.status==="PASS"&&tests.source_model_only===true&&tests.full_linux_acceptance==="HOLD","VM result not source-only PASS");
 need(tests.functional_groups_completed.length===6&&stable(tests.functional_groups_completed)===stable(expected.groups),"VM functional groups differ");
 need(tests.interpreter_counters.calls===tests.bulk_calls+tests.byte_calls&&tests.interpreter_counters.loads===tests.admitted_data_bytes&&tests.interpreter_counters.stores===0&&tests.interpreter_counters.internal_calls===0,"VM counters differ");
 for(const key of["native_HIA_calls","original_C_calls","compiler_calls","library_loads"])need(tests[key]===0,"VM report contains target execution");
 need(Object.keys(tests.source_inputs).length===12,"VM input count differs");
 for(const[path,f]of Object.entries(identities))need(tests.source_inputs[path]?.bytes===f.bytes&&tests.source_inputs[path]?.sha256===f.sha256,"VM input identity differs");
 const stripped=Object.fromEntries(Object.entries(tests).filter(([k])=>k!=="source_inputs"));
 need(stable(stripped)===stable(printed)&&stable(stripped)===stable(campaign.source_tests),"VM summary/report binding differs");
 const lock=json("reconstructed-lock-review.json");
 need(lock.status==="PASS"&&lock.original_files===4&&lock.exact_regions===14&&lock.exact_region_bytes===5090,"Reconstructed lock source review differs");
 need(stable(lock)===stable(campaign.reconstructed_lock_review),"Lock review/campaign binding differs");
 Object.assign(summary,{qualification:"SOURCE_MODEL_ONLY",source_inputs:12,generated_files:3,exports:4,author_invocations:1,source_test_invocations:1,bulk_calls:tests.bulk_calls,byte_calls:tests.byte_calls,refusal_calls:tests.refusal_calls,empty_calls:tests.empty_calls,admitted_data_bytes:tests.admitted_data_bytes,source_interpreter_calls:tests.interpreter_counters.calls,native_HIA_calls:0,original_C_calls:0,HIA_C_compiler_calls:0,guest_boots:0,full_linux_acceptance:"HOLD"});
 return{header:h,payload_byte_string:raw,bundle,files:Array.from(files.values()),campaign,tests,author,summary};
}
