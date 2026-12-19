// SPDX-License-Identifier: GPL-2.0-only
// New data-only audit of one completed Actions run. No model or saved code executes.
function utf8(text) {
  const out=[];
  for (const character of text) {
    const c=character.codePointAt(0);
    if(c>=0xd800&&c<=0xdfff) throw Error("unpaired surrogate");
    if(c<0x80) out.push(c);
    else if(c<0x800) out.push(0xc0|(c>>>6),0x80|(c&63));
    else if(c<0x10000) out.push(0xe0|(c>>>12),0x80|((c>>>6)&63),0x80|(c&63));
    else out.push(0xf0|(c>>>18),0x80|((c>>>12)&63),0x80|((c>>>6)&63),0x80|(c&63));
  }
  return Uint8Array.from(out);
}
function sha256Text(text) {
  const b=utf8(text);
  if(b.length>0x0fffffff) throw Error("bounded hash input");
  const data=new Uint8Array(Math.ceil((b.length+9)/64)*64);
  data.set(b);data[b.length]=128;
  const bitLength=b.length*8;
  for(let i=0;i<4;i++) data[data.length-1-i]=(bitLength>>>(8*i))&255;
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const r=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let offset=0;offset<data.length;offset+=64){
    const w=new Uint32Array(64);
    for(let i=0;i<16;i++){const j=offset+4*i;w[i]=((data[j]<<24)|(data[j+1]<<16)|(data[j+2]<<8)|data[j+3])>>>0;}
    for(let i=16;i<64;i++){const a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(r(a,7)^r(a,18)^(a>>>3))+w[i-7]+(r(b,17)^r(b,19)^(b>>>10)))>>>0;}
    let [a,b,c,d,e,f,g,k]=h;
    for(let i=0;i<64;i++){
      const t1=(k+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0;
      const t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))>>>0;
      k=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    [a,b,c,d,e,f,g,k].forEach((x,i)=>h[i]=(h[i]+x)>>>0);
  }
  return h.map(x=>x.toString(16).padStart(8,"0")).join("");
}

function sha1Text(text) {
  const bytes=utf8(text), length=bytes.length;
  const size=Math.ceil((length+9)/64)*64;
  const data=new Uint8Array(size); data.set(bytes); data[length]=128;
  const bits=length*8;
  for(let i=0;i<8;i++) data[size-1-i]=Math.floor(bits/2**(i*8))&255;
  const rot=(x,n)=>((x<<n)|(x>>>(32-n)))>>>0;
  let h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
  for(let offset=0;offset<size;offset+=64) {
    const w=new Uint32Array(80);
    for(let i=0;i<16;i++) w[i]=((data[offset+4*i]<<24)|(data[offset+4*i+1]<<16)|
                              (data[offset+4*i+2]<<8)|data[offset+4*i+3])>>>0;
    for(let i=16;i<80;i++) w[i]=rot(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    let [a,b,c,d,e]=h;
    for(let i=0;i<80;i++) {
      let f,k;
      if(i<20){f=(b&c)|((~b)&d);k=0x5a827999;}
      else if(i<40){f=b^c^d;k=0x6ed9eba1;}
      else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;}
      else {f=b^c^d;k=0xca62c1d6;}
      const n=(rot(a,5)+f+e+k+w[i])>>>0;
      e=d;d=c;c=rot(b,30);b=a;a=n;
    }
    h=[(h[0]+a)>>>0,(h[1]+b)>>>0,(h[2]+c)>>>0,(h[3]+d)>>>0,(h[4]+e)>>>0];
  }
  return h.map(x=>x.toString(16).padStart(8,"0")).join("");
}
function identity(text) {
  return {bytes:utf8(text).length,sha256:sha256Text(text),
          git_blob:sha1Text("blob "+utf8(text).length+"\0"+text)};
}
function need(condition,message){if(!condition)throw Error(message);}
function canonical(value) {
  if(typeof value==="bigint")return value.toString();
  if(value===null||typeof value==="string"||typeof value==="boolean")return JSON.stringify(value);
  if(typeof value==="number"){need(Number.isFinite(value),"finite JSON number");return JSON.stringify(value);}
  if(Array.isArray(value))return "["+value.map(canonical).join(",")+"]";
  need(value&&typeof value==="object","plain JSON data");
  return "{"+Object.keys(value).sort().map(k=>JSON.stringify(k)+":"+canonical(value[k])).join(",")+"}";
}
function exactJSON(text) {
  let at=0;
  function ws(){while(at<text.length&&/[\x20\t\r\n]/.test(text[at]))at++;}
  function str() {
    const start=at++;let escaped=false;
    for(;at<text.length;at++){
      const c=text[at];
      if(!escaped&&c==='"'){at++;return JSON.parse(text.slice(start,at));}
      if(!escaped&&c==="\\")escaped=true;else escaped=false;
    }
    throw Error("unterminated JSON string");
  }
  function value(depth) {
    need(depth<128,"JSON depth bound");ws();
    const c=text[at];
    if(c==='"')return str();
    if(c==="{"){
      at++;ws();const o=Object.create(null);
      if(text[at]==="}"){at++;return o;}
      while(true){
        ws();need(text[at]==='"',"JSON object key");const k=str();
        need(!Object.prototype.hasOwnProperty.call(o,k),"duplicate JSON key");
        ws();need(text[at++]===":","JSON colon");o[k]=value(depth+1);ws();
        const t=text[at++];if(t==="}")return o;need(t===",","JSON object separator");
      }
    }
    if(c==="["){
      at++;ws();const a=[];if(text[at]==="]"){at++;return a;}
      while(true){a.push(value(depth+1));ws();const t=text[at++];if(t==="]")return a;need(t===",","JSON array separator");}
    }
    for(const [literal,result] of [["true",true],["false",false],["null",null]]){
      if(text.startsWith(literal,at)){at+=literal.length;return result;}
    }
    const m=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(at));
    need(m,"JSON value");at+=m[0].length;
    if(!/[.eE]/.test(m[0])){
      const n=BigInt(m[0]);
      if(n>BigInt(Number.MAX_SAFE_INTEGER)||n<BigInt(Number.MIN_SAFE_INTEGER))return n;
    }
    const n=Number(m[0]);need(Number.isFinite(n),"finite JSON number");return n;
  }
  const result=value(0);ws();need(at===text.length,"complete JSON consumption");return result;
}
function base64Text(encoded) {
  need(typeof encoded==="string"&&encoded.length%4===0&&
       /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded),
       "canonical base64 syntax");
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const bytes=[];
  for(let i=0;i<encoded.length;i+=4){
    const a=alphabet.indexOf(encoded[i]),b=alphabet.indexOf(encoded[i+1]);
    const c=encoded[i+2]==="="?0:alphabet.indexOf(encoded[i+2]);
    const d=encoded[i+3]==="="?0:alphabet.indexOf(encoded[i+3]);
    if(encoded[i+2]==="=")need((b&15)===0,"zero base64 two-byte pad bits");
    else if(encoded[i+3]==="=")need((c&3)===0,"zero base64 one-byte pad bits");
    bytes.push((a<<2)|(b>>>4));
    if(encoded[i+2]!=="=")bytes.push(((b&15)<<4)|(c>>>2));
    if(encoded[i+3]!=="=")bytes.push(((c&3)<<6)|d);
  }
  // These nine frozen source/JSON/stdio files are ASCII; do not guess an encoding.
  need(bytes.every(x=>x<128),"complete original transport file is ASCII");
  const chunks=[];
  for(let i=0;i<bytes.length;i+=8192)chunks.push(String.fromCharCode(...bytes.slice(i,i+8192)));
  return chunks.join("");
}

const INPUT_MANIFEST_ID={"bytes":3715,"sha256":"446f5f0031c34a3ea44c91809caef688e31d8acd2c401bb444fb81c9ee10f364","git_blob":"033975075ca0e9eab8e8751272381a6617c7733e"};

function pin(text, expected, label) {
  const got=identity(text);
  need(["bytes","sha256","git_blob"].every(k=>got[k]===expected[k]),"whole identity: "+label);
  return got;
}
function exactKeys(value, keys, label) {
  need(value&&typeof value==="object"&&!Array.isArray(value)&&
       canonical(Object.keys(value).sort())===canonical([...keys].sort()),label);
}
function nonnegativeInteger(value, maximum, label) {
  need(Number.isSafeInteger(value)&&value>=0&&value<=maximum,label);
}
function selectedFunction(raw, name) {
  const prefix="fn "+name+"(";
  const lines=raw.split("\n");let at=0,starts=[];
  for(const line of lines){if(line.startsWith(prefix))starts.push(at);at+=line.length+1;}
  need(starts.length===1&&raw.endsWith("\n"),"one complete selected function");
  const start=starts[0],end=raw.indexOf("\nend\n",start);
  need(end>start&&!raw.slice(start+1,end).includes("\nfn "),"complete selected function end");
  return raw.slice(start,end+5);
}
function originalAPIs(m, files) {
  const run=exactJSON(files["run.json"]),page=exactJSON(files["jobs.json"]);
  need(run.id===m.run_id&&run.run_attempt===1&&run.head_sha===m.head_sha&&
       run.head_branch===m.branch&&run.event==="push"&&run.status==="completed"&&
       run.conclusion==="success"&&run.path===m.workflow_path&&run.workflow_id===m.workflow_id&&
       run.repository.full_name===m.repository&&run.repository.id===m.repository_id&&
       run.head_repository.full_name===m.repository,"original run identity and successful first attempt");
  need(page.total_count===1&&page.jobs.length===1,"complete one-job attempt page");
  const job=page.jobs[0];
  need(job.id===m.job_id&&job.run_id===m.run_id&&job.run_attempt===1&&
       job.head_sha===m.head_sha&&job.head_branch===m.branch&&job.status==="completed"&&
       job.conclusion==="success"&&job.name==="source-equivalence"&&
       job.run_url==="https://api.github.com/repos/"+m.repository+"/actions/runs/"+m.run_id,
       "original job identity");
  const steps=[
    [1,"Set up job"],[2,"Check out fixed source"],
    [3,"Check all unsigned ready-selector source inputs"],
    [4,"Retain complete original source data in the job log"],
    [5,"Preserve original output files"],[10,"Post Check out fixed source"],[11,"Complete job"]
  ];
  need(job.steps.length===steps.length,"complete original steps");
  for(let i=0;i<steps.length;i++){
    const step=job.steps[i];
    need(step.number===steps[i][0]&&step.name===steps[i][1]&&
         step.status==="completed"&&step.conclusion==="success","successful exact original step");
  }
  const inventory=exactJSON(files["artifact-inventory.json"]);
  need(inventory.total_count===1&&inventory.artifacts.length===1,"complete artifact API inventory");
  const artifact=inventory.artifacts[0];
  need(artifact.id===m.artifact_inventory.id&&artifact.size_in_bytes===m.artifact_inventory.bytes&&
       artifact.digest==="sha256:"+m.artifact_inventory.sha256&&
       artifact.name==="ready-selector-source-bdd-"+m.run_id+"-1"&&artifact.expired===false&&
       artifact.workflow_run.id===m.run_id&&artifact.workflow_run.head_sha===m.head_sha&&
       artifact.workflow_run.repository_id===m.repository_id&&artifact.workflow_run.head_branch===m.branch,
       "artifact identity from API only");
  return {run,job,artifact,transferStep:job.steps.find(x=>x.number===4)};
}
function decodeOriginalTransport(m, files, transferStep) {
  const log=files["job.log"];
  need(log.endsWith("\n"),"complete final log newline");
  const rows=[],chunks=[],times=[];let complete=null,active=-1,parts=0;
  for(const line of log.split("\n")){
    const match=/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z) (HEPTA_READY_BDD_(?:FILE|PART|COMPLETE)) (.*)$/.exec(line);
    if(!match)continue;
    need(complete===null,"no frames after terminal");
    const t=Date.parse(match[1]);
    need(Number.isFinite(t)&&t>=Date.parse(transferStep.started_at)&&
         t<Date.parse(transferStep.completed_at)+1000&&
         (!times.length||t>=times[times.length-1]),"transport timestamp inside original transfer step");
    times.push(t);
    const kind=match[2],body=match[3];
    if(kind==="HEPTA_READY_BDD_FILE"){
      if(active>=0)need(chunks[active].length===rows[active].parts,"previous file complete before next header");
      const row=exactJSON(body);
      exactKeys(row,["number","path","bytes","sha256","git_blob","parts"],"complete FILE descriptor");
      need(row.number===rows.length&&row.number<m.transport.file_count&&
           row.path===m.transport.expected_names[row.number],"strict file order and exact path");
      nonnegativeInteger(row.bytes,2<<20,"file extent");
      nonnegativeInteger(row.parts,1000,"file part count");
      need(/^[0-9a-f]{64}$/.test(row.sha256)&&/^[0-9a-f]{40}$/.test(row.git_blob)&&
           row.parts===Math.ceil((4*Math.ceil(row.bytes/3))/m.transport.base64_part_characters),
           "file digest syntax and exact base64 part extent");
      rows.push(row);chunks.push([]);active=row.number;
    } else if(kind==="HEPTA_READY_BDD_PART"){
      const p=/^(0|[1-9]\d*) (0|[1-9]\d*) ([A-Za-z0-9+/=]+)$/.exec(body);
      need(p&&active>=0&&Number(p[1])===active&&Number(p[2])===chunks[active].length&&
           chunks[active].length<rows[active].parts,"exact in-order unique PART");
      const remaining=4*Math.ceil(rows[active].bytes/3)-chunks[active].length*m.transport.base64_part_characters;
      need(p[3].length===Math.min(m.transport.base64_part_characters,remaining),"complete chunk bytes");
      chunks[active].push(p[3]);parts++;
    } else {
      need(active===8&&chunks[active].length===rows[active].parts,"all nine files before COMPLETE");
      complete=exactJSON(body);
      exactKeys(complete,["commit","file_bytes","file_count","files","run_attempt","run_id","scope"],"complete terminal descriptor");
      need(complete.commit===m.head_sha&&complete.run_id===String(m.run_id)&&
           complete.run_attempt==="1"&&complete.scope==="source_data_transport_only"&&
           complete.file_count===9&&complete.file_bytes===701819&&
           canonical(complete.files)===canonical(rows),"complete original run/file inventory binding");
    }
  }
  need(complete&&rows.length===9&&parts===309&&times.length===319,"complete bounded transport frame inventory");
  const recovered={};let total=0;
  for(let i=0;i<rows.length;i++){
    const raw=base64Text(chunks[i].join(""));
    pin(raw,rows[i],rows[i].path);total+=utf8(raw).length;
    recovered[rows[i].path]=raw;
  }
  need(total===701819&&total<=4<<20,"whole transport extent");
  for(const name of ["model.py","request.json","workflow.yml","legacy.hepta","selector.hepta","provider.hepta"]){
    need(recovered[name]===files["head/"+name],"whole exported file equals pinned original commit file: "+name);
  }
  pin(recovered["result.json"],m.original_report,"complete original result");
  need(recovered["model.stderr"]==="","complete original model stderr empty");
  return {recovered,rows,complete,parts,frames:times.length};
}

function priorityAt(maskValue,count,cursor) {
  const mask=typeof maskValue==="bigint"?maskValue:BigInt(maskValue);
  need(mask>=0n&&mask<(1n<<64n),"exact original uint64 witness");
  if(count<1||count>64||cursor<0||cursor>=count)return 65;
  if((mask>>BigInt(count))!==0n)return 65;
  for(let i=cursor+1;i<count;i++)if((mask&(1n<<BigInt(i)))!==0n)return i;
  for(let i=0;i<=cursor;i++)if((mask&(1n<<BigInt(i)))!==0n)return i;
  return 64;
}
function invariantData(row,label) {
  nonnegativeInteger(row.nodes,1500000,label+" nodes");
  need(row.nodes>=2&&row.ordered_reduced_unique===true,label+" reported invariant");
  nonnegativeInteger(row.ite_cache,4000000,label+" cache");
}
function checkProofData(m,recovered) {
  const result=exactJSON(recovered["result.json"]),request=exactJSON(recovered["request.json"]);
  need(request.schema==="heptakernel.one-source-bdd-ci-request.v1"&&
       request.request_id==="ready-selector-source-bdd-8180-01"&&
       request.source_model_sha256===identity(recovered["model.py"]).sha256&&
       request.source_model_git_blob===identity(recovered["model.py"]).git_blob&&
       request.scope==="unsigned_source_equivalence_only"&&
       request.source_checkpoint==="512ff37e6197c3732d2e15e50c09e067d67f93f1"&&
       request.valid_count_cursor_pairs===2080&&request.ready_masks_per_pair==="2^64",
       "fixed original source-only request");
  for(const key of ["compiler_calls","kernel_object_executions","guest_boots","automatic_retries"])
    need(request[key]===0,"request execution boundary");
  need(result.schema==="heptakernel.ready-selector-source-bdd-equivalence.v2"&&
       result.status==="ALL_U64_INPUT_SOURCE_RELATION_PASS"&&
       result.valid_count_cursor_pairs===2080&&result.ready_masks_per_pair==="2^64"&&
       result.complete_original_inputs_postread_equal===true&&
       result.source_functions_trap_free_in_partition===true&&
       result.fls64_all_u64_inputs_equal_bit_length===true&&
       result.selector_results_equal_independent_cyclic_priority_spec===true,
       "complete original proof result status");
  pin(recovered["model.py"],result.method,"original result method");
  for(const key of ["compiler_calls","HIA_native_executions","old_project_methods_executed","guest_boots"])
    need(result[key]===0,"original proof execution boundary");
  need(typeof result.wall_seconds==="number"&&result.wall_seconds>0&&result.wall_seconds<240,
       "original proof elapsed time within workflow budget");
  const qualification={integer_source_equivalence:true,external_formal_proof_kernel:false,
    HIA_compiler_correctness:false,machine_code_semantics:false,
    atomic_scheduler_or_concurrency:false,new_native_or_guest_execution:false};
  need(canonical(result.qualification)===canonical(qualification),"exact original source-only qualification");

  const roles={legacy:["legacy.hepta","src/x86_native_ready_claim.hepta","f1"],
    selector:["selector.hepta","src/x86_ready_choose_bit_scan.hepta.in","native_x86_ready_choose_bit_scan"],
    provider:["provider.hepta","src/linux_bit_scan.hepta.in","native_linux_fls64"]};
  exactKeys(result.inputs,Object.keys(roles),"complete three source inputs");
  const selected={};
  for(const [role,[name,path,fn]] of Object.entries(roles)){
    pin(recovered[name],result.inputs[role],"complete result source "+role);
    need(result.inputs[role].path==="/home/runner/work/HeptaKernel/HeptaKernel/"+path,"original CI input path");
    selected[fn]=selectedFunction(recovered[name],fn);
    pin(selected[fn],result.functions[fn],"whole selected function "+fn);
  }
  exactKeys(result.functions,Object.keys(selected),"complete three selected functions");
  const guard=result.guard_partition;
  need(guard.unsigned_count_bits===64&&guard.unsigned_cursor_bits===64&&guard.ready_mask_bits===64&&
       guard.functions.length===2,"complete unsigned guard dimensions");
  invariantData(guard,"guard");
  for(let i=0;i<2;i++){
    const row=guard.functions[i];
    need(row.function===["f1","native_x86_ready_choose_bit_scan"][i]&&
         row.guard_equals_0_lt_count_le_64_and_cursor_lt_count===true&&
         row.all_invalid_count_cursor_inputs_return_65_without_trap===true,"complete reported guard branch");
  }
  invariantData(result.fls64_BDD,"fls64");
  nonnegativeInteger(result.fls64_BDD.symbolic_block_states,600000,"fls64 state extent");
  const boolean=result.concrete_boolean_arithmetic_controls;
  invariantData(boolean,"boolean controls");
  need(boolean.concrete_checks===8*8*4,"complete reported boolean/arithmetic controls");

  const bdd=result.BDD,partitions=bdd.count_partitions,rows=result.valid_partition;
  need(bdd.separate_count_namespaces===64&&partitions.length===64&&rows.length===2080&&
       bdd.all_ordered_reduced_unique===true&&bdd.mask_bit_variable_order==="least-significant first",
       "complete count namespace and pair tables");
  let rowAt=0,totalNodes=0,maxNodes=0,maxCache=0,maxStates=0,maxDepth=0;
  for(let count=1;count<=64;count++){
    const partition=partitions[count-1];
    need(partition.count===count&&partition.cursor_cases===count,"exact disjoint count partition");
    invariantData(partition,"partition "+count);
    nonnegativeInteger(partition.symbolic_block_states,600000,"partition symbolic state extent");
    nonnegativeInteger(partition.maximum_recursive_block_states,1024,"partition recursion extent");
    need(partition.symbolic_block_states>0&&partition.maximum_recursive_block_states>0,"nonempty partition state");
    totalNodes+=partition.nodes;maxNodes=Math.max(maxNodes,partition.nodes);
    maxCache=Math.max(maxCache,partition.ite_cache);maxStates=Math.max(maxStates,partition.symbolic_block_states);
    maxDepth=Math.max(maxDepth,partition.maximum_recursive_block_states);
    for(let cursor=0;cursor<count;cursor++,rowAt++){
      const row=rows[rowAt];
      exactKeys(row,["bdd_namespace_count","both_trap_bdds_zero","count","cursor","result_bdd_ids","upper_57_result_bits_zero"],
                "complete count/cursor proof record");
      need(row.count===count&&row.cursor===cursor&&row.bdd_namespace_count===count&&
           row.both_trap_bdds_zero===true&&row.upper_57_result_bits_zero===true&&
           Array.isArray(row.result_bdd_ids)&&row.result_bdd_ids.length===7,"exact pair coverage and trap/result flags");
      for(const node of row.result_bdd_ids)nonnegativeInteger(node,partition.nodes-1,"node in own count namespace");
    }
  }
  need(rowAt===2080&&bdd.maximum_nodes===maxNodes&&bdd.maximum_ite_cache===maxCache&&
       bdd.maximum_symbolic_block_states===maxStates&&bdd.total_allocated_nodes_across_namespaces===totalNodes,
       "all complete partition aggregate relations");

  const variants=[
    ["wrong_idle_sentinel","f1",'idlecode:u64 = const() {"value":64}',
      'idlecode:u64 = const() {"value":63}',1,0],
    ["ignores_cursor_suffix","native_x86_ready_choose_bit_scan",'suffix:u64 = bit.and(tmask,upper_mask)',
      'suffix:u64 = bit.and(tmask,tmask)',2,0],
    ["last_cursor_takes_invalid_shift","native_x86_ready_choose_bit_scan",
      'branch at_last choose(amask) tail(amask,acursor)',
      'branch at_last tail(amask,acursor) tail(amask,acursor)',64,63],
    ["fls_count_increments_twice","native_linux_fls64",'count_one:u32 = const() {"value":1}',
      'count_one:u32 = const() {"value":2}',1,0]
  ];
  need(result.negative_controls.length===variants.length,"complete four declared mutation controls");
  const negatives=[];
  for(let i=0;i<variants.length;i++){
    const [label,fn,before,after,count,cursor]=variants[i],row=result.negative_controls[i],raw=selected[fn];
    need(raw.split(before).length===2,"one exact recorded control source mutation");
    pin(raw.replace(before,after),row.mutant_function,"complete mutation identity "+label);
    invariantData(row,"negative "+label);
    need(row.label===label&&row.count===count&&row.cursor===cursor&&
         row.symbolic_difference_nonzero===true&&typeof row.trap==="boolean",
         "declared control and witness state");
    const expected=priorityAt(row.ready,count,cursor);
    need(row.expected_result_at_witness===expected&&
         (row.trap===true||row.actual_symbolic_result_at_witness!==expected),
         "independent cyclic-priority witness result and detected difference");
    negatives.push({label,count,cursor,ready_exact_json_integer_decimal:String(row.ready),
      expected_priority:expected,reported_symbolic_actual:row.actual_symbolic_result_at_witness,
      reported_trap:row.trap,mutant_function:row.mutant_function,
      source_mutant_executed_by_peer:false});
  }
  need(result.negative_controls[2].ready===9223372036854775808n,"exact bit-63 control integer retained");

  need(recovered["model.stdout"].endsWith("\n")&&!recovered["model.stdout"].includes("\r"),"complete stdout line format");
  const stdoutLines=recovered["model.stdout"].slice(0,-1).split("\n");
  need(stdoutLines.length===65,"64 progress records and one terminal stdout record");
  for(let count=1;count<=64;count++){
    const row=exactJSON(stdoutLines[count-1]);
    exactKeys(row,["complete_cursor_cases","count_complete","nodes"],"complete progress record");
    need(row.count_complete===count&&row.complete_cursor_cases===count*(count+1)/2&&
         row.nodes===partitions[count-1].nodes,"cumulative progress relation to full partition");
  }
  const terminal=exactJSON(stdoutLines[64]);
  exactKeys(terminal,["BDD","ready_masks_per_pair","result","status","valid_count_cursor_pairs"],"complete terminal stdout record");
  need(terminal.status===result.status&&terminal.valid_count_cursor_pairs===2080&&
       terminal.ready_masks_per_pair==="2^64"&&canonical(terminal.BDD)===canonical(bdd),
       "full stdout terminal binds full proof summary");
  pin(recovered["result.json"],terminal.result,"stdout whole result identity");
  return {result,summary:{status:result.status,whole_selected_functions:result.functions,
    complete_valid_count_cursor_pairs:rowAt,complete_count_namespaces:partitions.length,
    reported_masks_per_pair:"2^64",all_reported_trap_bdds_zero:true,
    complete_stdout_progress_rows:64,complete_stdout_terminal_rows:1,
    progress_relation:"count * (count + 1) / 2",
    complete_boolean_arithmetic_control_count:boolean.concrete_checks,
    negative_controls:negatives,partition_aggregates:{maximum_nodes:maxNodes,maximum_ite_cache:maxCache,
      maximum_symbolic_block_states:maxStates,total_allocated_nodes_across_namespaces:totalNodes,
      maximum_reported_recursive_block_states:maxDepth},
    qualification,node_graph_independently_reproved:false,model_executed_by_peer:false}};
}
function exactRecursiveDifferences(before,after) {
  const differences=[];let compared=0;
  function visit(a,b,path){
    compared++;
    if(a===b)return;
    if(a===null||b===null||typeof a!=="object"||typeof b!=="object"){
      differences.push({path,before:a,after:b});return;
    }
    if(Array.isArray(a)!==Array.isArray(b)){differences.push({path,before:a,after:b});return;}
    const ak=Object.keys(a).sort(),bk=Object.keys(b).sort();
    if(canonical(ak)!==canonical(bk)){differences.push({path:path+".keys",before:ak,after:bk});return;}
    for(const key of ak)visit(a[key],b[key],path+(Array.isArray(a)?"["+key+"]":"."+key));
  }
  visit(before,after,"$");
  return {differences,complete_fields_compared:compared};
}
function reviewOriginalBDDRun(input) {
  need(sha1Text("")==="da39a3ee5e6b4b0d3255bfef95601890afd80709"&&
       identity("").git_blob==="e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","hash encoding checks");
  pin(input.manifest,INPUT_MANIFEST_ID,"complete immutable input manifest");
  const m=exactJSON(input.manifest);
  need(m.schema==="heptakernel.ready-selector-original-ci-independent-data-inputs.v1"&&
       m.file_count===11&&m.file_bytes===1690104,"complete fixed input scope");
  need(canonical(Object.keys(input.files).sort())===canonical(m.files.map(x=>x.path).sort()),"exact eleven complete data inputs");
  for(const row of m.files)pin(input.files[row.path],row,row.path);
  need(m.files.reduce((n,x)=>n+x.bytes,0)===m.file_bytes,"full input extent");
  const api=originalAPIs(m,input.files);
  const transfer=decodeOriginalTransport(m,input.files,api.transferStep);
  const proof=checkProofData(m,transfer.recovered);
  const comparison=exactRecursiveDifferences(exactJSON(input.files["local-result.json"]),proof.result);
  const allowed=["$.inputs.legacy.path","$.inputs.provider.path","$.inputs.selector.path","$.wall_seconds"];
  need(canonical(comparison.differences.map(x=>x.path).sort())===canonical(allowed),"exact complete local/CI four-field delta");
  const result={schema:"heptakernel.ready-selector-original-ci-independent-data-review.v1",
    status:"ORIGINAL_FIRST_ATTEMPT_BDD_SOURCE_DATA_VERIFIED",
    input_manifest:INPUT_MANIFEST_ID,
    original_run:{id:m.run_id,attempt:1,head:m.head_sha,status:api.run.status,conclusion:api.run.conclusion},
    original_job:{id:m.job_id,status:api.job.status,conclusion:api.job.conclusion,
      all_seven_original_steps_successful:true},
    complete_log:identity(input.files["job.log"]),
    transport:{files:transfer.rows,file_count:9,file_bytes:701819,part_frames:transfer.parts,total_frames:transfer.frames,
      complete_run_binding:true,complete_original_head_files_equal:true},
    proof_data:proof.summary,
    result:identity(transfer.recovered["result.json"]),
    local_result:identity(input.files["local-result.json"]),
    complete_local_result_comparison:{...comparison,all_other_recursive_fields_equal:true,
      exact_integer_tokens_preserved:true,same_checker_not_independent_proof_engine:true},
    artifact_inventory:{id:api.artifact.id,size_in_bytes:api.artifact.size_in_bytes,digest:api.artifact.digest,
      full_API_record_checked:true,binary_downloaded:false,archive_bytes_or_CRC_checked:false},
    peer_activity:{data_only:true,model_executions:0,compiler_calls:0,native_or_guest_executions:0,
      old_project_methods_executed:0,CI_reruns:0,refs_written:0},
    qualification:proof.summary.qualification};
  return {result,recovered:transfer.recovered};
}
