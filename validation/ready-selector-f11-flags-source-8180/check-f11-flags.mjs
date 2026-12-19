// SPDX-License-Identifier: GPL-2.0-only
// Complete fixed f11 CF/ZF origin analysis over saved data only.
// Fresh V8 implementation; no imports, I/O, HIA evaluation or target execution.
// Design reference: 0f14a20190671cabe1882dabf16267955e05b2fc (read as text only).
export const PINS = {
  "decoder": {
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "execution": {
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "stdout": {
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "launch": {
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "decoder_source": {
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  }
};
for(const pin of Object.values(PINS))Object.freeze(pin);
Object.freeze(PINS);
export const SCOPE = Object.freeze({
  saved_data_only:true, target_execution:false, CPU_emulation:false,
  decoder_or_old_method_invoked:false, compiler_invoked:false, guest_invoked:false,
  flag_values_computed:false, branch_feasibility_proved:false,
  HIA_value_equivalence_proved:false, physical_atomicity_or_fence_ordering_proved:false,
  memory_or_return_validity_proved:false, full_caller_or_kernel_qualified:false
});
const FLAGS = Object.freeze(["CF","ZF"]);
const ALL_FLAGS = Object.freeze(["CF","PF","AF","ZF","SF","OF"]);
const F = Object.freeze({name:"f11",start:18083,end:20002,rows:334,bytes:1919,edges:344,internal_edges:334,
  CAS:19811,CAS_next:19816,MFENCE:19879,returns:[19921,19961,20001],
  traps:[18940,18996,19062,19094,19691,19723,19795]});
const READS = Object.freeze({setb:["CF"],setbe:["CF","ZF"],sete:["ZF"],setne:["ZF"],jb:["CF"],je:["ZF"]});
const ARITHMETIC = new Set(["cmp","sub","add"]);
const LOGICAL = new Set(["and","or","xor","test"]);
const SHIFTS = new Set(["shl","shr"]);
const TERMINALS = new Set(["ret","ud2"]);
const PRESERVING = new Set(["push","mov","movabs","movzbl","leave","setb","setbe","sete","setne","jb","je","jmp","mfence"]);
const ALLOWED = new Set([...ARITHMETIC,...LOGICAL,...SHIFTS,...TERMINALS,...PRESERVING,"cmpxchg"]);
const MAX_JSON_CHARS=2097152, MAX_JSON_NODES=300000, MAX_WORK_STEPS=200000;
class Refusal extends Error { constructor(message){super(message);this.name="Refusal";} }
function need(ok, message){if(!ok)throw new Refusal(message);}
function small(value,lo,hi,label){need(Number.isSafeInteger(value)&&value>=lo&&value<=hi,"bounded integer: "+label);return value;}
function same(a,b){
  if(a===b)return true;
  if(typeof a!==typeof b||a===null||b===null||typeof a!=="object")return false;
  if(Array.isArray(a)||Array.isArray(b))return Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((v,i)=>same(v,b[i]));
  const ka=Object.keys(a).sort(),kb=Object.keys(b).sort();
  return same(ka,kb)&&ka.every(k=>same(a[k],b[k]));
}
function triple(x){need(x!==null&&typeof x==="object"&&!Array.isArray(x),"identity record");return {bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob};}
function ascii(raw,limit=MAX_JSON_CHARS){need(typeof raw==="string"&&raw.length<=limit,"bounded ASCII input");for(let i=0;i<raw.length;i++)need(raw.charCodeAt(i)<128,"ASCII input byte");return raw;}
function sha256ASCII(raw){
  if(typeof raw!=="string"||raw.length>4194304)throw Error("bounded text");
  const n=raw.length,padded=((n+9+63)>>>6)<<6,b=new Uint8Array(padded);
  for(let i=0;i<n;i++){const x=raw.charCodeAt(i);if(x>127)throw Error("ASCII only");b[i]=x;}
  b[n]=128;const bits=n*8,hi=Math.floor(bits/4294967296),lo=bits>>>0;
  for(let i=0;i<4;i++){b[padded-8+i]=(hi>>>(24-8*i))&255;b[padded-4+i]=(lo>>>(24-8*i))&255;}
  const k=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],w=new Uint32Array(64),ror=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let at=0;at<b.length;at+=64){
    for(let i=0;i<16;i++){const j=at+4*i;w[i]=((b[j]<<24)|(b[j+1]<<16)|(b[j+2]<<8)|b[j+3])>>>0;}
    for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2],s0=ror(x,7)^ror(x,18)^(x>>>3),s1=ror(y,17)^ror(y,19)^(y>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;}
    let [a,c,d,e,f,g,j,l]=h;
    for(let i=0;i<64;i++){
      const s1=ror(f,6)^ror(f,11)^ror(f,25),ch=(f&g)^((~f)&j),t1=(l+s1+ch+k[i]+w[i])>>>0,s0=ror(a,2)^ror(a,13)^ror(a,22),maj=(a&c)^(a&d)^(c&d),t2=(s0+maj)>>>0;
      l=j;j=g;g=f;f=(e+t1)>>>0;e=d;d=c;c=a;a=(t1+t2)>>>0;
    }
    const v=[a,c,d,e,f,g,j,l];for(let i=0;i<8;i++)h[i]=(h[i]+v[i])>>>0;
  }
  return h.map(x=>x.toString(16).padStart(8,"0")).join("");
}


export function parseExactJSON(raw){
  ascii(raw);let p=0,nodes=0;
  const skip=()=>{while(p<raw.length&&" \t\r\n".includes(raw[p]))p++;};
  const digit=c=>c!==undefined&&c>="0"&&c<="9";
  function string(){
    const start=p++;need(raw[start]==='"',"JSON string start");
    while(p<raw.length){
      const c=raw[p++];need(c.charCodeAt(0)>=32,"JSON string control");
      if(c==='"')return JSON.parse(raw.slice(start,p));
      if(c==="\\"){
        need(p<raw.length,"JSON escape");
        const e=raw[p++];need('"\\/bfnrtu'.includes(e),"JSON escape kind");
        if(e==="u"){need(/^[0-9a-fA-F]{4}$/.test(raw.slice(p,p+4)),"JSON unicode escape");p+=4;}
      }
    }
    throw new Refusal("unterminated JSON string");
  }
  function number(){
    const start=p;if(raw[p]==="-")p++;
    need(digit(raw[p]),"JSON numeric digit");
    if(raw[p]==="0"){p++;need(!digit(raw[p]),"JSON leading zero");}
    else {need(raw[p]>="1"&&raw[p]<="9","JSON first digit");while(digit(raw[p]))p++;}
    let decimal=false;
    if(raw[p]==="."){decimal=true;p++;need(digit(raw[p]),"JSON fractional digit");while(digit(raw[p]))p++;}
    if(raw[p]==="e"||raw[p]==="E"){decimal=true;p++;if(raw[p]==="+"||raw[p]==="-")p++;need(digit(raw[p]),"JSON exponent digit");while(digit(raw[p]))p++;}
    const token=raw.slice(start,p);need(token.length<=128,"bounded JSON numeric token");
    if(decimal)return Object.freeze({$exact_decimal:token});
    const value=BigInt(token);
    return value>=-9007199254740991n&&value<=9007199254740991n?Number(value):Object.freeze({$exact_integer:token});
  }
  function value(depth){
    need(depth<=64&&++nodes<=MAX_JSON_NODES,"bounded JSON structure");skip();
    const c=raw[p];
    if(c==='"')return string();
    if(c==="-"||digit(c))return number();
    if(c==="["){
      p++;const out=[];skip();if(raw[p]==="]"){p++;return out;}
      while(true){out.push(value(depth+1));skip();const mark=raw[p++];if(mark==="]")return out;need(mark===",","JSON array delimiter");}
    }
    if(c==="{"){
      p++;const out=Object.create(null),seen=new Set();skip();if(raw[p]==="}"){p++;return out;}
      while(true){
        skip();need(raw[p]==='"',"JSON object key");const key=string();
        need(!seen.has(key)&&key!=="$exact_integer"&&key!=="$exact_decimal","duplicate or reserved JSON key");seen.add(key);
        skip();need(raw[p++]===":","JSON object colon");out[key]=value(depth+1);skip();const mark=raw[p++];
        if(mark==="}")return out;need(mark===",","JSON object delimiter");
      }
    }
    for(const [word,v] of [["true",true],["false",false],["null",null]])if(raw.startsWith(word,p)){p+=word.length;return v;}
    throw new Refusal("invalid JSON token at "+p);
  }
  const result=value(0);skip();need(p===raw.length,"complete JSON document");return result;
}
function bindSaved(rawInputs){
  need(rawInputs&&typeof rawInputs==="object"&&!Array.isArray(rawInputs)&&same(Object.keys(rawInputs).sort(),Object.keys(PINS).sort()),"exact fixed input role set");
  for(const [role,pin] of Object.entries(PINS)){const raw=ascii(rawInputs[role]);need(raw.length===pin.bytes&&sha256ASCII(raw)===pin.sha256,"whole fixed input identity: "+role);}
  const d=parseExactJSON(rawInputs.decoder),e=parseExactJSON(rawInputs.execution),s=parseExactJSON(rawInputs.stdout),launch=parseExactJSON(rawInputs.launch);
  need(e.schema==="heptakernel.ready-f11-full-decode-original-execution.v1"&&e.status==="ONE_NEW_FIXED_DATA_DECODE_COMPLETED","original f11 data receipt");
  need(same(e.source,PINS.decoder_source)&&same(d.method,PINS.decoder_source),"same complete original decoder source");
  need(same(triple(e.report),PINS.decoder)&&same(s.report,PINS.decoder),"report identity in original receipt and full stdout");
  need(same(triple(e.stdout),PINS.stdout)&&same(triple(e.stderr),PINS.stderr)&&e.stdout.text===rawInputs.stdout&&e.stderr.text===rawInputs.stderr&&rawInputs.stderr==="","full original streams");
  need(same(e.original_initial,e.original_terminal)&&e.session===null,"one synchronous original terminal");
  const t=e.original_terminal;
  need(t.chunk_id==="2198e4"&&t.exit_code===0&&t.output===""&&!Object.hasOwn(t,"session_id"),"original 2198e4 successful completion");
  need(e.successful_original_exit===true&&e.failure_marker_absent_after_terminal===true&&e.new_decoder_invocations===1,"original success, absent failure marker and one invocation");
  need(same(e.scope,{old_decoder_or_project_method_calls:0,compiler_calls:0,target_or_CPU_emulation:0,object_loading:0,atomic_or_fence_execution:0,guest_boots:0,refs_written:0}),"original data-only invocation scope");
  need(launch.schema==="heptakernel.ready-f11-first-data-frozen-launch.v1"&&launch.status==="PREPARED_NOT_INVOKED"&&same(launch.method,PINS.decoder_source),"unchanged historical launch with separately retained actual result");
  need(e.frozen_launch_git_blob===PINS.launch.git_blob&&same(e.launch,{cmd:launch.command,...launch.exec_options}),"actual original command equals frozen launch");
  const roles=Object.create(null);
  for(const r of launch.input_rows){need(!Object.hasOwn(roles,r.role),"unique original launch role");roles[r.role]=triple(r);}
  need(launch.input_rows.length===6&&same(Object.keys(roles).sort(),[...Object.keys(d.inputs),"method"].sort())&&same(roles.method,PINS.decoder_source),"complete original launch role set");
  for(const [role,pin] of Object.entries(d.inputs))need(same(roles[role],pin),"whole original launch/report input identity");
  need(d.schema==="heptakernel.ready-selector-f11-full-data-decode.v1"&&d.status==="FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"&&s.status===d.status,"fixed original raw report status");
  need(s.schema==="heptakernel.ready-selector-f11-full-data-decode-terminal.v1"&&s.requires_original_exit_zero_and_no_failure_marker===true,"original stdout schema and admission guard");
  need(d.complete_postreads_equal===true&&s.postreads_equal===true&&d.requires_successful_original_terminal===true,"original whole postreads and process guard");
  for(const key of ["target_execution","object_loading","compiler_invocation","old_project_method_execution","CMPXCHG_or_MFENCE_executed","physical_atomicity_or_memory_ordering_proved"])need(d.scope[key]===false,"original decoder scope: "+key);
  need(d.instruction_count===F.rows&&Array.isArray(d.instructions)&&d.instructions.length===F.rows&&d.interval.start===F.start&&d.interval.end===F.end&&d.interval.bytes===F.bytes&&d.interval.instruction_count===F.rows,"complete fixed f11 interval");
  need(d.interval.identity.bytes===1919&&d.interval.identity.git_blob==="718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0"&&d.interval.identity.sha256==="23bd392902baed5b883f7a2aa84a5eceaaedfaf07efda19ec08ea581d430c8ae","fixed raw function identity");
  need(d.source_binding.name==="f11"&&same(d.source_binding.complete_machine_interval,[F.start,F.end])&&d.source_binding.source_calls===0&&d.source_binding.saved_frame_allocation===1712,"fixed f11 no-CALL/frame binding");
  need(d.graph.entry===F.start&&d.graph.edge_count===F.edges&&d.graph.normal_internal_edge_count===F.internal_edges&&d.graph.terminal_edge_count===10&&d.graph.machine_calls===0,"complete original graph counts");
  return {report:d,provenance:{decoder:PINS.decoder,original_execution:PINS.execution,original_terminal:t,original_stdout:PINS.stdout,original_stderr:PINS.stderr,original_frozen_launch:PINS.launch,whole_original_decoder_source_read_as_data:PINS.decoder_source,original_method_reexecuted:false}};
}

function expectedAnnotation(op){
  const x={read:[...(READS[op]||[])],defined:[],constant:{},undefined:[],preserved:[...ALL_FLAGS],conditional:null};
  if(ARITHMETIC.has(op)||op==="cmpxchg"){x.defined=[...ALL_FLAGS];x.preserved=[];}
  else if(LOGICAL.has(op)){x.defined=["PF","ZF","SF"];x.constant={CF:0,OF:0};x.undefined=["AF"];x.preserved=[];}
  else if(SHIFTS.has(op)){
    x.preserved=[];x.conditional={effective_count:"CL & 63",
      count_zero:{preserved:[...ALL_FLAGS]},count_nonzero:{defined:["CF","PF","ZF","SF"],undefined:["AF"]},
      count_one:{OF:op==="shl"?"MSB(result) xor CF":"MSB(original_operand)"},count_gt_one:{undefined:["OF"]}};
  }
  return x;
}
function rawBytes(hex){
  need(typeof hex==="string"&&/^(?:[0-9a-f]{2}){1,15}$/.test(hex),"bounded raw hex");
  return Array.from({length:hex.length/2},(_,i)=>Number.parseInt(hex.slice(i*2,i*2+2),16));
}
function validateRow(row,cursor){
  need(row&&typeof row==="object"&&row.function==="f11"&&!Object.hasOwn(row,"prefix"),"fixed function row label");
  const at=small(row.text_offset,F.start,F.end-1,"instruction offset"),size=small(row.size,1,15,"instruction size");
  need(at===cursor&&small(row.next_offset,F.start+1,F.end,"next offset")===at+size,"whole contiguous row framing");
  const raw=rawBytes(row.raw_hex);need(raw.length===size,"complete instruction bytes");
  const op=row.mnemonic;need(ALLOWED.has(op)&&same(row.flags,expectedAnnotation(op)),"independent flag annotation");
  const read=READS[op]||[];
  need(read.every(f=>FLAGS.includes(f)),"only checked CF/ZF consumers");
  if(read.length)need(row.condition&&same(row.condition.flags_read,read)&&typeof row.condition.predicate==="string","condition uses the independently selected flags");
  else need(row.condition===null,"no hidden flag condition");
  if(ARITHMETIC.has(op)||LOGICAL.has(op)||SHIFTS.has(op)||op==="cmpxchg"){
    const width=op==="test"&&row.raw_hex==="f6c207"?8:64;
    need(row.operand_width===width,"actual flag-generating width");
  }
  const exact={push:["55"],sub:["4881ecb0060000"],cmp:["4839c8","4883f940"],and:["4821c8","4883e001"],
    or:["4809c8"],xor:["4831c8"],add:["4801c8"],test:["4885c0","f6c207"],
    setb:["0f92c0"],setbe:["0f96c0"],sete:["0f94c0"],setne:["0f95c0"],movzbl:["0fb6c0"],
    shl:["48d3e0"],shr:["48d3e8"],cmpxchg:["f0480fb10a"],mfence:["0faef0"],leave:["c9"],ret:["c3"],ud2:["0f0b"]};
  if(Object.hasOwn(exact,op))need(exact[op].includes(row.raw_hex),"fixed opcode form for "+op);
  else if(op==="mov")need(raw[0]===0x48&&(raw[1]===0x89||raw[1]===0x8b)&&[3,4,7].includes(size)&&row.operand_width===64,"fixed flag-preserving MOV family");
  else if(op==="movabs")need(size===10&&raw[0]===0x48&&raw[1]===0xb8&&row.operand_width===64,"MOVABS framing; u64 immediate deliberately not read");
  else need(["je","jb","jmp"].includes(op),"explicit operation profile");
  if(SHIFTS.has(op)){
    need(row.operands.length===2,"two shift operands");
    const [a,c]=row.operands;
    need(a.kind==="register"&&a.name==="rax"&&a.parent==="rax"&&a.width===64&&a.access==="conditional_read_write"&&c.kind==="register"&&c.name==="cl"&&c.parent==="rcx"&&c.width===8&&c.bit_offset===0&&c.access==="read","64-bit CL shift without count-value assumptions");
  }
  if(op==="test"&&row.operand_width===8){
    const [a,v]=row.operands;
    need(at===19790&&row.operands.length===2&&a.kind==="register"&&a.name==="dl"&&a.parent==="rdx"&&a.width===8&&a.bit_offset===0&&v.kind==="immediate"&&v.encoded_width===8&&v.operation_width===8&&v.raw_hex==="07","actual byte TEST alignment predicate");
  }
  if(op==="cmpxchg")need(at===F.CAS&&row.next_offset===F.CAS_next&&same(row.encoding.legacy_prefixes,["f0"])&&row.encoding.opcode_hex==="0fb1","one normal CAS fallthrough to forget, not transfer");
  if(op==="mfence")need(at===F.MFENCE,"one retained fence, normal completion is a premise");
  return raw;
}
function reconstructGraph(rows,saved){
  const nodes=new Map(),succ=new Map(),pred=new Map(),edges=[];let cursor=F.start,hex="";
  for(const r of rows){validateRow(r,cursor);need(!nodes.has(r.text_offset),"unique instruction offset");nodes.set(r.text_offset,r);succ.set(r.text_offset,[]);pred.set(r.text_offset,[]);cursor=r.next_offset;hex+=r.raw_hex;}
  need(cursor===F.end&&nodes.size===F.rows&&hex.length===F.bytes*2,"complete raw function coverage");
  function edge(from,to,kind){
    const internal=Number.isSafeInteger(to);
    if(internal){need(nodes.has(to),"normal successor is an instruction boundary");succ.get(from).push(to);pred.get(to).push(from);}
    edges.push({from,to,kind,normal_internal:internal});
  }
  for(const r of rows){
    const at=r.text_offset,end=r.next_offset,op=r.mnemonic,raw=rawBytes(r.raw_hex);let target=null;
    if(["je","jb","jmp"].includes(op)){
      let pos,width;
      if(op==="jmp"){need(raw.length===5&&raw[0]===0xe9,"direct JMP rel32");pos=1;width=4;}
      else if(op==="jb"){need(raw.length===2&&raw[0]===0x72,"JB rel8");pos=1;width=1;}
      else if(raw.length===2&&raw[0]===0x74){pos=1;width=1;}
      else {need(raw.length===6&&raw[0]===0x0f&&raw[1]===0x84,"JE rel32 or rel8");pos=2;width=4;}
      let unsigned=0;for(let j=0;j<width;j++)unsigned+=raw[pos+j]*2**(8*j);
      const signed=unsigned>=2**(8*width-1)?unsigned-2**(8*width):unsigned;
      target=end+signed;small(target,F.start,F.end-1,"relative control target");
      need(r.operands.length===1&&r.operands[0].kind==="relative_target"&&r.operands[0].text_offset===target,"raw direct target equals saved operand");
      const enc=r.operands[0].encoding;
      need(enc.raw_hex===r.raw_hex.slice(pos*2)&&enc.encoded_width===width*8&&enc.operation_width===64&&enc.unsigned_value===unsigned&&enc.signed_value===signed&&enc.interpretation==="sign_extend","bounded raw rel8/rel32 fields; no u64 effective-value conversion");
    }
    const control={kind:"fallthrough",target:null,fallthrough:end,trap:null,call_fallthrough_requires_normal_return:false};
    if(op==="ret"){control.kind="return";control.fallthrough=null;edge(at,"return_to_caller","return");}
    else if(op==="ud2"){control.kind="trap";control.fallthrough=null;control.trap="#UD";edge(at,"#UD","trap");}
    else if(op==="jmp"){control.kind="direct_jump";control.target=target;control.fallthrough=null;edge(at,target,"direct_jump");}
    else if(op==="je"||op==="jb"){control.kind="conditional_branch";control.target=target;edge(at,target,"conditional_branch");edge(at,end,"fallthrough");}
    else edge(at,end,"fallthrough");
    need(same(r.control,control),"complete raw-reconstructed control record");
  }
  const keys=edges.map(e=>JSON.stringify([e.from,e.to,e.kind]));
  need(edges.length===F.edges&&new Set(keys).size===F.edges&&edges.filter(e=>e.normal_internal).length===F.internal_edges,"complete 344-edge partition");
  need(Array.isArray(saved.edges)&&saved.edges.length===F.edges,"complete saved graph edge list");
  const skeys=[];
  for(const e of saved.edges){
    small(e.from,F.start,F.end-1,"saved edge source");
    if(Number.isSafeInteger(e.to))need(e.coverage==="within_full_function"&&e.target_decoded_here===true,"saved internal edge");
    else need((e.to==="#UD"&&e.kind==="trap"&&e.coverage==="architectural_trap_boundary"||e.to==="return_to_caller"&&e.kind==="return"&&e.coverage==="architectural_return_boundary")&&e.target_decoded_here===false,"saved architectural terminal");
    skeys.push(JSON.stringify([e.from,e.to,e.kind]));
  }
  need(new Set(skeys).size===F.edges&&same([...keys].sort(),skeys.sort()),"all independent and saved edges equal");
  need(same(rows.filter(r=>r.mnemonic==="ret").map(r=>r.text_offset),F.returns)&&same(rows.filter(r=>r.mnemonic==="ud2").map(r=>r.text_offset),F.traps),"all RET/UD2 endpoints retained");
  need(same(saved.returns,F.returns)&&same(saved.traps,F.traps)&&pred.get(F.start).length===0&&saved.entry_has_no_internal_predecessor===true,"fixed entry and endpoint metadata");
  need(same(Object.keys(saved.predecessors).sort(),[...nodes.keys()].map(String).sort()),"complete predecessor keys");
  for(const [at,ps] of pred){need(new Set(ps).size===ps.length&&same([...ps].sort((a,b)=>a-b),saved.predecessors[String(at)]),"each complete predecessor set");}
  return {nodes,succ,pred,edges,raw_hex:hex};
}

function setEqual(a,b){return a.size===b.size&&[...a].every(x=>b.has(x));}
function stateEqual(a,b){return a===null||b===null?a===b:FLAGS.every((_,i)=>setEqual(a[i],b[i]));}
function merge(left,right){if(left===null)return right;if(right===null)return left;return FLAGS.map((_,i)=>new Set([...left[i],...right[i]]));}
function apply(incoming,rule){
  if(incoming===null||rule===null)return null;
  need(incoming.length===2&&incoming.every(x=>x instanceof Set&&x.size>0)&&rule.length===2,"nonempty reachable flag state");
  return rule.map((r,i)=>new Set([...(r.preserve?incoming[i]:[]),...r.generated]));
}
function makeRules(rows,name="f11"){
  const catalog=new Map(),rules=new Map();
  function origin(at,flag,kind,condition,constant=null){
    const token=name+":"+(at===null?"entry":String(at))+":"+flag+":"+kind+":"+condition;
    const record={token,function:name,flag,writer_offset:at,kind,condition,constant_value:constant,is_defined:kind==="DEFINED"||kind==="CONSTANT"};
    need(!catalog.has(token)||same(catalog.get(token),record),"unique origin token");catalog.set(token,record);return token;
  }
  const seed=FLAGS.map(flag=>new Set([origin(null,flag,"UNKNOWN_ENTRY","entry")]));
  for(const row of rows){
    const at=row.text_offset,op=row.mnemonic;
    if(TERMINALS.has(op)){rules.set(at,null);continue;}
    const list=FLAGS.map(flag=>{
      let preserve=true;const generated=[];
      if(op==="cmpxchg"){
        preserve=false;generated.push(origin(at,flag,"UNKNOWN_CAS_FALLTHROUGH","normal_completion"));
      }else if(ARITHMETIC.has(op)){
        preserve=false;generated.push(origin(at,flag,"DEFINED","normal"));
      }else if(LOGICAL.has(op)){
        preserve=false;generated.push(origin(at,flag,flag==="CF"?"CONSTANT":"DEFINED","normal",flag==="CF"?0:null));
      }else if(SHIFTS.has(op)){
        // The zero class preserves every incoming origin; neither nonzero class is discarded.
        generated.push(origin(at,flag,"DEFINED","effective_count_1"));
        generated.push(origin(at,flag,"DEFINED","effective_count_2_to_63"));
      }else need(PRESERVING.has(op),"all flag-transfer kinds explicitly covered");
      return {preserve,generated:new Set(generated)};
    });
    rules.set(at,list);
  }
  return {catalog,seed,rules};
}
function reachable(entry,succ){
  const seen=new Set(),todo=[entry];
  while(todo.length){const at=todo.pop();if(seen.has(at))continue;need(succ.has(at),"known reachability node");seen.add(at);todo.push(...succ.get(at));}
  return seen;
}
function forward(entry,nodes,succ,pred,seed,rules){
  const incoming=new Map([...nodes.keys()].map(at=>[at,null])),outgoing=new Map([...nodes.keys()].map(at=>[at,null]));
  incoming.set(entry,seed);const queue=[entry],queued=new Set([entry]);let head=0,steps=0;
  while(head<queue.length){
    const at=queue[head++];queued.delete(at);need(++steps<=MAX_WORK_STEPS,"bounded monotone data-flow work");
    const after=apply(incoming.get(at),rules.get(at));
    if(stateEqual(after,outgoing.get(at)))continue;
    outgoing.set(at,after);
    for(const to of succ.get(at)){
      const joined=merge(incoming.get(to),after);
      if(!stateEqual(joined,incoming.get(to))){incoming.set(to,joined);if(!queued.has(to)){queued.add(to);queue.push(to);}}
    }
  }
  const live=reachable(entry,succ);
  need(same([...incoming].filter(([,s])=>s!==null).map(([at])=>at).sort((a,b)=>a-b),[...live].sort((a,b)=>a-b)),"independent structural reachability");
  for(const at of nodes.keys()){
    let before=at===entry?seed:null;
    for(const p of pred.get(at))before=merge(before,outgoing.get(p));
    need(stateEqual(before,incoming.get(at))&&stateEqual(apply(before,rules.get(at)),outgoing.get(at)),"complete fixed-point predecessor and transfer equations");
    if(rules.get(at)===null)need(succ.get(at).length===0&&outgoing.get(at)===null,"RET/UD2 has no outgoing state");
  }
  return {incoming,outgoing,live,steps};
}
function backward(entry,site,index,pred,live,seed,rules){
  const todo=[site],seen=new Set(),found=new Set();
  while(todo.length){
    const at=todo.pop();if(seen.has(at))continue;seen.add(at);
    if(at===entry)for(const x of seed[index])found.add(x);
    for(const p of pred.get(at)){
      if(!live.has(p))continue;
      const rule=rules.get(p);need(rule!==null,"no predecessor after a terminal");
      for(const x of rule[index].generated)found.add(x);
      if(rule[index].preserve)todo.push(p);
    }
  }
  return {origins:found,visited:[...seen].sort((a,b)=>a-b)};
}
function witness(origin,site,index,entry,succ,incoming,outgoing,rules){
  const token=origin.token,paths=new Map(),queue=[];let head=0;
  if(origin.writer_offset===null){need(incoming.get(entry)[index].has(token),"entry origin exists");paths.set(entry,[entry]);queue.push(entry);}
  else {
    const at=origin.writer_offset;need(rules.get(at)!==null&&rules.get(at)[index].generated.has(token),"writer really generates origin");
    for(const to of succ.get(at))if(incoming.get(to)!==null&&incoming.get(to)[index].has(token)&&!paths.has(to)){paths.set(to,[at,to]);queue.push(to);}
  }
  while(head<queue.length){
    const at=queue[head++];
    if(at===site)return {offsets:paths.get(at),interpretation:"Conservative origin-preserving graph path only, not an input-feasible CPU trace."};
    const after=outgoing.get(at);if(after===null||!after[index].has(token))continue;
    for(const to of succ.get(at))if(incoming.get(to)!==null&&incoming.get(to)[index].has(token)&&!paths.has(to)){paths.set(to,[...paths.get(at),to]);queue.push(to);}
  }
  throw new Refusal("no conservative origin witness");
}
function encoded(state){return state===null?null:Object.fromEntries(FLAGS.map((f,i)=>[f,[...state[i]].sort()]));}
function defined(tokens,catalog){need(tokens instanceof Set&&tokens.size>0,"nonempty origin query");return [...tokens].every(t=>catalog.get(t).is_defined);}
function analyze(rows,graph,name="f11",entry=F.start){
  const {nodes,succ,pred}=graph,{catalog,seed,rules}=makeRules(rows,name);
  const {incoming,outgoing,live,steps}=forward(entry,nodes,succ,pred,seed,rules);
  const consumers=[],states=[],shifts=[],cas=[],ends=[];
  for(const row of rows){
    const at=row.text_offset,op=row.mnemonic,before=incoming.get(at),after=outgoing.get(at);
    const beforeMust=before===null?null:Object.fromEntries(FLAGS.map((f,i)=>[f,defined(before[i],catalog)]));
    const afterMust=after===null?null:Object.fromEntries(FLAGS.map((f,i)=>[f,defined(after[i],catalog)]));
    if(before!==null){
      for(let i=0;i<FLAGS.length;i++){
        const contributors=pred.get(at).filter(p=>outgoing.get(p)!==null).map(p=>defined(outgoing.get(p)[i],catalog));
        if(at===entry)contributors.push(defined(seed[i],catalog));
        need(contributors.length>0&&beforeMust[FLAGS[i]]===contributors.every(Boolean),"must-defined intersection over every reachable predecessor/seed");
      }
    }
    states.push({offset:at,mnemonic:op,size:row.size??null,raw_hex:row.raw_hex??null,
      structurally_reachable:live.has(at),predecessors:[...pred.get(at)],successors:[...succ.get(at)],
      incoming_origins:encoded(before),outgoing_origins:encoded(after),incoming_must_defined:beforeMust,outgoing_must_defined:afterMust});
    for(const flag of READS[op]||[]){
      const i=FLAGS.indexOf(flag);
      if(before===null){consumers.push({offset:at,mnemonic:op,flag,status:"STRUCTURALLY_UNREACHABLE",must_defined:null,origins:[]});continue;}
      const rev=backward(entry,at,i,pred,live,seed,rules);
      need(setEqual(rev.origins,before[i]),"independent backward origins equal the full forward set");
      const records=[...before[i]].sort().map(t=>catalog.get(t));
      consumers.push({function:name,offset:at,mnemonic:op,flag,
        status:beforeMust[flag]?"MUST_DEFINED":"HOLD_UNKNOWN_OR_UNDEFINED",must_defined:beforeMust[flag],
        origins:records,exact_writer_offsets:[...new Set(records.map(r=>r.writer_offset))].sort((a,b)=>a===b?0:a===null?-1:b===null?1:a-b),
        all_predecessor_origin_sets:pred.get(at).filter(p=>outgoing.get(p)!==null).map(p=>({offset:p,origins:[...outgoing.get(p)[i]].sort()})),
        backward_search_equals_forward:true,backward_nodes:rev.visited,
        witnesses:records.map(r=>({origin:r.token,...witness(r,at,i,entry,succ,incoming,outgoing,rules)})),
        flag_value_or_branch_feasibility_proved:false});
    }
    if(SHIFTS.has(op))shifts.push({offset:at,mnemonic:op,operand_width:64,effective_count:"CL & 63",
      kept_classes:{zero:[0],one:[1],many_inclusive:[2,63]},
      CF_ZF_zero:"preserve every incoming origin",CF_ZF_nonzero:"new defined origins for both one and 2..63 classes",
      all_nonzero_effective_counts_below_operand_width:true,
      untracked_flags_note:"PF/AF/SF/OF are outside this theorem; no conclusion about their values or definition is exported.",
      value_guard_filtering:false,incoming:encoded(before),outgoing:encoded(after)});
    if(op==="cmpxchg"){
      if(before!==null)for(let i=0;i<FLAGS.length;i++)need(!rules.get(at)[i].preserve&&after[i].size===1&&[...after[i]].every(t=>catalog.get(t).kind==="UNKNOWN_CAS_FALLTHROUGH"&&!catalog.get(t).is_defined),"CAS kills every incoming tracked origin");
      cas.push({offset:at,normal_fallthrough:row.next_offset??null,all_six_arithmetic_flags_assumed:"UNKNOWN",
        tracked_flags:FLAGS,untracked_flags:["PF","AF","SF","OF"],incoming:encoded(before),outgoing:encoded(after),
        decoder_annotation_vs_analysis:"The fixed opcode annotation defines comparison flags. This analysis deliberately forgets all six after the normal CAS event.",
        atomic_effects_or_normal_completion_proved:false});
    }
    if(TERMINALS.has(op))ends.push({offset:at,mnemonic:op,incoming:encoded(before),outgoing:null,normal_successors:[],actual_return_validity_or_trap_unreachability_proved:false});
  }
  return {origin_catalog:[...catalog.values()].sort((a,b)=>a.token<b.token?-1:a.token>b.token?1:0),entry:entry,
    entry_tracked_flags_unknown:encoded(seed),tracked_flags:FLAGS,untracked_flags:["PF","AF","SF","OF"],
    states,consumers,shifts,CAS_boundaries:cas,terminals:ends,
    structurally_reachable_offsets:[...live].sort((a,b)=>a-b),dataflow_work_steps:steps,
    every_fixed_point_equation_checked:true,backward_origin_checks:consumers.filter(x=>x.must_defined!==null).length,
    failures:consumers.filter(x=>x.must_defined===false)};
}

function cloneData(x){
  if(x===null||typeof x!=="object")return x;
  return Array.isArray(x)?x.map(cloneData):Object.fromEntries(Object.entries(x).map(([k,v])=>[k,cloneData(v)]));
}
function finiteRefusalControls(rows,graph){
  const results=[];
  function rejected(name,body){
    try{body();}catch(e){if(!(e instanceof Refusal))throw e;results.push({name,result:"REJECT",reason:e.message});return;}
    throw new Refusal("synthetic refusal control unexpectedly admitted: "+name);
  }
  let r=cloneData(rows.find(x=>x.text_offset===18281));
  r.flags.defined=r.flags.defined.filter(x=>x!=="CF");
  rejected("CMP metadata omits CF definition",()=>validateRow(r,r.text_offset));
  r=cloneData(rows.find(x=>x.text_offset===18942));
  r.flags.conditional.count_zero.preserved=r.flags.conditional.count_zero.preserved.filter(x=>x!=="CF");
  rejected("shift metadata drops zero-count preservation",()=>validateRow(r,r.text_offset));
  r=cloneData(rows.find(x=>x.text_offset===18404));r.flags.read=["ZF"];
  rejected("SETBE metadata hides its CF read",()=>validateRow(r,r.text_offset));
  const changed=cloneData(rows);changed.find(x=>x.text_offset===19793).control.target=19798;
  rejected("short JE metadata enters a non-boundary byte",()=>reconstructGraph(changed,graph));
  const toy=[{text_offset:0,mnemonic:"cmp"},{text_offset:1,mnemonic:"shr"},{text_offset:2,mnemonic:"cmpxchg"}];
  const {catalog,seed,rules}=makeRules(toy,"abstract_control");
  const compared=apply(seed,rules.get(0)),shifted=apply(seed,rules.get(1)),afterCAS=apply(compared,rules.get(2));
  need(compared.every(x=>defined(x,catalog)),"control comparison creates defined tracked flags");
  function requireDefined(state){for(const tokens of state)need(defined(tokens,catalog),"unknown origin cannot satisfy must-defined");}
  const joined=merge(compared,seed);
  need(FLAGS.every((_,i)=>[...compared[i]].every(t=>joined[i].has(t))&&[...seed[i]].every(t=>joined[i].has(t))),"join control retains both complete alternatives");
  rejected("defined-plus-unknown join is not must-defined",()=>requireDefined(joined));
  need(FLAGS.every((_,i)=>[...seed[i]].every(t=>shifted[i].has(t))&&shifted[i].size===3),"shift control retains zero, one and many origin classes");
  rejected("unknown zero-count shift remains possible",()=>requireDefined(shifted));
  need(FLAGS.every((_,i)=>afterCAS[i].size===1&&[...afterCAS[i]].every(t=>catalog.get(t).kind==="UNKNOWN_CAS_FALLTHROUGH")&&[...compared[i]].every(t=>!afterCAS[i].has(t))),"CAS control kills preceding defined origins");
  rejected("CAS followed by a flag read needs a fresh writer",()=>requireDefined(afterCAS));
  need(results.length===7,"finite seven refusal controls");
  return {count:results.length,cases:results,scope:"Synthetic saved-metadata and abstract origin sets only; no instruction, HIA value or CPU execution."};
}
export function checkF11FlagOrigins(rawInputs){
  const {report,provenance}=bindSaved(rawInputs);
  const graph=reconstructGraph(report.instructions,report.graph);
  const result=analyze(report.instructions,graph);
  need(result.structurally_reachable_offsets.length===F.rows&&report.graph.syntactically_reachable_instruction_count===F.rows,"all 334 syntactic rows retained");
  need(result.consumers.length===25&&new Set(result.consumers.map(x=>x.offset)).size===23,"complete 23 sites and 25 CF/ZF reads");
  need(result.shifts.length===6&&result.CAS_boundaries.length===1&&result.terminals.length===10,"six checked shifts, one CAS and ten architectural endpoints");
  const controls=finiteRefusalControls(report.instructions,report.graph);
  const passed=result.failures.length===0;
  return {
    schema:"heptakernel.ready-f11-CF-ZF-flags-reaching-definitions.v1",
    status:passed?"ALL_COMPLETE_F11_CF_ZF_READS_MUST_DEFINED":"HOLD_COMPLETE_F11_UNKNOWN_OR_UNDEFINED_CF_ZF",
    passed,requires_original_successful_terminal_complete_streams_and_no_failure_marker:true,
    fixed_inputs:PINS,original_data_provenance:provenance,
    function:{name:F.name,interval:[F.start,F.end],raw_identity_declared_in_fixed_decoder:report.interval.identity,
      instruction_count:F.rows,raw_hex:graph.raw_hex,all_reconstructed_edges:graph.edges,
      normal_internal_edges:F.internal_edges,...result},
    counts:{instructions:F.rows,function_bytes:F.bytes,all_CFG_edges:graph.edges.length,
      normal_internal_edges:graph.edges.filter(e=>e.normal_internal).length,RET_endpoints:3,UD2_endpoints:7,
      consumer_sites:23,CF_ZF_read_pairs:25,consumer_failures:result.failures.length,
      shifts:6,CAS_normal_fallthroughs:1,finite_refusal_controls:controls.count},
    data_controls:controls,
    analysis:{
      type:"Finite may-reaching origin sets with universal definedness at every CF/ZF consumer.",
      joins:"Union every possible origin. Must-defined is the intersection of definedness across every reachable predecessor and the entry seed; the complete equations are checked after convergence.",
      backward_cross_check:"An independent backwards kill/gen search equals each forward consumer origin set.",
      CAS:"All six arithmetic flags are conservatively unconstrained after normal CAS completion; CF/ZF get fresh UNKNOWN_CAS_FALLTHROUGH origins. No old flag survives that boundary.",
      tracked_flags:FLAGS,untracked_flags:["PF","AF","SF","OF"],
      shifts:"Every verified 64-bit CL shift retains zero, one and 2..63 count classes. CF/ZF are defined for every nonzero effective count, while zero preserves the whole incoming set.",
      conditions:"All branch alternatives remain; no HIA guard or input-value feasibility filter is applied.",
      endpoints:"RET and UD2 terminate data flow. This establishes no return validity and does not remove any trap path.",
      numeric_handling:"Only bounded offsets, sizes, widths and rel8/rel32 encodings use Number arithmetic. Unsafe JSON integers remain exact decimal markers; decimal metadata remains lexical. No u64 operand value is computed.",
      raw_scope:"This is not a new general decoder. The whole original report and producer chain are pinned; fixed opcode/flag forms and raw branch displacements are independently checked.",
      design_reference:"Fresh V8 implementation informed by the saved Python f31 flags method 0f14a20190671cabe1882dabf16267955e05b2fc; that method is never imported or called."
    },
    normal_flow_premises:[
      "Control enters f11 at 18083 with arbitrary flags; no external jump into an intermediate row is admitted.",
      "The fixed code and admitted opcode flag rules remain applicable, and each modeled nonterminal instruction completes normally.",
      "No asynchronous handler, debugger, signal, interrupt, exception or other actor changes the modeled flags/control path between these steps.",
      "The CAS fallthrough is conditional on normal primitive completion; its memory effects, ordering and physical admission are outside this relation.",
      "The MFENCE fallthrough likewise assumes normal completion and grants no physical ordering qualification.",
      "RET and UD2 are architectural endpoints; no complete caller, scheduler, SMP or kernel result follows."
    ],
    scope:SCOPE
  };
}
