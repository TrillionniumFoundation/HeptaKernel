"use strict";
// File-only static evidence checker; never evaluates any inspected source.
function sha256Ascii(text) {
 const bytes=Array.from(text,c=>{const x=c.charCodeAt(0);if(x>127)throw Error("ASCII input required");return x;});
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

function review(input) {
 const require=(condition,message)=>{if(!condition)throw Error(message);};
 const expected=[
  ["tools/author_linux_crc_ccitt_itu_v1.py",10136,"03fb8daa9e404894f75f918d3868b48daab07599","09a32915a52386755b23f3c7867d9b72bc2782b42bdb152ba82656f7ee16ff68"],
  ["tests/linux_crc_ccitt_itu_v1_text.py",18150,"92bf80be700616dbd7f487bdad8481a7131aad0f","a79e6191c39d5af03cb6ccb245ccda7d3bdd76e5407914d0ecc89b8099a01d24"],
  ["tests/test_linux_crc_ccitt_itu_v1_source.py",9480,"b0fd78122bd71171c7e8a4e9df63cd00fb317f5c","0d5bca962828374b94ec1141defcb67d10c2cda4958b5e7fdbd04eab1be24456"]
 ];
 require(input.sources.length===3,"Exactly three requested source blobs");
 const identities=input.sources.map((s,i)=>{
  const [path,bytes,blob,digest]=expected[i];
  require(s.path===path&&s.git_blob===blob&&s.text.length===bytes&&sha256Ascii(s.text)===digest,"Source identity differs: "+path);
  return {path,bytes,git_blob:blob,sha256:digest};
 });
 const a=input.sources[0].text,v=input.sources[1].text,t=input.sources[2].text;
 const evidence=[];
 function present(which,needle,claim) {
  const source=input.sources[which],at=source.text.indexOf(needle);
  require(at>=0,"Missing static evidence: "+claim);
  evidence.push({claim,path:source.path,first_line:source.text.slice(0,at).split("\n").length,exact_text:needle});
 }
 function section(text,start,end){
  const at=text.indexOf(start),stop=text.indexOf(end,at+start.length);
  require(at>=0&&stop>at,"Static section boundaries differ");
  return text.slice(at,stop);
 }
 function ordered(text,needles,claim){
  let previous=-1;
  for(const needle of needles){const at=text.indexOf(needle,previous+1);require(at>previous,"Source order differs: "+claim);previous=at;}
 }
 present(0,"PROFILES = {'ccitt': (True, 0x8408), 'itu_t': (False, 0x1021)}","Direction-specific original polynomials");
 present(0,"EXPORTS['native_linux_crc_' + profile + '_v1'] = dict(parameters=[6, 1, 1], effects=10)","Bulk readbuf/u64/u64 declaration");
 present(0,"EXPORTS['native_linux_crc_' + profile + '_byte_v1'] = dict(parameters=[1, 1], effects=8)","Byte entry has two scalar words");
 present(0,"physical_argument_words=[4, 2, 4, 2]","Public flattened ABI matches the four export order");
 present(0,"f.op('high_byte', 'u64', 'int.shl.checked', byte, 'byte_shift')","ITU-T mixes the byte into the high CRC octet");
 present(0,"f.c('feedback_bit', 1 if reflected else 32768)","Feedback bit matches each direction");
 present(0,"f.op('shifted', 'u64', 'int.shr.checked' if reflected else 'int.shl.checked', 'crc', 'one')","CRC shifting follows the selected direction");
 present(0,"f.op('next_crc', 'u64', 'bit.and', 'unmasked_crc', 'word_mask')","ITU-T masks each intermediate update to 16 bits");
 const bulk=section(a,"def checksum(profile):","def byte_update(profile):");
 ordered(bulk,["f.op('crc', 'u64', 'bit.and', 'raw_crc', 'mask')",
  "f.branch('empty', 'result', ('crc',), 'extent', ('data', 'nbytes', 'crc'))",
  "f.op('length', 'usize', 'buffer.len', 'data')",
  "f.op('fits', 'bool', 'compare.le', 'nbytes', 'available')",
  "f.branch('fits', 'initialize', ('data', 'nbytes', 'crc'), 'invalid')",
  "f.op('byte', 'u8', 'buffer.load', 'data', 'at')"],"Zero bypass and complete pre-load admission");
 require(!bulk.includes("buffer.store")&&!bulk.includes("4294967295"),"Readonly bulk or complete nbytes carrier changed");
 present(0,"f.op('fits', 'bool', 'compare.le', 'nbytes', 'available')","Admission uses the complete u64 count");
 present(0,"f.block('invalid'); f.c('status', (-22) & MASK); f.ret('status')","Refusal returns the full unsigned error carrier without loading data");
 const byte=section(a,"def byte_update(profile):","def original_notice():");
 require(!byte.includes("readbuf")&&!byte.includes("mutbuf")&&!byte.includes("buffer.")&&!byte.includes("nbytes"),"Byte ABI has a memory/count dependency");
 present(0,"f.op('byte', 'u64', 'bit.and', 'raw_byte', 'byte_mask')","Scalar byte conversion retains only the low eight bits");
 present(0,"f.op('crc', 'u64', 'bit.and', 'raw_crc', 'word_mask')","Scalar initial CRC conversion retains only the low sixteen bits");
 present(0,"full_u64_metadata_retained=True, native_ILP32_executed=False","ABI keeps raw carriers without claiming ILP32 execution");
 present(1,'require((tuple(t for _, t in params), effects) == SIGNATURES[name], "signature/effects")',"VM parser checks entry argument types and effects");
 present(1,'require(type(value) is int and 0 <= value <= LIMITS[typ], "typed scalar value")',"VM rejects booleans and out-of-range scalar values");
 present(1,'require(value.readonly if typ == "readbuf" else not value.readonly,',"VM enforces readonly byte views");
 present(1,'require(reached == set(blocks), "all blocks reachable")',"VM statically requires complete CFG reachability");
 present(1,'require(calls == {name: set() for name in EXPORTS}, "exact four-function call-free graph")',"VM rejects internal target calls");
 present(1,'maximum_fuel = 160 * view_bytes + 1024',"Instruction fuel scales with the captured owner");
 present(1,'maximum_blocks = 12 * view_bytes + 32',"Block fuel covers the eight-step per-byte loop");
 present(1,'require(type(limit) is int and 0 < limit <= maximum_fuel,',"Caller cannot expand the instruction-fuel budget");
 present(1,'require(context["instructions"] <= limit, "transitive instruction fuel")',"Every executed instruction would consume bounded fuel");
 present(1,'require(context["blocks"] <= maximum_blocks, "transitive block fuel")',"Every executed block would consume bounded fuel");
 present(1,'require(0 <= operands[1] < 64, "checked shift range")',"VM checks scalar shift amounts");
 present(1,'require(type(offset) is int and 0 <= offset < len(view), "checked byte load")',"VM bounds each byte read");
 present(1,'return checked_value(scope[instruction[1]], "u64")',"VM returns the complete HIA result");
 present(2,"assert got['return'] == expected and bytes(view) == before and got['stores'] == []","Tests compare full HIA values and preserve the complete view");
 present(2,"assert [offset for _,offset,_ in got['loads']] == list(range(count if admitted else 0))","Tests require exact sequential reads and zero reads on refusal");
 present(2,"for byte in range(256):","Both complete original 256-entry tables are planned through bulk and byte entries");
 present(2,"for high in [0, 1, 127, 128, 255]:","Cross-byte CRC tests cover five specified high octets");
 present(2,"for carrier in [0, 1 << 16, 1 << 32, 1 << 63, MASK & ~65535]:","Tests retain full-width initial CRC carriers");
 present(2,"for count in [length+1, (1 << 32)+length, (1 << 63)+length, MASK]:","Tests cover full-width count refusals before memory access");
 present(2,"for start, end in [(0, 1), (1, 255), (255, 4097), (4097, 8193)]:","8193-byte retained owners have a four-part continuation");
 present(2,"assert scalar_crc == bulk(profile, whole[:257], 257, initial)","Scalar-byte composition is compared with bulk processing");
 present(2,"for bad in [True, False, -1, MASK+1, 1.0, '1']:","Wrong Python metadata types and u64 boundaries are covered");
 present(2,"assert vm.COUNTERS['stores'] == vm.COUNTERS['internal_calls'] == 0","Planned tests require readonly call-free execution");
 present(2,"assert inputs() == report['source_inputs']","Planned tests bind all source inputs before and after execution");
 require((t.match(/functional_groups_completed'\]\.append\(/g)||[]).length===6,"Functional group inventory differs");
 const originals=input.originals.map(o=>{
  require(o.text.length===o.bytes&&sha256Ascii(o.text)===o.sha256,"Original reference bytes differ");
  return {path:o.path,bytes:o.bytes,sha256:o.sha256,git_blob:o.git_blob};
 });
 require(originals.length===4,"Four original source files required");
 const originalText=Object.fromEntries(input.originals.map(o=>[o.path,o.text]));
 require(originalText["include/linux/crc-ccitt.h"].includes("return (crc >> 8) ^ crc_ccitt_table[(crc ^ c) & 0xff];"),"Original CCITT inline differs");
 require(originalText["include/linux/crc-itu-t.h"].includes("return (crc << 8) ^ crc_itu_t_table[((crc >> 8) ^ data) & 0xff];"),"Original ITU-T inline differs");
 require(originalText["lib/crc/crc-ccitt.c"].includes("u16 const crc_ccitt_table[256] = {"),"CCITT original const spelling differs");
 require(originalText["lib/crc/crc-itu-t.c"].includes("const u16 crc_itu_t_table[256] = {"),"ITU-T original const spelling differs");
 require(a.includes("text[:text.index('#ifndef')]"),"Header notice prefix preservation differs");
 return {
  schema:"heptakernel.crc-ccitt-itu-independent-static-source-review.v1",
  status:"STATIC_REVIEW_CLEAR_UNEXECUTED",
  findings:[],
  scope:"Independent static review of three exact Git blobs against four already retained original files",
  sources:identities,original_sources:originals,evidence,
  reviewed_exports:[
   {name:"native_linux_crc_ccitt_v1",logical_parameters:["readbuf","u64","u64"],physical_words:4,effects:["read","trap"]},
   {name:"native_linux_crc_ccitt_byte_v1",logical_parameters:["u64","u64"],physical_words:2,effects:["trap"]},
   {name:"native_linux_crc_itu_t_v1",logical_parameters:["readbuf","u64","u64"],physical_words:4,effects:["read","trap"]},
   {name:"native_linux_crc_itu_t_byte_v1",logical_parameters:["u64","u64"],physical_words:2,effects:["trap"]}
  ],
  manual_static_reasoning:[
   "The reflected right-shift recurrence uses feedback 0x8408; the left-shift recurrence uses 0x1021 and a 16-bit mask after every feedback step.",
   "For the correct source, the initial/mixed state is at most 16 bits and each ITU-T pre-mask shift is at most 17 bits, so its checked shifts cannot overflow a u64.",
   "Nonempty bulk processing compares complete nbytes with the captured usize length converted to u64 before any load; zero count returns the normalized initial value first.",
   "The byte entries mask raw_crc and raw_byte at their own scalar boundary and contain no buffer or count parameter.",
   "The inspected loop has eight bit blocks plus one read and one advance block per consumed byte, fitting 12 * captured_length + 32 blocks.",
   "A conservative static count is below 130 instructions per consumed byte plus 32 setup/return instructions, within 160 * captured_length + 1024; scalar byte entries fit the 1024 instruction budget.",
   "Function signatures and effects, SSA values, edge types, CFG reachability, scalar types, read bounds and complete return types are explicitly checked by the VM source.",
   "The six planned test groups cover both complete tables, low CRC octets, five high octets, high-word carriers, exact read traces, owner canaries, refusal, 8193-byte continuation and byte/bulk composition."
  ],
  planned_test_groups:6,actual_test_groups_executed:0,
  unexecuted_boundaries:[
   "The author was not run; no generated HIA, ABI or LICENSE output was produced or validated in this review.",
   "No Python syntax/AST process, source VM, native compiler, C compiler, target library or target entry was executed.",
   "The existing imported Function builder was outside the requested three-blob review and was not re-executed.",
   "The original-C type dependency closure, compiled tables and actual ABI still require their separate future qualification.",
   "This report is a static review, not a source campaign PASS or native qualification."
  ],
  author_calls:0,python_processes:0,source_VM_calls:0,compiler_calls:0,
  original_C_calls:0,native_HIA_calls:0,library_loads:0,github_refs_moved:0
 };
}

