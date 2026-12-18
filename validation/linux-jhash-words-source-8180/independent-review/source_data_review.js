function independentJhashWordsSourceReview(input, identityText) {
 "use strict";
 const need=(p,m)=>{if(!p)throw Error(m);};
 const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const checks=[];
 const check=(p,m)=>{need(p,m);checks.push(m);};
 const expectedNames=["native_linux_jhash_3words","native_linux_jhash_2words","native_linux_jhash_1word"];
 const rows=input.ready.entries;
 for(const row of rows){const raw=input.files[row.path];need(typeof raw==="string","complete input "+row.path);check(same(identityText(raw),{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob}),"whole file identity "+row.path);}
 const source=input.files["src/linux_jhash_words.hepta.in"],ref=input.files["tests/linux_jhash_words_reference.h"];
 const abi=JSON.parse(input.files["compatibility/linux-jhash-words-abi.json"]);
 const relation=JSON.parse(input.files["validation/linux-jhash-words-source-8180/source-relation.json"]);
 check(source===relation.new_public_and_seeded_prefix+relation.reused_complete_helpers.renamed,"whole candidate reconstructs from prefix and complete helpers");
 const helpers=relation.reused_complete_helpers;
 check(input.parent.slice(helpers.offset,helpers.offset+helpers.bytes)===helpers.original,"complete original helpers occur at original offset");
 let renamed=helpers.original;
 for(const [before,after] of helpers.renames)renamed=renamed.split(before).join(after);
 check(renamed===helpers.renamed,"two exact private-name substitutions forward");
 for(const [before,after] of [...helpers.renames].reverse())renamed=renamed.split(after).join(before);
 check(renamed===helpers.original,"two exact private-name substitutions inverse");
 check(same(identityText(helpers.original),helpers.original_identity)&&same(identityText(helpers.renamed),helpers.candidate_identity),"complete helper identities");
 const fragment=relation.verbatim_Linux_word_fragment;
 check(input.linux.slice(fragment.offset,fragment.offset+fragment.bytes)===fragment.text,"whole four-function Linux fragment at fixed offset");
 const fid=identityText(fragment.text);
 check(fid.bytes===fragment.bytes&&fid.sha256===fragment.sha256&&fid.git_blob===fragment.git_blob,"complete Linux fragment three identities");
 check(ref.split(fragment.text).length===2,"reference has complete unchanged Linux fragment once");
 check(ref.includes('#include "linux_jhash2_reference.h"'),"reference includes exact existing adapter");
 check(identityText(input.included_reference).git_blob===relation.included_reference.git_blob,"included reference full bytes");
 const parts=[...source.matchAll(/^fn ([A-Za-z0-9_]+)\(([^)]*)\) -> \((u32|u64)\) effects\(trap\) entry\(start\)\n([\s\S]*?)^end\n/gm)];
 check(parts.length===6,"six complete trap-effect HIA function definitions");
 const fns={};
 for(const m of parts){need(!fns[m[1]],"unique function");fns[m[1]]={name:m[1],args:m[2].split(",").filter(Boolean).map(x=>x.split(":")),result:m[3],body:m[4],raw:m[0]};}
 const exportLine=source.match(/^exports\(([^)]+)\)$/m);
 check(exportLine&&same(exportLine[1].split(","),expectedNames),"exact public export order");
 check(!/^imports\(/m.test(source)&&!/buf\.|loan\.|load|store|allocate/.test(source),"no imports, borrowed resources, loads, stores or allocation");
 check((source.match(/^block /gm)||[]).length===6,"six blocks");
 check((source.match(/^  [A-Za-z0-9_]+:(?:u32|u64) = /gm)||[]).length===57,"57 typed source operations");
 check((source.match(/ = call\(/g)||[]).length===11,"eleven private source calls");
 const formulas={},types={},counts={};
 for(const [name,fn] of Object.entries(fns)){
  const env={},typed={};for(const [v,t]of fn.args){need(!env[v],"unique parameter");env[v]=["v",v];typed[v]=t;}
  const ops=[];let result=null;
  const lines=fn.body.trimEnd().split("\n");
  check(lines[0]===`block start(${fn.args.map(x=>x.join(":")).join(",")})`,"entry arguments exactly match "+name);
  for(const line of lines.slice(1)){
   if(line.startsWith("  ret(")){const v=line.slice(6,-1);need(env[v],"defined return");result=env[v];need(typed[v]===fn.result,"return type");continue;}
   const m=line.match(/^  ([A-Za-z0-9_]+):(u32|u64) = ([a-z0-9.]+)\(([^)]*)\)(?: (\{.*\}))?$/);
   need(m,"complete typed instruction "+name);
   const [,v,t,op,argtext,json]=m, args=argtext?argtext.split(","):[], attr=json?JSON.parse(json):{};
   need(!env[v],"SSA unique within function");for(const x of args)need(env[x],"all instruction operands defined");
   let e;
   if(op==="const"){need(args.length===0&&Number.isInteger(attr.value)&&attr.value>=0&&attr.value<=0xffffffff,"valid u32 literal");e=["c",attr.value];}
   else if(op==="call"){need(fns[attr.function],"call is private defined");need(args.length===fns[attr.function].args.length,"call arity");args.forEach((x,i)=>need(typed[x]===fns[attr.function].args[i][1],"call argument type"));need(t===fns[attr.function].result,"call result type");e=["call",attr.function,...args.map(x=>env[x])];}
   else {need(["int.add.wrap","int.sub.wrap","bit.xor","bit.or","int.cast","int.shl.checked","int.shr.checked"].includes(op),"closed opcode set");if(op==="int.cast")need(args.length===1&&attr.mode==="wrap","exact cast mode");else need(args.length===2&&args.every(x=>typed[x]===t),"same-width typed operation");e=[op,...args.map(x=>env[x])];}
   env[v]=e;typed[v]=t;ops.push({v,t,op,args,attr});
  }
  need(result,"return exists");formulas[name]=result;types[name]=typed;counts[name]=ops.length;
 }
 const seeded="linux_jhash_words_seeded_final",final="linux_jhash_words_final",rotate="linux_jhash_words_rotate32";
 const V=x=>["v",x],C=x=>["c",x],add=(x,y)=>["int.add.wrap",x,y],sub=(x,y)=>["int.sub.wrap",x,y],xor=(x,y)=>["bit.xor",x,y],rot=(x,k)=>["call",rotate,x,C(k)];
 const init=N=>add(add(V("seed"),C(0xdeadbeef)),C(4*N));
 for(const N of [3,2,1]){
  const name=expectedNames[3-N],words=[V("a"),N>=2?V("b"):C(0),N===3?V("c"):C(0)];
  check(same(formulas[name],["call",seeded,...words,init(N)]),"public "+N+"-word exact seed/magic/length/zero formula");
  check(same(fns[name].args.map(x=>x[1]),Array(N+1).fill("u32"))&&fns[name].result==="u32","public "+N+"-word all-u32 signature");
 }
 check(same(formulas[seeded],["call",final,add(V("a"),V("initial")),add(V("b"),V("initial")),add(V("c"),V("initial"))]),"seeded helper adds same initial to all three u32 lanes");
 const state={a:V("a"),b:V("b"),c:V("c")};
 const schedule=[["c","b",14],["a","c",11],["b","a",25],["c","b",16],["a","c",4],["b","a",14],["c","b",24]];
 for(const [dst,src,k]of schedule)state[dst]=sub(xor(state[dst],state[src]),rot(state[src],k));
 check(same(formulas[final],state.c),"complete seven Linux final steps match symbolic data dependency graph");
 check(schedule.every(x=>x[2]>=1&&x[2]<=31&&32-x[2]>=1&&32-x[2]<=31),"all checked rotate widths in range");
 const max=(1n<<32n)-1n;
 check((max<<25n)<(1n<<57n)&&(max<<25n)<(1n<<64n),"all widened left-shift intermediates below 2^57");
 const out=new Uint8Array(992),dv=new DataView(out.buffer);
 const put=(p,v)=>dv.setBigUint64(p,BigInt(v),true);
 for(let i=0;i<8;i++)out[i]="HIALVW01".charCodeAt(i);
 put(8,1);put(16,3);put(24,320);
 for(let i=0;i<3;i++){
  const p=32+320*i,name=expectedNames[i],arity=4-i;
  put(p,2);put(p+8,name.length);put(p+16,arity);put(p+24,3);put(p+32,8);
  for(let j=0;j<arity;j++)put(p+40+8*j,3);
  for(let j=0;j<name.length;j++)out[p+168+j]=name.charCodeAt(j);
  put(p+296,2+i);put(p+304,0);put(p+312,1);
 }
 const hex=Array.from(out,x=>x.toString(16).padStart(2,"0")).join("")+"\n";
 check(hex===input.files["validation/linux-jhash-words-source-8180/expected-metadata.hex"],"independent full 992-byte metadata construction equals frozen hex");
 check(same(abi.exports,expectedNames.map((name,i)=>({name,parameters:Array(4-i).fill(3),result:3,effects:8,call_sites:0,contract:1,symbol_index:2+i}))),"ABI exact signatures and export symbols 2,3,4");
 check(abi.actual_executions.HIA_compiler===0&&abi.actual_executions.GCC===0&&abi.actual_executions.native===0&&abi.actual_executions.guest===0,"SOURCE_ONLY remains unqualified by execution");
 return {schema:"heptakernel.jhash-words-independent-source-data-check.v1",status:"STATIC_SOURCE_AND_FULL_BYTE_RELATIONS_PASS",
  checks,source:identityText(source),reference:identityText(ref),ABI:identityText(input.files["compatibility/linux-jhash-words-abi.json"]),
  parent_HIA:identityText(input.parent),upstream_Linux:identityText(input.linux),included_reference:identityText(input.included_reference),
  full_reference_fragment:fid,helper_inverse:true,metadata_hex:identityText(hex),
  formula_model:"Symbolic u32 expression data only; seven-step schedule derived from complete pinned Linux macro. No HIA instruction, compiler, C, native image or candidate helper was executed.",
  function_operation_counts:counts,functions:6,blocks:6,typed_operations:57,private_calls:11,imports:0,
  public_input_domain:"All u32 values for every scalar word and seed. All state arithmetic wraps before each rotate.",
  rotate_maximum_left_intermediate:(max<<25n).toString(),rotations:schedule.map(x=>x[2]),
  limitations:["No fixed-word native fixture exists in this source packet.","Expected metadata and ABI carrier remain unobserved until the new object is compiled.","Original jhash2 native success is not attributed as execution of the new component.","No kernel, guest, or ordinary-library integration claim."],
  subject_calls:{HIA_compiler:0,GCC:0,native:0,guest:0},refs_moved:false};
}
