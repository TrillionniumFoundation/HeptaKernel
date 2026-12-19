(function makeRootFlagsEquationReview(){
// SPDX-License-Identifier: MIT
// New saved-data review. Exact integer JSON utility from the retained decoder peer.
const parseExact=function parseExactIntegerJSON(text) {
  let p=0; const fail=message=>{throw Error(message+" at "+p);};
  const ws=()=>{while(p<text.length && /[\t\r\n ]/.test(text[p])) p++;};
  function value() {
    ws(); const c=text[p];
    if(c==='"') { const begin=p++; while(p<text.length) {if(text[p]==="\\"){p+=2;continue;}if(text[p++]==='"') return JSON.parse(text.slice(begin,p));}fail("unterminated string"); }
    if(c==="{") {p++;ws();const result={};if(text[p]==="}"){p++;return result;}while(true){ws();if(text[p]!=='"')fail("object key");const k=value();if(Object.hasOwn(result,k))fail("duplicate key");ws();if(text[p++]!==":")fail("colon");Object.defineProperty(result,k,{value:value(),enumerable:true,writable:true,configurable:true});ws();const sep=text[p++];if(sep==="}")return result;if(sep!==",")fail("object comma");}}
    if(c==="[") {p++;ws();const result=[];if(text[p]==="]"){p++;return result;}while(true){result.push(value());ws();const sep=text[p++];if(sep==="]")return result;if(sep!==",")fail("array comma");}}
    for(const [word,v] of [["true",true],["false",false],["null",null]])if(text.slice(p,p+word.length)===word){p+=word.length;return v;}
    const m=/^-?(?:0|[1-9][0-9]*)/.exec(text.slice(p));if(!m)fail("integer");p+=m[0].length;if(/[.eE]/.test(text[p]||" "))fail("non-integer number");const n=BigInt(m[0]);return n>=-9007199254740991n&&n<=9007199254740991n?Number(n):n;
  }
  const result=value();ws();if(p!==text.length)fail("trailing input");return result;
};
const review=function reviewSavedFlagsEquations(input,H,parseExact){
  const need=(x,m)=>{if(!x)throw Error(m);};
  const canon=x=>Array.isArray(x)?x.map(canon):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canon(x[k])])):x;
  const same=(a,b,m)=>need(JSON.stringify(canon(a))===JSON.stringify(canon(b)),m);
  const pins={
  "object": {
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "source": {
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "method": {
    "bytes": 31147,
    "sha256": "6beab43f49415d3fec684027927f9d53f1e7343c1a3bc5cac21f630e07eeace6",
    "git_blob": "c00085d96ca32c4f384aabd3495e7a34ce00075d"
  },
  "report": {
    "bytes": 719163,
    "sha256": "f2c9f87da2aecc19860b3c238137e289c5af3633715a2ff72ca9b9d26b3ed0c8",
    "git_blob": "57e24f8a2072752974eb5a3c61941baa2e52a24c"
  },
  "decoded": {
    "bytes": 788972,
    "sha256": "4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",
    "git_blob": "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"
  },
  "execution": {
    "bytes": 4994,
    "sha256": "f9e6cc715ca9980ad416285d13cad1b0664dfe54e657e71c43186000359f8bdd",
    "git_blob": "8bc67a3aa8836bb2a4b519485386350a2b2a2910"
  },
  "stdout": {
    "bytes": 911,
    "sha256": "005b063b75fb743300df9c402b07afa3bc09bfeb9c368d00067b6edea09d426d",
    "git_blob": "b2a166060b5902db05b223134e0a4338d1ab2692"
  },
  "stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  }
};
  for(const[k,p]of Object.entries(pins))same(H.identityData(k==="object"?Uint8Array.from(input[k]):H.utf8Data(input[k])),p,"whole input "+k);
  const report=parseExact(input.report),decoded=parseExact(input.decoded),execution=JSON.parse(input.execution);
  need(report.status==="ALL_CONSUMERS_HAVE_DEFINED_FLAGS_UNDER_STATED_MODEL"&&report.complete_input_and_method_postreads_equal===true,"completed actual dataflow");
  same(report.method,pins.method,"method binding");
  same(report.inputs,{object:pins.object,source:pins.source,decoded:pins.decoded},"whole source/object/decoded inputs");
  const F=["CF","PF","AF","ZF","SF","OF"],use={setb:["CF"],setbe:["CF","ZF"],sete:["ZF"],setne:["ZF"],jb:["CF"],je:["ZF"]};
  const states=new Map(report.dataflow.states.map(s=>[s.at,s])),instructions=new Map(decoded.instructions.map(i=>[i.text_offset,i]));
  need(states.size===328&&instructions.size===328&&report.instruction_relations.length===328,"whole fixed records");
  const nodes=[],preds=new Map([...states.keys()].map(k=>[k,[]]));
  for(const i of decoded.instructions){
    const at=i.text_offset,s=states.get(at);need(s,"state for each decoded instruction");
    const bytes=Uint8Array.from(input.object.slice(64+at,64+i.next_offset));
    const raw=Array.from(bytes,x=>x.toString(16).padStart(2,"0")).join("");
    need(raw===i.raw_hex&&bytes.length===i.size,"complete original instruction bytes");
    let successors;
    if(i.mnemonic==="ret"||i.mnemonic==="ud2")successors=[];
    else if(i.mnemonic==="jmp")successors=[i.control.target];
    else if(i.mnemonic==="je"||i.mnemonic==="jb")successors=[i.next_offset,i.control.target];
    else successors=[i.next_offset];
    const transfer=["cmp","add","sub"].includes(i.mnemonic)?"arithmetic_define":["and","test"].includes(i.mnemonic)?"logical_define":["shr","shl"].includes(i.mnemonic)?"conditional_shift":i.mnemonic==="call"?"opaque_call_return":i.mnemonic==="ret"?"return_terminal":i.mnemonic==="ud2"?"trap_terminal":"preserve";
    const n={at,mnemonic:i.mnemonic,transfer,successors,flags_read:use[i.mnemonic]||[]};
    same(s.successors,successors,"derived CFG successors");
    same(s.flags_read,n.flags_read,"consumer flags");need(s.mnemonic===n.mnemonic&&s.transfer===transfer,"independent transfer class");
    for(const to of successors){need(preds.has(to),"instruction-boundary successor");preds.get(to).push(at);}
    nodes.push(n);
  }
  const reached=new Set(),queue=[70373,71924];
  while(queue.length){const at=queue.pop();if(reached.has(at))continue;reached.add(at);queue.push(...states.get(at).successors);}
  need(reached.size===328,"all graph nodes syntactically reachable");
  const events=report.dataflow.origin_events,seenEvents=new Set();
  function origin(kind,at,flag,reason,value=null){
    const k=kind+":"+at+":"+flag+":"+reason;
    same(events[k],{state:kind==="D"?"DEFINED":"UNDEFINED",at,flag,reason,constant_value:value},"independent origin definition "+k);
    seenEvents.add(k);return k;
  }
  const sorted=values=>[...new Set(values)].sort();
  let equations=0;
  for(const n of nodes){
    const s=states.get(n.at),pre=preds.get(n.at).sort((a,b)=>a-b);same(s.predecessors,pre,"all predecessors");
    need(s.reachable===true&&s.incoming_origins!==null,"reachable state");
    const expectedIn={};
    for(const f of F){
      const incoming=pre.flatMap(p=>states.get(p).outgoing_origins?.[f]||[]);
      if(n.at===70373||n.at===71924)incoming.push(origin("U","entry:"+(n.at===70373?"f38":"f39"),f,"caller_flags_not_assumed"));
      expectedIn[f]=sorted(incoming);need(expectedIn[f].length>0,"nonempty reaching set");
    }
    same(s.incoming_origins,expectedIn,"all incoming equations");equations+=6;
    let expectedOut=null;
    if(n.transfer!=="return_terminal"&&n.transfer!=="trap_terminal"){
      expectedOut={};
      for(const f of F){
        let out;
        if(n.transfer==="preserve")out=expectedIn[f];
        else if(n.transfer==="arithmetic_define")out=[origin("D",n.at,f,n.mnemonic+"_normal_flags")];
        else if(n.transfer==="opaque_call_return")out=[origin("U",n.at,f,"opaque_callee_may_clobber")];
        else if(n.transfer==="logical_define")out=[f==="AF"?origin("U",n.at,f,n.mnemonic+"_AF_undefined"):(f==="CF"||f==="OF")?origin("D",n.at,f,n.mnemonic+"_constant_zero",0):origin("D",n.at,f,n.mnemonic+"_normal_flags")];
        else {
          need(n.transfer==="conditional_shift","known effect");out=[...expectedIn[f]];
          if(f==="AF")out.push(origin("U",n.at,f,"masked_count_1_to_63_AF_undefined"));
          else if(f==="OF")out.push(origin("D",n.at,f,"masked_count_1_OF_defined"),origin("U",n.at,f,"masked_count_2_to_63_OF_undefined"));
          else out.push(origin("D",n.at,f,"masked_count_1_to_63_defined"));
        }
        expectedOut[f]=sorted(out);
      }
    }
    same(s.outgoing_origins,expectedOut,"all outgoing equations");equations+=6;
    const must=F.filter(f=>expectedIn[f].length&&expectedIn[f].every(k=>events[k]?.state==="DEFINED"));
    same(s.must_be_defined_on_entry,must,"must-defined projection");
  }
  same([...seenEvents].sort(),Object.keys(events).sort(),"complete origin dictionary");
  const consumers=nodes.filter(n=>n.flags_read.length),reviewed=[];let uses=0;
  need(consumers.length===19&&report.dataflow.consumers.length===19,"all consumers");
  for(const n of consumers){
    const saved=report.dataflow.consumers.find(c=>c.at===n.at),s=states.get(n.at);
    need(saved&&saved.reachable&&saved.status==="ALL_REQUIRED_FLAGS_DEFINED","consumer obligation");
    same(saved.required,n.flags_read,"required flags");
    need(saved.obligations.length===n.flags_read.length,"exact obligations");const origins=[];
    for(const f of n.flags_read){
      const keys=s.incoming_origins[f],ob=saved.obligations.find(o=>o.flag===f);
      need(keys.length===1&&events[keys[0]].state==="DEFINED","sole definite origin");
      const ev=events[keys[0]],writer=instructions.get(ev.at);
      need(writer&&["cmp","test"].includes(writer.mnemonic),"comparison/test writer");
      same(ob,{flag:f,origins:keys,undefined_origins:[],all_reaching_origins_defined:true},"whole saved obligation");
      origins.push({flag:f,writer:writer.text_offset,mnemonic:writer.mnemonic,origin:keys[0]});uses++;
    }
    reviewed.push({at:n.at,mnemonic:n.mnemonic,origins});
  }
  need(uses===20&&report.dataflow.violations.length===0,"all20uses");
  for(let i=0;i<nodes.length;i++){
    const n=nodes[i],r=decoded.instructions[i];
    same(report.instruction_relations[i],{at:n.at,size:r.size,raw_hex:r.raw_hex,function:n.at<71924?"f38":"f39",mnemonic:n.mnemonic,transfer:n.transfer,flags_read:n.flags_read,successors:n.successors,direct_call_target:n.mnemonic==="call"?r.control.target:null},"whole instruction relation");
  }
  const controls=report.abstract_controls;need(controls.length===9,"saved control count");
  for(const c of controls)need(c.expected_all_required_flags_defined===c.actual_all_required_flags_defined&&c.actual_all_required_flags_defined===(c.analysis.violations.length===0),"saved control outcome");
  need(execution.original_terminal.chunk_id==="12467b"&&execution.original_terminal.exit_code===0,"original terminal");
  for(const role of ["report","stdout","stderr"]){const r=execution[role];same({bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob},pins[role],"whole original "+role);}
  need(input.stderr===""&&execution.actual_invocations.new_static_dataflow_method===1,"one original call");
  const receipt=JSON.parse(input.stdout);same(receipt.summary,report.summary,"stdout summary");same(receipt.report,pins.report,"stdout report");
  return{schema:"heptakernel.ready-helper-flags-root-equation-review.v1",status:"ALL_SAVED_FIXED_POINT_EQUATIONS_AND_USES_REVIEWED",inputs:pins,complete_source_review:true,instructions:328,independent_reachability_nodes:328,per_flag_input_output_equations_checked:equations,origin_events_checked:seenEvents.size,consumers:reviewed,consumer_count:19,required_flag_uses:20,undefined_uses:0,original_execution:{chunk:"12467b",exit_code:0,producer_invocations:1},saved_abstract_controls:9,scope:{original_dataflow_replays:0,decoder_replays:0,target_calls:0,compiler_calls:0,guest_calls:0,predicate_value_equivalence:false,runtime_qualification:false},method:"Check the candidate whole-state solution against independently reconstructed transfer/union equations and both unknown entry seeds. This checks saved data; it does not rerun the original worklist solver or author method."};
};
return(input,H)=>review(input,H,parseExact);
})
