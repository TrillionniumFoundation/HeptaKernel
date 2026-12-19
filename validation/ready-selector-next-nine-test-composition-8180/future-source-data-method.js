// SPDX-License-Identifier: GPL-2.0-only
// New pure source/data relationships in JavaScript; no Python or HIA execution.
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

function sourceModule(raw,label) {
  if(typeof raw!=="string" || !raw.endsWith("\n") || /\r|[^\x00-\x7f]/.test(raw)) throw Error(label+" source format");
  const declarations=[...raw.matchAll(/^fn (f[0-9]+)\(/gm)];
  if(!declarations.length) throw Error(label+" no functions");
  const prefix=raw.slice(0,declarations[0].index);
  if(!/^hia-asm\.v1 [^\n]+\nexports\(f[0-9]+(?:,f[0-9]+)*\)\n$/.test(prefix)) throw Error(label+" preamble");
  const names=[],bodies={},calls={};
  for(let i=0;i<declarations.length;i++){
    const name=declarations[i][1],body=raw.slice(declarations[i].index,i+1<declarations.length?declarations[i+1].index:raw.length);
    if(bodies[name] || !body.endsWith("end\n") || (body.match(/^end$/gm)||[]).length!==1) throw Error(label+" complete definition");
    const targets=[...body.matchAll(/\{"function":"(f[0-9]+)"\}/g)].map(x=>x[1]);
    if((body.match(/\{"function":/g)||[]).length!==targets.length ||
       body.split("\n").filter(l=>l.includes(" = call(")).length!==targets.length) throw Error(label+" complete call fields");
    names.push(name);bodies[name]=body;calls[name]=targets;
  }
  if(prefix+names.map(n=>bodies[n]).join("")!==raw) throw Error(label+" whole partition");
  for(const name of names) for(const target of calls[name]) if(!bodies[target]) throw Error(label+" unresolved call");
  return {raw,prefix,names,bodies,calls,exports:prefix.split("\n")[1].slice(8,-1).split(",")};
}
function renameDefinition(body,oldName,newName,mapping) {
  const prefix="fn "+oldName+"(";
  if(!body.startsWith(prefix)) throw Error("wrong declaration origin");
  let value="fn "+newName+"("+body.slice(prefix.length);
  value=value.replace(/\{"function":"(f[0-9]+)"\}/g,(whole,name)=>{
    if(!Object.hasOwn(mapping,name)) throw Error("unmapped function reference "+name);
    return '{"function":"'+mapping[name]+'"}';
  });
  return value;
}
function remapDefinitions(module,order,mapping) {
  return order.map(name=>{
    if(!module.bodies[name]||!Object.hasOwn(mapping,name)) throw Error("incomplete declarations");
    return renameDefinition(module.bodies[name],name,mapping[name],mapping);
  }).join("");
}
function identityRename(module,overrides={}) {
  return Object.assign(Object.fromEntries(module.names.map(n=>[n,n])),overrides);
}
function checkSecondaryTextInputs(control,current,future,manifest,testMaps,helper) {
  const checks=[],relations=[],prefixes=[];
  function check(ok,label){checks.push({label,pass:Boolean(ok)});if(!ok)throw Error(label);}
  function id(raw){return {bytes:utf8(raw).length,sha256:sha256Text(raw)};}
  check(sha256Text(helper)==="631e6339eb17b033b5a3ed645bd13c36de8049d1b4604e587ede42e4b0c54d18","frozen new helper source");
  check(Object.keys(current).length===26 && Object.keys(future).length===26,"26 complete source inputs");
  const selected=new Map(manifest.modules.map(m=>[m.path,m]));
  check(selected.size===9 && manifest.total_source_bytes===554172,"nine original candidate manifest entries");
  for(const path of Object.keys(current).sort()){
    const before=id(current[path].content),after=id(future[path].content),pin=control.current[path],expected=control.future[path];
    check(before.bytes===pin.bytes&&before.sha256===pin.sha256&&current[path].git_blob===pin.git_blob,"current whole source "+path);
    check(after.bytes===expected.bytes&&after.sha256===expected.sha256&&future[path].git_blob===expected.git_blob,"future whole source "+path);
    if(selected.has(path)){
      const item=selected.get(path);
      check(item.bytes===after.bytes&&item.sha256===after.sha256&&item.git_blob===expected.git_blob,"candidate manifest whole source "+path);
    }else check(current[path].content===future[path].content,"unselected source unchanged "+path);
  }
  const rolePaths={};
  for(const [test,roles] of Object.entries(testMaps)){
    check(Object.keys(roles).length>=14 && Object.keys(roles).length<=25,"bounded complete role map "+test);
    for(const [role,path] of Object.entries(roles)){
      check(future[path]!==undefined,"role source exists "+test+" "+role);
      if(rolePaths[role] && rolePaths[role]!==path)throw Error("inconsistent role path");
      rolePaths[role]=path;
    }
  }
  rolePaths.stack_bounded_dispatch="src/x86_native_stack_bounded_dispatch.hepta";
  const dictionaryStart=helper.indexOf("EXPECTED_ORDERS = {\n")+"EXPECTED_ORDERS = ".length;
  const dictionaryEnd=helper.indexOf("\n}\n",dictionaryStart)+2;
  check(dictionaryStart>0&&dictionaryEnd>dictionaryStart,"JSON-compatible literal order dictionary extent");
  const orders=JSON.parse(helper.slice(dictionaryStart,dictionaryEnd));
  const parsed={},cores={};
  const leaves=["exchange","block","idle"];
  const derived={policy:2,reserved:2,dispatch_compose:22,terminal_dispatch:22,failstop:22,restore_select:22,frame_content:22,stack_bounded_dispatch:22};
  const secondary=["idle_comp","reserved_comp","rollback_compose"];
  const header="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n";
  const prefix=header+"exports(f0)\n";
  function paired(role,pair) {
    const module=sourceModule(future[rolePaths[role]].content,role);
    check(module.prefix.startsWith(header),"paired profile "+role);
    check(JSON.stringify(module.names)===JSON.stringify(orders[role].concat(pair)),"complete private suffix order "+role);
    check(JSON.stringify(module.exports.sort())===JSON.stringify(role==="exchange"?["f0","f1"]:["f0"]),"public exports "+role);
    const suffix=pair.map(n=>module.bodies[n]).join("");
    check(module.raw.endsWith(suffix),"whole suffix extent "+role);
    parsed[role]=module;cores[role]=module.raw.slice(0,-suffix.length);
    return module;
  }
  for(const role of leaves)paired(role,["f2","f3"]);
  const canonical=parsed.exchange.bodies.f2+parsed.exchange.bodies.f3;
  check(canonical.length===2718&&sha256Text(canonical)==="690340fe90a902249e44092a067ce397e51e4d4c35af274929362456c9fc432b","complete canonical selector/provider pair");
  const sharedSelector=renameDefinition(parsed.exchange.bodies.f2,"f2","f38",{f3:"f39"});
  const sharedProvider=renameDefinition(parsed.exchange.bodies.f3,"f3","f39",{});
  const shared=sharedSelector+sharedProvider;
  for(const role of leaves){
    const m=parsed[role];
    check(m.bodies.f2+m.bodies.f3===canonical,"full base canonical pair "+role);
    check(m.bodies.f1.length===2057&&sha256Text(m.bodies.f1)==="c4bacf1783f044d99bfe47a167313d2aa94c4c324bed663e5411d9005fdd5d6f","full original selector "+role);
    check(JSON.stringify(m.calls.f0)==='["f2"]',"base caller uses selected pair "+role);
  }
  for(const role of [...Object.keys(derived),...secondary]){
    const m=paired(role,["f38","f39"]);
    check(m.bodies.f38+m.bodies.f39===shared,"full shared canonical pair "+role);
  }
  function inherit(sourceRole,targetRole,order,mapping,label) {
    const a=parsed[sourceRole],b=parsed[targetRole];
    const expected=remapDefinitions(a,order,mapping);
    const actual=order.map(n=>b.bodies[mapping[n]]).join("");
    check(actual===expected,label);
    relations.push({source:sourceRole,target:targetRole,functions:order.length,complete_bytes:actual.length,sha256:sha256Text(actual),mapping});
  }
  for(const [role,start] of Object.entries(derived)){
    for(let i=0;i<leaves.length;i++){
      const mapping={f0:"f"+(start+2*i),f1:"f"+(start+2*i+1),f2:"f38",f3:"f39"};
      inherit(leaves[i],role,orders[leaves[i]],mapping,"complete primary inheritance "+leaves[i]+" -> "+role);
    }
  }
  check(parsed.idle_comp.bodies.f1===parsed.exchange.bodies.f1,"idle-comp old selector exact");
  check(JSON.stringify(parsed.idle_comp.calls.f0)==='["f38"]',"idle-comp call target once");
  parsed.compensation=sourceModule(future[rolePaths.compensation].content,"compensation");
  parsed.guarded_reverse=sourceModule(future[rolePaths.guarded_reverse].content,"guarded_reverse");
  check(JSON.stringify(parsed.compensation.names)==='["f0"]'&&JSON.stringify(parsed.compensation.exports)==='["f0"]',"complete ordinary compensation parent");
  check(JSON.stringify(parsed.guarded_reverse.names)==='["f2","f3","f4","f1","f6","f7","f8","f0"]'&&JSON.stringify(parsed.guarded_reverse.exports)==='["f0"]',"complete guarded reverse parent");
  inherit("compensation","reserved_comp",["f0"],{f0:"f2"},"whole ordinary compensation -> reserved");
  inherit("idle_comp","reserved_comp",orders.idle_comp,{f0:"f4",f1:"f5",f38:"f38",f39:"f39"},"whole idle compensation -> reserved");
  check(JSON.stringify(parsed.reserved_comp.calls.f0)==='["f38","f2","f4"]',"reserved public call sequence");
  inherit("guarded_reverse","rollback_compose",parsed.guarded_reverse.names,identityRename(parsed.guarded_reverse,{f0:"f9"}),"whole guarded reverse -> rollback");
  inherit("reserved_comp","rollback_compose",orders.reserved_comp,{f0:"f10",f2:"f11",f4:"f12",f5:"f13",f38:"f38",f39:"f39"},"whole reserved compensation -> rollback");
  check(JSON.stringify(parsed.dispatch_compose.calls.f31)==='["f38"]',"new dispatch selected-check call once");
  for(const [role,start] of Object.entries(derived)){
    if(start!==22)continue;
    inherit("rollback_compose",role,orders.rollback_compose,identityRename(parsed.rollback_compose,{f0:"f17"}),"whole rollback -> "+role);
    check(parsed[role].bodies.f31===parsed.dispatch_compose.bodies.f31,"whole selected-check prototype "+role);
  }
  for(const [role,path] of Object.entries(rolePaths))if(!cores[role])cores[role]=future[path].content;
  let policyPrefix=prefix;
  for(let i=0;i<leaves.length;i++)policyPrefix+=remapDefinitions(parsed[leaves[i]],orders[leaves[i]],{f0:"f"+(2+2*i),f1:"f"+(3+2*i),f2:"f38",f3:"f39"});
  check(cores.policy.startsWith(policyPrefix+"fn f0("),"complete policy source prefix");
  check(cores.reserved.startsWith(policyPrefix+"fn f0("),"complete reserved source prefix");
  const plus20={f38:"f38",f39:"f39"};
  for(const name of orders.reserved)plus20[name]="f"+(+name.slice(1)+20);
  const reservedPrefix=remapDefinitions(parsed.reserved,orders.reserved,plus20);
  const bodyOnly=raw=>raw.split("\n").slice(2).join("\n");
  const count=(s,x)=>s.split(x).length-1;
  function replaceOnce(s,before,after,label){
    check(count(s,before)===1,label+" unique fragment");
    return s.replace(before,after);
  }
  const tokens=(s,mapping)=>s.replace(/\bf[0-9]+\b/g,name=>Object.hasOwn(mapping,name)?mapping[name]:name);
  let prefix1=prefix;
  prefix1+=tokens(cores.handoff.slice(cores.handoff.indexOf("fn f0("),cores.handoff.indexOf("fn f3(")),{f0:"f2",f1:"f3",f2:"f4"});
  prefix1+=tokens(bodyOnly(cores.dispatch),{f0:"f1"});
  const prefix2=prefix+tokens(bodyOnly(cores.compose),{f0:"f6"})+
                tokens(bodyOnly(cores.guard),{f0:"f7"});
  const prefix3=prefix+tokens(bodyOnly(cores.guarded_reverse),{f0:"f9"})+
                tokens(bodyOnly(cores.reserved_comp),{f0:"f10",f2:"f11",f4:"f12",f5:"f13"});
  const forwardPrefix=cores.guarded_reverse.slice(0,cores.guarded_reverse.indexOf("fn f0("))+
                      tokens(bodyOnly(cores.owner),{f0:"f15"});
  const rp=cores.rollback_compose,fp=cores.forward_compose;
  let dispatchPrefix=rp.slice(0,rp.indexOf("fn f0("))+tokens(rp.slice(rp.indexOf("fn f0(")),{f0:"f17"});
  dispatchPrefix+=fp.slice(fp.indexOf("fn f15("),fp.indexOf("fn f0("))+
                  tokens(fp.slice(fp.indexOf("fn f0(")),{f0:"f16"})+reservedPrefix;
  const inherited=replaceOnce(cores.dispatch_compose,"fn f0(packed:","fn f32(packed:","dispatch public-entry projection");
  const schedule=cores.schedule;
  const ack=replaceOnce(schedule.slice(schedule.indexOf("fn f4("),schedule.indexOf("fn f5(")),
                        "fn f4(","fn f33(","acknowledgement declaration projection");
  const terminalPrefix=inherited+ack+"fn f0(";
  const failstopPrefix=replaceOnce(cores.terminal_dispatch,"fn f0(packed:","fn f34(packed:","terminal public-entry projection")+"fn f0(";
  const restorePrefix=replaceOnce(cores.failstop,"fn f0(packed:","fn f35(packed:","failstop public-entry projection")+"fn f0(";
  let contentParent=cores.restore_select;
  const contentEdits=[
    ["  branch valid live(vo,vp,vt,vi,vf) fatal()","  branch valid live(vo,vp,vt,vi,vf,vh) fatal()"],
    ["block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64)","block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64,lh:u64)"],
    ["  branch safe chosen(lf,slot) fatal()","  branch safe chosen(lf,slot,lh) fatal()"],
    ["block chosen(checkedframe:u64,checkedslot:u64)\n  ret(checkedframe)",
     'block chosen(checkedframe:u64,checkedslot:u64,checkedtop:u64)\n  admitted:u64 = call(checkedframe,checkedtop) {"function":"f36"}\n  contentzero:u64 = const() {"value":0}\n  contentok:bool = compare.eq(admitted,contentzero)\n  branch contentok content_return(checkedframe) fatal()\nblock content_return(finalframe:u64)\n  ret(finalframe)']
  ];
  for(let i=0;i<contentEdits.length;i++)contentParent=replaceOnce(contentParent,...contentEdits[i],"retained frame-content data relation "+i);
  for(const [test,roles] of Object.entries(testMaps)){
    const result={test,source_roles:Object.keys(roles).length,checks:[]};
    function record(ok,label){check(ok,test+" "+label);result.checks.push(label);}
    record(cores.policy.startsWith(policyPrefix),"policy inherited prefix");
    record(cores.policy.slice(policyPrefix.length).startsWith("fn f0("),"policy public-tail boundary");
    if(roles.reserved)record(future[roles.reserved].content.startsWith(policyPrefix),"later full reserved source prefix");
    if(roles.compose)record(cores.compose.startsWith(prefix1)&&cores.compose.slice(prefix1.length).startsWith("fn f0("),"bounded frame composition prefix/tail");
    if(roles.guarded_reverse)record(cores.guarded_reverse.startsWith(prefix2),"guarded reverse prefix");
    if(roles.rollback_compose)record(cores.rollback_compose.startsWith(prefix3),"rollback composition prefix");
    if(roles.forward_compose)record(cores.forward_compose.startsWith(forwardPrefix),"forward composition prefix");
    if(roles.dispatch_compose)record(cores.dispatch_compose.startsWith(dispatchPrefix),"dispatch composition prefix");
    if(roles.terminal_dispatch)record(cores.terminal_dispatch.startsWith(terminalPrefix),"terminal inherited prefix");
    if(roles.failstop)record(cores.failstop.startsWith(failstopPrefix),"failstop inherited prefix");
    if(roles.restore_select)record(cores.restore_select.startsWith(restorePrefix),"restore inherited prefix");
    if(roles.frame_content){
      const split=contentParent.indexOf("fn f0(packed:"),end=cores.frame_content.indexOf("fn f0(packed:");
      record(split>0&&end>split&&cores.frame_content.slice(0,split)===contentParent.slice(0,split),"frame content complete parent prefix");
      record(cores.frame_content.slice(split,end).startsWith("fn f36("),"frame content helper boundary");
      record(cores.frame_content.slice(end)===contentParent.slice(split),"frame content complete transformed tail");
    }
    prefixes.push(result);
  }
  const stack=future[rolePaths.stack_bounded_dispatch].content;
  const frame=future[rolePaths.frame_content].content;
  const stackHead=stack.indexOf("fn f37("),frameHead=frame.indexOf("fn f34(");
  check(stackHead>0&&frameHead>0&&stack.slice(0,stackHead)===frame.slice(0,frameHead),"unchanged stack source prefix assertion on new sources");
  const s36=stack.indexOf("fn f36("),s0=stack.indexOf("fn f0(packed:");
  const f36=frame.indexOf("fn f36("),f0=frame.indexOf("fn f0(packed:");
  check(s36>=0&&s0>s36&&f36>=0&&f0>f36&&stack.slice(s36,s0)===frame.slice(f36,f0),"unchanged stack source f36 interval assertion on new sources");
  return {
    schema:"heptakernel.ready-secondary-helper-new-source-data-relations.v1",
    status:"PURE_JS_NEW_SOURCE_RELATIONS_AND_EXISTING_PREFIX_REQUIREMENTS_PASS",
    source_snapshot:control.source_snapshot,current_sources:control.current,future_sources:control.future,
    candidate_manifest:control.candidate_manifest,helper:control.helper,
    whole_function_inheritance_relations:relations,
    inheritance_relation_count:relations.length,
    complete_inherited_functions:relations.reduce((n,r)=>n+r.functions,0),
    paired_source_roles:Object.keys(orders).length,
    composer_input_sets:prefixes,
    unchanged_nine_composer_input_sets_verified:prefixes.length,
    unchanged_stack_source_assertions_verified:2,
    checks,check_count:checks.length,
    Python_AST_or_helper_execution:false,old_test_or_method_execution:false,
    compiler_or_native_or_guest_execution:false,
    new_object_expectations_bound:false,new_machine_stack_bound_qualified:false,
    qualification:"JavaScript checks complete source/data relations. The Python helper and new objects were not run; runtime qualification remains HOLD.",
  };
}
