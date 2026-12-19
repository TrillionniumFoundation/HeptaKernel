// SPDX-License-Identifier: GPL-2.0-only
// Pure JS source/identity relations only; never executes Python input text.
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

function helperDefinitions(source) {
  const lines=source.split("\n"),result={};
  for(let i=0;i<lines.length;i++){
    const m=/^def ([A-Za-z_][A-Za-z_0-9]*)\(/.exec(lines[i]);
    if(!m) continue;
    let end=i+1;
    while(end<lines.length && (lines[end]==="" || /^[ \t]/.test(lines[end]))) end++;
    const body=lines.slice(i,end).join("\n").replace(/\n+$/,"")+"\n";
    if(result[m[1]]) throw Error("duplicate top-level function");
    result[m[1]]=body;
  }
  return result;
}
function reviewReadyHelperSource(baseline,candidate,edits,tests,testPins) {
  const checks=[];
  function require(ok,label){checks.push({label,pass:Boolean(ok)});if(!ok) throw Error(label);}
  const bodyId=s=>({bytes:utf8(s).length,sha256:sha256Text(s)});
  require(sha256Text("")==="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","SHA256 empty vector");
  require(utf8(baseline).length===13550 && sha256Text(baseline)==="ee9def88f56d070a78906f7d33eb2e4300db392db6de38024cace1124ee22509","fixed whole baseline source");
  require(utf8(candidate).length===18475 && sha256Text(candidate)==="631e6339eb17b033b5a3ed645bd13c36de8049d1b4604e587ede42e4b0c54d18","fixed whole candidate source");
  require(edits.length===3,"three exact edits");
  let forward=baseline;
  for(let i=0;i<edits.length;i++){
    const e=edits[i];require(forward.split(e.before).length===2,"forward edit unique "+i);
    forward=forward.replace(e.before,e.after);
  }
  require(forward===candidate,"complete forward source equality");
  let inverse=candidate;
  for(let i=edits.length-1;i>=0;i--){
    const e=edits[i];require(inverse.split(e.after).length===2,"inverse edit unique "+i);
    inverse=inverse.replace(e.after,e.before);
  }
  require(inverse===baseline,"complete inverse source equality");
  const oldDefs=helperDefinitions(baseline),newDefs=helperDefinitions(candidate);
  const oldNames=["require","functions","call_targets","rename_function","module_header","_pin","_module","_mapped_body","ready_composition"];
  const newNames=["_plain_module","_inherit","_secondary_roles"];
  require(JSON.stringify(Object.keys(oldDefs).sort())===JSON.stringify(oldNames.slice().sort()),"baseline complete top-level definition set");
  require(JSON.stringify(Object.keys(newDefs).sort())===JSON.stringify([...oldNames,...newNames].sort()),"candidate complete top-level definition set");
  const identities=[];
  for(const name of oldNames.filter(n=>n!=="ready_composition")){
    require(oldDefs[name]===newDefs[name],"whole original definition unchanged "+name);
    identities.push({name,...bodyId(oldDefs[name]),representation:"complete definition excluding separator blank lines"});
  }
  const call="    _secondary_roles(sources,cores,parsed,shared_selector,shared_provider)\n\n";
  require(newDefs.ready_composition.split(call).length===2,"one new internal source validator call");
  require(newDefs.ready_composition.replace(call,"")===oldDefs.ready_composition,"ready_composition otherwise exact original body");
  require(JSON.stringify(candidate.match(/^import .+$/gm))===JSON.stringify(["import hashlib","import re"]),"only existing standard-library imports");
  require((candidate.match(/^from .+$/gm)||[]).join("\n")==="from __future__ import annotations","future directive unchanged");
  require(!/\b(?:open|exec|eval|compile|__import__)\s*\(|\b(?:subprocess|ctypes|runpy|importlib|socket)\b/.test(candidate),"lexical absence of file/process/dynamic-loader calls");
  require(Object.keys(tests).length===9 && Object.keys(testPins).length===9,"nine unchanged composer source inputs");
  const testRows=[];
  for(const path of Object.keys(tests).sort()){
    const id=bodyId(tests[path]),pin=testPins[path];
    require(Boolean(pin)&&id.bytes===pin.bytes&&id.sha256===pin.sha256,"whole unchanged test input "+path);
    testRows.push({path,...id,git_blob:pin.git_blob});
  }
  return {
    schema:"heptakernel.ready-secondary-helper-exact-source-relations.v1",
    status:"PURE_JS_EXACT_SOURCE_RELATIONS_PASS_HELPER_NOT_EXECUTED",
    baseline:{...bodyId(baseline),git_blob:"94c0313349b74024d8c880d281aba011f201f8e5"},
    candidate:{...bodyId(candidate),git_blob:"61fd56f663db8070446e30f72b422f32931f6d01"},
    checks,check_count:checks.length,unchanged_complete_functions:identities,
    unchanged_composer_tests:testRows,precise_edits:edits,
    original_public_API_and_return_shape_preserved:true,
    original_tests_modified_or_executed:false,
    qualification:{
      Python_AST_or_helper_execution:false,
      actual_new_nine_source_data_controls:false,
      new_object_expectations_bound:false,
      runtime_or_scheduler_qualification:false,
      source_definition_slicing:"lexical complete-body comparison, not a Python AST parse",
      full_forward_inverse_equality:true
    }
  };
}
