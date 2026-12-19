function verifyGatePolicyData(source, policyText, lockText, H) {
  const checks=[],controls=[];
  const need=(ok,label)=>{if(!ok)throw Error(label);};
  const record=(ok,label)=>{need(ok,label);checks.push(label);};
  const P=JSON.parse(policyText),lock=JSON.parse(lockText);
  const embedded=/POLICY = json\.loads\(r'''([\s\S]*?)'''\)/.exec(source);
  record(!!embedded&&JSON.stringify(JSON.parse(embedded[1]))===JSON.stringify(P),"complete embedded policy matches retained JSON");
  record(P.object.bytes===151384&&P.shared.bytes===160552,"fixed original gate file sizes");
  record(P.object.sha256===lock.object_sha256&&P.complete_text_sha256===lock.text_sha256,"fixed original object/text lock identities");
  record(P.shared.sha256==="f37cc4762e77f1cd573f29a271c4a30e39b1305d306052e22e42223df52f0723","fixed original shared identity");
  record(P.source_only&&P.actual_gate_binary_parsed===false&&P.actual_gate_loaded===false&&P.gate_calls===0,"source-only policy cannot claim observed original profile");
  const imports=source.split("\n").filter(line=>/^(?:from|import) /.test(line));
  record(JSON.stringify(imports)===JSON.stringify(["from __future__ import annotations","import argparse","import hashlib","import json","import os","from pathlib import Path","import stat","import struct","import sys"]),"exact standard-library import surface");
  record(!/\b(?:Popen|CDLL|PyDLL|__import__|os\.system|os\.exec\w*)\s*\(/.test(source),"no native/process loading call syntax");
  for(const name of ["parse_elf","symbol_table","verify_mappings","check_hash_tables","dynamic_profile","inspect_original_gate","read_regular","write_data","main"])
    record((source.match(new RegExp("^def "+name+"\\(","gm"))||[]).length===1,"single source function "+name);
  const allowed=new Set(Object.keys(P.allowed_dynamic_tags).map(Number));
  function admit(entries){
    need(Array.isArray(entries)&&entries.length>0&&entries.length<=256,"bounded entries");
    const tags=new Map();let ended=false;
    for(const [tag,value]of entries){
      need(Number.isSafeInteger(tag)&&Number.isSafeInteger(value)&&value>=0,"integer pair");
      if(ended){need(tag===0&&value===0,"post-null bytes");continue;}
      if(tag===0){need(value===0,"null payload");ended=true;continue;}
      need(allowed.has(tag)&&!tags.has(tag),"known unique dynamic tag");tags.set(tag,value);
    }
    need(ended&&[5,6,10,11].every(t=>tags.has(t)),"complete terminated descriptors");
    need(tags.get(5)===0x2000&&tags.get(10)===4&&tags.get(6)===0x3000&&tags.get(11)===24,"exact fixture descriptor binding");
    const flags=tags.get(30)||0,flags1=tags.get(0x6ffffffb)||0;
    need((BigInt(flags)&~BigInt(P.allowed_DT_FLAGS_bits))===0n&&(BigInt(flags1)&~BigInt(P.allowed_DT_FLAGS_1_bits))===0n,"dynamic flag masks");
    need(!tags.has(16)||tags.get(16)===0,"symbolic marker");
    need(!tags.has(24)||tags.get(24)===0,"bind-now marker");
    need(tags.has(16)||(flags&2)!==0,"symbolic binding");
    need(tags.has(4)||tags.has(0x6ffffef5),"known hash descriptor");
    return true;
  }
  const base=[[5,0x2000],[10,4],[6,0x3000],[11,24],[4,0x4000],[16,0],[0,0]];
  const copy=()=>base.map(row=>row.slice());
  function control(label,fn,accept){
    let accepted=false,error=null;
    try{fn();accepted=true;}catch(e){error=String(e.message);}
    need(accepted===accept,label+" outcome");
    controls.push({label,expected:accept?"ACCEPT":"REJECT",observed:accepted?"ACCEPT":"REJECT",reason:error});
  }
  control("minimal-known-dynamic-data",()=>admit(copy()),true);
  control("complete-zero-dynamic-padding",()=>admit(copy().concat([[0,0],[0,0]])),true);
  control("symbolic-flags-without-marker",()=>admit(copy().filter(x=>x[0]!==16).slice(0,-1).concat([[30,2],[0,0]])),true);
  control("now-and-symbolic-flags",()=>admit(copy().slice(0,-1).concat([[30,10],[0x6ffffffb,1],[24,0],[0,0]])),true);
  for(const [tag,label]of [[1,"needed"],[12,"init"],[13,"fini"],[25,"init-array"],[26,"fini-array"],[27,"init-array-size"],[28,"fini-array-size"],
      [32,"preinit-array"],[33,"preinit-array-size"],[15,"rpath"],[29,"runpath"],[7,"rela"],[8,"rela-size"],[9,"rela-stride"],
      [17,"rel"],[18,"rel-size"],[19,"rel-stride"],[20,"pltrel"],[22,"textrel"],[23,"jmprel"],[2,"plt-size"],
      [3,"pltgot"],[35,"relr-size"],[36,"relr"],[37,"relr-stride"],[0x60000123,"unknown-os-tag"],[-1,"negative-tag"]])
    control("deny-"+label,()=>admit(copy().slice(0,-1).concat([[tag,0],[0,0]])),false);
  for(const [flags,label]of [[1,"origin"],[4,"textrel"],[16,"static-tls"],[32,"reserved"]])
    control("deny-flags-"+label,()=>admit(copy().slice(0,-1).concat([[30,flags],[0,0]])),false);
  control("deny-flags1-nodelete",()=>admit(copy().slice(0,-1).concat([[0x6ffffffb,8],[0,0]])),false);
  control("duplicate-tag",()=>admit(copy().slice(0,-1).concat([[6,0x3000],[0,0]])),false);
  control("missing-null",()=>admit(copy().slice(0,-1)),false);
  control("nonzero-null",()=>admit(copy().slice(0,-1).concat([[0,1]])),false);
  control("nonzero-after-null",()=>admit(copy().concat([[16,0]])),false);
  control("missing-symtab",()=>admit(copy().filter(x=>x[0]!==6)),false);
  control("wrong-dynsym-stride",()=>admit(copy().map(x=>x[0]===11?[11,16]:x)),false);
  control("missing-symbolic-binding",()=>admit(copy().filter(x=>x[0]!==16)),false);
  control("noncanonical-marker",()=>admit(copy().map(x=>x[0]===16?[16,1]:x)),false);
  control("no-hash-descriptor",()=>admit(copy().filter(x=>x[0]!==4)),false);
  control("unbounded-dynamic-table",()=>admit(Array.from({length:257},()=>[0,0])),false);
  const gnu=name=>{let n=5381n;for(const c of name)n=(n*33n+BigInt(c.charCodeAt(0)))&0xffffffffn;return Number(n);};
  const sysv=name=>{let n=0n;for(const c of name){n=(n<<4n)+BigInt(c.charCodeAt(0));const high=n&0xf0000000n;if(high)n^=high>>24n;n&=~high;}return Number(n&0xffffffffn);};
  record(gnu("f0")===5863323&&sysv("f0")===1680,"independent numeric f0 hash anchors");
  function sysvFixture(bucketValues,chainValues){
    need(bucketValues.length>0&&chainValues.length===2,"complete synthetic SysV table");
    const seen=new Set();
    for(let bucket=0;bucket<bucketValues.length;bucket++){
      let cursor=bucketValues[bucket];
      while(cursor){
        need(cursor===1&&!seen.has(cursor)&&sysv("f0")%bucketValues.length===bucket,"whole synthetic SysV chain");
        seen.add(cursor);cursor=chainValues[cursor];
      }
    }
    need(chainValues.every(v=>Number.isInteger(v)&&0<=v&&v<2)&&seen.size===1,"all SysV indices and coverage");
  }
  function gnuFixture({bloom,buckets,chains,first=1,shift=5}){
    need(first===1&&chains.length===1&&buckets.length>0&&shift<32,"complete synthetic GNU table");
    const hash=gnu("f0"),seen=new Set();
    for(let bucket=0;bucket<buckets.length;bucket++){
      let cursor=buckets[bucket];
      while(cursor){
        need(cursor===1&&!seen.has(cursor),"bounded unique GNU chain");
        seen.add(cursor);
        const h=chains[0]>>>0;
        need(hash%buckets.length===bucket&&BigInt(h|1)===BigInt(hash|1),"exact GNU symbol/bucket hash");
        if(h&1)break;cursor++;
      }
    }
    need(seen.size===1,"all GNU exports covered");
    need((bloom&(1n<<BigInt(hash%64)))!==0n&&(bloom&(1n<<BigInt((hash>>>shift)%64)))!==0n,"GNU bloom admits f0");
  }
  const g=gnu("f0"),bloom=(1n<<BigInt(g%64))|(1n<<BigInt((g>>>5)%64));
  const validGNU=()=>({bloom,buckets:[1],chains:[g|1]});
  control("complete-sysv-f0",()=>sysvFixture([1],[0,0]),true);
  control("complete-sysv-empty-extra-bucket",()=>sysvFixture([1,0],[0,0]),true);
  control("sysv-chain-cycle",()=>sysvFixture([1],[0,1]),false);
  control("sysv-out-of-range-index",()=>sysvFixture([2],[0,0]),false);
  control("sysv-wrong-bucket",()=>sysvFixture([0,1],[0,0]),false);
  control("sysv-missing-export",()=>sysvFixture([0],[0,0]),false);
  control("complete-gnu-f0",()=>gnuFixture(validGNU()),true);
  control("gnu-bloom-false-positive-bits-permitted",()=>gnuFixture({...validGNU(),bloom:(1n<<64n)-1n}),true);
  control("gnu-missing-chain-termination",()=>gnuFixture({...validGNU(),chains:[g&~1]}),false);
  control("gnu-out-of-range-index",()=>gnuFixture({...validGNU(),buckets:[2]}),false);
  control("gnu-missing-bucket",()=>gnuFixture({...validGNU(),buckets:[0]}),false);
  control("gnu-bloom-false-negative",()=>gnuFixture({...validGNU(),bloom:0n}),false);
  control("gnu-wrong-symbol-hash",()=>gnuFixture({...validGNU(),chains:[g+2]}),false);
  control("gnu-alias-buckets",()=>gnuFixture({...validGNU(),buckets:[1,1]}),false);
  return {schema:"heptakernel.ordinary32-gate-policy-data-controls.v1",status:"DATA_CONTROLS_PASS",
    source:H.identityData(H.utf8Data(source)),policy:H.identityData(H.utf8Data(policyText)),
    source_relations:checks,source_relation_count:checks.length,controls,
    accepted:controls.filter(x=>x.observed==="ACCEPT").length,rejected:controls.filter(x=>x.observed==="REJECT").length,
    actions:{python_syntax_or_execution:0,actual_gate_ELF_parse:0,restoration:0,compiler:0,linker:0,gate_load:0,gate_call:0,guest:0},
    limitations:["Independent JavaScript policy model and synthetic hash data only; it does not execute or prove the Python implementation.",
      "No actual gate object/shared file was parsed; original binary/profile compatibility remains unobserved.",
      "Hash fixtures are data arrays, not executable ELF subjects."]};
}
