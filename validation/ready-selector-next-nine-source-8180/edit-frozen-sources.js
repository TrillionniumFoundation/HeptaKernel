// SPDX-License-Identifier: GPL-2.0-only
// New source editing and whole-function comparisons only; no HIA execution.
function editFrozenNextSources(inputs, identity) {
  const require=(ok,message)=>{if(!ok)throw new Error(message);};
  const EXPECTED=[
  {
    "path": "src/linux_bit_scan.hepta.in",
    "bytes": 2118,
    "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
    "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
  },
  {
    "path": "src/x86_native_dispatch_compose.hepta",
    "bytes": 76578,
    "sha256": "c0c19d5129a0ea087ca347c3cf27084a2fe014a77187881ba6fc0552b8a8fbd6",
    "git_blob": "07ac080af3dfedbc2c01cea9dcb4b9c243f98db9"
  },
  {
    "path": "src/x86_native_dispatch_failstop.hepta",
    "bytes": 80612,
    "sha256": "dadd943f3c6fcc3000358c66a4467cac92e3da048e1d342a3184eb067a006bad",
    "git_blob": "798aded6468a268b26a63cb9c1c4b8f0869f239e"
  },
  {
    "path": "src/x86_native_frame_content.hepta",
    "bytes": 86275,
    "sha256": "abaa03e06b01f390c89c646b3ddf3b106b1d06848c2ef0122cb4eeda1c74a3dd",
    "git_blob": "99f4e12ba3dc1a8b621045ae9aea7cf8c6e5a966"
  },
  {
    "path": "src/x86_native_idle_compensation.hepta",
    "bytes": 5736,
    "sha256": "2d86d0581211522e9b1935f80dfbb89b8edb3d644b5da4ddb51984be906025aa",
    "git_blob": "5ed051e76e266492f3a920a4fdcfb6189113494e"
  },
  {
    "path": "src/x86_native_ready_claim.hepta",
    "bytes": 7333,
    "sha256": "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e",
    "git_blob": "e84c5d490e0d556a386af425a5f10414087d9bba"
  },
  {
    "path": "src/x86_native_reserved_compensation.hepta",
    "bytes": 10556,
    "sha256": "8e43fbaf77f5645dfd464d02aaf94e35d89243190c2cb281c80c3f8cb83705da",
    "git_blob": "2f5eea43b7ed83ed1819371d185094bbd4f18c8b"
  },
  {
    "path": "src/x86_native_restore_select.hepta",
    "bytes": 84120,
    "sha256": "684059ff62d3c8bc34192cbf65e116b0185c8793dbb7a09f3bf6f00a30d33d10",
    "git_blob": "af484108c0402f599649b6c09696971081daeeeb"
  },
  {
    "path": "src/x86_native_rollback_compose.hepta",
    "bytes": 36801,
    "sha256": "29a4af1ba4fa5990c458aff69fa18186fb6b121aa6f87955c6932eed37cc5b0a",
    "git_blob": "d761a246dd9e78620038c7064b2255180ee9f6d2"
  },
  {
    "path": "src/x86_native_stack_bounded_dispatch.hepta",
    "bytes": 85613,
    "sha256": "3cee9d0d4aaf031b1029504c0a446bb6299e4964e01f37218a9c18c9d4fcf1b7",
    "git_blob": "5830f63c108abc299d63ced1e45cbdebade3f0fe"
  },
  {
    "path": "src/x86_native_terminal_dispatch.hepta",
    "bytes": 79715,
    "sha256": "61b231ed8ef6c67328fb39cff6969be7bc19bb841eea829aeccda1aa91dac98e",
    "git_blob": "22472622da2d4fe8235603d51f5d4d8b7f1949ef"
  },
  {
    "path": "src/x86_ready_choose_bit_scan.hepta.in",
    "bytes": 2291,
    "sha256": "ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa",
    "git_blob": "e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"
  }
];
  const MODULES=[
  {
    "path": "src/x86_native_dispatch_compose.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 76578,
      "sha256": "a80b8148b3333bc2e927b08acc596311a6ca0a2347116744280a8d3737eb1605",
      "git_blob": "7dfb73ff5862e8bb52743274820b8af36625cbf5"
    }
  },
  {
    "path": "src/x86_native_dispatch_failstop.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 80612,
      "sha256": "e5718cdfdb6df0fd2c9b73d6bf516552f09d34e8085e24f1d9e6c50dee8723a9",
      "git_blob": "ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6"
    }
  },
  {
    "path": "src/x86_native_frame_content.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 86275,
      "sha256": "0548ed394f6ba8f11cb9d56da783ac62ffd4fb9019768c791b85bbd573e7c7d6",
      "git_blob": "a8d56c45715cb26af2b03441f41029177bcaabbe"
    }
  },
  {
    "path": "src/x86_native_idle_compensation.hepta",
    "targets": [
      {
        "function": "f0",
        "block": "choose",
        "old_selector": "f1"
      }
    ],
    "append_pair": true,
    "expected_output": {
      "bytes": 8458,
      "sha256": "8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f",
      "git_blob": "8ddaf43736f244d94782661d044a41f78b887597"
    }
  },
  {
    "path": "src/x86_native_reserved_compensation.hepta",
    "targets": [
      {
        "function": "f4",
        "block": "choose",
        "old_selector": "f5"
      },
      {
        "function": "f0",
        "block": "preempt",
        "old_selector": "f5"
      }
    ],
    "append_pair": true,
    "expected_output": {
      "bytes": 13279,
      "sha256": "9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42",
      "git_blob": "574d30f973e47ae6a3259e565b92ab99b2b45c82"
    }
  },
  {
    "path": "src/x86_native_restore_select.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 84120,
      "sha256": "2893a04b4368b7c45a1c5bd3b40f95924137d0b73f02d1c8816ea0536cf7418e",
      "git_blob": "c9e3482dabcacd92167bebcd34f6fc90fe4f256f"
    }
  },
  {
    "path": "src/x86_native_rollback_compose.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      }
    ],
    "append_pair": true,
    "expected_output": {
      "bytes": 39522,
      "sha256": "5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5",
      "git_blob": "e014856779b4f36a557de5aa940eb79acdb76fba"
    }
  },
  {
    "path": "src/x86_native_stack_bounded_dispatch.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 85613,
      "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
      "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
    }
  },
  {
    "path": "src/x86_native_terminal_dispatch.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 79715,
      "sha256": "c702fb9a7eefae604b333758ebaf354b396bfb2b7894c254edec19ee239f574a",
      "git_blob": "6b681b7140dccdf55313889c8a217e722f76010d"
    }
  }
];
  require(Array.isArray(inputs)&&inputs.length===12,"twelve inputs");
  const byPath=new Map(inputs.map(x=>[x.path,x]));
  require(byPath.size===12,"unique input paths");
  for(const e of EXPECTED) {
    const x=byPath.get(e.path);require(x&&typeof x.text==="string","input text");
    const id=identity(x.text);
    for(const k of ["bytes","sha256","git_blob"])require(id[k]===e[k],"whole fixed input "+e.path);
  }
  function parse(raw,complete=true) {
    const ff=[...raw.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)([^\n]*)\n([\s\S]*?^end\n)/gm)]
      .map(m=>({name:m[1],signature:m[2],text:m[0],offset:m.index}));
    require(ff.length>0,"empty functions");
    const by=new Map(ff.map(f=>[f.name,f]));
    require(by.size===ff.length,"duplicate functions");
    const preamble=raw.slice(0,ff[0].offset);
    if(complete)require(preamble+ff.map(f=>f.text).join("")===raw,"all kernel source bytes");
    return {raw,ff,by,preamble};
  }
  function targets(text) {
    const values=[...text.matchAll(/\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}/g)].map(m=>m[1]);
    require(values.length===(text.match(/ = call\(/g)||[]).length,"whole call-reference accounting");
    return values;
  }
  function rename(f,to,refs) {
    require(JSON.stringify([...new Set(targets(f.text))].sort())===JSON.stringify(Object.keys(refs).sort()),"complete explicit reference map");
    return f.text.replace(/^fn [A-Za-z_][A-Za-z_0-9]*\(/,"fn "+to+"(")
      .replace(/\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}/g,(_,t)=>'{"function":"'+refs[t]+'"}');
  }
  const claim=parse(byPath.get("src/x86_native_ready_claim.hepta").text);
  const ordinary=parse(byPath.get("src/x86_ready_choose_bit_scan.hepta.in").text,false);
  const provider=parse(byPath.get("src/linux_bit_scan.hepta.in").text,false);
  require(rename(ordinary.by.get("native_x86_ready_choose_bit_scan"),"f2",{native_linux_fls64:"f3"})===claim.by.get("f2").text,"whole ordinary selector relation");
  require(rename(provider.by.get("native_linux_fls64"),"f3",{})===claim.by.get("f3").text,"whole ordinary provider relation");
  const sf=rename(claim.by.get("f2"),"f38",{f3:"f39"});
  const pf=rename(claim.by.get("f3"),"f39",{});
  const pair=sf+pf;
  require(pair.length===2721,"canonical pair extent");
  const outputs=[],rows=[];
  let changed=0,appended=0;
  const before=new Map(),after=new Map();
  for(const spec of MODULES) {
    const source=byPath.get(spec.path),old=parse(source.text);
    before.set(spec.path,old);
    require(old.preamble==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n","public header");
    if(spec.append_pair){require(!old.by.has("f38")&&!old.by.has("f39"),"unused IDs");appended++;}
    else require(old.by.get("f38")?.text+old.by.get("f39")?.text===pair&&source.text.endsWith(pair),"whole existing pair");
    const edits=new Map();
    for(const target of spec.targets) {
      const f=old.by.get(target.function);require(f&&!edits.has(f.name),"caller uniqueness");
      const from='{"function":"'+target.old_selector+'"}',to='{"function":"f38"}';
      require(f.text.split(from).length===2&&!targets(f.text).includes("f38"),"single old target");
      const at=f.text.indexOf(from),blockHead=f.text.slice(0,at).match(/^block ([^(]+)\(/gm).at(-1);
      require(blockHead==="block "+target.block+"(","fixed selected block");
      require(rename(old.by.get(target.old_selector),"f1",{})===claim.by.get("f1").text,"whole old selector reference");
      const next=f.text.replace(from,to);
      require(next.replace(to,from)===f.text,"whole caller inverse");
      edits.set(f.name,next);changed++;
    }
    let text=old.preamble+old.ff.map(f=>edits.get(f.name)||f.text).join("");
    if(spec.append_pair)text+=pair;
    const next=parse(text);
    require(next.preamble===old.preamble&&text.endsWith(pair),"header/suffix");
    require(JSON.stringify(next.ff.map(f=>f.name))===JSON.stringify(old.ff.map(f=>f.name).concat(spec.append_pair?["f38","f39"]:[])),"complete declaration order");
    for(const f of next.ff)for(const t of targets(f.text))require(next.by.has(t),"complete local closure");
    const fullIdentity=identity(text);
    for(const k of ["bytes","sha256","git_blob"])require(fullIdentity[k]===spec.expected_output[k],"fixed independent projected source identity");
    const functionRows=old.ff.map(f=>{const newf=next.by.get(f.name);
      require(edits.has(f.name)||newf.text===f.text,"other whole function changed");
      return {function:f.name,before:identity(f.text),after:identity(newf.text),changed:edits.has(f.name)};
    });
    const restored=next.preamble+old.ff.map(f=>{
      const target=spec.targets.find(t=>t.function===f.name);
      return target?next.by.get(f.name).text.replace('{"function":"f38"}','{"function":"'+target.old_selector+'"}'):next.by.get(f.name).text;
    }).join("");
    require(restored===source.text,"complete source inverse");
    outputs.push({path:spec.path,text,...fullIdentity});
    rows.push({path:spec.path,...fullIdentity,original:{bytes:source.bytes,sha256:source.sha256,git_blob:source.git_blob},
      exports:["f0"],appended_pair:spec.append_pair?["f38","f39"]:[],changed_functions:spec.targets,
      complete_function_relations:functionRows,whole_inverse_equal:true,private_pair:identity(pair),source_only:true});
    after.set(spec.path,next);
  }
  require(outputs.length===9&&changed===23&&appended===3,"exact source extent");
  function inheritance(parsed,withPair) {
    const result=[];
    function item(name){return parsed.get("src/x86_native_"+name+".hepta");}
    function equal(a,fn,b,to,refNames) {
      const source=item(a),target=item(b),f=source.by.get(fn),g=target.by.get(to);
      const refs=Object.fromEntries(targets(f.text).map(t=>{require(t in refNames,"mapped call target");return[t,refNames[t]];}));
      require(rename(f,to,refs)===g.text,"complete inherited function");
      result.push({source:"src/x86_native_"+a+".hepta",source_whole:identity(source.raw),source_function:fn,
        target:"src/x86_native_"+b+".hepta",target_whole:identity(target.raw),target_function:to,
        reference_map:refs,source_function_identity:identity(f.text),target_function_identity:identity(g.text),complete_equal:true});
    }
    const idleMap={f0:"f4",f1:"f5",f38:"f38",f39:"f39"};
    for(const n of ["f1","f0"].concat(withPair?["f38","f39"]:[]))equal("idle_compensation",n,"reserved_compensation",idleMap[n],idleMap);
    const compMap={f0:"f10",f2:"f11",f4:"f12",f5:"f13",f38:"f38",f39:"f39"};
    for(const f of item("reserved_compensation").ff)equal("reserved_compensation",f.name,"rollback_compose",compMap[f.name],compMap);
    const rm=Object.fromEntries(item("rollback_compose").ff.map(f=>[f.name,f.name==="f0"?"f17":f.name]));
    for(const f of item("rollback_compose").ff)equal("rollback_compose",f.name,"dispatch_compose",rm[f.name],rm);
    for(const b of ["terminal_dispatch","dispatch_failstop","restore_select","frame_content","stack_bounded_dispatch"])
      for(const n of ["f12","f10","f31"].concat(withPair?["f38","f39"]:[]))
        equal("dispatch_compose",n,b,n,Object.fromEntries(targets(item("dispatch_compose").by.get(n).text).map(t=>[t,t])));
    require(result.length===(withPair?51:35),"whole inheritance count");
    return result;
  }
  function isLegacy(f){return rename(f,"f1",Object.fromEntries(targets(f.text).map(t=>[t,t])))===claim.by.get("f1").text;}
  let oldDefs=0,newDefs=0,newOldCalls=0;
  for(const p of before.values())for(const f of p.ff)oldDefs+=Number(isLegacy(f));
  for(const p of after.values())for(const f of p.ff) {
    newDefs+=Number(isLegacy(f));
    for(const t of targets(f.text))newOldCalls+=Number(isLegacy(p.by.get(t)));
  }
  require(oldDefs===27&&newDefs===27&&newOldCalls===0,"retained definitions/incoming references");
  return {outputs,report:{schema:"heptakernel.ready-selector-next-nine-v8-source-edit.v1",
    status:"SOURCE_BYTES_EDITED_AND_DATA_RELATIONS_CHECKED_PYTHON_GENERATOR_NOT_RUN",
    base_head:"512ff37e6197c3732d2e15e50c09e067d67f93f1",
    scope_ready_git_blob:"78557ff86b0dc77c762c7f090cb7c50b06c086dd",
    generator_git_blob:"9813d58913f2563b3705f49a7a7c8b66d2b3d75d",
    inputs:EXPECTED,modules:rows,before_inheritance:inheritance(before,false),after_inheritance:inheritance(after,true),
    whole_source_inverses:9,selected_target_edits:23,appended_pairs:3,reused_pairs:6,
    retained_legacy_selector_definitions_in_nine_sources:27,incoming_legacy_calls_in_nine_outputs:0,
    output_source_bytes:outputs.reduce((n,x)=>n+x.bytes,0),
    Python_AST_parses:0,Python_generator_invocations:0,old_project_method_calls:0,compiler_calls:0,native_calls:0,guest_calls:0,
    native_qualified:false,new_stack_budget_qualified:false,ref_writes:0}};
}
