// SPDX-License-Identifier: GPL-2.0-only
// Pure text/identity audit. No imports, files, process, HIA evaluation, or target execution.
// The identity callback must return byte length, SHA-256 and Git blob ID for a UTF-8 string.
function auditNextReadySelectors(input, identity) {
  const EXPECTED = {
  "sources": [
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
      "path": "src/x86_native_dispatch_policy.hepta",
      "bytes": 19797,
      "sha256": "9aa4a482918bce3168190185de9e6623b367ab72b1ce085faaa762ead5601b4e",
      "git_blob": "8a3d26363d55d52acc49fdbebb547180d987a5aa"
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
      "path": "src/x86_native_idle_select.hepta",
      "bytes": 8624,
      "sha256": "8f265caeaa604a9859081f3b13dab5b5f0de191c1f67165dae3866ee9e760bf0",
      "git_blob": "9dbccd7ba33d313ead328939e55accb2b9a0d324"
    },
    {
      "path": "src/x86_native_ready_bitmap.hepta",
      "bytes": 2125,
      "sha256": "a1ad215c6d569f077f7d9e9d2fb06140aab1a19fb4020b1eafb94c40370e0b6c",
      "git_blob": "812fd7d44ac55100673a2645baef756902201904"
    },
    {
      "path": "src/x86_native_ready_claim.hepta",
      "bytes": 7333,
      "sha256": "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e",
      "git_blob": "e84c5d490e0d556a386af425a5f10414087d9bba"
    },
    {
      "path": "src/x86_native_ready_exchange.hepta",
      "bytes": 7851,
      "sha256": "2256e1483e11324f55c8c5424c15fdf0aee5a4b8733554f55987d6ef0f6b4c2f",
      "git_blob": "6620c7c2397af66d0877ea6a266aa4d51679103c"
    },
    {
      "path": "src/x86_native_reserved_compensation.hepta",
      "bytes": 10556,
      "sha256": "8e43fbaf77f5645dfd464d02aaf94e35d89243190c2cb281c80c3f8cb83705da",
      "git_blob": "2f5eea43b7ed83ed1819371d185094bbd4f18c8b"
    },
    {
      "path": "src/x86_native_reserved_policy.hepta",
      "bytes": 20506,
      "sha256": "a9f4a387be5e75210e3b39507a17a909a0f359a97c14df56cd9f7f435c1e20f1",
      "git_blob": "c5270ef8551a304eaad22ac0ec58c1bdaf86031f"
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
      "path": "src/x86_native_running_block.hepta",
      "bytes": 7801,
      "sha256": "207b09df46b4414a3675be501ff5b2526a9c2c97a69a1486b0bc5251c15bab87",
      "git_blob": "a03802090dc603e52a09ec70f3b4ab31865f9eef"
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
    }
  ],
  "tests": [
    {
      "path": "tests/test_x86_native_dispatch_compose.py",
      "bytes": 46410,
      "sha256": "95ce4b7da0a02fd9fcbc14b5967f579e75b0357650d0f6a3b5d78c4dc0732173",
      "git_blob": "220db6961a3eef35ddd04a5ee5a34062a5f0702e"
    },
    {
      "path": "tests/test_x86_native_dispatch_failstop.py",
      "bytes": 51219,
      "sha256": "4ad584a4cd1d3b2a924d89904dd82b1ddc20382ecb1fdd991dd342f62def5c12",
      "git_blob": "30bdeffda9436624e36f787ee50c118731e691d3"
    },
    {
      "path": "tests/test_x86_native_dispatch_policy.py",
      "bytes": 31183,
      "sha256": "ec3dc0d282f6818c1ba6d7ae7f6a54cca42651a3d979657c10db26e4d2bf2090",
      "git_blob": "822cefa68c8b92a46fd088f7b741271f96b67836"
    },
    {
      "path": "tests/test_x86_native_frame_content.py",
      "bytes": 55741,
      "sha256": "a78409362692779425d5ffb3b823842937cfa4f45aa4135b0bc148c54b631795",
      "git_blob": "013ba49f917575f822e717efc4860f5416a4b8c1"
    },
    {
      "path": "tests/test_x86_native_idle_exit_rollback.py",
      "bytes": 26751,
      "sha256": "f6cbfc4faecbab5bc549e38e59d4c3382d243a774c2872563b22294fc83d1da4",
      "git_blob": "cca0a9da99e61152a1320577238bf698bfbb1ae2"
    },
    {
      "path": "tests/test_x86_native_idle_rollback.py",
      "bytes": 26169,
      "sha256": "ade960253f1d7a7adc09d586e76ec7708c3be0f5887bb876eeb23f8c36cd9168",
      "git_blob": "6753938cd5b758cba191d265c20499c29ae0df86"
    },
    {
      "path": "tests/test_x86_native_idle_select.py",
      "bytes": 22333,
      "sha256": "20c56db8f0b742afb5253c94bb3c19a0cd81348603e5193553a4b68144b481d8",
      "git_blob": "c6d1e295819f3ecd2ee50a982e9fc48052f6ea12"
    },
    {
      "path": "tests/test_x86_native_idle_stay.py",
      "bytes": 23067,
      "sha256": "21d3f2be1262e37997f40bd5382cf0175d1b82755b673dc20da59320c904495a",
      "git_blob": "6ea58ebfb94c9b22088e08285a5d118ab230abf4"
    },
    {
      "path": "tests/test_x86_native_ready_bitmap.py",
      "bytes": 4829,
      "sha256": "bc8cb8587046416ece4b49fa8e272cd8792373be9138d24b9da3971a4acb1b59",
      "git_blob": "9ae40fb1359d7ce1f65410d0496989e0781e038c"
    },
    {
      "path": "tests/test_x86_native_ready_claim.py",
      "bytes": 6213,
      "sha256": "8258d041750d66899370f67ede4e1b146090de73a99dce9936befa8427a3ddff",
      "git_blob": "3e231bdaef32116d817863a4e8c4f14ac3830dd2"
    },
    {
      "path": "tests/test_x86_native_ready_compensation.py",
      "bytes": 16386,
      "sha256": "e36aa6449afde1174b720791932936f0d93e92f06a2cc5a17f78c94506c59060",
      "git_blob": "a3f015ef73454e02f7721aa8907480d13780b418"
    },
    {
      "path": "tests/test_x86_native_ready_exchange.py",
      "bytes": 6949,
      "sha256": "8a70313c110a8344faaa1c87d97b024e64a9fc3064ebb4a42648aa9542e415dc",
      "git_blob": "c7293c5f1214e1f8e427bfa6cfa537c33b528a38"
    },
    {
      "path": "tests/test_x86_native_reserved_compensation.py",
      "bytes": 37533,
      "sha256": "810e6321fd72a46244fb07c4690ad9096c227480f2f238a4052040bb05389cfd",
      "git_blob": "79528db6cecd766f47c2de2c04e333e81b337334"
    },
    {
      "path": "tests/test_x86_native_reserved_policy.py",
      "bytes": 34049,
      "sha256": "45b07f29029fad9c059f1b170962278bf2d2c0532bce77b82034174c10aef8ef",
      "git_blob": "303a3855fcdcb5c50ada0031b94524ad207e0001"
    },
    {
      "path": "tests/test_x86_native_restore_select.py",
      "bytes": 52862,
      "sha256": "125646feb02eb56562ab2366978f1fe85770101eb403db5260ab5320bb2f5439",
      "git_blob": "d1baf3bed34f1a2dcc303c812dd1a03395446ec3"
    },
    {
      "path": "tests/test_x86_native_rollback_compose.py",
      "bytes": 42303,
      "sha256": "5315e1be90627042b12dbc3ad7d1b38011d8db8643d309bcbbc4a98b25fc983a",
      "git_blob": "7c33d056f6393e9656247ae91cc2e5e5b9f173ae"
    },
    {
      "path": "tests/test_x86_native_running_block.py",
      "bytes": 19869,
      "sha256": "aff808698b6c59b295e79fc35907e5c24fd0e01437626b21440e14f0ee2015f6",
      "git_blob": "9fd46897a7cdc5428a8ce398fae722f1ad913141"
    },
    {
      "path": "tests/test_x86_native_stack_bounded_dispatch.py",
      "bytes": 12605,
      "sha256": "50e7567093f1641f068fbe32446f559c58fc0720b7167b562476e23ccc0a786a",
      "git_blob": "e36dd669ace3086fc3b94f18baa584815c316e72"
    },
    {
      "path": "tests/test_x86_native_terminal_dispatch.py",
      "bytes": 48379,
      "sha256": "19f6da7dc78eeef2a4cf4e3e54fddcb942f3bb1147b0ae0e7419361716c48c10",
      "git_blob": "9370a47f5840c00869aa72fb7d23a7d311ad88e9"
    }
  ],
  "extra_sources": [
    {
      "path": "src/x86_native_guarded_reverse.hepta",
      "bytes": 22640,
      "sha256": "42c5095a11c3c79ead1bd057c9644c73c3783217bbe452cc3925a61c5f693b5a",
      "git_blob": "1b3a0684f89747d62635e7935d95fd647643224d"
    },
    {
      "path": "src/x86_native_forward_compose.hepta",
      "bytes": 28321,
      "sha256": "44230c00c436740015a9713aaf0affe3eaf1bccbdc8521b6796ef2ea93547bf9",
      "git_blob": "620ed561b2e06cd508200a19fb80743b41a08292"
    },
    {
      "path": "src/x86_two_task_preemption.hepta",
      "bytes": 28327,
      "sha256": "1c90392dc872c42ff39b31a548127fd1c5e4635d457f5c1772809272f6e56852",
      "git_blob": "7cdc0c5cc7e1cf2d89fe6884ee377486170be98b"
    }
  ],
  "helper": {
    "path": "tests/x86_ready_caller_source_support.py",
    "bytes": 13550,
    "sha256": "ee9def88f56d070a78906f7d33eb2e4300db392db6de38024cace1124ee22509",
    "git_blob": "94c0313349b74024d8c880d281aba011f201f8e5"
  }
};
  const HEADER = "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n";
  const require = (ok, label) => { if (!ok) throw new Error(label); };
  const stripId = x => ({path:x.path,bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  function checkInput(value, expected) {
    require(value && value.path === expected.path && typeof value.text === "string", "input path/text");
    const got = identity(value.text);
    for (const key of ["bytes","sha256","git_blob"]) require(got[key] === expected[key], "whole identity " + expected.path + ":" + key);
    return {...expected, text:value.text};
  }
  function fixedList(values, expected) {
    require(Array.isArray(values) && values.length === expected.length, "fixed input count");
    const byPath = new Map(values.map(x => [x.path,x]));
    require(byPath.size === values.length, "duplicate input path");
    return expected.map(x => checkInput(byPath.get(x.path),x));
  }
  const sources = fixedList(input.sources,EXPECTED.sources);
  const tests = fixedList(input.tests,EXPECTED.tests);
  const extra = fixedList(input.extra_sources,EXPECTED.extra_sources);
  const helper = checkInput(input.helper,EXPECTED.helper);
  function parse(text) {
    require(!/[^\x00-\x7f]/.test(text) && text.endsWith("\n") && !text.includes("\r"), "ASCII/newline");
    const ff = [...text.matchAll(/^fn (f[0-9]+)([^\n]*)\n([\s\S]*?^end\n)/gm)].map(m =>
      ({name:m[1],signature:m[2],text:m[0],offset:m.index}));
    require(ff.length > 0, "empty module");
    const preamble = text.slice(0,ff[0].offset);
    require(preamble.startsWith(HEADER) && /^exports\(f[0-9]+(?:,f[0-9]+)*\)\n$/.test(preamble.slice(HEADER.length)), "fixed source header");
    require(preamble + ff.map(f=>f.text).join("") === text, "complete function partition");
    const by = new Map(ff.map(f=>[f.name,f]));
    require(by.size === ff.length, "duplicate declaration");
    const exports = preamble.slice(HEADER.length+8,-2).split(",");
    require(new Set(exports).size === exports.length && exports.every(x=>by.has(x)), "exports resolution");
    for (const f of ff) for (const t of targets(f.text)) require(by.has(t), "unresolved local call");
    return {text,preamble,ff,by,exports};
  }
  function targets(text) {
    const matches = [...text.matchAll(/\{"function":"(f[0-9]+)"\}/g)];
    require(matches.length === (text.match(/\{"function":/g)||[]).length, "unaccounted function reference");
    require(matches.length === (text.match(/ = call\(/g)||[]).length, "unaccounted call instruction");
    return matches.map(m=>m[1]);
  }
  function mapFunction(f, newName, references) {
    const actual = [...new Set(targets(f.text))].sort();
    require(JSON.stringify(actual) === JSON.stringify(Object.keys(references).sort()), "complete explicit reference map");
    let out = f.text.replace(/^fn f[0-9]+\(/,"fn "+newName+"(");
    out = out.replace(/\{"function":"(f[0-9]+)"\}/g,(_,t) => '{"function":"'+references[t]+'"}');
    require(JSON.stringify(targets(out)) === JSON.stringify(targets(f.text).map(t=>references[t])), "mapped reference order");
    return out;
  }
  const shortName = p => p.replace(/^src\/x86_native_/,"").replace(/\.hepta$/,"");
  const modules = new Map(sources.map(s=>[shortName(s.path),{...s,...parse(s.text)}]));
  const extras = new Map(extra.map(s=>[s.path,{...s,...parse(s.text)}]));
  const legacy = modules.get("ready_claim").by.get("f1");
  const normalized = f => f.text.replace(/^fn f[0-9]+\(/,"fn SELECTOR(");
  const legacyBody = normalized(legacy);
  const allRows = [];
  for (const s of modules.values()) {
    const old = s.ff.filter(f=>normalized(f)===legacyBody);
    const reachable = new Set(s.exports);
    for (let changed=true;changed;) {
      changed=false;
      for (const f of s.ff) if (reachable.has(f.name)) for (const t of targets(f.text)) {
        if (!reachable.has(t)) { reachable.add(t); changed=true; }
      }
    }
    const calls = [];
    for (const f of s.ff) {
      let block = null, offset = f.offset;
      for (const line of f.text.split(/(?<=\n)/)) {
        if (line.startsWith("block ")) block=line.match(/^block ([^(]+)/)[1];
        const match = line.match(/^  ([^:]+):u64 = call\(([^)]*)\) \{"function":"(f[0-9]+)"\}\n$/);
        if (match && old.some(q=>q.name===match[3])) {
          calls.push({function:f.name,block,callee:match[3],arguments:match[2].split(","),
            line:s.text.slice(0,offset).split("\n").length,call_line:line,
            caller_signature:f.signature,export_call_graph_reachable:reachable.has(f.name),
            caller_function:identity(f.text),callee_function:identity(s.by.get(match[3]).text)});
        }
        offset+=line.length;
      }
    }
    allRows.push({...stripId(s),exports:s.exports,old_selector_definitions:old.map(f=>f.name),call_sites:calls});
  }
  const rows = allRows.filter(r=>r.call_sites.length);
  require(allRows.reduce((n,r)=>n+r.old_selector_definitions.length,0)===38,"38 definitions retained");
  require(rows.length===9 && rows.reduce((n,r)=>n+r.call_sites.length,0)===23,"9 modules/23 calls");
  require(rows.every(r=>r.call_sites.every(c=>c.export_call_graph_reachable)),"all target callers statically reachable");
  const relations = [];
  function equalFunction(source,fn,target,to,refs) {
    const a=modules.get(source),b=modules.get(target),fa=a.by.get(fn),fb=b.by.get(to);
    require(mapFunction(fa,to,refs)===fb.text,"complete inherited function "+source+":"+fn+" -> "+target+":"+to);
    relations.push({source:a.path,source_git_blob:a.git_blob,source_function:fn,
      target:b.path,target_git_blob:b.git_blob,target_function:to,reference_map:refs,
      source_function_identity:identity(fa.text),target_function_identity:identity(fb.text),
      whole_function_equal_after_explicit_rename:true});
  }
  equalFunction("idle_compensation","f1","reserved_compensation","f5",{});
  equalFunction("idle_compensation","f0","reserved_compensation","f4",{f1:"f5"});
  const compMap={f0:"f10",f2:"f11",f4:"f12",f5:"f13"};
  for(const f of modules.get("reserved_compensation").ff)
    equalFunction("reserved_compensation",f.name,"rollback_compose",compMap[f.name],
      Object.fromEntries(targets(f.text).map(t=>[t,compMap[t]])));
  for(const f of modules.get("rollback_compose").ff)
    equalFunction("rollback_compose",f.name,"dispatch_compose",f.name==="f0"?"f17":f.name,
      Object.fromEntries(targets(f.text).map(t=>[t,t==="f0"?"f17":t])));
  for(const name of ["terminal_dispatch","dispatch_failstop","restore_select","frame_content","stack_bounded_dispatch"])
    for(const fn of ["f12","f10","f31"])
      equalFunction("dispatch_compose",fn,name,fn,Object.fromEntries(targets(modules.get("dispatch_compose").by.get(fn).text).map(t=>[t,t])));
  require(relations.length===35,"complete inherited function relation count");

  // These strings are prospective data projections only: no source file is written.
  const shared = modules.get("dispatch_compose");
  const pair = shared.by.get("f38").text + shared.by.get("f39").text;
  const canonical = modules.get("ready_claim");
  require(pair === mapFunction(canonical.by.get("f2"),"f38",{f3:"f39"}) +
                  mapFunction(canonical.by.get("f3"),"f39",{}),"whole canonical pair");
  const planned = new Map(modules);
  const projectedRows = [];
  for(const row of rows) {
    const original=modules.get(shortName(row.path));
    const changed=new Map(), changedFunctions=[];
    for(const site of row.call_sites) {
      require(!changed.has(site.function),"one selected call per whole caller");
      const f=original.by.get(site.function);
      require(f.text.split(site.call_line).length===2,"unique whole call line");
      const nextLine=site.call_line.replace('"function":"'+site.callee+'"','"function":"f38"');
      const next=f.text.replace(site.call_line,nextLine);
      require(next.replace(nextLine,site.call_line)===f.text,"whole caller inverse");
      changed.set(f.name,next);
      changedFunctions.push({function:f.name,block:site.block,from:site.callee,to:"f38",
        before:identity(f.text),prospective_after:identity(next),complete_inverse_equal:true});
    }
    const hadPair=original.by.has("f38") || original.by.has("f39");
    if(hadPair) require(original.by.get("f38")?.text+original.by.get("f39")?.text===pair && original.text.endsWith(pair),"existing exact private pair");
    let text=original.preamble+original.ff.map(f=>changed.get(f.name)||f.text).join("");
    if(!hadPair) text+=pair;
    const parsed=parse(text);
    require(JSON.stringify(parsed.exports)===JSON.stringify(original.exports),"exports preserved");
    require(!parsed.exports.includes("f38")&&!parsed.exports.includes("f39"),"pair private");
    for(const f of original.ff) if(!changed.has(f.name)) require(parsed.by.get(f.name).text===f.text,"other whole function changed");
    require(parsed.text.endsWith(pair),"one suffix pair");
    planned.set(shortName(row.path),{...stripId(original),...parsed});
    projectedRows.push({path:row.path,input:stripId(original),status:"PROSPECTIVE_TEXT_ONLY_NOT_WRITTEN",
      prospective_identity:identity(text),exports:original.exports,changed_functions:changedFunctions,
      append_private_pair:!hadPair,private_pair_identity:identity(pair),other_whole_functions_unchanged:true});
  }
  let pending=0;
  for(const m of planned.values()) for(const f of m.ff) for(const t of targets(f.text))
    if(normalized(m.by.get(t))===legacyBody) pending++;
  require(pending===0,"prospective old selector incoming references");
  require(projectedRows.filter(r=>r.append_private_pair).length===3,"exactly three appended pairs");

  const cores=new Map();
  for(const [key,s] of planned) {
    let core=s.text;
    if(s.by.has("f38")&&s.by.has("f39")) {
      require(s.text.endsWith(pair) && s.by.get("f38").text+s.by.get("f39").text===pair,"shared pair before comparison omission");
      core=s.text.slice(0,-pair.length);
    }
    cores.set(key,core);
  }
  const assertions=[];
  const claim = (label,ok,description) => {
    require(ok,label); assertions.push({label,status:"PROSPECTIVE_TEXT_RELATION_PASS",description});
  };
  // Use complete parsed functions and explicit reference maps. No Python source,
  // old test, HIA body, or helper function is evaluated by this audit.
  const coreFunctions = key => {
    const s=planned.get(key);
    return s.ff.filter(f=>f.name!=="f38"&&f.name!=="f39");
  };
  const mappedCore = (key,declarations) => coreFunctions(key).map(f=>
    mapFunction(f,declarations[f.name],Object.fromEntries(targets(f.text).map(t=>
      [t,t==="f38"||t==="f39"?t:declarations[t]])))).join("");
  const guarded=extras.get("src/x86_native_guarded_reverse.hepta");
  const guardedBody=guarded.ff.map(f=>mapFunction(f,f.name==="f0"?"f9":f.name,
    Object.fromEntries(targets(f.text).map(t=>[t,t==="f0"?"f9":t])))).join("");
  const rollbackPrefix=HEADER+"exports(f0)\n"+guardedBody+mappedCore("reserved_compensation",compMap);
  claim("reserved compensation -> rollback prefix",cores.get("rollback_compose").startsWith(rollbackPrefix),
    "Map f0/f2/f4/f5 to f10/f11/f12/f13; all new f38/f39 references retain identity; omit only a previously verified complete pair.");
  const rp=planned.get("rollback_compose"), fp=extras.get("src/x86_native_forward_compose.hepta");
  const rmap=Object.fromEntries(coreFunctions("rollback_compose").map(f=>[f.name,f.name==="f0"?"f17":f.name]));
  let dispatchPrefix=HEADER+"exports(f0)\n"+mappedCore("rollback_compose",rmap);
  const forwardOrder=fp.ff.map(f=>f.name), start=forwardOrder.indexOf("f15"), stop=forwardOrder.indexOf("f0");
  require(start>=0&&stop>start,"forward exact range");
  for(const f of fp.ff.slice(start,stop+1)) dispatchPrefix+=mapFunction(f,f.name==="f0"?"f16":f.name,
    Object.fromEntries(targets(f.text).map(t=>[t,t==="f0"?"f16":t])));
  const r20=Object.fromEntries(coreFunctions("reserved_policy").map(f=>[f.name,"f"+(Number(f.name.slice(1))+20)]));
  dispatchPrefix+=mappedCore("reserved_policy",r20);
  claim("rollback + forward + reserved policy +20 -> dispatch prefix",cores.get("dispatch_compose").startsWith(dispatchPrefix),
    "Keep all old declarations, including f17/f15/f16 and reserved +20; shared f38/f39 keep identity under +20.");
  const schedule=extras.get("src/x86_two_task_preemption.hepta");
  const ack=mapFunction(schedule.by.get("f4"),"f33",Object.fromEntries(targets(schedule.by.get("f4").text).map(t=>[t,t])));
  const dc=cores.get("dispatch_compose");
  claim("dispatch -> terminal complete inherited prefix",cores.get("terminal_dispatch").startsWith(dc.replace("fn f0(packed:","fn f32(packed:")+ack+"fn f0("),
    "Preserve f0 -> f32 declaration-only parent rename and unchanged f33 ACK.");
  claim("terminal -> failstop prefix",cores.get("dispatch_failstop").startsWith(cores.get("terminal_dispatch").replace("fn f0(packed:","fn f34(packed:")+"fn f0("),
    "Preserve declaration-only f0 -> f34.");
  claim("failstop -> restore prefix",cores.get("restore_select").startsWith(cores.get("dispatch_failstop").replace("fn f0(packed:","fn f35(packed:")+"fn f0("),
    "Preserve declaration-only f0 -> f35.");
  let content=cores.get("restore_select");
  const patches=[
    ["  branch valid live(vo,vp,vt,vi,vf) fatal()","  branch valid live(vo,vp,vt,vi,vf,vh) fatal()"],
    ["block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64)","block live(lo:u64,lp:u64,lt:u64,li:u64,lf:u64,lh:u64)"],
    ["  branch safe chosen(lf,slot) fatal()","  branch safe chosen(lf,slot,lh) fatal()"],
    ["block chosen(checkedframe:u64,checkedslot:u64)\n  ret(checkedframe)",
     'block chosen(checkedframe:u64,checkedslot:u64,checkedtop:u64)\n  admitted:u64 = call(checkedframe,checkedtop) {"function":"f36"}\n  contentzero:u64 = const() {"value":0}\n  contentok:bool = compare.eq(admitted,contentzero)\n  branch contentok content_return(checkedframe) fatal()\nblock content_return(finalframe:u64)\n  ret(finalframe)']
  ];
  for(const [a,b] of patches){require(content.split(a).length===2,"complete fixed content patch");content=content.replace(a,b);}
  const split=content.indexOf("fn f0(packed:"), fc=cores.get("frame_content"), end=fc.indexOf("fn f0(packed:");
  claim("restore -> frame unchanged four-edit relation",fc.slice(0,split)===content.slice(0,split) &&
    fc.slice(split,end)===planned.get("frame_content").by.get("f36").text && fc.slice(end)===content.slice(split),
    "All four original content edits and complete f36 insertion remain unchanged.");
  const stack=planned.get("stack_bounded_dispatch").text, frame=planned.get("frame_content").text;
  claim("stack original common prefix",stack.slice(0,stack.indexOf("fn f37("))===frame.slice(0,frame.indexOf("fn f34(")),
    "Original stack assertion remains byte-equal; no assertion edit needed.");
  claim("stack original f36 segment",stack.slice(stack.indexOf("fn f36("),stack.indexOf("fn f0(packed:"))===
    frame.slice(frame.indexOf("fn f36("),frame.indexOf("fn f0(packed:")),
    "Original stack f36 assertion remains byte-equal; no assertion edit needed.");

  const hashes=[
    {source:"src/x86_native_idle_compensation.hepta",old_sha256:"c4975cb6f2b4af844e25c01d9d8b35e7d23fd7872a52bb86f98812ed2a842509",expected_occurrences:10},
    {source:"src/x86_native_reserved_compensation.hepta",old_sha256:"31f3b97d3d07837e095a403261c18f5151e84774652dd8123892551d4baff1d0",expected_occurrences:7},
    {source:"src/x86_native_rollback_compose.hepta",old_sha256:"330e79fd27b989148661d451e5d396b0758134c659c97ccddf9f2d8463e55d04",expected_occurrences:6}
  ];
  const pins=[];
  for(const test of tests) for(const h of hashes) {
    const lines=test.text.split("\n");
    for(let i=0;i<lines.length;i++) if(lines[i].includes(h.old_sha256))
      pins.push({test:stripId(test),line:i+1,original_line:lines[i],source:h.source,old_sha256:h.old_sha256,
        replacement:null,status:"WAIT_FOR_NEW_COMPLETE_COMPILER_OUTPUT"});
  }
  for(const h of hashes)require(pins.filter(p=>p.old_sha256===h.old_sha256).length===h.expected_occurrences,"fixed digest occurrences");
  require(pins.length===23&&new Set(pins.map(p=>p.test.path)).size===10,"fixed pending pin scope");
  const proofInputs=[...sources,...extra,...tests,helper].map(stripId);
  return {
    schema:"heptakernel.ready-selector-next-nine-scope.v1",
    status:"READ_ONLY_SOURCE_SCOPE_AND_PROSPECTIVE_TEXT_RELATIONS_PASS",
    snapshot:{base_head:"2935ae53832842a63f86236cfe091f7f417c4a87",
      prior_scope_git_blob:"4153a877385cd051b8bdc59382fdcc6cb6461182",
      current_eleven_manifest_git_blob:"7110c634c7d34ce389e731fdea0461cea589a0fa",
      current_test_maintenance_ready_git_blob:"42295a081861b8a087886e06146b6580e8198873",
      source_tree_baseline_git_blob:"61393f9ddc30af87fe36d8449a78cad41019d093"},
    inputs:proofInputs,input_count:proofInputs.length,input_bytes:proofInputs.reduce((n,x)=>n+x.bytes,0),
    source_rows:allRows,old_definition_count:38,remaining_old_call_sites:23,affected_source_files:9,
    complete_caller_body_groups:[{prototype:"idle_compensation:f0",members:9},
      {prototype:"reserved_compensation:f0",members:8},{prototype:"dispatch_compose:f31",members:6}],
    full_function_inheritance_relations:relations,
    prospective_text_plan:projectedRows,prospective_calls_to_legacy_selector:0,
    prospective_relation_checks:assertions,pending_object_pins:pins,
    next_helper_contract:{
      source:stripId(helper),append_roles:["idle_comp","reserved_comp","rollback_compose"],
      required_whole_source_orders:{idle_comp:["f1","f0","f38","f39"],
        reserved_comp:["f2","f5","f4","f0","f38","f39"],
        rollback_compose:["f2","f3","f4","f1","f6","f7","f8","f9","f11","f13","f12","f10","f14","f0","f38","f39"]},
      require_full_module_call_closure_and_public_exports:true,
      validate_complete_canonical_pair_before_any_omission:true,
      validate_full_idle_to_reserved_to_rollback_function_maps:true,
      comparison_cores_only_never_build_inputs:true,
      existing_nine_composer_prefix_lines_need_edit:false,
      current_nine_composer_assertions_preserved:true,
      runtime_sources_dict_and_worker_logic_change_permitted:false
    },
    qualifications:{
      HIA_interpretation:false,compiler_calls:0,target_native_calls:0,guest_calls:0,
      old_project_method_calls:0,existing_helper_calls:0,source_files_modified:0,
      new_candidate_files_written:0,ref_writes:0,runtime_qualification:false,
      current_stack_machine_bound_transfers_to_next_sources:false,
      full_tree_caller_inventory_rerun:false,full_linux_rewrite_complete:false
    },
    limitations:[
      "Scope is the full fixed 16-source selector inventory overlaid with the frozen 11 candidates, not a fresh audit of every repository file.",
      "Prospective identities describe in-memory source text, not published candidates or compiled objects.",
      "Existing 38 legacy definitions/public reference exports are retained; zero prospective incoming calls does not mean their bodies were deleted.",
      "New objects require fresh complete output evidence. Their stack bytes, runtime behavior, interrupts, aliasing and guards are not qualified here.",
      "The current compiled stack analysis is tied to the current 11-source object and must not be inherited by this next source batch."
    ]
  };
}
