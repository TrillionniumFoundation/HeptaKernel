function reviewHashComponentsRunner(source, originalFrame, originalOwner, originalRestorer, requestRaw, predictedHex, utility) {
  const request = JSON.parse(requestRaw);
  const observations = [];
  const check = (value, label, detail = null) => { if (!value) throw Error(label); observations.push({label, detail}); };
  const ident = x => utility.identityData(utility.utf8Data(x));
  const stable = x => x && typeof x === "object" ? Array.isArray(x) ? x.map(stable) : Object.fromEntries(Object.keys(x).sort().map(k => [k,stable(x[k])])) : x;
  const eq = (a,b) => JSON.stringify(stable(a)) === JSON.stringify(stable(b));
  function definition(raw,name) {
    const start = raw.search(new RegExp("^def "+name+"\\(","m"));
    check(start >= 0,"complete definition found: "+name);
    const suffix = raw.slice(start);
    const next = suffix.slice(1).search(/^(?:def |class |if __name__)/m);
    return (next < 0 ? suffix : suffix.slice(0,next+1)).trimEnd()+"\n";
  }
  const functionNames = [...source.matchAll(/^def ([a-zA-Z_][a-zA-Z0-9_]*)\(/gm)].map(m=>m[1]);
  check(functionNames.length === 26 && new Set(functionNames).size === 26,"26 unique complete top-level definitions");
  const retained = [];
  for (const [family, raw, names] of [["frame",originalFrame,["need","identity","canonical_object"]],
                                    ["owner",originalOwner,["owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal"]]]) {
    for (const name of names) {
      const original = definition(raw,name), candidate=definition(source,name);
      check(original === candidate,"whole original function remains exact: "+name);
      retained.push({family,name,identity:ident(original),complete_text:original});
    }
  }
  const loadLiteral = key => {
    const line=source.split("\n").find(x=>x.startsWith(key+" = json.loads("));
    check(!!line,"literal exists: "+key);
    return JSON.parse(JSON.parse(line.slice((key+" = json.loads(").length,-1)));
  };
  const limits=loadLiteral("LIMITS"), expected=loadLiteral("EXPECTED");
  check(eq(limits,request.limits),"all eleven exact numeric limits");
  check(request.files.runner.git_blob===ident(source).git_blob,"final request pins complete runner");
  check(request.files.runner.path==="tools/validate_hia_hash_components_once.py","fixed runner repository path");
  check(request.schema==="heptakernel.hia-hash-components-ci-request.v1","fixed request schema");
  check((source.match(/subprocess\.Popen\(/g)||[]).length===1,"one Popen call site");
  check(!/subprocess\.(?:run|call|check_call|check_output)\(/.test(source)&&!/\bos\.(?:system|execve|spawnl|spawnv)\(/.test(source),"no additional launch API");
  check((source.match(/namespace\["main"\]\(\)/g)||[]).length===1,"one original data-restorer main call");
  check(source.includes('"__name__":"fixed_original_views_restorer"'),"restorer loaded under non-main name");
  check(!source.includes("\0"),"no accidental literal NUL in Python text");
  const helperPins={restorer:ident(originalRestorer),owner:ident(originalOwner),frame:ident(originalFrame)};
  for(const [role,id] of Object.entries(helperPins)) check(request.files[role].git_blob===id.git_blob,"complete request helper pin: "+role,id);
  const summaries={}, selected={};
  for(const component of ["integer","byte"]){
    const choice=request.components[component], bound=expected[component];
    for(const [a,b] of [["source","source"],["fixture","fixture"],["expected_stdout","stdout"],["expected_metadata","metadata"]])
      check(request.files[choice[a]].git_blob===bound[b],"fixed "+component+" "+a);
    check(eq(choice.metadata,bound.metadata_shape)&&eq(choice.profile,bound.profile)&&eq(choice.expected_summary,bound.summary),"complete "+component+" metadata/profile/summary fixed");
    check(eq(Object.fromEntries(choice.headers.map(x=>[x.name,request.files[x.role].git_blob])),bound.headers),"complete "+component+" reference header map");
    check(choice.metadata.source_import_order.length===0&&Object.keys(choice.metadata.imports).length===0&&choice.profile.external_calls===0,"zero "+component+" imports/relocations");
    const bytes=new Uint8Array(32+320*choice.profile.records);
    const put64=(at,v)=>{let n=BigInt(v);for(let i=0;i<8;i++){bytes[at+i]=Number(n&255n);n>>=8n;}check(n===0n,"metadata u64 fits");};
    const ascii=(at,s)=>{for(let i=0;i<s.length;i++){check(s.charCodeAt(i)<128,"metadata ASCII");bytes[at+i]=s.charCodeAt(i);}};
    ascii(0,choice.profile.magic);put64(8,1);put64(16,choice.profile.records);put64(24,320);
    choice.metadata.source_export_order.forEach((name,i)=>{
      const p=32+320*i,r=choice.metadata.exports[name];put64(p,2);put64(p+8,name.length);put64(p+16,r.parameters.length);
      put64(p+24,r.result);put64(p+32,r.effects);r.parameters.forEach((x,j)=>put64(p+40+8*j,x));
      ascii(p+168,name);put64(p+296,i+2);put64(p+304,r.call_sites);put64(p+312,r.contract);
    });
    const hex=[...bytes].map(x=>x.toString(16).padStart(2,"0")).join("")+"\n";
    check(hex===predictedHex[component],"entire "+component+" independently reconstructed metadata");
    const roles=["runner","restorer","owner","frame","archive_manifest","original_report",
      ...Array.from({length:16},(_,i)=>"archive_part/"+String(i).padStart(2,"0")),
      choice.source,choice.fixture,choice.expected_stdout,choice.expected_metadata,...choice.headers.map(x=>x.role)];
    check(new Set(roles).size===roles.length,"distinct "+component+" selected roles");
    const paths=new Map();
    for(const role of roles){const r=request.files[role];check(r.mode===420&&Number.isSafeInteger(r.bytes),"checkout mode and integer size: "+role);if(paths.has(r.path))check(eq(paths.get(r.path),r),"same physical selected path");paths.set(r.path,r);}
    selected[component]={roles:roles.length,unique_repository_paths:paths.size,
       selected_repository_bytes_before_request:[...paths.values()].reduce((n,r)=>n+r.bytes,0),
       output_reserve_bytes:limits.output_reserve_bytes,
       actual_restoration_and_host_tool_bytes:"Future observed values; no live budget PASS claimed."};
    summaries[component]={metadata:utility.identityData(bytes),stdout_bytes:bound.stdout_bytes,summary:bound.summary};
  }
  check(eq(request.host_tools,{gcc:"/usr/bin/gcc",cc1:"/usr/lib/gcc/x86_64-linux-gnu/13/cc1",as:"/usr/bin/as",collect2:"/usr/lib/gcc/x86_64-linux-gnu/13/collect2",ld:"/usr/bin/ld"}),"five declared Ubuntu GCC13 tool paths");
  for(const filename of ["gcc-13","x86_64-linux-gnu-gcc-13"]){
    const match=/^(?:x86_64-linux-gnu-)?gcc-([0-9]+)$/.exec(filename);
    check(match&&"/usr/lib/gcc/x86_64-linux-gnu/"+match[1]+"/cc1"===request.host_tools.cc1,"resolved filename admission: "+filename);
  }
  check(!/^(?:x86_64-linux-gnu-)?gcc-([0-9]+)$/.test("gcc"),"unversioned resolved gcc name rejected");
  check(source.includes('len(rows) == 49')&&source.includes('len(ordinary) == 43')&&source.includes('row["mode"] == fixed["mode"] == 0o600'),"49 restored copies and43 original qualification members/mode600 gates");
  check(source.includes('stdout == ctx["expected_stdout"]')&&source.indexOf('stdout == ctx["expected_stdout"]')<source.indexOf('summary = json_data(stdout.splitlines()[-1])'),"entire stdout equality precedes final-summary parsing");
  for(const name of ["subject.o","native","report.json","report-overflow.json"])
    check(source.includes('"'+name+'"'),"fixed retained output: "+name);
  return {schema:"heptakernel.hia-hash-components-ci-source-data-review.v1",status:"SOURCE_DATA_CHECK_PASS",
    source:ident(source),request:ident(requestRaw),retained_functions:retained,
    observations,component_bindings:summaries,selected_repository_admission:selected,
    original_helper_identities:helperPins,
    execution_scope:{pure_JS_source_and_integer_data_only:true,Python_AST:0,candidate_functions:0,
      original_restorer_calls:0,compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0,refs:0},
    limitations:["This is not a Python parser or a live host admission.","No actual ELF output or subject result exists for either new component."]};
}
