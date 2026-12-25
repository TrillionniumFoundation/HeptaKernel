function reviewBitmapReplaceCore(bundleText,manifestText,shapeChecker,I) {
 const checks=[],need=(c,label)=>{checks.push({label,pass:!!c});if(!c)throw Error(label);},
  bundle=JSON.parse(bundleText),manifest=JSON.parse(manifestText),rows=bundle.inputs,
  paths=Object.fromEntries(rows.map(r=>[r.path,r])),fx="tests/fixtures/linux_bitmap_replace_v1/",
  get=path=>{need(!!paths[path],"complete source "+path);return paths[path].text;};
 need(rows.length===53&&manifest.inputs.length===53,"complete53");
 need(new Set(rows.map(r=>r.path)).size===53,"unique paths");
 need(rows.map(r=>r.path).join("\n")===[...rows.map(r=>r.path)].sort().join("\n"),"sorted complete paths");
 for(let n=0;n<rows.length;n++){const r=rows[n],id=I.identity(r.text),{text,...row}=r;
  need(Object.keys(r).sort().join()==="bytes,git_blob,mode,path,sha256,text","six-field full source "+r.path);
  for(const k of["bytes","sha256","git_blob","mode"])need(r[k]===id[k],"complete "+k+" "+r.path);
  need(JSON.stringify(manifest.inputs[n])===JSON.stringify(row),"complete manifest row "+r.path);
 }
 const hia=get("src/linux_bitmap_replace_v1.hepta"),abi=JSON.parse(get("compatibility/native-linux-bitmap-replace-v1-abi.json")),
  lock=JSON.parse(get("compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json")),
  author=get("tools/author_linux_bitmap_replace_v1.py"),controls=get("tests/test_linux_bitmap_replace_v1.py");
 const sourceID=I.identity(hia);
 need(Object.keys(abi.source_identity).sort().join()==="bytes,git_blob,sha256","ABI exact three-field source identity");
 for(const k of["bytes","sha256","git_blob"])need(abi.source_identity[k]===sourceID[k],"ABI actual source "+k);
 need(abi.export_count===2&&abi.expected_metadata_bytes===672&&abi.imports.length===0,"two-export no-import ABI");
 for(const e of abi.exports){
  need(JSON.stringify(e.parameter_codes)==="[7,1,1,1]"&&e.scalar_register_words===5&&e.output_argument_index===0&&e.effect_mask===14,"exact arena ABI "+e.name);
 }
 const shape=shapeChecker(hia),wanted=JSON.parse(get(fx+"static-shape-cost.json"));
 need(JSON.stringify(shape)===JSON.stringify(wanted),"complete static shape fixture");
 need(shape.functions[0].max_instructions===55353&&shape.functions[1].max_instructions===54841,"exact static instructions");
 need(shape.functions.every(f=>f.max_blocks===5135&&f.max_physical<=16&&f.max_typed<=16),"unchanged block and parameter bounds");
 for(const [proofName,parentName,candidatePath,count,five]of[
  ["hia-whole-inverse.json","parent-cut.hepta.txt","src/linux_bitmap_replace_v1.hepta",1,true],
  ["typed-whole-inverse.json","parent-cut-typed.py.txt","tests/linux_bitmap_replace_v1_text.py",11,true],
  ["author-whole-inverse.json","parent-cut-author.py.txt","tools/author_linux_bitmap_replace_v1.py",4,false],
  ["controls-whole-inverse.json","parent-cut-controls.py.txt","tests/test_linux_bitmap_replace_v1.py",4,false]
 ]){
  const proof=JSON.parse(get(fx+proofName)),parent=get(fx+parentName),candidate=get(candidatePath);let current=parent;
  need(proof.edits.length===count,"complete inverse count "+proofName);
  for(const e of proof.edits){
   need(Object.keys(e).sort().join()===(five?"count,label,new,old,position":"label,new,old,position"),"exact edit schema "+proofName+"/"+e.label);
   need(Number.isSafeInteger(e.position)&&e.position>=0&&e.position<=current.length,"position "+e.label);
   need(typeof e.old==="string"&&e.old.length>0&&typeof e.new==="string","whole text span "+e.label);
   need(current.slice(e.position,e.position+e.old.length)===e.old&&current.split(e.old).length===2,"exact unique positioned old "+e.label);
   if(five)need(e.count===1&&Number.isSafeInteger(e.count),"exact int count1 "+e.label);
   current=current.slice(0,e.position)+e.new+current.slice(e.position+e.old.length);
  }
  need(current===candidate,"complete forward "+proofName);
  for(const e of proof.edits.slice().reverse()){need(current.slice(e.position,e.position+e.new.length)===e.new,"reverse positioned new "+e.label);current=current.slice(0,e.position)+e.old+current.slice(e.position+e.new.length);}
  need(current===parent,"complete reverse "+proofName);
  for(const [body,key]of[[parent,"parent_identity"],[candidate,"candidate_identity"]]){const id=I.identity(body);for(const k of["bytes","sha256","git_blob"])need(proof[key][k]===id[k],"whole proof identity "+proofName+"/"+key+"/"+k);}
 }
 function functions(text){const a=[...text.matchAll(/^def ([A-Za-z_0-9]+)\(/gm)],out={};for(let j=0;j<a.length;j++){let end=j+1<a.length?a[j+1].index:text.length;for(const marker of["\nclass ","\nif __name__"]){const at=text.indexOf(marker,a[j].index+1);if(at>=0)end=Math.min(end,at+1);}out[a[j][1]]=text.slice(a[j].index,end);}return out;}
 const preserved=[
 ["parent-cut-typed.py.txt","tests/linux_bitmap_replace_v1_text.py",["require","annotation","parameters","arguments","checked_value"]],
 ["parent-cut-author.py.txt","tools/author_linux_bitmap_replace_v1.py",["require","identity","verify_pin","read_pin","source_paths","derive_source","abi_contract","annotation","parameters","arguments","main"]],
 ["parent-cut-controls.py.txt","tests/test_linux_bitmap_replace_v1.py",["identity","snapshot","replace_once","scoped_replace","require_case","full_inverse","streamed_identity"]]
 ];
 for(const[old,now,names]of preserved){const a=functions(get(fx+old)),b=functions(get(now));for(const name of names)need(a[name]===b[name],"complete unchanged function "+now+"/"+name);}
 const pins=JSON.parse(/PINS = json.loads\(r'''([\s\S]*?)'''\)/.exec(author)[1]);
 need(pins.length===42&&new Set(pins.map(r=>r.path)).size===42,"42 exact author pins");
 for(const pin of pins){need(Object.keys(pin).sort().join()==="bytes,git_blob,mode,path,sha256","five-field pin "+pin.path);for(const k of["bytes","sha256","git_blob","mode"])need(paths[pin.path]?.[k]===pin[k],"author full pin "+pin.path+"/"+k);}
 const coreText=/CORE_PATHS = \(\n([\s\S]*?)\n\)/.exec(author)[1],core=coreText.trim().split("\n").map(s=>JSON.parse(s.trim().replace(/,$/,"")));
 need(core.length===11&&new Set([...core,...pins.map(r=>r.path)]).size===53,"complete declared source closure");
 for(const [name,body]of[["PUBLIC_SOURCE",hia],["ABI_BYTES",paths["compatibility/native-linux-bitmap-replace-v1-abi.json"].text],["LINUX_LOCK_BYTES",paths["compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"].text]]){
  const literal=new RegExp("^"+name+" = (.+)$","m").exec(author)[1];need(JSON.parse(literal)===body,"complete embedded "+name);
 }
 need(Object.keys(lock).sort().join()==="commit,definitions,exact_source_notes,files,repository,schema,scope,selected_functions","flat eight-key upstream lock");
 need(lock.repository==="gregkh/linux"&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"&&lock.files.length===23&&lock.definitions.length===12,"fixed complete upstream closure");
 const upstream={};for(const r of lock.files){upstream[r.upstream_path]=r;for(const k of["bytes","sha256","git_blob","mode"])need(paths[r.local_path]?.[k]===r[k],"whole Linux file "+r.upstream_path+"/"+k);}
 for(const r of lock.definitions){const full=get(upstream[r.upstream_path].local_path),offset=full.split("\n").slice(0,r.first_line-1).join("\n").length+(r.first_line>1?1:0);need(full.slice(offset,offset+r.text.length)===r.text,"complete original definition "+r.upstream_path+":"+r.first_line);const id=I.identity(r.text);for(const k of["bytes","sha256","git_blob"])need(r[k]===id[k],"definition identity "+r.first_line+"/"+k);}
 const names=[...controls.matchAll(/^    def (test_\d+_[A-Za-z_0-9]+)\(/gm)].map(m=>m[1]);
 need(names.length===20&&new Set(names).size===20,"twenty complete methods");
 need(controls.includes("[3328, 1024, 1698, 50, 32]")&&controls.includes("(83, 6104, 6098)"),"planned full lists and nonreturn difference");
 const vm=get("tests/linux_bitmap_replace_v1_text.py");
 need(vm.includes('INSTRUCTION_FUEL = {name: 65536')&&vm.includes('BLOCK_FUEL = {name: 8192'),"original VM fuels");
 need(vm.includes('context["memory_events"].append(("load", offset, value))')&&vm.includes('context["memory_events"].append(("store", offset, value))'),"complete chronological memory capture");
 return{schema:"heptakernel.bitmap-replace.complete-core-static-review.v1",scope:"Full text/identity/type/shape review only. No Python, HIA VM, compiler, native or project execution.",checks,check_count:checks.length,source_count:53,methods:names,shape,all_pass:true};
}