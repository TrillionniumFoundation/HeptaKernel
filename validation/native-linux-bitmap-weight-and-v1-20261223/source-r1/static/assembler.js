(function assembleBitmapWeightAndSource(spec,texts,bindings,I){
 "use strict";
 function need(v,m){if(!v)throw Error(m);}
 function same(a,b){return ["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);}
 function once(s,a,b){need(typeof s==="string"&&a&&s.split(a).length===2,"one exact template slot "+a);return s.replace(a,b);}
 need(spec.schema==="heptakernel.bitmap-weight-and-source63.assembly-spec.v1","fixed source63 assembly spec");
 need(Object.keys(bindings).sort().join(",")==="base,prep_key,source_key,workspace","four explicit private bindings");
 need(typeof bindings.workspace==="string"&&I.sha256(I.utf8(bindings.workspace))===spec.workspace_sha256,"same sole private workspace");
 need(bindings.base===bindings.workspace+"/"+spec.base_name&&spec.base_name==="linux-bitmap-weight-and-v1-source-r1","fixed task base");
 need(bindings.prep_key===spec.prep_key&&bindings.source_key===spec.source_key,"fixed unique PREP/SOURCE keys");
 need(Object.keys(texts).sort().join(",")===Object.keys(spec.objects).sort().join(","),"complete exact assembly inputs");
 for(const [name,pin]of Object.entries(spec.objects))need(typeof texts[name]==="string"&&same(I.identity(texts[name],pin.mode),pin),"whole original "+name);
 const coreRaw=texts["core-part-000.original"]+texts["core-part-001.original"];
 const extensionRaw=texts["qualification-extension.json"];
 need(same(I.identity(coreRaw),spec.external_bundle.core_identity)&&same(I.identity(extensionRaw),spec.external_bundle.extension_identity),"whole original core and extension");
 const core=JSON.parse(coreRaw),ext=JSON.parse(extensionRaw);
 need(core.schema==="heptakernel.bitmap-weight-and-static-core-bundle.v1"&&core.source_count===57&&Object.keys(core.files).length===57,"unchanged complete core57");
 need(ext.schema==="heptakernel.bitmap-weight-and-source63-qualification-extension.v1"&&ext.source_files_added===6&&Object.keys(ext.files).length===6&&same(ext.core57_bundle_identity,spec.external_bundle.core_identity),"six-file exact extension");
 need(Object.keys(ext.files).every(k=>!(k in core.files)),"disjoint extension");
 const all={...core.files,...ext.files},fileRows=Object.keys(all).sort().map(path=>({path,...all[path]}));
 need(fileRows.length===63,"exact63 complete texts");
 for(const row of fileRows)need(row.mode===420&&same(I.identity(row.content,row.mode),row),"complete source identity "+row.path);
 const bundleRaw=I.canonical({schema:"heptakernel.bitmap-weight-and-source63-complete-text-bundle.v1",source_count:63,files:fileRows});
 need(same(I.identity(bundleRaw),spec.external_bundle.logical_identity),"exact logical source63 bundle");
 const selection=JSON.parse(texts["selection-template.json"]);
 need(selection.schema==="heptakernel.bitmap-weight-and-source63-selection-template.v1"&&
      I.canonical(selection.runtime_binding)===I.canonical({base:"PRIVATE_EXACT_BASE",future_source_key:"PRIVATE_EXACT_SOURCE_KEY",root:"PRIVATE_EXACT_SOURCE_ROOT"}),"public selection template");
 delete selection.runtime_binding;selection.schema="heptakernel.bitmap-weight-and-source63-selection.v1";
 selection.base=bindings.base;selection.root=bindings.base+"/HeptaKernel";selection.future_source_key=bindings.source_key;
 const selected=new Map(selection.files.map(r=>[r.path,r]));need(selected.size===63,"63 unique selected paths");
 for(const row of fileRows){need(selected.has(row.path)&&same(row,selected.get(row.path)),"complete selection row");selected.delete(row.path);}need(selected.size===0,"no omitted inputs");
 const selectionRaw=I.canonical(selection),selectionID=I.identity(selectionRaw);
 const audit=once(texts["source-audit-template.py"],"__WEIGHT_AND_SELECTION_SHA256__",selectionID.sha256);
 let preparer=once(texts["prepare-template.py"],"__WEIGHT_AND_SELECTION_SHA256__",selectionID.sha256);
 preparer=once(preparer,"__WEIGHT_AND_BUNDLE_SHA256__",I.identity(bundleRaw).sha256);
 preparer=once(preparer,"__WEIGHT_AND_AUDITOR_SHA256__",I.identity(audit).sha256);
 const names=["prepare.py","selection.json","source-audit.py"];
 const inline={"prepare.py":preparer,"selection.json":selectionRaw,"source-audit.py":audit};
 const expected=Object.fromEntries([...names,"source-bundle.json"].map(n=>[n,I.identity(n==="source-bundle.json"?bundleRaw:inline[n])]));
 const externalParts=spec.external_bundle.parts.map((p,index)=>{
   const text=[texts["core-part-000.original"],texts["core-part-001.original"],extensionRaw][index];
   need(index<3&&p.identity.mode===384&&p.identity.bytes>0&&p.identity.bytes<=1048576&&
        typeof p.name==="string"&&!p.name.includes("/")&&p.name!=="."&&p.name!==".."&&same(I.identity(text,384),p.identity),"fixed bounded original staged part");
   const expectedName=index<2?"bitmap-weight-and-core57-r1-bundle.part-00"+index+"-"+p.identity.git_blob+".original":
     "bitmap-weight-and-source63-r1-extension-"+p.identity.git_blob+".original";
   need(p.name===expectedName,"frozen original external name stem");
   return{name:p.name,path:bindings.workspace+"/"+p.name,identity:p.identity,text};
 });
 need(externalParts.length===3&&externalParts[0].text+externalParts[1].text===coreRaw&&externalParts[2].text===extensionRaw,"all three original staged bodies");
 const externalPlan={parts:externalParts.map(p=>({name:p.name,identity:p.identity})),
   core_identity:spec.external_bundle.core_identity,extension_identity:spec.external_bundle.extension_identity,logical_identity:spec.external_bundle.logical_identity};
 let bootstrap=once(texts["bootstrap-template.py"],"__WEIGHT_AND_EXPECTED_JSON__",I.canonical(expected));
 bootstrap=once(bootstrap,"__WEIGHT_AND_EXTERNAL_PLAN_JSON__",I.canonical(externalPlan));
 need(!/__WEIGHT_AND_[A-Z0-9_]+__/.test(bootstrap+preparer+audit),"all and only fixed template slots bound");
 const files=Object.fromEntries(selection.files.map(r=>[r.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,r[k]]))]));
 const inputsRaw=I.canonical({schema:"heptakernel.linux-bitmap-weight-and-v1-source-inputs.v1",root:selection.root,files});
 const payload={schema:"heptakernel.linux-bitmap-weight-and-v1-preparation-bootstrap-input.v1",base:bindings.base,
   files:names.map(n=>({name:n,...I.identity(inline[n]),content:inline[n]})),external_bundle:externalPlan};
 const stdinRaw=I.canonical(payload);need(I.utf8(stdinRaw).length<=1048576,"original one-MiB stdin budget");
 const common={host:"desktop",executable:"/usr/bin/python3",env:{LC_ALL:"C.UTF-8",TZ:"UTC"},memory_max_bytes:1073741824,nice:10};
 const prep={...common,cwd:bindings.workspace,args:["-I","-S","-B","-c",bootstrap,bindings.base],timeout_seconds:300,idempotency_key:bindings.prep_key,stdin:stdinRaw};
 const source={...common,cwd:bindings.base,args:["-I","-S","-B",bindings.base+"/review-r1/source-audit.py",
     "--selection",bindings.base+"/review-r1/selection.json","--inputs",bindings.base+"/preparation-r1/inputs.json",
     "--inputs-sha256",I.identity(inputsRaw).sha256,"--output",bindings.base+"/source-controls-r1"],
   timeout_seconds:1200,idempotency_key:bindings.source_key};
 need(!("stdin" in source)&&!("cpu_quota_percent" in prep)&&!("cpu_quota_percent" in source),"original CPU and SOURCE stdin omissions");
 const prepRaw=I.canonical(prep),sourceRaw=I.canonical(source);
 const staging=externalParts.map(p=>({host:"desktop",path:p.path,data_base64:I.base64Encode(I.utf8(p.text)),expected_version:"absent"}));
 need(staging.every(r=>Object.keys(r).sort().join(",")==="data_base64,expected_version,host,path"),"exact four-field create-only staging requests");
 return{selection_raw:selectionRaw,predicted_inputs_raw:inputsRaw,stdin_raw:stdinRaw,prep_request_raw:prepRaw,source_request_raw:sourceRaw,
   external_bundle_raw:bundleRaw,external_parts:externalParts,staging_requests:staging,
   rendered:{"prepare.py":preparer,"source-audit.py":audit,"bootstrap.py":bootstrap},
   computed:{selection:selectionID,inputs:I.identity(inputsRaw),stdin:I.identity(stdinRaw),PREP:I.identity(prepRaw),SOURCE:I.identity(sourceRaw),
     preparer:I.identity(preparer),auditor:I.identity(audit),bootstrap:I.identity(bootstrap)},
   executed:false,staged:false};
})
