function checkCompilePlan(I,U){
 const checks=[];const need=(ok,m)=>{if(!ok)throw Error(m);checks.push(m);};
 const id=t=>U.identityData(U.utf8Data(t));const order=x=>Array.isArray(x)?x.map(order):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,order(x[k])])):x;const same=(a,b)=>JSON.stringify(order(a))===JSON.stringify(order(b));
 for(const item of I.relations){const r=JSON.parse(item.relation);let f=item.before,b=item.after;need(same(id(f),r.parent)&&same(id(b),r.candidate),"relation identities");for(const p of r.contexts){need(f.split(p.before).length-1===(p.count||p.occurrences||1),"forward count");f=f.split(p.before).join(p.after);}for(const p of [...r.contexts].reverse()){need(b.split(p.after).length-1===(p.count||p.occurrences||1),"inverse count");b=b.split(p.after).join(p.before);}need(f===item.after&&b===item.before,"whole inverse");}
 const p=JSON.parse(I.inputs),r=JSON.parse(I.request),c=JSON.parse(I.catalog);
 need(I.files.length===36&&p.files.length===36&&new Set(p.files.map(x=>x.path)).size===36,"36 unique fixed task roles");
 for(let i=0;i<I.files.length;i++){const f=I.files[i];need(f.mode===384&&same(id(f.text),f.id)&&same({path:f.path,mode:f.mode,id:f.id},p.files[i]),"complete task row");}
 need(I.sources.length===24&&same(I.sources.map(({path,mode,id})=>({path,mode,id})),c.files),"24 source catalogue rows");
 const encoded=I.materializer.match(/^FILES=json.loads\(base64.b64decode\("([A-Za-z0-9+/=]+)",validate=True\)\)$/m);
 need(encoded&&same(U.identityData(U.decode64Data(encoded[1])),id(JSON.stringify(I.sources))),"complete embedded data bytes");
 need(same(id(I.inputs),JSON.parse(I.preflight.match(/^PAYLOAD_ID=(.+)$/m)[1])),"preflight whole descriptor pin");
 need(r.root===p.root&&r.cwd===p.root&&same(r.exact_argv,["/usr/bin/python3","-I","-S","-B",p.root+"/compile_once.py"]),"fixed invocation");
 need(r.maximum_compiler_calls===2&&r.per_compiler_timeout_seconds===120&&r.per_compiler_limits.cpu_seconds===120&&r.per_compiler_limits.address_space_bytes===2147483648&&r.per_compiler_limits.file_size_bytes===1048576,"original limits");
 need(same(p.request,id(I.request))&&same(p.method,{path:p.root+"/compile_once.py",...id(I.method)}),"request and method pins");
 const q=JSON.parse(I.reference),v=JSON.parse(I.recovery);
 need(q.count===49&&q.bytes===9995714&&q.files.length===49&&v.selected49.length===49,"saved qualification counts");
 const rows=a=>Object.fromEntries(a.map(x=>[x.path,x]));
 need(same(rows(q.files),rows(v.selected49)),"whole saved49 equality");
 const m=JSON.parse(I.expected);
 need(m.root===p.root&&m.source_files===24&&m.source_bytes===193080&&same(m.method,id(I.materializer)),"predicted receipt binding");
 need(same(m.files,I.sources.map(x=>({path:x.path,mode:x.mode,...x.id}))),"predicted receipt complete rows");
 need(r.actual_preflight===null&&r.actual_object===null&&r.new_compiler_calls===0&&r.new_GCC_calls===0&&r.new_native_calls===0,"unexecuted status");
 const total=p.files.reduce((n,x)=>n+x.id.bytes,0)+id(I.preflight).bytes+id(I.inputs).bytes;
 return {schema:"heptakernel.jhash-checked-compile-plan-static-data.v1",status:"STATIC_DATA_PASS_NOT_LIVE_PREFLIGHT",checks:checks.length,source_files:24,source_bytes:193080,initial_task_files:38,initial_task_bytes:total,referenced49_bytes:9995714,fixed_python_bytes:p.python.bytes,minimum_known_bytes:total+9995714+p.python.bytes,output_reserve:10485760,receipt_reserve:1048576,minimum_with_reserves:total+9995714+p.python.bytes+10485760+1048576,maximum_total_bytes:134217728,current_complete_recovery_parent_bytes:null,current_inventory:null,source_method_execution:0,preflight_execution:0,compiler_calls:0,GCC_calls:0,native_calls:0};
}
