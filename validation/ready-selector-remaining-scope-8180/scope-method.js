/* SPDX-License-Identifier: GPL-2.0-only
 * Independent complete-input text audit. No project method or HIA program runs.
 */
function remainingReadyScope(sources, tests, H) {
 const need=(x,m)=>{if(!x)throw Error(m)},id=t=>H.identityData(H.utf8Data(t));
 const pin=x=>({path:x.path,bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 for(const x of [...sources,...tests]){const a=id(x.text);need(["bytes","sha256","git_blob"].every(k=>a[k]===x[k]),x.path);}
 const functions=t=>[...t.matchAll(/^fn (f\d+)([^\n]*)\n([\s\S]*?^end\n)/gm)].map(m=>({name:m[1],signature:m[2],body:m[3],text:m[0],start:m.index}));
 const base=sources.find(x=>x.path.endsWith("/x86_native_ready_bitmap.hepta")),baseline=functions(base.text)[0];
 const current=sources.find(x=>x.path.endsWith("/x86_native_ready_claim.hepta"));
 const helpers=functions(current.text).filter(x=>["f2","f3"].includes(x.name));
 need(helpers.length===2,"two current helpers");
 const first=["src/x86_native_ready_exchange.hepta","src/x86_native_running_block.hepta","src/x86_native_idle_select.hepta"];
 const rows=[];
 for(const source of sources){
  const fs=functions(source.text),names=new Set(fs.map(x=>x.name));
  need(names.size===fs.length,"unique definitions");
  const exports=/^exports\(([^)]*)\)$/m.exec(source.text)[1].split(",");
  const calls=[];
  for(const f of fs){let block=null,at=f.start;for(const line of f.text.split("\n")){
   const b=/^block (\w+)\(/.exec(line);if(b)block=b[1];
   if(/= call\(/.test(line)){const c=/^\s+(\w+):(\w+) = call\(([^)]*)\) \{"function":"(\w+)"\}$/.exec(line);
    need(c&&names.has(c[4]),"closed supported call");
    calls.push({from:f.name,block,to:c[4],result_type:c[2],arguments:c[3].split(","),
      line:source.text.slice(0,at).split("\n").length,exact_line:line});}
   at+=line.length+1;
  }}
  const paths=new Map(),queue=exports.map(x=>[x]);while(queue.length){const p=queue.shift(),n=p.at(-1);if(paths.has(n))continue;
   paths.set(n,p);for(const c of calls.filter(c=>c.from===n))queue.push([...p,c.to]);}
  const selectors=fs.filter(f=>f.signature===baseline.signature&&f.body===baseline.body);
  need(selectors.length>0,"complete old selector match");
  const sn=new Set(selectors.map(x=>x.name)),sites=calls.filter(x=>sn.has(x.to));
  need(sites.every(x=>x.result_type==="u64"&&x.arguments.length===3),"selector ABI callsites");
  const remaining=source.path!==current.path,standalone=source.path===base.path;
  const max=Math.max(...fs.map(x=>Number(x.name.slice(1))));
  rows.push({source:pin(source),profile:source.text.split("\n")[0],
    exports:exports.map(n=>({name:n,declaration:"fn "+n+fs.find(x=>x.name===n).signature})),
    selectors:selectors.map(x=>({name:x.name,declaration:"fn "+x.name+x.signature,whole_function:id(x.text),
      reachable:paths.has(x.name),path:paths.get(x.name)||null})),
    call_sites:sites.map(x=>({...x,caller_reachable:paths.has(x.from)})),remaining,standalone,
    priority:first.includes(source.path)?1:source.path.endsWith("idle_compensation.hepta")?2:
      /reserved_compensation|dispatch_policy|reserved_policy/.test(source.path)?3:standalone?5:remaining?4:0,
    append:remaining&&!standalone?{selector:"f"+(max+1),fls64:"f"+(max+2)}:null,
    redirect:remaining&&!standalone?sites.filter(x=>paths.has(x.from)):[],
    direct_source_reference_tests:tests.filter(t=>t.text.includes(source.path.split("/").pop())).map(pin)});
 }
 const rem=rows.filter(x=>x.remaining),count=a=>a.reduce((n,x)=>n+x.selectors.length,0);
 const inactive=rem.flatMap(x=>x.selectors.filter(s=>!s.reachable).map(s=>({path:x.source.path,function:s.name})));
 const active=rem.filter(x=>!x.standalone).reduce((n,x)=>n+x.selectors.filter(s=>s.reachable).length,0);
 need(sources.length===16&&tests.length===19&&count(rows)===38&&count(rem)===37&&inactive.length===7&&active===29,"scope counts");
 const composerTests=tests.filter(t=>t.text.includes('for key,n in (("exchange",2),("block",4),("idle",6)):'));
 need(composerTests.length===9,"nine old prefix composers");
 const header="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n";
 let before=header,after=header;const proposed=[];
 for(const [i,path] of first.entries()){
  const source=sources.find(x=>x.path===path),row=rows.find(x=>x.source.path===path),fs=functions(source.text);
  need(fs.length===2&&row.call_sites.length===1&&row.call_sites[0].from==="f0","one original product call");
  const c=row.call_sites[0],line=c.exact_line,newLine=line.replace('{"function":"f1"}','{"function":"f2"}');
  need(source.text.split(line).length===2&&newLine!==line,"unique call edit");
  const candidate=source.text.replace(line,newLine)+helpers.map(x=>x.text).join("");
  const tail=t=>t.split("\n").slice(2).join("\n");
  const rename=t=>t.replace(/\bf([01])\b/g,(_,n)=>"f"+(2+i*2+Number(n)));
  before+=rename(tail(source.text));after+=rename(tail(candidate));
  proposed.push({source:pin(source),call:c,new_target:"f2",appended:["f2","f3"],
    candidate_text_identity:id(candidate),actual_source_written:false,
    all_other_existing_bytes_preserved:true,old_f1_and_public_exports_preserved:true});
 }
 const policy=sources.find(x=>x.path.endsWith("/x86_native_dispatch_policy.hepta"));
 need(policy.text.startsWith(before)&&policy.text.slice(before.length).startsWith("fn f0("),"old complete prefix relation");
 const fnames=functions(after).map(x=>x.name),duplicates=Object.fromEntries([...new Set(fnames)].map(n=>[n,fnames.filter(x=>x===n).length]).filter(x=>x[1]>1));
 need(!policy.text.startsWith(after)&&duplicates.f2===4&&duplicates.f3===4,"actual proposed-text collision");
 return {schema:"heptakernel.remaining-ready-selector-scope.v1",status:"STATIC_SCOPE_WITH_LEGACY_COMPOSER_BLOCKER",
   source_files:16,source_bytes:sources.reduce((n,x)=>n+x.bytes,0),test_files:19,test_bytes:tests.reduce((n,x)=>n+x.bytes,0),
   old_definitions_still_present:38,other_files:15,other_definitions:37,reachable_product_definitions:29,standalone_baselines:1,
   unreachable_definitions:inactive,all_38_normalized_complete_signatures_and_bodies_equal:true,
   normalized_signature:baseline.signature,normalized_body:id(baseline.body),rows,first_group:proposed,
   legacy_composition:{tests:composerTests.map(pin),old_prefix_equal:true,proposed_prefix_equal:false,duplicate_functions:duplicates,
     old_composer_invocations:0,witness:"new independent text-only reproduction of the pinned rename rule, no project function called"},
   scope_limits:["16 sources and 19 selected test texts only; no exhaustive repository generator absence claim.",
     "Export reachability is syntactic and does not establish observed scheduling/IRQ/guest execution.",
     "Only the shared pure selector ABI/effects/guards are identical; enclosing public entry ABIs differ.",
     "ready_claim still retains exported original f1; 37 means other 15 files, not a reduced global old-definition count."],
   compiler_calls:0,HIA_model_calls:0,native_calls:0,guest_boots:0,old_project_method_calls:0,source_files_changed:0,refs_changed:0};
}