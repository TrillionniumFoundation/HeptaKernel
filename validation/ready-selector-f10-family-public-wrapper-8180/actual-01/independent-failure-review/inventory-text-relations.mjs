function inventoryRelations(T,N,C,E,R,H) {
  const definitions=s=>{const a=Array.from(s.matchAll(/^def ([A-Za-z_][A-Za-z0-9_]*)\(/gm));return a.map((m,i)=>({name:m[1],offset:m.index,raw:s.slice(m.index,i+1<a.length?a[i+1].index:s.length)}));};
  const t=definitions(T),n=definitions(N), h=Array.from(C.matchAll(/^fn (f[0-9]+)\([^\n]*\n[\s\S]*?^end\n/gm));
  const tn=t.map(x=>x.name),nn=n.map(x=>x.name),without=nn.filter(x=>x!=="keyword");
  const marker=Array.from(T.matchAll(/^KEYWORD_FUNCTION$/gm)).map(x=>x.index);
  const selected=E.definitions.map(d=>{
    const q={name:d.name};
    for(const [kind,list] of [["template",t],["numeric",n]]){
      const x=list.find(v=>v.name===d.name),id=H.identity(x.raw);
      q[kind]={offset:x.offset,identity:id,offset_matches:x.offset===d[kind].offset,full_text_matches:x.raw===d[kind+"_definition"],trio_matches:["bytes","sha256","git_blob"].every(k=>id[k]===d[kind][k])};
    }
    const x=h.find(v=>v[1]===d.candidate.name),id=H.identity(x[0]);
    q.candidate={name:x[1],offset:x.index,identity:id,offset_matches:x.index===d.candidate.offset,trio_matches:["bytes","sha256","git_blob"].every(k=>id[k]===d.candidate[k]),construction_name_matches:R.function_names[d.name]===x[1]};
    return q;
  });
  const keyword=n.find(x=>x.name==="keyword");
  const flags={template_exact_132:t.length===132&&new Set(tn).size===132,numeric_exact_133:n.length===133&&new Set(nn).size===133,ordered_names_equal_except_keyword:JSON.stringify(tn)===JSON.stringify(without),one_template_placeholder:marker.length===1,numeric_placeholder_absent:!N.includes("KEYWORD_FUNCTION"),keyword_numeric_only:!tn.includes("keyword")&&nn.filter(x=>x==="keyword").length===1,candidate_exact_133:h.length===133&&new Set(h.map(x=>x[1])).size===133,construction_numeric_order_exact:n.every((x,i)=>R.function_names[x.name]==="f"+i),selected_all_23:selected.length===23&&selected.every(x=>x.template.offset_matches&&x.template.full_text_matches&&x.template.trio_matches&&x.numeric.offset_matches&&x.numeric.full_text_matches&&x.numeric.trio_matches&&x.candidate.offset_matches&&x.candidate.trio_matches&&x.candidate.construction_name_matches)};
  return {schema:"heptakernel.wrapper-authoring-inventory-independent-text-relations.v1",inputs:{template:H.identity(T),numeric:H.identity(N),candidate:H.identity(C)},flags,template_names:tn,numeric_names:nn,template_placeholder_offsets:marker,keyword:{index:nn.indexOf("keyword"),offset:keyword.offset,identity:H.identity(keyword.raw),construction_name:R.function_names.keyword,header:keyword.raw.split("\n")[0]},selected_definitions:selected,scope:{pure_text_and_saved_JSON_only:true,author_method_calls:0,AST_calls:0,compiler_or_target_calls:0,no_wrapper_relation_success_inferred:true}};
}
