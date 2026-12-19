function verifyCIRevision(before,after,relationText,H){
 const checks=[],need=(ok,name)=>{if(!ok)throw Error(name);checks.push({name,pass:true});};
 const id=s=>H.identityData(H.utf8Data(s)),r=JSON.parse(relationText),same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
 need(same(id(before),r.before)&&same(id(after),r.after),"complete relation source endpoints");
 let text=before;
 for(const [i,p] of r.patches.entries()){need(text.split(p.before).length===2,"unique exact forward patch "+i);text=text.replace(p.before,p.after);}
 need(text===after,"whole final source forward equality");
 text=after;
 for(const [i,p] of [...r.patches].reverse().entries()){need(text.split(p.after).length===2,"unique exact reverse patch "+i);text=text.replace(p.after,p.before);}
 need(text===before,"whole initial source reverse equality");
 const defs=s=>{const m=[...s.matchAll(/^def (\w+)\(/gm)];return Object.fromEntries(m.map((v,i)=>[v[1],s.slice(v.index,i+1<m.length?m[i+1].index:s.length)]));};
 const a=defs(before),b=defs(after),changed=Object.keys(a).filter(k=>a[k]!==b[k]),added=Object.keys(b).filter(k=>!a[k]),removed=Object.keys(a).filter(k=>!b[k]);
 need(JSON.stringify(changed)===JSON.stringify(["limits","execute","export_saved"]),"only three existing functions changed");
 need(JSON.stringify(added)===JSON.stringify(["work_time","preservation_time"])&&removed.length===0,"exact two new deadline helpers and no removed function");
 need(Object.keys(a).filter(k=>!changed.includes(k)).every(k=>a[k]===b[k]),"all other complete function bodies unchanged");
 return {schema:"heptakernel.ordinary32-data-ci-independent-revision-controls.v1",status:"PURE_SOURCE_DATA_RELATIONS_PASS",checks,total:checks.length,changed,added,unchanged_function_count:Object.keys(a).length-changed.length,before:id(before),after:id(after),relation:id(relationText),Python_or_signal_or_subject_executions:0};
}
