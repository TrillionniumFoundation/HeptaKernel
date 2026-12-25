function reviewWeightAnd63OuterLineage(workspace,T,I){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),ck=(label,pass)=>{checks.push({label,pass:!!pass});if(!pass)throw Error(label);};
 const proof=JSON.parse(T.inverse),counts={preparer:68,auditor:37,bootstrap:21,selection:1,spec:1,assembler:1,prep_reader:1,source_reader:1};let edits=0,preserved=0;
 ck("all eight frozen complete transforms",proof.transforms.length===8&&same(proof.transforms.map(r=>r.role).sort(),Object.keys(counts).sort()));
 const transformed=[];
 for(const tr of proof.transforms){const parent=T[tr.role+"_parent"],candidate=T[tr.role];ck("complete parent original "+tr.role,typeof parent==="string"&&parent===tr.parent_complete_text&&same(I.identity(parent),tr.parent_identity));ck("complete candidate original "+tr.role,typeof candidate==="string"&&same(I.identity(candidate),tr.candidate_identity));ck("exact edit count "+tr.role,tr.edits.length===counts[tr.role]);let s=parent;
 for(let n=0;n<tr.edits.length;n++){const e=tr.edits[n];ck("exact seven-key complete edit "+tr.role+"/"+n,same(Object.keys(e).sort(),["byte_position","label","new","old","position","state_after","state_before"])&&Number.isInteger(e.position)&&e.position>=0&&e.position<=s.length&&typeof e.old==="string"&&typeof e.new==="string"&&e.old!==e.new&&I.utf8(s.slice(0,e.position)).length===e.byte_position);
 ck("full original intermediate state "+tr.role+"/"+n,same(I.identity(s),e.state_before)&&s.slice(e.position,e.position+e.old.length)===e.old);
 s=s.slice(0,e.position)+e.new+s.slice(e.position+e.old.length);ck("full new intermediate state "+tr.role+"/"+n,same(I.identity(s),e.state_after));edits++;}
 ck("whole forward result "+tr.role,s===candidate);
 for(let n=tr.edits.length-1;n>=0;n--){const e=tr.edits[n];ck("whole reverse positioned span "+tr.role+"/"+n,s.slice(e.position,e.position+e.new.length)===e.new&&same(I.identity(s),e.state_after));s=s.slice(0,e.position)+e.old+s.slice(e.position+e.new.length);ck("whole reverse intermediate state "+tr.role+"/"+n,same(I.identity(s),e.state_before));}
 ck("whole restored actual parent "+tr.role,s===parent&&tr.whole_forward_equal===true&&tr.whole_reverse_equal===true);
 for(const r of tr.preserved_regions){ck("complete preserved original region "+tr.role+"/"+r.name,parent.slice(r.parent_position,r.parent_position+r.text.length)===r.text&&candidate.slice(r.candidate_position,r.candidate_position+r.text.length)===r.text&&same(I.identity(r.text),r.identity));preserved++;}
 transformed.push({role:tr.role,parent_identity:tr.parent_identity,candidate_identity:tr.candidate_identity,edits:tr.edits.length,whole_forward_equal:true,whole_reverse_equal:true,preserved_regions:tr.preserved_regions.length});}
 ck("all131 original edits and21 declared regions",edits===131&&preserved===21);
 ck("readers accurately identify later qualified SOURCE16 ancestors",proof.parents.reader_prep_root==="6eb29acaa57c7a865adc5c18e9786542cd7f4aae"&&proof.parents.reader_source_root==="8fcdbeafa82fb187c0477d24c8046c9b3749eec4"&&I.identity(T.prep_reader_parent).git_blob==="f3d4c29db5436fc1454deef65aee64c2a8f66331"&&I.identity(T.source_reader_parent).git_blob==="3103eae055c66edf34c375d7c45f8ec38d922c28");
 const q=JSON.parse(T.request_proof);ck("one exact caller workspace slot",q.private_slots.length===1&&q.private_slots[0].binding_alias==="workspace"&&I.utf8(workspace).length===q.private_slots[0].bytes&&I.sha256(I.utf8(workspace))===q.private_slots[0].sha256);
 const slot=q.private_slots[0].marker,phases=[];
 function restore(s){const out=s.split(slot).join(workspace);ck("all explicit request slot restored",!out.includes(slot));return out;}
 for(const r of q.phases){const oldText=restore(r.parent_request_text_projection),newText=restore(r.candidate_request_text_projection),old=JSON.parse(oldText),neo=JSON.parse(newText);
 ck("whole exact request original identities "+r.phase,same(I.identity(oldText),r.parent)&&same(I.identity(newText),r.candidate)&&I.canonical(old)===oldText&&I.canonical(neo)===newText);
 const keys=Object.keys(old).sort(),changed=keys.filter(k=>!same(old[k],neo[k]));
 ck("all and only actual changed request fields "+r.phase,same(keys,Object.keys(neo).sort())&&same(changed,r.changed_fields)&&same(keys.filter(k=>!changed.includes(k)),r.unchanged_fields)&&same(changed,r.phase==="PREP"?["args","idempotency_key","stdin"]:["args","cwd","idempotency_key"]));
 let f={...old},b={...neo};for(const k of changed){f[k]=neo[k];b[k]=old[k];}
 ck("entire request field forward "+r.phase,I.canonical(f)===newText);
 ck("entire request field reverse "+r.phase,I.canonical(b)===oldText);
 ck("full unchanged parent resource tuple "+r.phase,neo.host==="desktop"&&neo.executable==="/usr/bin/python3"&&neo.memory_max_bytes===1073741824&&neo.nice===10&&neo.timeout_seconds===(r.phase==="PREP"?300:1200)&&same(neo.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&!Object.hasOwn(neo,"cpu_quota_percent")&&!Object.hasOwn(old,"cpu_quota_percent"));
 ck("SOURCE stdin omitted and PREP bounded payload "+r.phase,r.phase==="SOURCE"?(!Object.hasOwn(neo,"stdin")&&!Object.hasOwn(old,"stdin")):(typeof neo.stdin==="string"&&I.utf8(neo.stdin).length===258290&&I.utf8(neo.stdin).length<=1048576));
 ck("same isolated flags "+r.phase,same(neo.args.slice(0,3),["-I","-S","-B"]));
 phases.push({phase:r.phase,parent:r.parent,candidate:r.candidate,changed_fields:changed,whole_forward_equal:true,whole_reverse_equal:true,CPU:"OMITTED",stdin:r.phase==="SOURCE"?"OMITTED":"EXPLICIT_BOUNDED_PAYLOAD"});
 }
 ck("two exact distinct phases",same(phases.map(r=>r.phase),["PREP","SOURCE"]));
 return{schema:"heptakernel.weight-and-source63.independent-whole-outer-lineage-review.v1",status:"STATIC_PASS",check_count:checks.length,checks,transforms:transformed,total_edits:edits,preserved_declared_regions:preserved,request_field_comparisons:phases,functional_readers_executed_on_new_actual_records:false,actual_new_stage_result:null,execution:{H_calls:0,staging:0,producer_starts:0,Python_execution:0,VM_execution:0,compiler_execution:0,native_execution:0,main_writes:0}};
}