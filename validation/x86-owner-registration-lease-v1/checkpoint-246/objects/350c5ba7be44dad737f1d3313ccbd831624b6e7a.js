async function checkpointOriginalBinaryProgress(key,before,pages,expected,version){
 const I=eval(load("recovery-integrity-helpers").content),U=I.U,C=eval("("+load("root-create-verified-source")+")"),P=eval(load("root-lexical-projector-text")),bindings=load("aggregate-source-238-projection-bindings"),records=[],payloads=[];
 for(const original of pages){const r={...original},v=U(JSON.parse(r.original_response_text)),marker=I.base64Encode(I.utf8("HEPTAKERNEL_CAPTURE_PROGRESS_PAGE:"+v.offset+":"+v.next_offset));
  if(r.original_response_text.includes(marker))throw Error("checkpoint payload marker collision");
  const occurrences=r.original_response_text.split(v.data_base64).length-1;if(occurrences<1)throw Error("checkpoint payload absent");
  const template=r.original_response_text.split(v.data_base64).join(marker);if(template.split(marker).join(v.data_base64)!==r.original_response_text)throw Error("checkpoint exact original restoration");
  r.original_response_template=template;delete r.original_response_text;records.push(r);payloads.push({offset:v.offset,bytes:v.next_offset-v.offset,content_base64:v.data_base64,reference_base64:marker,occurrences});
 }
 const prior=load(key+"-progress-checkpoints")||[],first=payloads[0].offset,last=payloads.at(-1),end=last.offset+last.bytes;
 const capsule={schema:"heptakernel.original-binary-read-progress.v1",scope:"PARTIAL_ORIGINAL_READS_ONLY_NOT_COMPLETE_FILE_QUALIFICATION",runtime_reset:load("runtime-reset-recovery-diagnostic-identity"),whole_expected_identity:expected,expected_version:version,before,previous_checkpoint:prior.at(-1)?.identity??null,first_offset:first,end_offset:end,records,payloads};
 const exact=I.canonical(capsule),publicText=P(exact,bindings,"project",I).text;
 if(P(publicText,bindings,"restore",I).text!==exact)throw Error("checkpoint entire lexical inverse");
 const artifactKey=key+"-progress-"+end;await C(artifactKey,publicText);
 prior.push({first_offset:first,end_offset:end,pages:pages.length,identity:load(artifactKey+"-identity")});store(key+"-progress-checkpoints",prior);
 notify({stage:"durable_IRQ_read_checkpoint",first_offset:first,end_offset:end,identity:load(artifactKey+"-identity")});
}