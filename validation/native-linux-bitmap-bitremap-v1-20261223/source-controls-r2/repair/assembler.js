function assembleBitmapBitremapSourceAuditorR2(I, originalExactText, parentAuditor, candidateAuditor, selectionText, inputsText) {
  const checks=[];function ck(name,pass){if(!pass)throw Error(name);checks.push({check:name,pass:true});}
  const same=(x,y)=>I.canonical(x)===I.canonical(y);
  const pinned=(text,git)=>I.identity(text).git_blob===git;
  ck("complete actual R1 source request",pinned(originalExactText,"af5a558eac22b92707f96e16387c7d360ab7b77c"));
  ck("complete original auditor",pinned(parentAuditor,"75d9d21460f2aa30dc9a9b5fbd3c31b3b204ee7f"));
  ck("complete one-expression repaired auditor",pinned(candidateAuditor,"e1044f456c908cb597d81dfaf49cdd13d3735977"));
  ck("unchanged complete prepared selection",pinned(selectionText,"ec5ce440cffbfd43496a33d2d79a667470fc73bc"));
  ck("unchanged complete prepared inputs",pinned(inputsText,"68b560e4b501c635f5c42597bea8f2a09d62b1da"));
  const old='0 <= value < (1 << int(types[name][1:])) for name, value in state["scalars"].items()),';
  const added='0 <= value <= {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1,\n                                   "u8": 255, "bool": 1}[types[name]]\n                    for name, value in state["scalars"].items()),';
  ck("unique exact auditor expression",parentAuditor.split(old).length===2&&candidateAuditor.split(added).length===2);
  ck("whole auditor forward and reverse",parentAuditor.replace(old,added)===candidateAuditor&&candidateAuditor.replace(added,old)===parentAuditor);
  const request=JSON.parse(originalExactText),base=request.cwd,sel=JSON.parse(selectionText),inp=JSON.parse(inputsText);
  ck("selection preserves 65 original declaration rows",Array.isArray(sel.files)&&sel.files.length===65);
  const declared=Object.fromEntries(sel.files.map(row=>[row.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(key=>[key,row[key]]))]));
  ck("actual 65 frozen source identities",Object.keys(inp.files).length===65&&Object.keys(declared).length===65&&same(inp.files,declared)&&inp.root===sel.root);
  ck("absolute base and original request paths",typeof base==="string"&&base.startsWith("/")&&request.args[3]===base+"/review-r1/source-audit.py"&&request.args[5]===base+"/review-r1/selection.json"&&request.args[7]===base+"/preparation-r1/inputs.json"&&request.args[11]===base+"/source-controls-r1");
  ck("original source request input hash",request.args[9]===I.identity(inputsText).sha256);
  ck("source auditor never consumes historical preparation future key",!parentAuditor.includes("future_source_key")&&!candidateAuditor.includes("future_source_key"));
  const pairs=[[base+"/review-r1/source-audit.py",base+"/review-r1/source-audit-r2.py"],[base+"/source-controls-r1",base+"/source-controls-r2"],[request.idempotency_key,request.idempotency_key.replace("source-controls-r1","source-controls-r2")]];
  let text=originalExactText;const edits=[];
  for(const [before,after]of pairs){ck("unique complete request replacement "+edits.length,before!==after&&text.split(before).length===2);const position=text.indexOf(before),from=I.identity(text);text=text.slice(0,position)+after+text.slice(position+before.length);edits.push({position,old:before,new:after,before:from,after:I.identity(text)});}
  let back=text;for(const e of edits.slice().reverse()){ck("whole inverse located "+e.position,back.slice(e.position,e.position+e.new.length)===e.new);back=back.slice(0,e.position)+e.old+back.slice(e.position+e.new.length);}
  ck("whole original request byte inverse",back===originalExactText);
  const changed=JSON.parse(text);
  ck("unchanged exact top-level field set",same(Object.keys(request),Object.keys(changed)));
  for(const key of Object.keys(request))if(!["args","idempotency_key"].includes(key))ck("unchanged request field "+key,same(request[key],changed[key]));
  ck("only script and fresh output argv changed",request.args.length===changed.args.length&&request.args.every((x,i)=>i===3||i===11||x===changed.args[i]));
  ck("original explicit resource limits",changed.memory_max_bytes===1073741824&&changed.timeout_seconds===1200&&changed.nice===10&&changed.host==="desktop");
  ck("stdin and CPU remain omitted",!Object.hasOwn(changed,"stdin")&&!Object.hasOwn(changed,"cpu_quota_percent"));
  ck("complete fixed new exact request",pinned(text,"2381ccf585cf15c1fe4b0f948bde6017ed9d71f2")&&I.identity(text).bytes===970);
  ck("original dynamic canonical and fresh output guards remain",candidateAuditor.includes('require(not output.exists(), "fresh output required")')&&candidateAuditor.includes('not inside(output, root) and not inside(root, output)'));
  return {schema:"heptakernel.bitmap-bitremap-source-auditor-r2-frozen-plan.v1",status:"UNEXECUTED_ROOT_RELEASE_REQUIRED",checks,request:changed,request_exact_text:text,request_identity:I.identity(text),parent_request_identity:I.identity(originalExactText),whole_request_edits:edits,unchanged_selection:I.identity(selectionText),unchanged_inputs:I.identity(inputsText),source_files:inp.files,installation:{host:"desktop",path:changed.args[3],expected_version:"absent",mode:384,link_count_required:1,content_identity:I.identity(candidateAuditor,384),source_public_git:I.identity(candidateAuditor).git_blob},output_directory:changed.args[11],reuses_actual_PREP:true,does_not_repeat_PREP:true,source_reader_git:"f2cef41212935770edd40f57471f07599e9e25c3",scope:"One repaired auditor installed only at a new exclusive filename. Original R1 source report, five refusals, files, selection and all 65 sources remain unchanged. This data-only plan performs no H operations and no producer start; a fresh root release and actual SOURCE success are required."};
}