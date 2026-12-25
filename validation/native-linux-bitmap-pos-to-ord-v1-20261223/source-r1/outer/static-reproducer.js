function verifyBitmapPosToOrdOuter(T,bindings,I,forbiddenLiterals) {
"use strict";
if(!Array.isArray(forbiddenLiterals)||!forbiddenLiterals.length||forbiddenLiterals.some(x=>typeof x!=="string"||!x.length))throw Error("explicit in-memory private literals required");
const checks=[];function need(ok,label){checks.push({label,pass:!!ok});if(!ok)throw Error(label);}
const eq=(a,b)=>I.canonical(a)===I.canonical(b),ident=(a,b)=>["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
function unit(text,name,kind="def",indent=0){const lines=text.match(/[^\n]*\n|[^\n]+$/g)||[],pre=" ".repeat(indent)+kind+" "+name+(kind==="def"?"(":"");let found=[];for(let i=0;i<lines.length;i++)if(lines[i].startsWith(pre))found.push(i);need(found.length===1,"one complete "+name);let end=found[0]+1;for(;end<lines.length;end++)if(lines[end].trim()&&lines[end].length-lines[end].trimStart().length<=indent)break;while(end>found[0]+1&&!lines[end-1].trim())end--;return lines.slice(found[0],end).join("");}
function inverse(proof,oldText,newText,label){
 need(ident(I.identity(oldText),proof.parent_identity)&&ident(I.identity(newText),proof.candidate_identity),label+" whole parent/candidate identities");
 let current=oldText;
 for(const[eidx,e]of proof.edits.entries()){need(Number.isInteger(e.position)&&e.position>=0&&e.position<=current.length&&typeof e.old==="string"&&typeof e.new==="string"&&e.old!==e.new&&current.slice(e.position,e.position+e.old.length)===e.old,label+" forward exact span "+eidx);current=current.slice(0,e.position)+e.new+current.slice(e.position+e.old.length);}
 need(current===newText,label+" full forward");
 for(const[eidx,e]of [...proof.edits].reverse().entries()){need(current.slice(e.position,e.position+e.new.length)===e.new,label+" reverse exact span "+eidx);current=current.slice(0,e.position)+e.old+current.slice(e.position+e.new.length);}
 need(current===oldText,label+" full reverse");
}
const spec=JSON.parse(T.spec),selection=JSON.parse(T.selection),bundle=JSON.parse(T.bundle),files=bundle.files,fp="tests/fixtures/linux_bitmap_pos_to_ord_v1/";
const expectedRoles=["assembler","assembler_inverse","auditor","auditor_inverse","bootstrap","bootstrap_inverse","bundle","donor_assembler","donor_auditor","donor_bootstrap","donor_bundle","donor_preparation","donor_selection","donor_spec","helper_proof","preparation","preparation_inverse","selection","spec"].sort();
need(eq(Object.keys(T).sort(),expectedRoles),"all19 complete public role texts");
for(const role of expectedRoles)need(forbiddenLiterals.every(value=>!T[role].includes(value)),"no private literal in "+role);
for(const role of ["preparation","auditor","bootstrap","assembler"])inverse(JSON.parse(T[role+"_inverse"]),T["donor_"+role],T[role],role);
const helpers=JSON.parse(T.helper_proof);
need(helpers.count===22&&helpers.rows.length===22&&helpers.all_whole_text_equal===true,"all22 whole original boundary units");
for(const row of helpers.rows){
 const kind=row.name==="Audit"?"class":"def",indent=["whole_inverse","function_bodies"].includes(row.name)?4:0;
 const a=unit(T["donor_"+row.role],row.name,kind,indent),b=unit(T[row.role],row.name,kind,indent);
 need(a===b&&ident(I.identity(a),row.parent)&&ident(I.identity(b),row.candidate),row.role+" whole unchanged "+row.name);
}
need(unit(T.auditor,"Audit","class").length===3698,"entire original Audit3698B");
const textMap={"bootstrap.py":T.bootstrap,"prepare.py":T.preparation,"selection-template.json":T.selection,"source-audit.py":T.auditor,"source-bundle.json":T.bundle};
const current=eval(T.assembler)(spec,textMap,bindings,I),parentSpec=JSON.parse(T.donor_spec),parentBindings={workspace:bindings.workspace,base:bindings.workspace+parentSpec.binding_recipe.base_suffix,prep_key:parentSpec.binding_recipe.prep_key,source_key:parentSpec.binding_recipe.source_key};
const parent=eval(T.donor_assembler)(parentSpec,{"bootstrap.py":T.donor_bootstrap,"prepare.py":T.donor_preparation,"selection-template.json":T.donor_selection,"source-audit.py":T.donor_auditor,"source-bundle.json":T.donor_bundle},parentBindings,I);
need(parent.computed.PREP.git_blob==="ac874ea6b564c79b251feec6bc0206fc4e465807"&&parent.computed.SOURCE.git_blob==="c7239f23f7d274e979b22e184eaa252adcd91e04","both actual donor full exact requests reconstructed");
need(current.executed===false&&parent.executed===false,"pure assembly has no execution");
for(const phase of ["PREP","SOURCE"]){
 const rawKey=phase==="PREP"?"prep_request_raw":"source_request_raw",a=JSON.parse(parent[rawKey]),b=JSON.parse(current[rawKey]);
 need(eq(Object.keys(a).sort(),Object.keys(b).sort()),phase+" exact original field set");
 const changed=Object.keys(a).sort().filter(k=>!eq(a[k],b[k]));
 need(eq(changed,phase==="PREP"?["args","idempotency_key","stdin"]:["args","cwd","idempotency_key"]),phase+" only intended complete fields differ");
 for(const key of ["host","executable","env","memory_max_bytes","nice","timeout_seconds"])need(eq(a[key],b[key]),phase+" original "+key);
 need(b.host==="desktop"&&b.executable==="/usr/bin/python3"&&eq(b.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&b.memory_max_bytes===1073741824&&b.nice===10&&b.timeout_seconds===(phase==="PREP"?300:1200),phase+" fixed ordinary process limits");
 need(!("cpu_quota_percent"in b)&&!Object.keys(b).some(k=>/cpu/.test(k)),phase+" original CPU omission");
 need(eq(b.args.slice(0,3),["-I","-S","-B"]),phase+" isolated standard Python flags");
 need(phase==="PREP"?b.stdin===current.stdin_raw:!("stdin"in b),phase+" exact explicit/omitted stdin");
}
need(bundle.state==="UNEXECUTED"&&bundle.source_count===61&&Object.keys(files).length===61,"original61 source tuple stays unexecuted");
need(I.identity(T.bundle).git_blob==="f43ed5b70a6566939679fdb14394d75d8e156068"&&I.identity(T.bundle).bytes===1496831,"whole frozen core bundle unchanged");
need(selection.files.length===61&&selection.expected_project_modules.length===5&&selection.test_methods.length===20,"source61 five modules20methods");
let sourceBytes=0;for(const row of selection.files){need(row.origin==="immutable_git_bundle"&&ident(I.identity(files[row.path].content),row),"complete source input "+row.path);sourceBytes+=row.bytes;}
need(sourceBytes===1386853,"complete source content byte sum");
const py=Object.keys(files).filter(p=>p.endsWith(".py")).sort();need(py.length===5&&eq(py.map(p=>p.split("/").pop().slice(0,-3)).sort(),[...selection.expected_project_modules].sort()),"five exact project module basenames");
const control=files["tests/test_linux_bitmap_pos_to_ord_v1.py"].content,methodNames=[...control.matchAll(/^    def (test_\w+)\(self\):/gm)].map(m=>m[1]);
need(eq(methodNames,selection.test_methods)&&eq(methodNames.map(n=>"test_linux_bitmap_pos_to_ord_v1.Controls."+n),selection.test_methods_fully_qualified),"all20 original complete fully-qualified methods");
const lock=JSON.parse(files["compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json"].content),abi=JSON.parse(files["compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json"].content);
need(eq(Object.keys(lock).sort(),["commit","definitions","exact_source_notes","files","repository","schema","scope","selected_functions"].sort())&&lock.files.length===31&&lock.definitions.length===29&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","exact flat31/29 Linux lock");
const linuxPrefix="tests/linux_reference/bitmap_pos_to_ord_locked/";
for(const row of lock.files)need(eq(Object.keys(row).sort(),["bytes","git_blob","local_path","mode","sha256","upstream_path"].sort())&&row.local_path===linuxPrefix+row.upstream_path&&ident(row,files[row.local_path]),"whole pinned Linux file "+row.upstream_path);
for(const row of lock.definitions){const src=files[linuxPrefix+row.upstream_path].content,pos=src.indexOf(row.text);need(eq(Object.keys(row).sort(),["name","upstream_path","first_line","text","bytes","sha256","git_blob","mode"].sort())&&pos>=0&&src.indexOf(row.text,pos+1)<0&&src.slice(0,pos).split("\n").length===row.first_line&&ident(I.identity(row.text),row),"full named Linux definition "+row.name);}
need(selection.author_pins.length===50&&selection.lineages.length===6&&selection.lineages.reduce((s,r)=>s+r.edits,0)===18,"50data pins and six18-edit ancestry closures");
need(eq(abi,selection.abi_expected)&&abi.export_count===2&&abi.expected_metadata_bytes===672&&abi.source_counts.functions===2&&abi.source_counts.blocks===38&&abi.source_counts.instructions===250,"original readonly two-export ABI");
for(const row of abi.exports)need(eq(row.parameter_codes,[6,1,1])&&row.scalar_register_words===4&&row.effect_mask===10&&row.output_argument_index===null,"complete readonly four-physical-word ABI "+row.name);
const shape=eval("("+files[fp+"static-source-shape.js.txt"].content.trim()+")")(files[abi.source].content);
need(shape.typed_edges===48&&shape.functions.every(x=>x.maximum_typed_parameters===15&&x.maximum_physical_parameters===16&&x.blocks===19),"all48 edges with original compiler16/parser40");
for(const row of selection.lineages){const proof=JSON.parse(files[row.proof.path].content);need(eq(Object.keys(proof).sort(),row.proof_keys)&&eq(proof.parent_identity,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,row.parent[k]])))&&eq(proof.candidate_identity,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,row.candidate[k]]))),"original core proof schema "+row.role);let text=files[row.parent.path].content;for(const e of proof.edits){need(e.old.length>0&&text.split(e.old).length===2&&text.slice(e.position,e.position+e.old.length)===e.old,"PREP unchanged unique-nonempty inverse admission "+row.role);text=text.slice(0,e.position)+e.new+text.slice(e.position+e.old.length);}need(text===files[row.candidate.path].content,"complete original core forward "+row.role);}
const wantedStreams={corpus:5316,goldens:1024,properties:508,mutants:34,"parser-refusals":32,"python-observer-pin-refusals":310};
need(eq(selection.planned_observation_counts,wantedStreams),"all six original lists and planned row counts");
need(eq(selection.planned_counter_subset,{parses:67,calls:6886,returns:6880,internal_calls:0,stores:0})&&eq(selection.planned_admitted_nonreturns,{instruction_fuel:2,block_fuel:2,checked_shift_mutants:2,total:6,instructions:32,blocks:12,loads:0,stores:0}),"six explicit nonreturns retain32 IR/12blocks");
need(eq(selection.planned_refusal_counts,{"raw-carrier":24,"readonly-carrier":10,"fuel-admission":8,"actual-fuel-exception":4,"strict-observer":64,"pin-refusal":200}),"all310 original refusal data records");
need(selection.mutation_plan.length===34&&selection.parser_plan.length===32,"34semantic/32parser planned witnesses");
need(T.auditor.includes('memory_events is not an original VM field.')&&!T.auditor.includes('actual["memory_events"]'),"no invented VM data field");
need(T.auditor.includes('all6848 ordinary records and exact observed maxima')&&T.auditor.includes('two instruction-fuel, two block-fuel and two checked-shift calls return no result.'),"retained data census boundaries");
const payload=JSON.parse(current.stdin_raw),expect=JSON.parse(T.bootstrap.match(/EXPECTED = json.loads\(r'''([\s\S]*?)'''\)/)[1]),parts=JSON.parse(T.bootstrap.match(/EXTERNAL_BUNDLE_PARTS = json.loads\(r'''([\s\S]*?)'''\)/)[1]);
need(I.identity(current.stdin_raw).bytes<1048576&&payload.files.length===3&&!payload.files.some(x=>x.name==="source-bundle.json"),"bounded original stdin excludes external source bundle");
for(const row of payload.files)need(ident(I.identity(row.content),expect[row.name])&&ident(row,expect[row.name]),"bootstrap exact inline original "+row.name);
need(ident(expect["source-bundle.json"],I.identity(T.bundle))&&parts.length===2&&eq(parts.map(x=>x.identity.bytes),[900000,596831])&&eq(parts,payload.external_bundle.parts),"exact two original source parts");
need(current.external_parts.map(x=>x.text).join("")===T.bundle&&current.external_parts.every(x=>x.identity.mode===384&&x.identity.bytes<=900000),"complete raw parts join without separators or reconstruction");
need(T.bootstrap.includes('len(external_rows) == 2')&&T.bootstrap.includes('"external_original_file_count": 2')&&T.bootstrap.includes('"review_file_count": 4'),"bootstrap only external part count changed");
need(T.preparation.includes('SELECTION_SHA256 = "'+current.computed.selection.sha256+'"')&&T.auditor.includes('SELECTION_SHA256 = "'+current.computed.selection.sha256+'"'),"both programs bind actual selection bytes");
need(T.preparation.includes('AUDITOR_SHA256 = "'+I.identity(T.auditor).sha256+'"')&&T.preparation.includes('BUNDLE_SHA256 = "'+I.identity(T.bundle).sha256+'"'),"exact future auditor and source bundle");
const source=JSON.parse(current.source_request_raw),inputs=JSON.parse(current.predicted_inputs_raw);
need(eq(inputs.files,Object.fromEntries(selection.files.map(r=>[r.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,r[k]]))])))&&source.args[source.args.indexOf("--inputs-sha256")+1]===I.identity(current.predicted_inputs_raw).sha256,"whole predicted61 input map bound to SOURCE");
need(T.preparation.includes('"timeout_seconds": 1200, "idempotency_key": selection["future_source_key"]')&&T.preparation.includes('"--output", str(base / "source-controls-r1")'),"future SOURCE constructed with fixed original fields");
return {schema:"heptakernel.bitmap-pos-to-ord.outer-static-review.v1",state:"UNEXECUTED",checks:checks.length,all_passed:checks.every(x=>x.pass),results:checks,computed:current.computed,parent_computed:parent.computed,source_count:61,source_bytes:sourceBytes,whole_preserved_units:22,original_Audit_bytes:3698,ordinary_rows_planned:6848,calls_planned:6886,returns_planned:6880,controlled_nonreturns_planned:6,project_executions:0,H_calls:0,producer_calls:0,main_writes:0};
}
