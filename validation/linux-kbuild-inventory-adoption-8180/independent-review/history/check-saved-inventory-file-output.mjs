// SPDX-License-Identifier: MIT
// Read saved inputs/outputs as bytes only. No project imports or execution.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
const [configuration,destination]=process.argv.slice(2);
assert(configuration&&destination&&process.argv.length===4);
const id=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update("blob "+b.length+"\0").update(b).digest("hex")});
function read(p,cap){
 const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const a=fs.fstatSync(fd,{bigint:true});assert(a.isFile()&&a.size<=BigInt(cap));const b=fs.readFileSync(fd),z=fs.fstatSync(fd,{bigint:true});for(const k of ["dev","ino","size","mtimeNs","ctimeNs"])assert.equal(a[k],z[k]);assert.equal(b.length,Number(a.size));return b;}finally{fs.closeSync(fd);}
}
const cfgRaw=read(configuration,1048576),cfg=JSON.parse(cfgRaw);
assert.equal(cfg.schema,"heptakernel.kbuild-inventory-independent-readback-inputs.v1");
const same=(a,b,label)=>assert.deepEqual(a,b,label);
const pinned=(p,expected,cap)=>{const b=read(p,cap);same(id(b),expected,"whole identity "+p);return b;};
const b64=s=>{assert.equal(typeof s,"string");const b=Buffer.from(s,"base64");assert.equal(b.toString("base64"),s);return b;};
const rows=(b,max)=>{assert(!b.length||b.at(-1)===10);const a=b.length?b.toString("utf8").slice(0,-1).split("\n"):[];assert(a.length<=max);return a.map(s=>{assert(s.length&&Buffer.byteLength(s)<=65536);return JSON.parse(s);});};
const names=["report.json","source-paths.jsonl","directory-objects.jsonl","kconfig-source-edges.jsonl","kconfig-literal-targets.jsonl","kconfig-literal-targets-report.json","kconfig-arch-matrix-memberships.jsonl","kconfig-arch-matrix-union.jsonl","kconfig-arch-matrix-report.json"];
same(Object.keys(cfg.inventory).sort(),[...names].sort());
const input={};for(const n of names)input[n]=pinned(path.join(cfg.inventory_root,n),cfg.inventory[n],67108864);
const source=JSON.parse(input["report.json"]),legacy=JSON.parse(input["kconfig-arch-matrix-report.json"]);
assert.equal(source.linux_commit,"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d");
assert.equal(source.linux_root_tree,"d07c331ebf5acbde9ebf9caea9eac6e33b07ad77");
const records=rows(input["source-paths.jsonl"],150000),dirs=rows(input["directory-objects.jsonl"],20000),paths=new Map(),trees=new Map([["",{oid:source.linux_root_tree,children:[]}]]);
for(const d of dirs){const p=b64(d.path_b64).toString("latin1");assert(!trees.has(p));trees.set(p,{oid:d.oid,children:[]});}
for(const r of records){const p=b64(r.path_b64).toString("latin1");assert(!paths.has(p)&&!trees.has(p));paths.set(p,r);}
for(const [isDir,list]of [[false,records],[true,dirs]])for(const r of list){
 const p=b64(r.path_b64),slash=p.lastIndexOf(47),parent=p.subarray(0,slash<0?0:slash).toString("latin1"),name=p.subarray(slash+1);
 assert(name.length&&trees.has(parent)&&/^[0-9a-f]{40}$/.test(r.oid));
 const mode=isDir?"40000":r.mode,key=isDir?Buffer.concat([name,Buffer.from("/")]):name;
 trees.get(parent).children.push({key,raw:Buffer.concat([Buffer.from(mode+" "),name,Buffer.from([0]),Buffer.from(r.oid,"hex")])});
}
for(const t of trees.values()){const b=Buffer.concat(t.children.sort((a,b)=>Buffer.compare(a.key,b.key)).map(x=>x.raw));assert.equal(crypto.createHash("sha1").update("tree "+b.length+"\0").update(b).digest("hex"),t.oid);}
assert.equal(Object.hasOwn(source,"git_tree_objects_verified"),false);
assert.equal(source.counts.tracked_paths,records.length);
assert.equal(source.counts.directory_tree_objects,dirs.length);
const reqRaw=pinned(cfg.requests_path,cfg.requests,65536),requests=JSON.parse(reqRaw);
assert.equal(requests.profiles.length,26);assert.equal(requests.host_input_scope,"EXPLICIT_FIXTURE_DATA_NOT_OBSERVED_HOST");
const reportRaw=pinned(path.join(cfg.output_root,"report.json"),cfg.report,1048576),report=JSON.parse(reportRaw);
assert.equal(report.schema,"heptakernel.linux-kbuild-inventory-consumer.v1");
assert.equal(report.profile_count,26);same(report.requests,cfg.requests);
for(const n of names)same(report.inventory_inputs[n],cfg.inventory[n],"nine exact input mapping");
assert.equal(report.legacy_matrix_bytes_unchanged,true);assert.equal(report.all_input_bytes_reread_equal,true);
assert.equal(report.source_line_content_rechecked,false);
assert.equal(report.legacy_matrix.profile_origin,"SYNTHETIC_DIRECTORY_LABELS_NOT_KBUILD_ENVIRONMENT");
assert.equal(legacy.profiles.length,21);assert.equal(report.legacy_matrix.counts.architecture_profiles,21);
assert.equal(report.source_relation.consumer_source.git_blob,"4f6aa84df5d3590ff9791de9e27686e1493dab1d");
assert.equal(report.source_relation.selector.git_blob,"f4008ea029e638f73c838c160b2ed9e5286863e9");
assert.equal(report.source_relation.old_module_imported,false);
assert.equal(report.fixed_source_readback.status,"ALL_FIXED_SOURCE_BYTES_REREAD_EQUAL");
assert.equal(report.fixed_source_readback.files,34);assert.equal(report.fixed_source_readback.bytes,255646);
assert.equal(report.verified_tree_objects,trees.size);
same(report.source_report_tree_counts,{field:"git_tree_objects_verified",present:false,reported_value:null,comparison:"MISSING_IN_ORIGINAL_REPORT",independent_reconstructed_tree_objects:trees.size,independent_reconstructed_tracked_paths:records.length,independent_reconstructed_directory_objects:dirs.length});
const original=rows(input["kconfig-literal-targets.jsonl"],10000),rawEdges=rows(input["kconfig-source-edges.jsonl"],10000);
assert.equal(original.length,1935);assert.equal(rawEdges.length,original.length);
for(let j=0;j<original.length;j++)for(const[k,v]of Object.entries(rawEdges[j]))same(original[j][k],v,"inherited edge");
const inventoryHashes={};for(const n of names)inventoryHashes[n]=id(input[n]);
const outputHashes=[],summaries=[];
let outputBytes=0,comparedEdges=0,comparedFiles=0,undefinedHeaderOperands=0;
const output=(name,expected)=>{assert(/^[a-z0-9_-]+\/(selector.json|edges.jsonl|files.jsonl)$/.test(name));const b=pinned(path.join(cfg.output_root,name),{bytes:expected.bytes,sha256:expected.sha256,git_blob:expected.git_blob},67108864);outputHashes.push({path:name,...id(b)});outputBytes+=b.length;assert(outputBytes<=134217728);return b;};
function targetOf(parent,kind,operand){
 let t=operand;
 if(!t||t.includes("\0"))return ["UNRESOLVED_LITERAL_SYNTAX",null,null];
 if(t[0]==='"'){if(t.length<3||t.at(-1)!=='"')return ["UNRESOLVED_LITERAL_SYNTAX",null,null];t=t.slice(1,-1);}
 else if(t[0]==="'")return ["UNRESOLVED_LITERAL_SYNTAX",null,null];
 if(!t||/["'# \t\r\n]/.test(t))return ["UNRESOLVED_LITERAL_SYNTAX",null,null];
 if([...t].some(x=>"$*?[]\\".includes(x)))return ["UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE",null,null];
 if(t.startsWith("/"))return ["OUTSIDE_TRACKED_TREE",null,null];
 const prefix=kind==="rsource"||kind==="orsource"?parent.slice(0,Math.max(0,parent.lastIndexOf("/"))):"";
 const stack=[];for(const x of (prefix?prefix+"/"+t:t).split("/")){if(!x||x===".")continue;if(x===".."&&stack.length&&stack.at(-1)!=="..")stack.pop();else stack.push(x);}
 const resolved=stack.join("/")||".";
 if(resolved==="."||resolved===".."||resolved.startsWith("../"))return ["OUTSIDE_TRACKED_TREE",null,null];
 const hit=paths.get(resolved);
 if(!hit)return [kind==="osource"||kind==="orsource"?"OPTIONAL_UNTRACKED_LITERAL":"REQUIRED_UNTRACKED_LITERAL",resolved,null];
 return [hit.type==="blob"&&["100644","100755"].includes(hit.mode)?"TRACKED_REGULAR_LITERAL":"TRACKED_NONREGULAR_LITERAL",resolved,hit.oid];
}
for(let n=0;n<requests.profiles.length;n++){
 const requested=requests.profiles[n],summary=report.profiles[n],fixed=cfg.expected_profiles[n];
 assert.equal(summary.id,requested.id);assert.equal(fixed.id,requested.id);
 const prefix=requested.id+"/";
 for(const [field,file]of [["selector","selector.json"],["edges","edges.jsonl"],["files","files.jsonl"]])assert.equal(summary[field].path,prefix+file);
 const selector=JSON.parse(output(prefix+"selector.json",summary.selector));
 same(selector.request,requested.request);assert.equal(selector.linux_commit,source.linux_commit);
 assert.equal(selector.selected_architecture_makefile,"arch/"+fixed.SRCARCH.value+"/Makefile");
 same(selector.direct_architecture_selector_projection.SRCARCH,fixed.SRCARCH);
 same(selector.direct_architecture_selector_projection.HEADER_ARCH,fixed.HEADER_ARCH);
 assert.equal(selector.whole_source_manifest.git_blob,"049b5e423c849031cbc276469b6b35be718de054");
 assert.equal(selector.whole_source_files,34);assert.equal(selector.whole_source_bytes,255646);
 for(const flag of ["full_Make_evaluated","full_Kconfig_evaluated","activated_config","inventory_complete","full_rewrite_complete"])assert.equal(selector[flag],false);
 const edges=rows(output(prefix+"edges.jsonl",summary.edges),10000),files=rows(output(prefix+"files.jsonl",summary.files),150000);
 assert.equal(edges.length,original.length);
 const expected=[],byParent=new Map();
 for(let j=0;j<original.length;j++){
  const old=original[j],actual=edges[j],parent=b64(old.path_b64).toString("latin1");
  for(const[k,v]of Object.entries(old))same(actual[k],v,"full inherited edge");
  let operand=b64(old.operand_b64).toString("latin1");const changed=[],unknown=[];
  for(const name of ["SRCARCH","HEADER_ARCH"]){
   const re=new RegExp("\\$\\("+name+"\\)|\\$\\{"+name+"\\}|\\$"+name+"(?![A-Za-z0-9_])","g");
   if(!re.test(operand))continue;re.lastIndex=0;
   if(fixed[name].state==="known"){changed.push(name);operand=operand.replace(re,fixed[name].value);}
   else{unknown.push(name);if(name==="HEADER_ARCH")undefinedHeaderOperands++;}
  }
  const [resolution,target,oid]=targetOf(parent,old.kind,operand);
  const value={parent,resolution,target,oid,operand,changed:changed.sort(),unknown:unknown.sort()};
  expected.push(value);if(!byParent.has(parent))byParent.set(parent,[]);byParent.get(parent).push(j);
  assert.equal(actual.selector_operand_b64,Buffer.from(operand,"latin1").toString("base64"));
  same(actual.selector_substituted_variables,value.changed);same(actual.selector_unresolved_variables,value.unknown);
  assert.equal(actual.selector_resolution,resolution);
  assert.equal(actual.selector_target_path_b64,target===null?null:Buffer.from(target,"latin1").toString("base64"));
  assert.equal(actual.selector_target_oid,oid);
 }
 const reached=new Map([["Kconfig",{depth:0,parent:null,line:null}]]),queue=["Kconfig"];
 for(let q=0;q<queue.length;q++){const parent=queue[q];for(const j of byParent.get(parent)||[]){
  const e=expected[j];if(original[j].source_context!=="DIRECTIVE_LEXICAL_CANDIDATE"||e.resolution!=="TRACKED_REGULAR_LITERAL")continue;
  if(!reached.has(e.target)){reached.set(e.target,{depth:reached.get(parent).depth+1,parent,line:original[j].line});queue.push(e.target);}
 }}
 const counts={};for(let j=0;j<edges.length;j++){
  const e=expected[j],route=!reached.has(e.parent)?"SOURCE_NOT_REACHED":original[j].source_context!=="DIRECTIVE_LEXICAL_CANDIDATE"?"NON_DIRECTIVE_CONTEXT":e.resolution==="TRACKED_REGULAR_LITERAL"?"FOLLOWED_TRACKED_FILE":"REACHED_UNRESOLVED_OR_UNFOLLOWABLE";
  assert.equal(edges[j].selector_root_route,route);assert.equal(edges[j].selector_root_parent_depth,reached.has(e.parent)?reached.get(e.parent).depth:null);counts[route]=(counts[route]||0)+1;
 }
 const expectedFiles=[...reached].sort((a,b)=>Buffer.compare(Buffer.from(a[0],"latin1"),Buffer.from(b[0],"latin1"))).map(([p,v])=>({path_b64:Buffer.from(p,"latin1").toString("base64"),oid:paths.get(p).oid,depth:v.depth,first_parent_b64:v.parent===null?null:Buffer.from(v.parent,"latin1").toString("base64"),first_parent_line:v.line}));
 same(files,expectedFiles,"every complete projected file");
 same(summary.counts,{...counts,all_lexical_edges:original.length,reachable_regular_files:files.length},"complete route counts");
 same(summary.selector_bindings,{SRCARCH:fixed.SRCARCH,HEADER_ARCH:fixed.HEADER_ARCH});
 for(const flag of ["undefined_or_unresolved_values_defaulted","source_line_content_rechecked","full_Make_evaluated","full_Kconfig_evaluated","activated_config","inventory_complete","full_rewrite_complete"])assert.equal(summary[flag],false);
 assert.equal(summary.architecture_source_selected,true);
 comparedEdges+=edges.length;comparedFiles+=files.length;
 summaries.push({id:requested.id,SRCARCH:fixed.SRCARCH.value,HEADER_ARCH_state:fixed.HEADER_ARCH.state,HEADER_ARCH:fixed.HEADER_ARCH.value,complete_edges:edges.length,complete_files:files.length,routes:counts});
}
same(report.output_files_before_report,outputHashes);
assert.equal(report.output_bytes_before_report,outputBytes);
assert.equal(outputHashes.length,78);assert.equal(comparedEdges,50310);
for(const flag of ["full_Make_evaluated","full_Kconfig_evaluated","activated_config","inventory_complete","full_rewrite_complete"])assert.equal(report[flag],false);
for(const count of ["make_calls","shell_macro_calls","compiler_calls","native_calls","old_inventory_CLI_or_build_calls"])assert.equal(report[count],0);
const byArch=new Map(legacy.profiles.map(p=>[p.arch_profile,new Set()])),byPath=new Map();
const memberships=rows(input["kconfig-arch-matrix-memberships.jsonl"],3150000),union=rows(input["kconfig-arch-matrix-union.jsonl"],150000);
for(const r of memberships){const p=b64(r.path_b64).toString("latin1"),s=byArch.get(r.arch_profile);assert(s&&!s.has(p)&&paths.has(p));assert.equal(r.oid,paths.get(p).oid);s.add(p);if(!byPath.has(p))byPath.set(p,[]);byPath.get(p).push(r.arch_profile);}
for(const r of union){const p=b64(r.path_b64).toString("latin1");same(r.arch_profiles,byPath.get(p));assert.equal(r.oid,paths.get(p).oid);byPath.delete(p);}
assert.equal(byPath.size,0);
for(const p of legacy.profiles){assert.equal(p.reachable_files,byArch.get(p.arch_profile).size);assert(byArch.get(p.arch_profile).has("Kconfig"));}
assert.equal(legacy.counts.membership_rows,memberships.length);assert.equal(legacy.counts.union_reachable_files,union.length);
function listFiles(root,prefix=""){const out=[];for(const e of fs.readdirSync(path.join(root,prefix),{withFileTypes:true})){assert(!e.isSymbolicLink());const p=prefix+e.name;if(e.isDirectory())out.push(...listFiles(root,p+"/"));else{assert(e.isFile());out.push(p);}}return out;}
same(listFiles(cfg.output_root).sort(),["report.json",...outputHashes.map(x=>x.path)].sort(),"all output files exactly covered");
for(const n of names)pinned(path.join(cfg.inventory_root,n),cfg.inventory[n],67108864);
pinned(cfg.requests_path,cfg.requests,65536);
pinned(path.join(cfg.output_root,"report.json"),cfg.report,1048576);
for(const r of outputHashes)pinned(path.join(cfg.output_root,r.path),{bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob},67108864);
const result={schema:"heptakernel.kbuild-inventory-independent-readback-result.v1",status:"PASS_COMPLETE_SAVED_LEDGER_AND_26_PROFILE_PROJECTIONS",configuration:id(cfgRaw),original_author_report:cfg.report,original_nine_inputs:inventoryHashes,original_input_bytes:names.reduce((a,n)=>a+input[n].length,0),complete_pinned_tree_objects:trees.size,tracked_paths:records.length,legacy_profiles:21,legacy_membership_rows:memberships.length,legacy_union_files:union.length,new_profiles:26,output_files:79,output_bytes:outputBytes+reportRaw.length,complete_projected_edges:comparedEdges,complete_projected_files:comparedFiles,undefined_HEADER_ARCH_operands_preserved:undefinedHeaderOperands,profiles:summaries,all_original_inputs_and_outputs_reread_equal:true,source_line_contexts_inherited_not_reparsed:true,execution:{project_methods:0,consumer_CLI:0,make:0,shell_macros:0,compiler:0,native:0,guest:0},full_Make_evaluated:false,full_Kconfig_evaluated:false,inventory_complete:false,full_rewrite_complete:false};
const raw=Buffer.from(JSON.stringify(result,null,2)+"\n");
fs.writeFileSync(destination,raw,{flag:"wx",mode:0o644});assert(read(destination,1048576).equals(raw));
process.stdout.write(JSON.stringify({status:result.status,result:id(raw),input_bytes:result.original_input_bytes,profiles:26,edges:comparedEdges,files:comparedFiles,old_methods:0,consumer_CLI:0,native:0})+"\n");
