// SPDX-License-Identifier: MIT
// New cold-data copier only. No project source is imported, evaluated, or executed.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const BASE="/tmp/heptakernel-8180-f11-pre-cold-preparation-r-02";
const TARGET="/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01";
const OUT=path.join(BASE,"data-01");
const PLAN=path.join(BASE,"preparation-plan.json");
const EXPECTED=[
  {
    "role": "baseline",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  {
    "role": "disassembly",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  {
    "role": "object",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  {
    "role": "source",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  {
    "role": "stack",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-delta-report.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  {
    "role": "decoder",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  {
    "role": "decoder_source",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode_ready_f11.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  {
    "role": "decoder_execution",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  {
    "role": "decoder_stdout",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  {
    "role": "decoder_stderr",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "role": "decoder_launch",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  {
    "role": "checker",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
  },
  {
    "role": "observer",
    "destination": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/observe-f11-pre-atomic.mjs",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335"
  }
];
const MEMBERS={
  "baseline": "inputs/c225-decoder-source.py.txt",
  "disassembly": "inputs/disassembly.stdout",
  "object": "inputs/stack-object.data",
  "source": "inputs/stack-source.hepta",
  "stack": "inputs/stack-delta-report.json",
  "decoder": "data-01/f11-decoded-report.json",
  "decoder_source": "decode_ready_f11.py",
  "decoder_execution": "original-execution.json",
  "decoder_stdout": "decode-01.stdout",
  "decoder_stderr": "decode-01.stderr",
  "decoder_launch": "frozen-launch.json"
};
const FIXED_RECIPE={bytes:6439,sha256:"1d9475297b6455c4c36de34326aca468fafb9586bcf5c292bc9553b0c6a3d4c3",git_blob:"bdb01835a3820caac8ae4884da12adb243fbac22"};
const FIXED_CUSTODY={bytes:9043,sha256:"37dc398e90886ef82adeca9a077e20c810eb87152b4f5e12e3fc83eba12c21e8",git_blob:"11caffe6a7299dba0942ca5cb7ad01a38a49e663"};
const MAX_FILE=4194304;
const ZERO_SCOPE={proof_calls:0,flags_checker_calls:0,old_preparation_calls:0,old_decoder_calls:0,compiler_calls:0,target_calls:0,guest_calls:0,refs_written:0};
function need(value,message){if(!value)throw Error(message);}
function identity(bytes){return {bytes:bytes.length,sha256:crypto.createHash("sha256").update(bytes).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+bytes.length+"\0")).update(bytes).digest("hex")};}
function sameID(actual,expected,label){for(const key of ["bytes","sha256","git_blob"])need(actual[key]===expected[key],label+": "+key);}
function stamp(s){return Object.fromEntries(["dev","ino","mode","size","mtimeNs","ctimeNs","nlink"].map(key=>[key,s[key].toString()]));}
function sameStamp(a,b,label){need(JSON.stringify(a)===JSON.stringify(b),label);}
function noLinks(filename){
 need(path.isAbsolute(filename)&&path.normalize(filename)===filename,"absolute normalized path");
 let current="/";for(const component of filename.slice(1).split("/")){current=path.join(current,component);const s=fs.lstatSync(current);need(!s.isSymbolicLink(),"symlink refused: "+current);}
}
function absent(filename){try{fs.lstatSync(filename);return false;}catch(error){if(error.code==="ENOENT")return true;throw error;}}
function readWhole(filename,expected){
 noLinks(filename);const fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);let bytes,before,after;
 try{before=fs.fstatSync(fd,{bigint:true});need(before.isFile()&&before.nlink===1n,"regular single-link input");need(before.size>=0n&&before.size<=BigInt(MAX_FILE),"input size bound");need((before.mode&0o111n)===0n,"input is data, not executable");bytes=fs.readFileSync(fd);after=fs.fstatSync(fd,{bigint:true});}
 finally{fs.closeSync(fd);}
 const named=fs.lstatSync(filename,{bigint:true});sameStamp(stamp(before),stamp(after),"opened input stable");sameStamp(stamp(after),stamp(named),"named input stable");need(bytes.length===Number(before.size),"whole input length");
 const id=identity(bytes);if(expected)sameID(id,expected,filename);return {path:filename,identity:id,stat:stamp(named),bytes};
}
function readAgain(original){
 const again=readWhole(original.path,original.identity);sameStamp(again.stat,original.stat,"input postread stat");need(again.bytes.equals(original.bytes),"input postread whole bytes");return {path:again.path,...again.identity,stat:again.stat,whole_bytes_equal:true};
}
function writeNew(filename,bytes){
 need(bytes.length<=MAX_FILE,"output size bound");const fd=fs.openSync(filename,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 const back=readWhole(filename,identity(bytes));need(back.bytes.equals(bytes),"output whole-byte readback");need((BigInt(back.stat.mode)&0o777n)===0o600n,"output mode 0600");return {path:filename,...back.identity,stat:back.stat,whole_bytes_equal:true,mode:"0600"};
}
function jsonBytes(value){return Buffer.from(JSON.stringify(value,null,2)+"\n","utf8");}
function exactKeys(value,keys,label){need(value&&typeof value==="object"&&!Array.isArray(value),label+" object");need(JSON.stringify(Object.keys(value).sort())===JSON.stringify([...keys].sort()),label+" exact fields");}

function verifyColdReceipts(report,execution,handoff,reportID){
 need(report.schema==="heptakernel.f11-saved-data-cold-restoration.v1"&&report.status==="SAVED_DATA_COLD_RESTORE_COMPLETE","exact successful saved cold report");
 need(report.data_root===handoff.root&&report.output_root==="/tmp/heptakernel-8180-f11-cold-data-01","exact cold root");
 need(report.restored_regular_files===18&&report.restored_payload_bytes===2218777&&report.data_copy_mode==="0600"&&report.directory_mode==="0700","cold member totals/modes");
 need(report.all_input_and_source_postreads_equal===true&&report.input_and_source_files===7&&report.requires_original_exit_zero_complete_stderr_and_no_failure_marker===true,"cold handoff requires original terminal");
 sameID(report.original_manifest,{bytes:7685,sha256:"d1cfb6266a1cb265b1cbb139a292fd836c957e941242c42cd90c7bfda48ca6b5",git_blob:"c71df159aa1e5672c5f6bd7f7f1be0820fb2084a"},"original archive manifest");
 const archive=report.archive_verification;
 need(archive&&archive.member_count===18&&archive.member_bytes===2218777&&archive.all_members_before_first_write===true&&archive.all_regular_no_links_or_duplicates===true&&archive.single_gzip_stream===true,"complete original archive verification");
 sameID(archive.gzip,{bytes:205923,sha256:"e907feadeed7c3572211dcd92bc9a3ef9a68c5e5720ec523c89dfb2abfcd4a29",git_blob:"7acf78cca6bb994f95d9d27f36647cdf133be15d"},"whole original gzip");
 need(Array.isArray(archive.members)&&archive.members.length===18&&Array.isArray(report.output_inventory)&&report.output_inventory.length===18,"all original member receipts");
 const members=new Map(),outputs=new Map();
 for(const row of archive.members){need(typeof row.archive_member==="string"&&!row.archive_member.startsWith("/")&&!row.archive_member.split("/").some(part=>part===""||part==="."||part==="..")&&!members.has(row.archive_member),"unique regular member name");members.set(row.archive_member,row);}
 for(const row of report.output_inventory){need(!outputs.has(row.archive_member)&&members.has(row.archive_member),"unique restored member");sameID(row,members.get(row.archive_member),"restored archive member");need(row.path===path.join(handoff.root,row.archive_member)&&row.mode==="0600","restored exact member path/mode");outputs.set(row.archive_member,row);}
 need([...members.values()].reduce((n,row)=>n+row.bytes,0)===2218777,"complete original member byte total");
 for(const row of EXPECTED.filter(row=>Object.hasOwn(MEMBERS,row.role))){sameID(members.get(MEMBERS[row.role])||{},row,"selected original member");sameID(outputs.get(MEMBERS[row.role])||{},row,"selected restored member");}
 for(const field of ["input_and_source_before_copy_readbacks","input_and_source_after_copy_readbacks"])need(Array.isArray(report[field])&&report[field].length===7,"seven cold input/source receipts");
 for(let index=0;index<7;index++){const before=report.input_and_source_before_copy_readbacks[index],after=report.input_and_source_after_copy_readbacks[index];sameID(before,after,"cold input/source whole identity");need(before.path===after.path,"cold input/source name retained");}
 need(execution.schema==="heptakernel.f11-cold-data-original-execution.v1"&&execution.status==="NEW_COLD_DATA_RESTORE_ORIGINAL_EXIT_ZERO"&&execution.unique_restorer_invocations===1,"new cold original execution");
 need(execution.original_terminal?.chunk_id==="f2c1fb"&&execution.original_terminal.exit_code===0&&execution.original_terminal.output===""&&execution.original_terminal.session_id===undefined,"actual cold completed terminal");
 need(execution.initial_and_terminal_same_tool_return===true&&JSON.stringify(execution.original_initial)===JSON.stringify(execution.original_terminal),"original initial/terminal retained");
 need(execution.failure_marker_absent===true,"original cold failure marker absent");
 sameID(execution.report,reportID,"cold execution whole report");
 sameID(execution.author_method,report.new_restorer_source,"cold method receipt");
 need(execution.author_method.git_blob==="4565b21a331ad273a82edf499794e98e4e558f5c","fixed new data restorer");
 need(typeof execution.stdout?.complete_text==="string"&&execution.stderr?.complete_text==="","complete original cold streams");
 sameID(identity(Buffer.from(execution.stdout.complete_text,"utf8")),execution.stdout,"complete cold stdout bytes");
 sameID(identity(Buffer.alloc(0)),execution.stderr,"complete empty cold stderr bytes");
 const stdout=JSON.parse(execution.stdout.complete_text);sameID(stdout.report,reportID,"cold stdout whole report");
 need(stdout.schema==="heptakernel.f11-cold-restore-terminal.v1"&&stdout.status===report.status&&stdout.files===18&&stdout.payload_bytes===2218777&&stdout.data_root===handoff.root&&stdout.requires_original_exit_zero_and_no_failure_marker===true,"cold complete stdout fields");
 for(const name of ["archive_member_imports","compiler_calls","guest_calls","old_method_calls","ref_updates","target_or_emulator_calls"])need(report.scope[name]===0&&stdout.scope[name]===0,"cold zero execution scope");
 need(execution.qualification.old_original_2198e4_resumed===false&&execution.qualification.old_method_or_archive_member_calls===0&&execution.qualification.compiler_calls===0&&execution.qualification.target_or_emulator_calls===0&&execution.qualification.guest_calls===0&&execution.qualification.ref_updates===0,"no old execution adopted");
 return {root:handoff.root,report:reportID,original_execution:{path:handoff.execution.path,bytes:handoff.execution.bytes,sha256:handoff.execution.sha256,git_blob:handoff.execution.git_blob},original_terminal:{chunk_id:"f2c1fb",exit_code:0},complete_original_stdout_and_empty_stderr_bound:true,original_failure_marker_absent:true,members:18,payload_bytes:2218777,whole_member_identities_bound:true,selected_member_identities_bound:11,wide_original_stat_fields_not_used_in_numeric_operations:true};
}

const started=process.hrtime.bigint();let stage="entry",created=false,targetCreated=false;const custody=[],sources=[];
try{
 process.umask(0o077);
 need(process.platform==="linux"&&Number(process.versions.node.split(".")[0])>=18,"Linux Node >=18");
 need(process.argv.length===2&&fileURLToPath(import.meta.url)===path.join(BASE,"prepare-cold-inputs.mjs")&&process.argv[1]===fileURLToPath(import.meta.url),"exact preparer path/argv");
 need(JSON.stringify(process.execArgv)===JSON.stringify(["--max-old-space-size=128"]),"fixed preparation heap");
 need(JSON.stringify(Object.keys(process.env).sort())===JSON.stringify(["LC_ALL","PATH"])&&process.env.LC_ALL==="C"&&process.env.PATH==="/usr/local/bin:/usr/bin:/bin","cleared preparation environment");
 noLinks(BASE);need(absent(OUT),"fresh preparation output");fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="fixed-plan";
 const planFile=readWhole(PLAN);const plan=JSON.parse(planFile.bytes.toString("utf8"));custody.push(planFile);
 exactKeys(plan,["schema","status","preparation_source","source_stage","proof_root","cold_restore","environment_observation","scope"],"preparation plan");
 need(plan.schema==="heptakernel.f11-pre-atomic-cold-preparation-plan.v1"&&plan.status==="FROZEN_PREPARATION_NOT_INVOKED","plan schema/status");
 need(plan.proof_root===TARGET&&plan.source_stage===path.join(BASE,"staged"),"fixed new paths");
 need(JSON.stringify(plan.scope)===JSON.stringify(ZERO_SCOPE),"no proof or old method permission");
 const self=readWhole(fileURLToPath(import.meta.url),plan.preparation_source);custody.push(self);
 const recipe=readWhole(path.join(plan.source_stage,"original-frozen-recipe.json"),FIXED_RECIPE);
 const oldCustody=readWhole(path.join(plan.source_stage,"input-custody.json"),FIXED_CUSTODY);custody.push(recipe,oldCustody);
 const environment=readWhole(path.join(BASE,"environment-observations.json"),plan.environment_observation);custody.push(environment);
 exactKeys(plan.cold_restore,["root","report","execution"],"cold restore handoff");
 need(path.isAbsolute(plan.cold_restore.root)&&path.normalize(plan.cold_restore.root)===plan.cold_restore.root&&plan.cold_restore.root.startsWith("/tmp/")&&plan.cold_restore.root!==TARGET&&!plan.cold_restore.root.startsWith(TARGET+"/"),"distinct cold restore data root");
 const restoreReport=readWhole(plan.cold_restore.report.path,plan.cold_restore.report),restoreExecution=readWhole(plan.cold_restore.execution.path,plan.cold_restore.execution);custody.push(restoreReport,restoreExecution);
 const restorationBinding=verifyColdReceipts(JSON.parse(restoreReport.bytes.toString("utf8")),JSON.parse(restoreExecution.bytes.toString("utf8")),plan.cold_restore,restoreReport.identity);
 stage="all-original-inputs-before-copy";
 need(absent(TARGET),"new proof root must not exist");
 need(EXPECTED.length===13&&EXPECTED.reduce((sum,row)=>sum+row.bytes,0)===2277877,"fixed complete input set");
 for(const row of EXPECTED){
  const filename=Object.hasOwn(MEMBERS,row.role)?path.join(plan.cold_restore.root,MEMBERS[row.role]):path.join(plan.source_stage,path.basename(row.destination));
  need(row.destination.startsWith(TARGET+"/")&&path.normalize(row.destination)===row.destination,"fixed destination");
  const source=readWhole(filename,row);sources.push({role:row.role,destination:row.destination,source});
 }
 need(sources.length===13&&new Set(sources.map(row=>row.destination)).size===13,"all input names distinct");
 const recipeObject=JSON.parse(recipe.bytes.toString("utf8"));
 need(recipeObject.prepared_files===13&&recipeObject.prepared_bytes===2277877&&recipeObject.fresh_output===path.join(TARGET,"data-01")&&recipeObject.complete_stdout===path.join(TARGET,"proof-01.stdout")&&recipeObject.complete_stderr===path.join(TARGET,"proof-01.stderr"),"unchanged original recipe paths/counts");
 sameID(recipeObject.checker,EXPECTED.find(row=>row.role==="checker"),"original recipe checker");
 sameID(recipeObject.observer,EXPECTED.find(row=>row.role==="observer"),"original recipe observer");
 stage="exclusive-data-copies";
 need(absent(TARGET),"proof root remains absent before first data write");
 fs.mkdirSync(TARGET,{mode:0o700});targetCreated=true;fs.mkdirSync(path.join(TARGET,"inputs"),{mode:0o700});
 const copied=sources.map(row=>({role:row.role,original_path:row.source.path,original_stat:row.source.stat,...writeNew(row.destination,row.source.bytes)}));
 stage="whole-input-and-output-postreads";
 const sourcePostreads=sources.map(row=>({role:row.role,...readAgain(row.source)}));
 const custodyPostreads=custody.map(readAgain);
 const copiedPostreads=sources.map(row=>{
  const got=readWhole(row.destination,row.source.identity);need(got.bytes.equals(row.source.bytes),"copied original whole bytes");
  need((BigInt(got.stat.mode)&0o777n)===0o600n,"final copied mode 0600");return {role:row.role,path:got.path,...got.identity,stat:got.stat,whole_bytes_equal:true,mode:"0600"};
 });
 const rootNames=fs.readdirSync(TARGET).sort(),inputNames=fs.readdirSync(path.join(TARGET,"inputs")).sort();
 need(JSON.stringify(rootNames)===JSON.stringify(["inputs","observe-f11-pre-atomic.mjs","prove-f11-pre-atomic.mjs"]),"exact proof root inventory");
 need(JSON.stringify(inputNames)===JSON.stringify(EXPECTED.filter(row=>row.destination.includes("/inputs/")).map(row=>path.basename(row.destination)).sort()),"exact original data inventory");
 const absentPaths=[path.join(TARGET,"data-01"),path.join(TARGET,"proof-01.stdout"),path.join(TARGET,"proof-01.stderr")];
 for(const filename of absentPaths)need(absent(filename),"proof output/stream must remain absent");
 for(const dirname of [TARGET,path.join(TARGET,"inputs")]){noLinks(dirname);const stat=fs.lstatSync(dirname);need(stat.isDirectory()&&(stat.mode&0o777)===0o700,"final directory mode 0700");}
 stage="prepared-not-invoked";
 const report={
  schema:"heptakernel.f11-pre-atomic-cold-preparation-result.v1",status:"PREPARED_NOT_INVOKED",
  method:{path:self.path,...self.identity},plan:{path:planFile.path,...planFile.identity},
  original_frozen_recipe:{path:recipe.path,...recipe.identity},original_input_custody:{path:oldCustody.path,...oldCustody.identity},
  environment_observation:{path:environment.path,...environment.identity},cold_restoration:restorationBinding,
  preparation_files:13,preparation_bytes:2277877,all_13_whole_inputs_verified_before_first_copy:true,
  copies:copied,copied_postreads:copiedPostreads,source_postreads:sourcePostreads,custody_postreads:custodyPostreads,
  whole_13_source_and_copy_postreads_equal:true,proof_output_and_streams_absent:absentPaths,
  proof_root_inventory:rootNames,proof_input_inventory:inputNames,proof_root_mode:"0700",copy_mode:"0600",
  original_proof_recipe_unchanged:true,prospective_proof_invocation:recipeObject.invocation,
  requires_separate_ROOT_first_proof_gate:true,requires_successful_preparation_terminal:true,preparation_failure_marker:"preparation-failure.json",
  scope:ZERO_SCOPE,runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,argv:process.argv,execArgv:process.execArgv},
  elapsed_ns:(process.hrtime.bigint()-started).toString()
 };
 const result=writeNew(path.join(OUT,"preparation-report.json"),jsonBytes(report));
 need(absent(path.join(OUT,"preparation-failure.json")),"no preparation failure marker");
 process.stdout.write(JSON.stringify({status:report.status,report:result,prepared_files:13,prepared_bytes:2277877,proof_output_and_streams_absent:true,scope:ZERO_SCOPE,requires_successful_original_terminal:true})+"\n");
}catch(error){
 const failure={schema:"heptakernel.f11-pre-atomic-cold-preparation-failure.v1",status:"COLD_PREPARATION_FAILED",stage,error:String(error.message),stack:String(error.stack),target_created:targetCreated,retained_source_files:sources.map(row=>({role:row.role,path:row.source.path,...row.source.identity})),scope:ZERO_SCOPE,elapsed_ns:(process.hrtime.bigint()-started).toString()};
 if(created){try{writeNew(path.join(OUT,"preparation-failure.json"),jsonBytes(failure));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
