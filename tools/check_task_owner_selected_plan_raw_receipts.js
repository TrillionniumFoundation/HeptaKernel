function verifyOwnerPlanActualReplayAcceptance(T,I,bindings){
"use strict";
const ORDER=["finite","actual_result","consumer","math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi","gzip_callback","pako","capture_writer","actual_binding","raw_pairs","archive_report_capture","archive_process_review","public_00","public_01","public_02","public_03","public_04","public_05","public_06","public_07","public_08","public_09","public_10","public_11","public_12","public_13"],PINS={"finite":{"bytes":58160,"sha256":"0536cabe0779c2a24ebc58629662f32f072bcd6cb30f8d38953e487d7981f5a3","git_blob":"a760ca9385e3bfe18ca98df7ca662e0588647f99","mode":420},"actual_result":{"bytes":193936,"sha256":"2e6b9099ca03f7b79156578804c8bb8d5d419095140203d3f48890d076609766","git_blob":"bab20eed16a9e875be655bfdcdddfd70a78a1270","mode":420},"consumer":{"bytes":47323,"sha256":"cf333deea447eaafe9529577572862f6d7b4afcaa00db733a40ca9b7b168e861","git_blob":"e453a7715f5b4287939bd349a8e782c9f9f971f7","mode":420},"math":{"bytes":12980,"sha256":"da0f8a5de3fab1c8910c4dac93058c94dcf7a0afac749c356532cd0108ae03b0","git_blob":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","mode":420},"parent_reader":{"bytes":21315,"sha256":"4d1dd5e018ba9816562cb2685a6ead6932e7ba2dc7d94cd074dd7d880b3d6d28","git_blob":"8a4c3b4906054ef164db7195bc8293f511dec778","mode":420},"framer":{"bytes":1855,"sha256":"e539a20a383e95e7d666f794424ec43d0cf12d6c8683bb5a464cf48d3467afbe","git_blob":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","mode":420},"jssha":{"bytes":23448,"sha256":"4a5d3f3a3adb10c028f28e811f3938b71429090058db0563e035ea9804ecfec7","git_blob":"65dc584be7ff14356dd2a9936c37605141b28283","mode":420},"driver":{"bytes":75120,"sha256":"108606cd9230528928c5bf6fd72de55b2ed0a9033b4c18c575deb7f1d149de12","git_blob":"dab1e3e402de537571305db146d8e33cf0cf4cfa","mode":420},"subject":{"bytes":129820,"sha256":"79e76a22eed19a51afc67d8ee67410c0f78aad9a910a8296151df681d2c3bf7d","git_blob":"6f56daa113db592d98b91c9c7f231cd2f74d6fdb","mode":420},"vm":{"bytes":41198,"sha256":"c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6","git_blob":"7704818d957f205892305e6d6560899382b31ce8","mode":420},"fixture":{"bytes":1375202,"sha256":"28e27ff6c2d278d8b0efb0d3b319dacba5f7d34443b9b1ebf23100580a042e47","git_blob":"ce01b45adefa8fa152535238cdde83d8309fc822","mode":420},"abi":{"bytes":16191,"sha256":"0d09ad3a93dbc91e50a920508ed1326a9ac65512319e2d026037a2eeceb28cc6","git_blob":"777e2ebde728dbf5ac8c202004c4c65090555d00","mode":420},"gzip_callback":{"bytes":5129,"sha256":"b356843c07869b471e3f7af4def2d73baf5f60510ff513d0642bf2f23121a54a","git_blob":"46a689dd3d95b7c653dda544dbde899159814eb8","mode":420},"pako":{"bytes":114490,"sha256":"2c00d4d790b08fd5d7dabdce1e28d9ee6f0df67d3f1461965f9cb00fb7b333d0","git_blob":"e1bfb8f41b13481aee59177aa305b237ba7c296a","mode":420},"capture_writer":{"bytes":5831,"sha256":"05695bbde2fa564fd6ffb5ad3c34faff7703066d9bd6afc0406be5ab0b13b1d5","git_blob":"66bef8f3e04336d5c98d2bb97770925a4c582a33","mode":420},"actual_binding":{"bytes":220759,"sha256":"7f2ec7f62ae6fcb824d19c17ff7e7b23b169667b657a39782adbc9ed12a7d771","git_blob":"aba8e3f8f0268f82d5801f4211a3cfc041ed6502","mode":420},"raw_pairs":{"bytes":5347,"sha256":"907741ee067568a1f9620b615d48231028d376bbf782c3b37f84c8bb39e43578","git_blob":"ce79f233e2dd59dad412a29f63426c3d506b80a8","mode":420},"archive_report_capture":{"bytes":16076,"sha256":"29d0f9aaaffa614b823ba3c25c12cb9ba9ad8f44f9cd9fac11cb30fdd9afdd6d","git_blob":"24e7d8934a0078236e94c2c1c018480ec68e7730","mode":420},"archive_process_review":{"bytes":5492,"sha256":"55a6a3e37323a6a0ce9b33ce5e52403aa4dfe97c6b869284af12c937ac31cf24","git_blob":"bb5b9c78065a5c3c6bdcff2655765299b8be5680","mode":420},"public_00":{"bytes":24497,"sha256":"77df72f72772c704c2d04fef0e00818507e98a13f7f7492e2f2decfc572bc738","git_blob":"ea038e39fa4baf2cc93dd31a7d385c3ce2b28e20","mode":420},"public_01":{"bytes":536913,"sha256":"5848423c8b80ed92cec36f4a92c4164d51dd36786661e1d289c5b44c737b7c60","git_blob":"5e3a6f9ee20bc017fd6e602c4d7fb9d72ddc567a","mode":420},"public_02":{"bytes":536961,"sha256":"5f3591cd74f571a291ff71fa36c955b0ba7cd05c2b8746d5aed3d02b34cf8dfb","git_blob":"4c8c7b99228a87262e1953c59216e2a1a007d029","mode":420},"public_03":{"bytes":536977,"sha256":"70b78c8ccbd769618d9eb5eb85e76521822822bdbfb8af0d091b0cb2b4366a52","git_blob":"59bd4c4b85eb68abe4fddab47f7ca4c7ad441d64","mode":420},"public_04":{"bytes":536997,"sha256":"a600eb7d61d05f84d8ff6c303e3b2548c91c54b8776ffa54535788457d8fc22e","git_blob":"ede102e439c06febff95cf19b71627f8bf4a2e0a","mode":420},"public_05":{"bytes":536997,"sha256":"092ad6aad07b88171a8b4106eff028fdc6d02f51f8d8c0e7b3e33239874b46c2","git_blob":"f381e879a55a4caf4f8e0c4b1bae71875237bffa","mode":420},"public_06":{"bytes":536997,"sha256":"944195eee699e92cfe6fe5e5cef16d248089ea48ae9fb38bd3380400d49b788e","git_blob":"9c027239c4a11eb45bdca35c06ca1f7f6c4eac51","mode":420},"public_07":{"bytes":536997,"sha256":"56e52cc7e76d7b6cf305259279aa3d7d6e28ae59a9b90b9d3771b33952ff070c","git_blob":"bd02035596fb6e02b29ec7ee0625d08c61f85e06","mode":420},"public_08":{"bytes":536997,"sha256":"7b3b68a2f7bbf0e0940e1bbc31f556f1a36440a19674f6d76c36fb700d9d235d","git_blob":"f56a7101b432a81c0d15824cfec4d9e775134499","mode":420},"public_09":{"bytes":536997,"sha256":"f8620e99d7364bfb9802f19e7416780bbeff62ffaa7ac4ff19f179e79b988321","git_blob":"99a625b7aeebd048962ab265e05dc9f86a52aeee","mode":420},"public_10":{"bytes":536997,"sha256":"4b15ab48f7067c243b72decd74382e1389a7b5b70bd3dcfb43fd4ff47fa9614c","git_blob":"c56f3a48630b4ae942c67cce56ecc7d62185368b","mode":420},"public_11":{"bytes":241259,"sha256":"13ba675065138be28528620bacd2924ce63209b2666ab8745823b172405d14fd","git_blob":"52ac1a29f79ac3e838dd73f3c03864f4d6066e9e","mode":420},"public_12":{"bytes":5841,"sha256":"92f2dfe7e72afc4ad65504d7b435891189733d12f914b2ba9176f358101b7ebe","git_blob":"56107d72401720c6f59921167549202c63731b95","mode":420},"public_13":{"bytes":16456,"sha256":"c3cfa47fafeccaed6a1600f4fdc0c10a18cd42d80d950dbdfb05425d968313d8","git_blob":"dcbe62a7bd8aea0844b955698406355bd4b7705a","mode":420}};
const checks=[],require=(ok,label,detail=null)=>{if(!ok)throw Error("owner-receipt-acceptance: "+label);checks.push({label,pass:true,detail});};
require(T&&Object.keys(T).join(",")===ORDER.join(","),"exact33 complete inputs in frozen insertion order");
for(const role of ORDER)require(typeof T[role]==="string"&&I.canonical(I.identity(T[role]))===I.canonical(PINS[role]),"whole exact input "+role,PINS[role]);
require(bindings&&Object.keys(bindings).join(",")==="workspace"&&typeof bindings.workspace==="string"&&I.sha256(bindings.workspace)==="3d6770ca4226d9ec2e5c063a7a6ec0bf915ab2b454ebadaaaabeb6c7c610a1c7","one exact private restoration binding");
const M=eval("("+T.math+")")(I),same=M.same,MAX=9007199254740991n;
const marker="<PRIVATE_AGGREGATE238_VALUE_00>",id3=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
const strip=x=>({bytes:Number(x.bytes),sha256:x.sha256,git_blob:x.git_blob});
function restoreText(text){
 const markers=[...new Set(text.match(/<PRIVATE[^>]+>/g)||[])];
 require(markers.every(x=>x===marker),"only declared literal marker in public structured evidence");
 return text.split(marker).join(bindings.workspace);
}
function smallObject(text,label){
 const p=M.exactJSON(text);require(p.numbers.every(x=>BigInt(x.raw)>=0n&&BigInt(x.raw)<=MAX),label+" outer structural numbers are exact JS-safe integers; nested response strings stay unparsed");
 return JSON.parse(text);
}
function expectedIdentity(v,label){
 M.shape(v,["bytes","sha256","git_blob","mode"],label);
 require(Number.isSafeInteger(v.bytes)&&v.bytes>=0&&/^[0-9a-f]{64}$/.test(v.sha256)&&/^[0-9a-f]{40}$/.test(v.git_blob)&&[384,420].includes(v.mode),label+" complete identity");
 return v;
}
function equalIdentity(body,pin,label,mode=420){expectedIdentity(pin,label);require(same(I.identity(body,mode),pin),label+" whole exact bytes");}
function unwrapLossless(text){
 const outer=M.exactJSON(text).value;require(outer&&outer.isError!==true,"successful original MCP response");
 if(outer.structuredContent!==undefined&&outer.structuredContent!==null)return outer.structuredContent;
 require(Array.isArray(outer.content)&&outer.content.some(x=>x.type==="text"),"original text MCP payload");
 return M.exactJSON(outer.content.filter(x=>x.type==="text").map(x=>x.text).join("")).value;
}
function original(r,kind=null){
 const qText=r.request_text??r.request_exact_text;
 require(typeof qText==="string"&&typeof r.original_response_text==="string","original serialized request and response present");
 require(same(M.exactJSON(qText).value,r.request),"original request exact semantic fields");
 equalIdentity(r.original_response_text,r.original_response_identity,"full original response");
 if(kind!==null)require(r.kind===kind&&r.tool==="mcp__codex_apps__h_"+(kind==="info"?"file_info":"binary_read")&&r.state==="RETURNED"&&r.is_error===false,"actual original tool/kind/state");
 return unwrapLossless(r.original_response_text);
}
function fixedInfo(r,path,identity,version,label){
 const u=original(r,"info");
 require(r.request.host==="desktop"&&r.request.path===path&&Object.keys(r.request).length===2,label+" fixed original info request");
 require(u.path===path&&u.mode===384n&&u.metadata.mode===384n&&u.metadata.link_count===1n&&u.size===BigInt(identity.bytes)&&u.sha256===identity.sha256&&u.version===version,label+" original full metadata identity");
 return u;
}

const restorePacket=function restoreOwnerPlanActualPacketGet(I,record,wholePublicText){
 if(record.state!=="COMPLETE_ORIGINAL_GET_AND_FULL_BODY_VERIFIED")throw Error("Original record incomplete");
 if(I.canonical(I.identity(wholePublicText))!==I.canonical(record.public_body_donor)||I.canonical(record.pin)!==I.canonical(record.public_body_donor))throw Error("Complete public donor");
 if(I.canonical(I.identity(record.request_text))!==I.canonical(record.request_identity))throw Error("Original request identity");
 let text=record.response_projection;
 for(const replacement of record.replacements){let value=wholePublicText;for(let d=0;d<replacement.json_string_content_escape_depth;d++)value=JSON.stringify(value).slice(1,-1);text=text.split(replacement.token).join(value);}
 if(I.canonical(I.identity(text))!==I.canonical(record.original_response_identity))throw Error("Original full response identity");
 return {request_text:record.request_text,original_response_text:text};
};
const restoreGeneral=function restoreSelectedFrameOriginalGitText(I,record,publicTextsByGit){
 let s=record.projection;
 for(const replacement of record.replacements){
  let body=publicTextsByGit[replacement.donor.git_blob];
  if(typeof body!=="string"||I.canonical(I.identity(body))!==I.canonical(replacement.donor))throw Error("Complete public donor identity");
  for(let depth=0;depth<replacement.json_string_content_escape_depth;depth++)body=JSON.stringify(body).slice(1,-1);
  s=s.split(replacement.token).join(body);
 }
 if(I.canonical(I.identity(s))!==I.canonical(record.original_identity))throw Error("Exact original serialized tool text identity");
 return s;
};

const finite=smallObject(T.finite,"actual finite index"),result=smallObject(T.actual_result,"actual full result");
require(finite.schema==="heptakernel.owner-plan-complete-original-raw.actual-finite-index.v1"&&finite.status==="PASS_ACTUAL_COMPLETE_ORIGINAL_GZIP_AND_INDEPENDENT_RAW_DATA","finite actual status");
require(result.schema==="heptakernel.owner-plan-complete-original-archives-and-data-replay.v1"&&result.status==="PASS_COMPLETE_CAPTURE_GZIP_BYTES_AND_INDEPENDENT_DATA_SEMANTICS","full actual recorded success");
require(same(finite.actual_result,PINS.actual_result),"finite binds exact actual result");
require(result.checks===1365&&result.check_records.length===1365&&result.check_records.every(x=>x.pass===true),"all1365 recorded entry checks");
require(finite.actual_entry.git_blob==="a4236c3b61a57528542f6a0eb0371897c69036b6"&&finite.parent_entry.git_blob==="04a2e842008cc0749dc2da8fc914974c3b42d0ea"&&finite.entry_single_schema_inverse.git_blob==="b18fd16b7e3942f2cbe181934ecf1da668d1357a"&&finite.static_single_schema_review.git_blob==="2268e5c0424bcc0e8a6e3504fbfa9c4d9b9cc7da","fixed exact r1/r2 and single-literal repair identities");
require(finite.root_r2_release==="c8aa78418af82ae2bfa84eb42a8969aa25409c72","root independent repair release");
const history=finite.invocation_history;
require(history.total_entry_attempts===2&&history.automatic_replays===0&&history.first.entry==="04a2e842008cc0749dc2da8fc914974c3b42d0ea"&&history.first.status==="FAILED_BEFORE_ANY_INDEX_OR_PACKET_GET"&&history.first.callback_GETs===0&&history.first.raw_bytes===0&&history.first.diagnostic==="c49bb2c07e2b61bb9a31b37236611ab61fbd9431","preserve first real failure before any callback/raw");
require(history.r2.entry==="a4236c3b61a57528542f6a0eb0371897c69036b6"&&history.r2.invocations===1&&history.r2.status==="COMPLETE"&&history.r2.callback_GETs===14,"r2 exactly one successful actual consumer invocation");
const originalRoles=["consumer","math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi","gzip_callback","pako","capture_writer","actual_binding","raw_pairs","archive_report_capture","archive_process_review"];
require(finite.replay.inputs.length===17&&result.fixed_implementations.length===17,"17 original frozen complete roles");
for(let j=0;j<originalRoles.length;j++){const role=originalRoles[j],row={role,...PINS[role]};require(same(finite.replay.inputs[j],row)&&same(result.fixed_implementations[j],row),"same original complete role "+role);}
const actualRoles=["actual_binding","raw_pairs","archive_report_capture","archive_process_review"];
require(Object.keys(finite.replay.actualPins).sort().join(",")===actualRoles.slice().sort().join(","),"exact four separately supplied actual root pins");
for(const role of actualRoles)require(same(finite.replay.actualPins[role],PINS[role])&&same(result.supplied_actual_root_pins[role],PINS[role]),"unchanged actual root pin "+role);
const indexPins=finite.replay.indexPins;
require(indexPins.length===2&&same(indexPins[0],PINS.public_00)&&same(indexPins[1],PINS.public_12),"two actual complete indices in original order");
const receipts=finite.original_Git_records;
require(receipts.total_complete_records===20&&receipts.total_serialized_original_strings===40&&receipts.new_callback_reads===14&&receipts.other_complete_records===6&&receipts.packet_original_records.length===14&&receipts.general_original_records.length===6,"20 complete operations and40 original serialized strings");
const publicByGit={};for(const role of ORDER)publicByGit[PINS[role].git_blob]=T[role];
const restoredGitRecords=[];
function getBodyFromOriginalGitResponse(text,pin){
 const raw=JSON.parse(text);require(raw.isError===false,"successful original Git tool response");
 const u=I.U(raw);if(typeof u.content==="string"&&I.gitBlob(u.content)===pin.git_blob)return u.content;
 const p=typeof u.content==="string"?JSON.parse(u.content):u;
 require(p.encoding==="base64"&&typeof p.content==="string","original complete Git text encoding");
 return I.utf8Decode(I.base64Decode(p.content.replace(/\s+/g,"")));
}
function verifyOriginalGitGET(qText,aText,pin,expected,label){
 const q=JSON.parse(qText);
 require(Object.keys(q).join(",")==="url"&&q.url==="https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/blobs/"+pin.git_blob,label+" original exact GET request");
 require(getBodyFromOriginalGitResponse(aText,pin)===expected,label+" original complete response contains exact whole donor");
}
for(let j=0;j<14;j++){
 const rec=receipts.packet_original_records[j],role="public_"+String(j).padStart(2,"0");
 require(rec.ordinal===j&&rec.origin.kind==="ACTUAL_NEW_GIT_GET"&&Object.keys(rec.origin).length===1&&same(rec.pin,PINS[role])&&same(rec.public_body_donor,PINS[role]),"actual callback record order and origin "+j);
 const pair=restorePacket(I,rec,T[role]);verifyOriginalGitGET(pair.request_text,pair.original_response_text,PINS[role],T[role],"callback "+j);
 restoredGitRecords.push({ordinal:j,operation:"ACTUAL_CALLBACK_GIT_GET",request_identity:I.identity(pair.request_text),response_identity:I.identity(pair.original_response_text),complete_body_identity:PINS[role]});
}
for(let j=0;j<6;j++){
 const rec=receipts.general_original_records[j],qText=restoreGeneral(I,rec.request,publicByGit),aText=restoreGeneral(I,rec.response,publicByGit);
 const expectedRole=j<4?actualRoles[j]:"actual_result",expectedOperation=j<4?"ACTUAL_INPUT_FULL_GIT_GET_REUSED":j===4?"ACTUAL_RESULT_GIT_CREATE":"ACTUAL_RESULT_FULL_GIT_GET";
 require(rec.role===expectedRole&&rec.operation===expectedOperation,"general original role/operation "+j);
 if(j===4){
  require(rec.state==="ACTUAL_CREATE_AND_FULL_GET","actual result CREATE completed");
  const q=JSON.parse(qText),a=I.U(JSON.parse(aText));
  require(Object.keys(q).join(",")==="repository_full_name,content,encoding"&&q.repository_full_name==="TrillionniumFoundation/HeptaKernel"&&q.encoding==="utf-8"&&q.content===T.actual_result&&a.sha===PINS.actual_result.git_blob,"original exact result CREATE request and actual ACK");
 }else{
  require(rec.state==="RETURNED","complete original general GET returned");
  verifyOriginalGitGET(qText,aText,PINS[expectedRole],T[expectedRole],"general "+j);
 }
 restoredGitRecords.push({ordinal:14+j,operation:expectedOperation,role:expectedRole,request_identity:I.identity(qText),response_identity:I.identity(aText)});
}
require(restoredGitRecords.length===20&&new Set(restoredGitRecords.map(x=>x.ordinal)).size===20,"all20 originals restored exactly once without tool calls");
const actualBinding=smallObject(restoreText(T.actual_binding),"actual SOURCE binding");
require(actualBinding.schema==="heptakernel.owner-plan-original-data-binding.v1"&&same(id3(I.identity(actualBinding.report_text)),actualBinding.report_identity)&&same(id3(PINS.raw_pairs),actualBinding.raw_metadata_index_identity),"original SOURCE text and raw-pair complete public identity");
require(same(result.source_report_identity,actualBinding.report_identity)&&same(result.root_source_review_identity,actualBinding.root_source_review_identity)&&same(result.raw_pair_capsule_identity,PINS.raw_pairs)&&same(result.actual_binding_public_identity,PINS.actual_binding),"actual result source and raw binding identities");
const source=M.exactJSON(actualBinding.report_text).value,semantic=result.independent_data_result;
require(source.schema==="heptakernel.task-owner-selected-plan-source.actual-report.v1"&&source.status==="PASS"&&source.tests_run===3n&&source.errors===0n&&source.failures===0n,"original qualified SOURCE report");
require(source.actual_attempts===409n&&source.observer_passes===409n&&source.actual_plan_attempts===338n&&source.actual_plan_returns===333n&&source.actual_gate_attempts===71n&&source.actual_gate_returns===71n&&source.actual_returns===404n&&source.observed_admission_refusals===5n,"actual SOURCE attempts/returns/admission census");
require(source.synthetic_observer_rejections.length===25,"25 recorded pure observer controls");
const expectedCounts={observations:409,checks:409,plans:338,successful_plans:71,ordinary_refusals:262,admission_refusals:5,gate_postconditions:71,returned_contexts:404,zero_store_attempts:338};
require(semantic.status==="PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS"&&same(semantic.counts,expectedCounts)&&same(finite.actual_summary.counts,expectedCounts),"exact already-completed independent data census");
const expectedCounters={parses:"1",calls:"404",returns:"404",instructions:"5742226",blocks:"274877",internal_calls:"88505",loads:"757832",stores:"21584",loans_started:"427",loans_ended:"427"};
for(const name of Object.keys(expectedCounters))require(source.counters[name]===BigInt(expectedCounters[name])&&semantic.counters_decimal[name]===expectedCounters[name]&&finite.actual_summary.counters_decimal[name]===expectedCounters[name],"source/actual-data counter "+name);
require(semantic.numeric_tokens_preserved===4721711&&semantic.numeric_tokens_above_js_safe_integer===262&&semantic.raw_bytes_retained_after_finish===0,"recorded lossless numeric and bounded retention result");
require(result.H_calls===0&&result.producer_starts===0&&result.subject_VM_native_executions===0&&result.main_writes===0&&result.compressed_or_raw_content_evaluated===false,"recorded actual run boundaries");
const pairs=smallObject(restoreText(T.raw_pairs),"raw before/after original capsule");
require(pairs.schema==="heptakernel.original-pre-post-archive-raw-metadata.v1"&&pairs.before.length===2&&pairs.after.length===2,"two distinct original raw capture pairs");
for(const side of["before","after"])for(let j=0;j<2;j++){
 const rec=pairs[side][j],pin=actualBinding.raw_files[j][side],u=original(rec);
 require(rec.name===actualBinding.raw_files[j].name&&rec.request.host==="desktop"&&rec.request.path===pin.path,"original raw capture role and path "+side+"/"+j);
 require(same(id3(rec.original_response_identity),pin.original_response_identity)&&u.path===pin.path&&u.mode===384n&&u.metadata.mode===384n&&u.metadata.link_count===1n&&u.size===BigInt(pin.identity.bytes)&&u.sha256===pin.identity.sha256&&u.version===pin.version,"original raw capture agrees with separately qualified binding "+side+"/"+j);
}
const reportCap=smallObject(restoreText(T.archive_report_capture),"archive report capture");
require(reportCap.schema==="heptakernel.complete-original-UTF8-from-binary-pages.v1"&&reportCap.identity.mode===384,"actual archive report original capture");
fixedInfo(reportCap.before,reportCap.path,reportCap.identity,reportCap.version,"archive report before");
let reportOffset=0;const reportParts=[];
for(const page of reportCap.pages){
 // This is the one explicitly UTF8 report, never an opaque gzip payload.
 const projected=unwrapLossless(page.original_response_text),rawText=restoreText(I.utf8Decode(I.base64Decode(projected.data_base64))),bytes=Uint8Array.from(I.utf8(rawText));
 const restoredResponse=page.original_response_text.split(projected.data_base64).join(I.base64Encode(bytes));
 const rec={...page,original_response_text:restoredResponse},u=original(rec,"binary"),r=rec.request;
 require(r.host==="desktop"&&r.path===reportCap.path&&r.expected_version===reportCap.version&&r.offset===reportOffset&&r.limit===65536,"original report fixed page request");
 const n=Math.min(65536,reportCap.identity.bytes-reportOffset);
 require(u.path===reportCap.path&&u.version===reportCap.version&&u.offset===BigInt(reportOffset)&&u.next_offset===BigInt(reportOffset+n)&&u.size===BigInt(reportCap.identity.bytes)&&u.eof===(reportOffset+n===reportCap.identity.bytes)&&bytes.length===n&&I.sha256(bytes)===u.chunk_sha256,"entire original report byte page");
 reportParts.push(rawText);reportOffset+=n;
}
require(reportOffset===reportCap.identity.bytes,"complete original archive report coverage");
const archiveReportText=reportParts.join("");reportParts.length=0;equalIdentity(archiveReportText,reportCap.identity,"actual archive report",384);
fixedInfo(reportCap.after,reportCap.path,reportCap.identity,reportCap.version,"archive report after");
const report=M.exactJSON(archiveReportText).value,review=smallObject(restoreText(T.archive_process_review),"archive process qualification");
require(review.status==="DATA_ONLY_ARCHIVE_PROCESS_AND_ORIGINAL_REPORT_PASS"&&review.starts===1&&review.exit_code===0&&review.source_or_native_reexecuted===false&&same(review.report,reportCap.identity)&&same(id3(review.source_qualification),actualBinding.root_source_review_identity),"separate actual archive process/report qualification");
require(same(id3(review.report_original_capture),id3(I.identity(T.archive_report_capture)))&&same(id3(review.source_raw_before_after_originals),id3(I.identity(T.raw_pairs))),"original report and raw capture references in archive qualification");
require(report.schema==="heptakernel.task-owner-selected-plan-source-raw-archive.actual.v1"&&report.status==="LOSSLESS_ARCHIVE_PASS"&&report.source_or_native_reexecuted===false&&report.independent_raw_semantic_validation===false&&report.git_archive_complete===false,"producer report's original bounded scope");
require(Array.isArray(report.files)&&report.files.length===2&&report.total_raw_bytes===37267376n&&report.total_lines===818n&&typeof report.total_gzip_bytes==="bigint"&&report.total_gzip_bytes>0n&&report.files.every(x=>x.gzip_identity&&typeof x.gzip_identity.bytes==="bigint"&&x.gzip_identity.bytes>0n)&&report.total_gzip_bytes===report.files.reduce((sum,x)=>sum+x.gzip_identity.bytes,0n),"actual two-stream owner-plan archive census and exact aggregate gzip bytes");
const archiveDir=reportCap.path.slice(0,-"/report.json".length);
require(archiveDir===actualBinding.base+"/source-raw-gzip-archive-r1","fresh actual archive output location");
require(Array.isArray(indexPins)&&indexPins.length===2,"two actual complete file-index pins, supplied only after capture");
indexPins.forEach((x,j)=>{expectedIdentity(x,"actual compressed index "+j);require(x.mode===420,"public UTF8 index mode");});

const loadUMD=text=>eval("(function(){const module={exports:{}};const exports=module.exports;const define=undefined;"+text+";return module.exports;})()");
const JsSHA=loadUMD(T.jssha);
function opaqueDigest(expectedBytes){
 const sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");git.update(Uint8Array.from(I.utf8("blob "+expectedBytes+"\0")));let count=0;
 return{push:bytes=>{sha.update(bytes);git.update(bytes);count+=bytes.length;},finish:()=>{require(count===expectedBytes,"whole opaque compressed bytes");return{bytes:count,sha256:sha.getHash("HEX"),git_blob:git.getHash("HEX"),mode:384};}};
}
function receiptBody(pin,label){const body=publicByGit[pin.git_blob];require(typeof body==="string",label+" provided complete captured text");equalIdentity(body,pin,label);return body;}
const files=[],packetReads=[];let totalPages=0,totalAcks=0;
function canonicalCaptureHash(ix){
 const expected=ix.complete_original_records_identity;expectedIdentity(expected,"original complete-capture canonical identity");
 const skeleton=I.canonical({path:ix.path,identity:ix.identity,version:ix.version,before:ix.before,pages:[],after:ix.after}),needle='  "pages": []',pos=skeleton.indexOf(needle);
 require(pos>=0&&skeleton.indexOf(needle,pos+1)<0,"one exact canonical page-array insertion point");
 const sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");git.update(Uint8Array.from(I.utf8("blob "+expected.bytes+"\0")));
 let bytes=0,pages=0;
 function text(s){const b=Uint8Array.from(I.utf8(s));bytes+=b.length;for(let at=0;at<b.length;at+=65536){const part=b.subarray(at,Math.min(b.length,at+65536));sha.update(part);git.update(part);}}
 text(skeleton.slice(0,pos)+'  "pages": [\n');
 return{
  page:r=>{const s=I.canonical(r);require(s.endsWith("\n"),"canonical original record LF");if(pages++)text(",\n");text(s.slice(0,-1).split("\n").map(x=>"    "+x).join("\n"));},
  finish:()=>{text("\n  ]"+skeleton.slice(pos+needle.length));const got={bytes,sha256:sha.getHash("HEX"),git_blob:git.getHash("HEX"),mode:420};require(same(got,expected),"all original H records reproduce the writer's complete canonical capture identity");return got;}
 };
}
for(let fi=0;fi<2;fi++){
 const rawName=["observations.jsonl","checks.jsonl"][fi],gzipName=rawName+".gz";
 const f=report.files.find(x=>x.source_relative_path===rawName),rawPin=actualBinding.raw_files[fi].before;
 require(f&&f.gzip_relative_path===gzipName&&same(f.source_identity,rawPin.identity)&&f.source_lines===409n&&same(f.inflated.identity,f.source_identity)&&f.inflated.lines===409n,"archive report links exact original raw file "+rawName);
 require(f.source_before.version===rawPin.version&&f.source_before.bytes===BigInt(rawPin.identity.bytes)&&f.source_before.mode===384n&&f.source_before.nlink===1n&&same(f.source_before,f.source_after)&&same(f.source_before,f.source_descriptor_after)&&same(f.source_before,f.source_final),"original input remained stable during actual archive "+rawName);
 const indexText=receiptBody(indexPins[fi],"actual complete gzip index "+rawName);
 const ix=smallObject(restoreText(indexText),"restored actual gzip index");
 require(ix.schema==="heptakernel.complete-original-gzip-packet-index.v1"&&ix.name===gzipName&&ix.path===archiveDir+"/"+gzipName&&ix.part_limit_bytes===393216&&ix.binary_GET===false&&ix.Git_packet_full_GET===true,"original writer index format and actual path "+gzipName);
 require(same(id3(ix.identity),f.gzip_identity)&&ix.identity.mode===384&&ix.version===f.gzip_hash_before_inflate.before.version,"whole compressed identity and version from actual archive report");
 require(same(f.gzip_hash_before_inflate,f.gzip_hash_after_inflate)&&same(f.gzip_hash_before_inflate.identity,f.gzip_identity)&&same(f.gzip_hash_before_inflate.before,f.gzip_hash_before_inflate.after)&&same(f.gzip_hash_before_inflate.before,f.gzip_hash_before_inflate.descriptor_after),"same complete gzip before and after producer's verification");
 const gb=fixedInfo(ix.before,ix.path,ix.identity,ix.version,"gzip before "+gzipName),ga=fixedInfo(ix.after,ix.path,ix.identity,ix.version,"gzip after "+gzipName);
 require(same(gb,ga),"full original gzip metadata stable");
 require(ix.page_count===Math.ceil(ix.identity.bytes/65536)&&Array.isArray(ix.parts)&&ix.parts.length===Math.ceil(ix.page_count/6)&&ix.parts.length>0,"all actual original pages and bounded packet parts");
 const captureHash=canonicalCaptureHash(ix);
 const compressed=opaqueDigest(ix.identity.bytes);
 let offset=0,pageNumber=0,fileAcks=0;
 const partResults=[];
 for(let k=0;k<ix.parts.length;k++){
  const row=ix.parts[k];expectedIdentity(row.identity,"original compressed binary part");
  require(row.index===k&&row.name===gzipName+".part-"+String(k).padStart(3,"0")&&row.first_offset===offset&&row.end_offset>offset&&row.end_offset-row.first_offset<=393216&&row.identity.bytes===row.end_offset-row.first_offset&&row.identity.mode===384,"part exact original sequence and bound");
  require(row.binary_create_acknowledged===true&&row.binary_GET===false&&row.packet_complete_Git_GET===true,"actual binary CREATE and original complete public packet GET markers");
  const publicText=receiptBody(row.packet_identity,"actual full packet "+fi+"/"+k),privateText=restoreText(publicText);
  equalIdentity(privateText,row.original_packet_identity,"entire restored original packet "+fi+"/"+k);
  const packet=smallObject(privateText,"restored opaque packet");
  require(packet.schema==="heptakernel.actual-opaque-binary-page-packet.v1"&&packet.name===gzipName&&packet.packet_number===k&&packet.first_offset===row.first_offset&&packet.end_offset===row.end_offset&&same(packet.part_identity,row.identity)&&same(packet.whole_computed_identity,id3(ix.identity)),"complete original packet identity and range");
  require(Array.isArray(packet.records)&&Array.isArray(packet.payloads)&&packet.records.length===packet.payloads.length&&packet.records.length===Math.min(6,ix.page_count-pageNumber),"exact original records and opaque payload count");
  const partBytes=new Uint8Array(row.identity.bytes);let local=0;

  for(let j=0;j<packet.records.length;j++){
   const record=packet.records[j],payload=packet.payloads[j],n=Math.min(65536,ix.identity.bytes-offset);
   require(payload.page_index===pageNumber&&payload.packet_record_index===j&&payload.offset===offset&&payload.bytes===n,"opaque payload exact page position");
   const reference=I.base64Encode(I.utf8("AGGREGATE_OPAQUE_GZIP_PAGE_REFERENCE_V1:"+gzipName+":"+offset+":"+n));
   require(payload.reference_base64===reference&&Number.isSafeInteger(payload.occurrences)&&payload.occurrences>=1&&record.original_response_template.split(reference).length-1===payload.occurrences,"exact original opaque reference and all replacement sites");
   const responseText=record.original_response_template.split(reference).join(payload.content_base64);
   const originalRecord={...record,original_response_text:responseText};delete originalRecord.original_response_template;
   const u=original(originalRecord,"binary"),request=originalRecord.request,bytes=Uint8Array.from(I.base64Decode(payload.content_base64));
   require(request.host==="desktop"&&request.path===ix.path&&request.expected_version===ix.version&&request.offset===offset&&request.limit===65536&&Object.keys(request).length===5,"original fixed binary request");
   require(u.path===ix.path&&u.version===ix.version&&u.size===BigInt(ix.identity.bytes)&&u.offset===BigInt(offset)&&u.next_offset===BigInt(offset+n)&&u.eof===(offset+n===ix.identity.bytes),"original binary result exact range/version/EOF");
   require(bytes.length===n&&u.data_base64===payload.content_base64&&I.base64Encode(bytes)===payload.content_base64&&I.sha256(bytes)===u.chunk_sha256,"entire original opaque bytes and canonical base64");
   require(local+bytes.length<=partBytes.length,"page cannot exceed original bounded part");
   partBytes.set(bytes,local);local+=bytes.length;captureHash.page(originalRecord);
   compressed.push(bytes);offset+=bytes.length;pageNumber++;
  }
  require(local===partBytes.length&&offset===row.end_offset,"complete original packet covers exact part");
  equalIdentity(partBytes,row.identity,"entire actual binary part",384);
  const content=I.base64Encode(partBytes),requestText=JSON.stringify({repository_full_name:"TrillionniumFoundation/HeptaKernel",content,encoding:"base64"});
  equalIdentity(requestText,row.binary_create_request_identity,"CREATE request reconstructed exactly from fixed writer and original part");
  equalIdentity(row.binary_create_original_text,row.binary_create_original_identity,"complete actual binary CREATE ACK");
  const ack=unwrapLossless(row.binary_create_original_text);require(ack.sha===row.identity.git_blob,"actual binary CREATE ACK names original part");
  fileAcks++;totalAcks++;
  const verified={file:gzipName,part:k,identity:row.identity,public_packet_identity:row.packet_identity,original_packet_identity:row.original_packet_identity,binary_create_original_identity:row.binary_create_original_identity};
  partResults.push(verified);packetReads.push({identity:row.packet_identity,complete_body_verified:true});
 }
 require(offset===ix.identity.bytes&&pageNumber===ix.page_count&&fileAcks===ix.parts.length,"all original compressed bytes/pages/ACKs covered");
 const originalCaptureIdentity=captureHash.finish(),recorded=result.files[fi],byteResult=recorded.byte_verification,rawResult=recorded.raw_data_byte_verification;
 require(same(compressed.finish(),ix.identity),"complete opaque compressed identity without inflate");
 require(same(recorded.original_capture_identity,originalCaptureIdentity)&&same(recorded.compressed_identity,ix.identity)&&same(recorded.index_identity,indexPins[fi])&&same(recorded.part_originals,partResults),"actual result file identities and every original part record");
 require(same(id3(byteResult.compressed),f.gzip_identity)&&same(id3(byteResult.raw),f.source_identity)&&same(id3(rawResult),f.source_identity),"independent compressed/raw SHA and Git plus data-consumer hashes all agree");
 require(BigInt("0x"+byteResult.raw.crc32)===f.source_crc32&&BigInt("0x"+byteResult.raw.crc32)===f.gzip_footer.crc32&&BigInt("0x"+byteResult.raw.crc32)===f.inflated.crc32&&BigInt(byteResult.raw.bytes)%4294967296n===f.gzip_footer.isize&&byteResult.raw.newline_count===409&&byteResult.raw.ends_with_newline===true,"actual complete independent CRC32/ISIZE/LF matches archive report");
 const wholeCreated=ix.parts.length===1&&ix.parts[0].identity.git_blob===ix.identity.git_blob;
 require(ix.whole_git_object_created===wholeCreated,"computed whole identity is distinguished from actual whole binary CREATE");
 totalPages+=pageNumber;
 files.push({name:rawName,gzip_name:gzipName,index_identity:indexPins[fi],original_capture_identity:originalCaptureIdentity,compressed_identity:ix.identity,
  part_count:ix.parts.length,original_page_count:pageNumber,actual_binary_create_ack_count:fileAcks,whole_binary_created:wholeCreated,binary_GET:false,
  part_originals:partResults,byte_verification:byteResult,raw_data_byte_verification:rawResult});
}

require(totalPages===64&&totalAcks===12&&result.original_pages===64&&result.actual_binary_create_ack_count===12,"64 original pages and12 actual binary ACKs");
require(same(files,result.files)&&same(packetReads,result.original_public_packet_bodies_verified),"complete original packet/file reconstruction equals recorded actual result");
require(files.reduce((n,x)=>n+x.compressed_identity.bytes,0)===4118394&&files.reduce((n,x)=>n+x.byte_verification.raw.bytes,0)===37267376&&files.every(x=>x.byte_verification.raw.newline_count===409),"recorded exact compressed/raw byte and LF totals");
require(files[0].whole_binary_created===false&&files[0].part_count===11&&files[1].whole_binary_created===true&&files[1].part_count===1,"computed whole observation Git versus actual single-part checks CREATE");
require(review.process_checks.length===24&&review.process_checks.every(x=>x.pass===true)&&review.report_checks===65&&review.starts===1&&review.retries===0&&review.exit_code===0,"separate actual archive qualification counters");
return{
 schema:"heptakernel.owner-plan-completed-raw-receipt-acceptance.v1",
 status:"PASS_FULL_ORIGINAL_GIT_RECEIPTS_AND_RECORDED_ACTUAL_RESULT",
 checks:checks.length,check_records:checks,complete_inputs:ORDER.map(role=>({role,...PINS[role]})),
 actual_result_identity:PINS.actual_result,actual_finite_identity:PINS.finite,
 restored_original_Git_operations:restoredGitRecords,original_serialized_strings_verified:40,
 original_callback_GETs:14,original_binary_CREATE_ACKs:totalAcks,original_H_pages:totalPages,
 reconstructed_original_capture_identities:files.map(x=>({name:x.name,identity:x.original_capture_identity})),
 existing_data_counts:semantic.counts,existing_counters_decimal:semantic.counters_decimal,
 source_report_identity:actualBinding.report_identity,root_source_review_identity:actualBinding.root_source_review_identity,
 archive_report_identity:reportCap.identity,archive_process_review_identity:PINS.archive_process_review,
 invocation_history:history,
 preserved_error_boundaries:{first_entry_failure_diagnostic:history.first.diagnostic,archive_status_transport_failures:review.status_read_transport_failures,archive_status_read_recovery:review.status_read_recovery,referenced_error_bodies_not_newly_retrieved:true},
 scope:"Receipt-only acceptance of already completed actual data result. Base64 restoration and opaque compressed hashes are checked; no gzip inflate, raw-line consumption, SOURCE or VM evaluation is performed.",
 gzip_inflate_invocations:0,raw_stream_consumer_invocations:0,full_replay_entry_invocations:0,new_Git_operations:0,H_calls:0,producer_starts:0,VM_native_executions:0,main_writes:0
};
}