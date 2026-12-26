async function replayOwnerIrqCapturedArchives(T,I,bindings,indexPins,readPublicBlob,actualPins){
"use strict";
const ORDER=["consumer","math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi","gzip_callback","pako","capture_writer","actual_binding","raw_pairs","archive_report_capture","archive_process_review"],PINS={"consumer":"6840d3834ac73c2c27497277bc571f7759dd2c11","math":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","parent_reader":"8a4c3b4906054ef164db7195bc8293f511dec778","framer":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","jssha":"65dc584be7ff14356dd2a9936c37605141b28283","driver":"c08396e29fcc02de9da023779c7cb2d816810019","subject":"1355fe8e4ce8daeb8a868452f459ee4cbcfa2799","vm":"7704818d957f205892305e6d6560899382b31ce8","fixture":"310f65d3c0f751e471224b1440feeddb324141e2","abi":"53973c3f81b8c61092c85332a93b22db11d782b8","gzip_callback":"46a689dd3d95b7c653dda544dbde899159814eb8","pako":"e1bfb8f41b13481aee59177aa305b237ba7c296a","capture_writer":"66bef8f3e04336d5c98d2bb97770925a4c582a33"},ACTUAL_ROLES=["actual_binding","raw_pairs","archive_report_capture","archive_process_review"];

const checks=[],require=(ok,label,detail=null)=>{if(!ok)throw Error("owner-irq-original-archive: "+label);checks.push({label,pass:true,detail});};
require(T&&Object.keys(T).length===ORDER.length,"complete fixed input roles");
require(actualPins&&typeof actualPins==="object"&&!Array.isArray(actualPins)&&Object.keys(actualPins).sort().join(",")===ACTUAL_ROLES.slice().sort().join(","),"all four root-issued actual identities supplied before any read or decode");
for(const role of ORDER){
 require(typeof T[role]==="string","complete exact public body "+role);
 if(Object.prototype.hasOwnProperty.call(PINS,role))require(I.gitBlob(T[role])===PINS[role],"whole fixed public material "+role,I.identity(T[role]));
 else{
  const pin=actualPins[role];
  require(pin&&typeof pin==="object"&&!Array.isArray(pin)&&Object.keys(pin).sort().join(",")==="bytes,git_blob,mode,sha256"&&Number.isSafeInteger(pin.bytes)&&pin.bytes>0&&/^[0-9a-f]{64}$/.test(pin.sha256)&&/^[0-9a-f]{40}$/.test(pin.git_blob)&&pin.mode===420,"complete independently supplied actual root pin "+role);
  require(I.canonical(I.identity(T[role]))===I.canonical(pin),"whole exact actual root evidence body "+role,pin);
 }
}
require(typeof readPublicBlob==="function","explicit Git-only complete text reader");
require(bindings&&Object.keys(bindings).length===1&&typeof bindings.workspace==="string"&&I.sha256(bindings.workspace)==="3d6770ca4226d9ec2e5c063a7a6ec0bf915ab2b454ebadaaaabeb6c7c610a1c7","exact one private restoration binding");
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
const consumerRoles=["math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi"];
const CT=Object.fromEntries(consumerRoles.map(k=>[k,T[k]])),C=eval("("+T.consumer+")")(CT,I);
const actualBinding=smallObject(restoreText(T.actual_binding),"actual SOURCE binding"),source=C.bindActual(actualBinding);
require(same(actualBinding.report_identity,{"bytes":290616,"sha256":"1370193fdca3cd838b2c16372ad8f7a05f77abbb5b4f0934c7dafc247fb22c9a","git_blob":"63229f9ed90a02cd5ed80f1b122b43991da762ca"})&&same(actualBinding.root_source_review_identity,{"bytes":6081,"sha256":"688f3dfcee8db6159f951d3309b9571a761421b73cf996bf9bca51d524816227","git_blob":"93f0f3a7dddc63908f10a78a60e2dc82eb238bdc"}),"exact already-qualified IRQ SOURCE report and root review");
require(same(actualBinding.raw_files.map(x=>({name:x.name,rows:x.rows,identity:x.before.identity})),[{"identity":{"bytes":35426283,"git_blob":"141d97b21e3df25c89a5588f34076a54e56a633b","sha256":"bfee90ff3bc105c10858b2ce8dd9f6c4d278c9610ec934aee266ff08f7f924ee"},"name":"observations.jsonl","rows":782},{"identity":{"bytes":267310,"git_blob":"33b5bc800f53def75f978ebb61da7c865df621f2","sha256":"dfce79b3889427b3b7025f35439940be925f3ae3074f7fef1f656c71ac6c7576"},"name":"checks.jsonl","rows":782}]),"the two exact IRQ SOURCE raw identities; no parent stream substitution");
require(same(actualBinding.raw_metadata_index_identity,id3(I.identity(T.raw_pairs))),"actual binding names this complete original pre/post raw metadata capsule");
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
require(report.schema==="heptakernel.task-owner-irq-eligibility-source-raw-archive.actual.v1"&&report.status==="LOSSLESS_ARCHIVE_PASS"&&report.source_or_native_reexecuted===false&&report.independent_raw_semantic_validation===false&&report.git_archive_complete===false,"producer report's original bounded scope");
require(Array.isArray(report.files)&&report.files.length===2&&report.total_raw_bytes===35693593n&&report.total_lines===1564n&&typeof report.total_gzip_bytes==="bigint"&&report.total_gzip_bytes>0n&&report.files.every(x=>x.gzip_identity&&typeof x.gzip_identity.bytes==="bigint"&&x.gzip_identity.bytes>0n)&&report.total_gzip_bytes===report.files.reduce((sum,x)=>sum+x.gzip_identity.bytes,0n),"actual two-stream IRQ archive census and exact aggregate gzip bytes");
const archiveDir=reportCap.path.slice(0,-"/report.json".length);
require(archiveDir===actualBinding.base+"/source-raw-gzip-archive-r1","fresh actual archive output location");
require(Array.isArray(indexPins)&&indexPins.length===2,"two actual complete file-index pins, supplied only after capture");
indexPins.forEach((x,j)=>{expectedIdentity(x,"actual compressed index "+j);require(x.mode===420,"public UTF8 index mode");});
const loadUMD=text=>eval("(function(){const module={exports:{}};const exports=module.exports;const define=undefined;"+text+";return module.exports;})()");
const pako=loadUMD(T.pako),JsSHA=loadUMD(T.jssha),makeGzip=eval("("+T.gzip_callback+")"),S=C.createStream(actualBinding);
const fetchText=async(pin,label)=>{expectedIdentity(pin,label);const text=await readPublicBlob(pin);require(typeof text==="string",label+" full text body");equalIdentity(text,pin,label);return text;};
const files=[],packetReads=[];let totalPages=0,totalAcks=0;

require(same(report.source_report.identity,actualBinding.report_identity)&&report.source_report.relative_path==="report.json"&&same(report.source_report.before,report.source_report.after)&&same(report.source_report.before,report.source_report.descriptor_after),"archive used the exact already qualified SOURCE report");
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
 require(f&&f.gzip_relative_path===gzipName&&same(f.source_identity,rawPin.identity)&&f.source_lines===782n&&same(f.inflated.identity,f.source_identity)&&f.inflated.lines===782n,"archive report links exact original raw file "+rawName);
 require(f.source_before.version===rawPin.version&&f.source_before.bytes===BigInt(rawPin.identity.bytes)&&f.source_before.mode===384n&&f.source_before.nlink===1n&&same(f.source_before,f.source_after)&&same(f.source_before,f.source_descriptor_after)&&same(f.source_before,f.source_final),"original input remained stable during actual archive "+rawName);
 const indexText=await fetchText(indexPins[fi],"actual complete gzip index "+rawName);
 const ix=smallObject(restoreText(indexText),"restored actual gzip index");
 require(ix.schema==="heptakernel.complete-original-gzip-packet-index.v1"&&ix.name===gzipName&&ix.path===archiveDir+"/"+gzipName&&ix.part_limit_bytes===393216&&ix.binary_GET===false&&ix.Git_packet_full_GET===true,"original writer index format and actual path "+gzipName);
 require(same(id3(ix.identity),f.gzip_identity)&&ix.identity.mode===384&&ix.version===f.gzip_hash_before_inflate.before.version,"whole compressed identity and version from actual archive report");
 require(same(f.gzip_hash_before_inflate,f.gzip_hash_after_inflate)&&same(f.gzip_hash_before_inflate.identity,f.gzip_identity)&&same(f.gzip_hash_before_inflate.before,f.gzip_hash_before_inflate.after)&&same(f.gzip_hash_before_inflate.before,f.gzip_hash_before_inflate.descriptor_after),"same complete gzip before and after producer's verification");
 const gb=fixedInfo(ix.before,ix.path,ix.identity,ix.version,"gzip before "+gzipName),ga=fixedInfo(ix.after,ix.path,ix.identity,ix.version,"gzip after "+gzipName);
 require(same(gb,ga),"full original gzip metadata stable");
 require(ix.page_count===Math.ceil(ix.identity.bytes/65536)&&Array.isArray(ix.parts)&&ix.parts.length===Math.ceil(ix.page_count/6)&&ix.parts.length>0,"all actual original pages and bounded packet parts");
 const captureHash=canonicalCaptureHash(ix);
 S.begin(rawName);
 const gzip=makeGzip(pako,JsSHA,{compressed:strip(f.gzip_identity),raw:{...rawPin.identity,newline_count:782,ends_with_newline:true}},(chunk,offset)=>S.push(chunk,offset));
 let offset=0,pageNumber=0,fileAcks=0;
 const partResults=[];
 for(let k=0;k<ix.parts.length;k++){
  const row=ix.parts[k];expectedIdentity(row.identity,"original compressed binary part");
  require(row.index===k&&row.name===gzipName+".part-"+String(k).padStart(3,"0")&&row.first_offset===offset&&row.end_offset>offset&&row.end_offset-row.first_offset<=393216&&row.identity.bytes===row.end_offset-row.first_offset&&row.identity.mode===384,"part exact original sequence and bound");
  require(row.binary_create_acknowledged===true&&row.binary_GET===false&&row.packet_complete_Git_GET===true,"actual binary CREATE and original complete public packet GET markers");
  const publicText=await fetchText(row.packet_identity,"actual full packet "+fi+"/"+k),privateText=restoreText(publicText);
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
   gzip.push(bytes,offset);offset+=bytes.length;pageNumber++;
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
 const originalCaptureIdentity=captureHash.finish(),byteResult=gzip.finish(),rawResult=S.end();
 require(same(id3(byteResult.compressed),f.gzip_identity)&&same(id3(byteResult.raw),f.source_identity)&&same(id3(rawResult),f.source_identity),"independent compressed/raw SHA and Git plus data-consumer hashes all agree");
 require(BigInt("0x"+byteResult.raw.crc32)===f.source_crc32&&BigInt("0x"+byteResult.raw.crc32)===f.gzip_footer.crc32&&BigInt("0x"+byteResult.raw.crc32)===f.inflated.crc32&&BigInt(byteResult.raw.bytes)%4294967296n===f.gzip_footer.isize&&byteResult.raw.newline_count===782&&byteResult.raw.ends_with_newline===true,"actual complete independent CRC32/ISIZE/LF matches archive report");
 const wholeCreated=ix.parts.length===1&&ix.parts[0].identity.git_blob===ix.identity.git_blob;
 require(ix.whole_git_object_created===wholeCreated,"computed whole identity is distinguished from actual whole binary CREATE");
 totalPages+=pageNumber;
 files.push({name:rawName,gzip_name:gzipName,index_identity:indexPins[fi],original_capture_identity:originalCaptureIdentity,compressed_identity:ix.identity,
  part_count:ix.parts.length,original_page_count:pageNumber,actual_binary_create_ack_count:fileAcks,whole_binary_created:wholeCreated,binary_GET:false,
  part_originals:partResults,byte_verification:byteResult,raw_data_byte_verification:rawResult});
}
const semantics=S.finish();
require(semantics.status==="PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS"&&same(semantics.counts,{"observations":782,"checks":782,"data_eligible":162,"ordinary_refusals":620,"zero_store_calls":782,"zero_loan_calls":782,"by_status":{"0":162,"1":13,"2":5,"3":7,"4":46,"5":5,"6":305,"7":161,"8":4,"9":4,"10":16,"11":54}})&&same(semantics.counters_decimal,{"blocks":"490630","calls":"782","instructions":"4424009","internal_calls":"35692","loads":"696550","loans_ended":"0","loans_started":"0","parses":"1","returns":"782","stores":"0"}),"complete frozen IRQ independent data consumer and exact actual SOURCE counters passed");
return{
 schema:"heptakernel.owner-irq-complete-original-archives-and-data-replay.v1",
 status:"PASS_COMPLETE_CAPTURE_GZIP_BYTES_AND_INDEPENDENT_DATA_SEMANTICS",
 checks:checks.length,check_records:checks,files,original_pages:totalPages,actual_binary_create_ack_count:totalAcks,
 original_public_packet_bodies_verified:packetReads,independent_data_result:semantics,
 source_report_identity:actualBinding.report_identity,root_source_review_identity:actualBinding.root_source_review_identity,
 archive_report_identity:reportCap.identity,archive_process_review_identity:I.identity(T.archive_process_review),
 raw_pair_capsule_identity:I.identity(T.raw_pairs),actual_binding_public_identity:I.identity(T.actual_binding),
 fixed_implementations:ORDER.map(role=>({role,...I.identity(T[role])})),
 supplied_actual_root_pins:actualPins,
 raw_metadata_pairs:"Actual distinct before/after original responses checked, never generated or duplicated from one read.",
 original_binary_CREATE_request_boundary:"Request strings reconstructed from the pinned writer's exact property order plus original captured part bytes, then matched to stored complete request identities. Serialized ACK strings are original captured replies.",
 working_set:"One public packet and original bounded part at a time; at most six65536-byte compressed pages per part. Original capture canonical hash is incremental. Inflate callback passes at most65536 raw bytes directly to the frozen consumer; no complete raw or compressed buffer is accumulated.",
 compressed_or_raw_content_evaluated:false,H_calls:0,producer_starts:0,subject_VM_native_executions:0,main_writes:0
};
}
