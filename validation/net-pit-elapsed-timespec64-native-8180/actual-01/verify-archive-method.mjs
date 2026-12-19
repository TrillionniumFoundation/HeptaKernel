// SPDX-License-Identifier: MIT
// Bounded byte-only verification of one gzip/USTAR archive; no extraction or subject execution.
import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';import zlib from 'node:zlib';import {fileURLToPath} from 'node:url';
const need=(v,m)=>{if(!v)throw Error(m);};
const id=b=>({bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex'),git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+b.length+'\0')).update(b).digest('hex')});
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const fields=s=>Object.fromEntries(['dev','ino','size','mode','mtimeNs','ctimeNs'].map(k=>[k,s[k].toString()]));
function read(p,cap=4*1024*1024){const s=fs.lstatSync(p,{bigint:true});need(s.isFile()&&!s.isSymbolicLink()&&s.nlink===1n&&s.size<=BigInt(cap),'bounded regular '+p);const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);let b;try{need(same(fields(fs.fstatSync(fd,{bigint:true})),fields(s)),'opened stat');b=fs.readFileSync(fd);need(same(fields(fs.fstatSync(fd,{bigint:true})),fields(s)),'fd unchanged');}finally{fs.closeSync(fd);}need(same(fields(fs.lstatSync(p,{bigint:true})),fields(s))&&b.length===Number(s.size),'complete unchanged read');return {b,s};}
const [rootArg,outArg]=process.argv.slice(2);need(rootArg&&outArg&&process.argv.length===4,'usage node METHOD ORIGINAL_DIR ARCHIVE_DIR');const root=path.resolve(rootArg),out=path.resolve(outArg);
const invRaw=read(path.join(out,'original-files-manifest.json')).b,inv=JSON.parse(invRaw);
need(id(invRaw).git_blob==='0103c2b4b5bafa01be8192bc672fb44d8b3fd911'&&inv.file_count===22&&inv.total_file_bytes===115230,'fixed complete original manifest');
const compressed=read(path.join(out,'original-files.tar.gz')).b,tarOriginal=read(path.join(out,'original-files.tar')).b;
need(compressed.length>=18&&compressed[0]===31&&compressed[1]===139&&compressed[2]===8&&compressed[3]===0,'single basic gzip header');need(compressed.readUInt32LE(4)===0&&compressed[8]===2,'mtime zero maximum-compression gzip');
const raw=zlib.inflateRawSync(compressed.subarray(10),{info:true,maxOutputLength:4*1024*1024});const used=raw.engine.bytesWritten,tar=raw.buffer;
need(Number.isSafeInteger(used)&&used>0&&10+used+8===compressed.length,'one complete deflate stream and exact trailer EOF');
let crc=0xffffffff;for(const x of tar){crc^=x;for(let bit=0;bit<8;bit++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);}crc=(crc^0xffffffff)>>>0;
need(compressed.readUInt32LE(10+used)===crc&&compressed.readUInt32LE(14+used)===tar.length,'whole CRC32 and ISIZE');
need(tar.equals(tarOriginal)&&tar.length%10240===0,'complete decoded tar equals original with GNU record padding');
const oct=(h,a,b)=>{const s=h.subarray(a,b).toString('ascii');need(/^[0-7]+[\0 ]*$/.test(s),'canonical bounded octal');const x=parseInt(s,8);need(Number.isSafeInteger(x),'exact octal integer');return x;};
const nameOf=h=>{const e=h.indexOf(0,0);need(e>0&&e<100&&h.subarray(e,100).every(x=>x===0),'short NUL-terminated name');const b=h.subarray(0,e);need(b.every(x=>x<128),'ASCII archive name');const n=b.toString('ascii');need(/^[A-Za-z0-9_.-]+$/.test(n)&&n!=='.'&&n!=='..','single safe leaf');return n;};
const seen=new Set(),rows=[];let at=0,payload=0;
for(const pin of inv.files){
 need(at+512<=tar.length,'complete header');const h=tar.subarray(at,at+512);let sum=0;for(let i=0;i<512;i++)sum+=(i>=148&&i<156)?32:h[i];need(oct(h,148,156)===sum,'USTAR checksum');
 const name=nameOf(h);need(name===pin.path&&!seen.has(name),'exact sorted unique manifest order');seen.add(name);
 need(h.subarray(257,263).equals(Buffer.from('ustar\0'))&&h.subarray(263,265).equals(Buffer.from('00')),'USTAR signature/version');
 need(h[156]===48&&h.subarray(157,257).every(x=>x===0),'regular file with no link');need(h.subarray(265,329).every(x=>x===0)&&h.subarray(345,512).every(x=>x===0),'no user/group name, prefix or extension');
 need(oct(h,108,116)===0&&oct(h,116,124)===0&&oct(h,136,148)===0,'canonical zero owner/group/mtime');
 // GNU USTAR regular files encode unused device fields as all NUL; explicit octal zero is also accepted.
 need(h.subarray(329,345).every(x=>x===0)||(oct(h,329,337)===0&&oct(h,337,345)===0),'no device data');
 const mode=oct(h,100,108),size=oct(h,124,136);need(size===pin.bytes&&'0'+mode.toString(8)===pin.original_mode_octal,'original mode and complete size');
 const end=at+512+size,padded=at+512+Math.ceil(size/512)*512;need(end<=tar.length&&padded<=tar.length,'bounded complete payload');const b=tar.subarray(at+512,end);
 need(same(id(b),Object.fromEntries(['bytes','sha256','git_blob'].map(k=>[k,pin[k]]))),'complete archive file identity');
 need(tar.subarray(end,padded).every(x=>x===0),'zero member padding');
 const original=read(path.join(root,name));need(original.b.equals(b),'archive payload equals current original');need(same(fields(original.s),pin.original_stat),'original stat unchanged');
 if(pin.kind==='utf8-text')need(read(path.join(out,name)).b.equals(b),'complete standalone text copy');
 rows.push({path:name,...id(b),archive_mode_octal:pin.original_mode_octal,data_equals_original:true});payload+=size;at=padded;
}
need(seen.size===22&&payload===115230&&tar.length-at>=1024&&tar.subarray(at).every(x=>x===0),'all 22 members and entire zero EOF/padding');
need(same(fs.readdirSync(root).sort(),inv.files.map(x=>x.path)),'exact original file set still unchanged');
const text=Buffer.from(compressed.toString('base64')+'\n','ascii');const body=text.toString('ascii');need(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\n$/.test(body),'canonical complete base64 alphabet/padding');need(Buffer.from(body.slice(0,-1),'base64').equals(compressed),'complete canonical base64 roundtrip');
function write(n,b){const p=path.join(out,n);fs.writeFileSync(p,b,{flag:'wx',mode:0o644});need(read(p).b.equals(b),'saved complete readback '+n);}
write('original-files.tar.gz.base64.txt',text);
const method=read(fileURLToPath(import.meta.url)).b;write('verify-archive-method.mjs',method);
const report={schema:'heptakernel.pit-unit-archive-complete-readback.v1',status:'PASS_ALL_22_ORIGINAL_FILES_IN_COMPLETE_BASE64_GZIP_USTAR',method:id(method),original_files_manifest:id(invRaw),archive:{published_text_path:'original-files.tar.gz.base64.txt',canonical_base64_text:id(text),decoded_gzip:id(compressed),decoded_tar:id(tar),single_deflate_stream_with_exact_gzip_trailer_EOF:true,whole_CRC32_and_ISIZE_checked:true,canonical_base64_roundtrip_equal:true,gzip_mtime_zero:true,ustar_owner_and_group_zero:true,ustar_mtime_zero:true,original_file_modes_preserved:true,original_file_stats_retained_separately_in_manifest:true,archive_extracted_to_filesystem:false},file_count:22,original_payload_bytes:payload,complete_archive_original_byte_equalities:rows,original_files_still_unchanged:true,standalone_nineteen_text_copies_still_equal:true,reviewer_execution:{data_only_Node_method:true,original_python_methods_executed:0,compiler_invocations:0,fixture_invocations:0,target_calls:0,old_loader_or_owner_invocations:0,guest_boots:0}};
const reportRaw=Buffer.from(JSON.stringify(report,null,2)+'\n');write('archive-verification.json',reportRaw);
console.log(JSON.stringify({status:report.status,archive:report.archive.canonical_base64_text,verification:id(reportRaw),files:22,payload_bytes:payload,subject_calls:0}));
