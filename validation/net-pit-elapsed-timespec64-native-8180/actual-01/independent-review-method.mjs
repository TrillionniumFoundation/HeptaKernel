// SPDX-License-Identifier: MIT
// Read only original PIT ordinary-unit evidence. Never import/run its methods or subjects.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
const need=(v,m)=>{if(!v)throw Error(m);};
const id=b=>({bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex'),git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+b.length+'\0')).update(b).digest('hex')});
const canon=v=>JSON.stringify(v,(_,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x);
const equal=(a,b,m)=>need(canon(a)===canon(b),m);
const identity=(b,e,m)=>equal(id(b),Object.fromEntries(['bytes','sha256','git_blob'].map(k=>[k,e[k]])),m);
const statFields=s=>Object.fromEntries(['dev','ino','size','mode','mtimeNs','ctimeNs'].map(k=>[k,s[k].toString()]));
function read(p,cap=2*1024*1024){
 const a=fs.lstatSync(p,{bigint:true});need(a.isFile()&&!a.isSymbolicLink()&&a.nlink===1n&&a.size<=BigInt(cap),'bounded regular single-link '+p);
 const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);let b,c;
 try{c=fs.fstatSync(fd,{bigint:true});equal(statFields(c),statFields(a),'open stat '+p);b=fs.readFileSync(fd);equal(statFields(fs.fstatSync(fd,{bigint:true})),statFields(a),'fd stat '+p);}
 finally{fs.closeSync(fd);}
 equal(statFields(fs.lstatSync(p,{bigint:true})),statFields(a),'post stat '+p);need(b.length===Number(a.size),'whole size '+p);return {b,s:a};
}
const [rootArg,outArg]=process.argv.slice(2);need(rootArg&&outArg&&process.argv.length===4,'usage node method ORIGINAL_DIR FRESH_OUTPUT_DIR');
const root=path.resolve(rootArg),out=path.resolve(outArg);need(root!==out&&!out.startsWith(root+path.sep),'separate output');
need(fs.lstatSync(root).isDirectory()&&!fs.lstatSync(root).isSymbolicLink(),'original directory');
const names=['actual-result.json','compile-report.json','compile.stderr','compile.stdout','expected-recipe.json','fixture.c','linked-byte-review-method.py','linked-byte-review.json','ns-time-pair.o','pit-elapsed-lower-unit','pit-elapsed-timespec64.o','postcheck-method.py','postcheck-terminal.json','preparation-method.py','preparation.json','provider-native-result.json','provider-source.hepta.in','source-abi.json','source.hepta.in','terminal-records.json','unit.stderr','unit.stdout'].sort();
equal(fs.readdirSync(root).sort(),names,'exact 22 original files');
const original=new Map(names.map(n=>[n,read(path.join(root,n))]));const B=n=>{need(original.has(n),'unknown file');return original.get(n).b;};
need([...original.values()].reduce((n,x)=>n+x.b.length,0)<=4*1024*1024,'whole original budget');
const decode=b=>new TextDecoder('utf-8',{fatal:true}).decode(b);const J=n=>JSON.parse(decode(B(n)));
identity(B('actual-result.json'),{bytes:7969,sha256:'e0afc2f0336a40146b94efc5cb894da1f8098469bd909359e7a75c8f8b9b2205',git_blob:'2f1883f1cead803bfaa837781e0fe96cf83577aa'},'fixed original result');
identity(B('fixture.c'),{bytes:14291,sha256:'2ec3e4c6f13695a7ea5364dc49829c4fe4c05794031f73bd81e545d1f28f4d0c',git_blob:'6c1f8604cd8b2c78f785385e4acc1f8f4f8bfeec'},'frozen C');
identity(B('expected-recipe.json'),{bytes:8702,sha256:'8591ceffcf9d5b26fa430645590f6115a7b3cef5dd3018debeb934ddc2fa3c86',git_blob:'d366b3fa940533dfa0f7f0f81adfbb4a47fba3b9'},'frozen recipe');
const r=J('actual-result.json'),prep=J('preparation.json'),recipe=J('expected-recipe.json'),linked=J('linked-byte-review.json'),terms=J('terminal-records.json'),post=J('postcheck-terminal.json'),summary=J('unit.stdout');
need(r.schema==='heptakernel.pit-elapsed-ordinary-unit-actual.v1'&&r.status==='PASS_FINITE_NATIVE_PIT_ELAPSED_LOWER_TIMESPEC64','result schema/status');
need(r.source_commit==='ae2d7ccd53fea55165b38628e81035de9cb53834'&&r.execution_owner==='ROOT','original owner/source');
equal(r.original_executions,{HIA_compiler_invocations:0,C_driver_compile_link_invocations:1,unit_processes:1,unit_export_calls:264120,provider_recompiled:false,internal_provider_calls_instrumented:false},'original counts');
equal(r.inputs,prep.inputs,'nine pre/post whole identities');need(r.inputs.length===9&&new Set(r.inputs.map(x=>x.path)).size===9,'exact distinct inputs');
for(const pin of r.inputs)identity(B(pin.path),pin,'input '+pin.path);
for(const [n,pin] of Object.entries(r.original_files))identity(B(n),pin,'report file '+n);
identity(B('pit-elapsed-lower-unit'),r.executable,'executable');identity(B('linked-byte-review.json'),r.linked_review,'linked report');
equal(r.compiler_argv,recipe.compile_link.argv,'recipe argv');equal(r.compiler_argv,prep.compiler_argv,'preflight argv');
equal(r.compiler_environment,prep.compiler_environment,'environment');equal(r.unit_argv,prep.unit_argv,'unit argv');
equal(r.compiler,Object.fromEntries(['path','bytes','sha256','git_blob'].map(k=>[k,recipe.compiler_expected[k]])),'compiler recipe');
const gcc=read(r.compiler.path,4*1024*1024);identity(gcc.b,r.compiler,'current complete GCC driver data');
need(r.compile_timeout_seconds===45&&r.unit_timeout_seconds===20,'unchanged budgets');
equal(summary,recipe.expected_success,'whole summary versus frozen recipe');equal(summary,prep.expected_summary,'whole summary versus original preflight');equal(summary,r.observed_unit_summary,'whole summary versus actual report');
need(B('unit.stdout').equals(Buffer.from(JSON.stringify(recipe.expected_success)+'\n')),'exact single JSON stdout bytes');
for(const n of ['compile.stdout','compile.stderr','unit.stderr'])need(B(n).length===0,'empty stream '+n);
need(summary.calls===summary.short_calls+summary.success_calls+summary.invalid_calls&&summary.whole_backing_bytes_compared===summary.calls*135,'complete count sum');
for(const key of ['vectors','calls','short_calls','success_calls','invalid_calls'])need(summary.groups.reduce((n,g)=>n+g[key],0)===summary[key],'group sum '+key);
const terminalRows=[['preparation',terms.preparation,'ef6927'],['compile',terms.compile.terminal,'1f399b'],['linked_byte_review',terms.linked_byte_review,'9823bf'],['unit',terms.unit.terminal,'eab98d'],['postcheck',post.terminal,'57a90f']];
for(const [label,t,chunk] of terminalRows){need(t.chunk_id===chunk&&t.exit_code===0&&!('session_id'in t)&&typeof t.output==='string','complete terminal '+label);}
equal(r.original_terminal_chunks,Object.fromEntries(terminalRows.slice(0,4).map(([name,t])=>[name,t.chunk_id])),'terminal custody');
need(terms.compile.terminal.output===''&&terms.unit.terminal.output==='','original redirected terminals');
const before=JSON.parse(terms.preparation.output);equal(before.preparation,id(B('preparation.json')),'preparation output identity');equal(before.compiler_argv,r.compiler_argv,'preparation emitted argv');
equal(JSON.parse(terms.linked_byte_review.output),linked,'whole linked review terminal');
const final=JSON.parse(post.terminal.output);equal(final.actual_result,id(B('actual-result.json')),'postcheck original report identity');equal(final.observed_summary,summary,'postcheck whole summary');
need(final.postcheck_new_compiler_invocations===0&&final.postcheck_new_unit_processes===0,'data-only postcheck');
const sh=s=>"'"+s.replaceAll("'","'\\''")+"'";const env="env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C TMPDIR="+sh(root)+" /usr/bin/timeout --signal=KILL ";
equal(terms.compile.launch.cmd,env+"45s "+r.compiler_argv.map(sh).join(' ')+" > "+sh(path.join(root,'compile.stdout'))+" 2> "+sh(path.join(root,'compile.stderr')),'complete compiler launch');
equal(terms.unit.launch.cmd,env+"20s "+sh(path.join(root,'pit-elapsed-lower-unit'))+" > "+sh(path.join(root,'unit.stdout'))+" 2> "+sh(path.join(root,'unit.stderr')),'complete unit launch');
for(const t of [terms.compile,terms.unit]){need(t.launch.workdir===root&&t.launch.shell==='/bin/bash'&&t.launch.login===false,'launch context');}
function elf(b,kind){
 const span=(off,len)=>{need(Number.isSafeInteger(off)&&Number.isSafeInteger(len)&&off>=0&&len>=0&&off<=b.length&&len<=b.length-off,'ELF bounded span');return b.subarray(off,off+len);};
 const u64=off=>{span(off,8);const x=b.readBigUInt64LE(off);need(x<=BigInt(Number.MAX_SAFE_INTEGER),'ELF exact integer');return Number(x);};
 need(b.length>=64&&b.subarray(0,7).equals(Buffer.from([127,69,76,70,2,1,1])),'ELF64 little endian');need(b.readUInt16LE(16)===kind&&b.readUInt16LE(18)===62&&b.readUInt32LE(20)===1,'ELF type/x86/version');
 need(b.readUInt16LE(52)===64&&b.readUInt16LE(58)===64,'ELF header lengths');
 const at=u64(40),count=b.readUInt16LE(60),stringsIndex=b.readUInt16LE(62);need(count>0&&count<=128&&stringsIndex<count,'section count');span(at,count*64);
 const sections=[];for(let i=0;i<count;i++){const q=at+i*64;const s={index:i,nameOffset:b.readUInt32LE(q),type:b.readUInt32LE(q+4),flags:u64(q+8),address:u64(q+16),offset:u64(q+24),size:u64(q+32),link:b.readUInt32LE(q+40),info:b.readUInt32LE(q+44),align:u64(q+48),entsize:u64(q+56)};s.data=s.type===8?null:span(s.offset,s.size);sections.push(s);}
 const cstr=(buf,p)=>{need(buf&&Number.isInteger(p)&&p>=0&&p<buf.length,'ELF string offset');const end=buf.indexOf(0,p);need(end>=p,'terminated ELF string');const raw=buf.subarray(p,end);need(raw.every(v=>v<128),'ASCII ELF string');return raw.toString('ascii');};
 const strs=sections[stringsIndex];need(strs.type===3,'shstrtab');const byName=new Map();for(const s of sections){s.name=cstr(strs.data,s.nameOffset);need(!byName.has(s.name),'unique section names');byName.set(s.name,s);}
 const sec=n=>{need(byName.has(n),'missing section '+n);return byName.get(n);};
 const symbols=()=>{const st=sec('.symtab');need(st.type===2&&st.entsize===24&&st.size%24===0&&st.size/24<=4096&&st.link<count&&sections[st.link].type===3,'symbol table');const a=[];for(let off=0;off<st.size;off+=24){const v=st.data;const value=v.readBigUInt64LE(off+8),size=v.readBigUInt64LE(off+16);need(value<=BigInt(Number.MAX_SAFE_INTEGER)&&size<=BigInt(Number.MAX_SAFE_INTEGER),'symbol integer');a.push({name:cstr(sections[st.link].data,v.readUInt32LE(off)),info:v[off+4],other:v[off+5],section:v.readUInt16LE(off+6),value:Number(value),size:Number(size)});}return a;};
 return {b,sec,sections,symbols};
}
const c=elf(B('pit-elapsed-timespec64.o'),1),p=elf(B('ns-time-pair.o'),1),e=elf(B('pit-elapsed-lower-unit'),2);
const ct=c.sec('.text'),pt=p.sec('.text'),et=e.sec('.text'),cm=c.sec('.hia.abi').data,pm=p.sec('.hia.abi').data;
identity(ct.data,recipe.linked_image_expectations.component_text,'whole original candidate text');identity(pt.data,recipe.linked_image_expectations.provider_text,'whole original provider text');
identity(cm,recipe.linked_image_expectations.metadata_contributions[0],'whole original candidate ABI');identity(pm,recipe.linked_image_expectations.metadata_contributions[1],'whole original provider ABI');
const cr=c.sec('.rela.text');need(cr.data.length===24&&cr.data.readBigUInt64LE(0)===1333n&&cr.data.readBigUInt64LE(8)===((3n<<32n)|4n)&&cr.data.readBigInt64LE(16)===-4n,'sole original PLT32');
need(ct.data.subarray(1332,1337).equals(Buffer.from([232,0,0,0,0]))&&p.sec('.rela.text').data.length===0,'one call slot and provider no relocations');
need(et.type===1&&(et.flags&6)===6,'linked executable text');const cs=c.symbols(),ps=p.symbols(),es=e.symbols();
const sym=(ss,name,section,size)=>{const a=ss.filter(s=>s.name===name);need(a.length===1,'unique symbol '+name);const s=a[0];need(s.info===18&&s.other===0&&s.section===section&&s.size===size,'function symbol '+name);return s;};
const candidateName='native_pit_epoch_elapsed_lower_timespec64',providerName='native_linux_ns_to_timespec64',otherName='native_linux_ns_to_kernel_old_timeval64';
const co=sym(cs,candidateName,ct.index,91),po=sym(ps,providerName,pt.index,71),oo=sym(ps,otherName,pt.index,71);
need(co.value===1449&&po.value===2334&&oo.value===2405,'original export offsets');need(cs[3].name===providerName&&cs[3].section===0,'original imported symbol index');
const ce=sym(es,candidateName,et.index,91),pe=sym(es,providerName,et.index,71),oe=sym(es,otherName,et.index,71);
const ca=ce.value-co.value-et.address,pa=pe.value-po.value-et.address;need(ca>=0&&pa>=0&&ca+ct.size<=pa&&pa+pt.size<=et.size,'separate complete module extents');
need(oe.value-oo.value-et.address===pa,'second provider anchor');const observedC=et.data.subarray(ca,ca+ct.size),observedP=et.data.subarray(pa,pa+pt.size);
need(observedP.equals(pt.data),'all provider text bytes');const displacement=BigInt(pe.value)-BigInt(et.address+ca+1333+4);need(displacement>=-2147483648n&&displacement<=2147483647n,'signed rel32 range');
const expectedC=Buffer.from(ct.data);expectedC.writeInt32LE(Number(displacement),1333);need(observedC.equals(expectedC),'all candidate text bytes with exact only relocation');need(displacement===2549n,'recorded displacement independently derived');
const meta=Buffer.concat([cm,pm]);need(e.sec('.hia.abi').data.equals(meta),'complete ordered metadata');
equal([ce,pe,oe],linked.exports,'all export anchors');equal({candidate:id(c.b),provider:id(p.b),executable:id(e.b),original_candidate_text:id(ct.data),linked_candidate_text:id(observedC),complete_provider_text:id(pt.data),complete_concatenated_metadata:id(meta)},Object.fromEntries(['candidate','provider','executable','original_candidate_text','linked_candidate_text','complete_provider_text','complete_concatenated_metadata'].map(k=>[k,linked[k]])),'complete linked report identities');
need(linked.candidate_text_section_offset===ca&&linked.provider_text_section_offset===pa&&linked.module_text_bytes===ct.size+pt.size&&linked.metadata_bytes===meta.length,'linked report byte extents');
equal(linked.resolved_relocation,{offset:1333,type:4,symbol_index:3,addend:-4,target:providerName,target_address:pe.value,signed_displacement:Number(displacement),bytes:4},'relocation report');
for(const n of names){const again=read(path.join(root,n));need(again.b.equals(B(n)),'whole original reread '+n);equal(statFields(again.s),statFields(original.get(n).s),'original metadata unchanged '+n);}
const gccAfter=read(r.compiler.path,4*1024*1024);need(gccAfter.b.equals(gcc.b),'GCC unchanged during review');equal(statFields(gccAfter.s),statFields(gcc.s),'GCC metadata unchanged during review');
equal(fs.readdirSync(root).sort(),names,'original directory unchanged');const binary=new Set(['ns-time-pair.o','pit-elapsed-timespec64.o','pit-elapsed-lower-unit']);
const inventory={schema:'heptakernel.pit-unit-original-files-manifest.v1',status:'ALL_22_ORIGINAL_FILES_READ_AS_DATA',file_count:22,total_file_bytes:[...original.values()].reduce((n,x)=>n+x.b.length,0),binary_file_count:3,standalone_utf8_text_file_count:19,files:names.map(n=>({path:n,...id(B(n)),original_mode_octal:'0'+(Number(original.get(n).s.mode)&0o777).toString(8),original_stat:statFields(original.get(n).s),kind:binary.has(n)?'binary-data':'utf8-text'})),filesystem_stat_integers_preserved_as_decimal_strings:true,original_files_unchanged_across_review:true};
const method=read(fileURLToPath(import.meta.url));
const report={schema:'heptakernel.pit-unit-saved-original-data-review.v1',status:'PASS_ORIGINAL_PIT_UNIT_EVIDENCE_AND_COMPLETE_LINKED_BYTES',method:id(method.b),actual_result:id(B('actual-result.json')),original_file_count:22,original_payload_bytes:inventory.total_file_bytes,original_owner:'ROOT',original_terminal_chunks:Object.fromEntries(terminalRows.map(([name,t])=>[name,t.chunk_id])),original_compiler_invocations:1,original_unit_processes:1,observed_summary:summary,all_nine_inputs_and_saved_receipt_identities_equal:true,complete_single_stdout_equals_frozen_recipe:true,all_five_original_terminal_results_exit_zero:true,exact_original_launch_commands_bound:true,postcheck_terminal_binds_complete_actual_report:true,GCC_current_whole_read:id(gcc.b),complete_linked_bytes:{candidate_original:id(ct.data),candidate_linked:id(observedC),provider:id(pt.data),metadata:id(meta),candidate_text_section_offset:ca,provider_text_section_offset:pa,exports:[ce,pe,oe],patch_offset:1333,patch_bytes:4,signed_displacement:Number(displacement),target:providerName,all_candidate_bytes_outside_patch_equal:true,all_provider_bytes_equal:true,all_metadata_bytes_equal:true},original_method_sources_read_as_data:['preparation-method.py','linked-byte-review-method.py','postcheck-method.py'].map(n=>({path:n,...id(B(n))})),reviewer:{whole_original_reads_and_ELF_data_arithmetic_only:true,original_methods_replayed:0,compiler_invocations:0,unit_processes:0,target_calls:0,provider_calls:0,old_path_resumptions:0,guest_boots:0},limits:{full_u64_space_exhaustive:false,provider_calls_instrumented:false,whole_RAX_checked:false,runtime_memory_snapshot:false,real_clock_exercised:false,kernel_caller_adopted:false,whole_linux_rewrite_closed:false},prior_fixture_source_peer_is_separate:true};
fs.mkdirSync(out,{mode:0o700});function write(n,b){const pth=path.join(out,n);fs.writeFileSync(pth,b,{flag:'wx',mode:0o644});need(read(pth).b.equals(b),'saved readback '+n);}
for(const n of names)if(!binary.has(n)){const s=decode(B(n));need(Buffer.from(s).equals(B(n)),'whole UTF8 roundtrip '+n);write(n,B(n));}
write('original-files-manifest.json',Buffer.from(JSON.stringify(inventory,null,2)+'\n'));write('independent-review.json',Buffer.from(JSON.stringify(report,null,2)+'\n'));write('independent-review-method.mjs',method.b);
console.log(JSON.stringify({status:report.status,original_files:22,original_payload_bytes:inventory.total_file_bytes,text_copies:19,inventory:id(fs.readFileSync(path.join(out,'original-files-manifest.json'))),review:id(fs.readFileSync(path.join(out,'independent-review.json'))),reviewer_compiler:0,reviewer_unit:0}));
