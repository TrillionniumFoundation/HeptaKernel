// SPDX-License-Identifier: MIT
// Read-only byte/ELF/ABI review. Never executes the observer, builder, compiler, or objects.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const here=path.dirname(fileURLToPath(import.meta.url));
const scene=path.join(here,'../root-scalar-compile-01');
function need(ok,reason){if(!ok)throw Error(reason);}
function identity(raw){return {bytes:raw.length,sha256:crypto.createHash('sha256').update(raw).digest('hex'),git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+raw.length+'\0')).update(raw).digest('hex')};}
function sorted(x){return Array.isArray(x)?x.map(sorted):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,sorted(x[k])])):x;}
function equal(a,b){return JSON.stringify(sorted(a))===JSON.stringify(sorted(b));}
const originals=new Map();
function read(file,pin){const stat=fs.lstatSync(file);need(stat.isFile()&&!stat.isSymbolicLink()&&stat.size<=1048576,'bounded regular input');const raw=fs.readFileSync(file);need(raw.length===stat.size,'complete file');if(pin)need(equal(identity(raw),pin),'whole pinned input '+file);originals.set(file,raw);return raw;}
const reportRaw=read(path.join(scene,'report.json'),{bytes:8628,sha256:'53b9e5437b96eca9da2e2eba1c5db2a4953b54aac55f09f1b41437ffc3ecb604',git_blob:'98d7c36bbcd135f8a339372a6b811928a63204f2'});
const report=JSON.parse(reportRaw);
need(report.schema==='heptakernel.scalar-candidate-compilation.v1'&&report.status==='PASS_COMPILATION_ONLY'&&report.first_failure===null,'fixed successful original report');
need(report.actual_compiler_calls===4&&report.planned_compiler_calls===4&&report.commands.length===4&&report.components.length===2,'four original compiler rows');
need(report.linker_calls===0&&report.generated_object_entries===0&&report.kernel_native_calls===0&&report.guest_calls===0&&report.runtime_qualified===false&&report.default_image_changed===false,'reported compilation-only scope');
read(path.join(scene,'observer.py'),{bytes:10872,sha256:'9731b2060a2d4c973615d91b7eaf6420b0f159be7f693b5346d87b878857379f',git_blob:'1a96745c5da37eaa92f90de7dc5e80197e124e48'});
const builderPin={bytes:33011,sha256:'415727a8905b051c20dfa0fc021afa8d0e39970a7625fda0a289c751e6999a3f',git_blob:'9409ff448da41343935c761ab458cefb1dce706a'};
read(path.join(here,'../root-build-inputs/tools/build_hia_libraries.py'),builderPin);
read(path.join(scene,'compiler'),{bytes:810457,sha256:'58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4',git_blob:'56a78bd57f33313b8ecbec3a87cf10794940956f'});
need(equal(report.observer,identity(originals.get(path.join(scene,'observer.py'))))&&equal(report.compiler,identity(originals.get(path.join(scene,'compiler')))),'report observer/compiler identity joins');
need(report.inputs.length===3&&equal(Object.fromEntries(Object.entries(report.inputs[2]).filter(([k])=>k!=='path')),builderPin),'report builder identity');
const specs=[
 {id:'ns-time-pair',source:{bytes:3657,sha256:'eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969',git_blob:'e43b9d61a39a7d3c27772270493eeedefb920d49'},object:{bytes:3968,sha256:'194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2',git_blob:'e34be1f63e9d662bcd92c354c760db0689ce061f'}},
 {id:'ready-bit-scan',source:{bytes:2291,sha256:'ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa',git_blob:'e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c'},object:{bytes:3096,sha256:'ad9548589a7112e95ece090d1db74bf4aa3b55d9ab369e9a36ea6c9bad7d9f31',git_blob:'00bfb86a8087279d831e8b56691a7f3e401625ca'}}
];
function sourceABI(source){
 const lines=source.split('\n');need(lines[0]==='hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf','source profile');
 const names=/^exports\(([^()]*)\)$/.exec(lines[1]);need(names,'source exports');
 const exports=names[1].split(','), declarations=new Map(),imports=[];
 const codes={u64:1,u32:3,mutbuf:7};
 for(const line of lines){const match=/^(fn|import) ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\) -> \((u32|u64)\) effects\(([^()]*)\)(?: entry\([^()]+\))?$/.exec(line);if(!match)continue;
  const params=match[3]?match[3].split(',').map(s=>s.includes(':')?s.split(':')[1]:s):[];
  need(params.every(t=>Object.hasOwn(codes,t)),'source ABI types');
  const effects=match[5].split(',');need(effects.every(x=>['write','trap'].includes(x)),'source ABI effects');
  const row={name:match[2],parameters:params.map(t=>codes[t]),result:codes[match[4]],effects:effects.reduce((n,x)=>n+(x==='write'?4:8),0),call_sites:0};
  need(!declarations.has(row.name),'unique source ABI declaration');declarations.set(row.name,row);if(match[1]==='import')imports.push(row.name);
 }
 for(const name of exports)need(declarations.has(name)&&!imports.includes(name),'source export is defined');
 for(const name of imports){const calls=[...source.matchAll(/\bcall\([^\n]*\) \{"function":"([^"]+)"\}/g)].filter(m=>m[1]===name);declarations.get(name).call_sites=calls.length;need(calls.length>0,'source import is used');}
 return [...exports.map(name=>({kind:2,...declarations.get(name)})),...imports.map(name=>({kind:1,...declarations.get(name)}))];
}
function inspect(raw,abi){
 need(raw.length>=576&&raw.subarray(0,16).equals(Buffer.from([127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0])),'ELF64 little endian header');
 const u64=at=>{const v=raw.readBigUInt64LE(at);need(v<=BigInt(Number.MAX_SAFE_INTEGER),'small bounded ELF field');return Number(v);};
 need(raw.readUInt16LE(16)===1&&raw.readUInt16LE(18)===62&&raw.readUInt32LE(20)===1&&u64(24)===0&&u64(32)===0&&raw.readUInt32LE(48)===0,'x86-64 relocatable object');
 need(raw.readUInt16LE(52)===64&&raw.readUInt16LE(54)===0&&raw.readUInt16LE(56)===0&&raw.readUInt16LE(58)===64&&raw.readUInt16LE(60)===8&&raw.readUInt16LE(62)===4,'exact ELF header extents');
 const shoff=u64(40);need(shoff+512===raw.length,'whole section table and EOF');
 const sections=[];
 for(let i=0;i<8;i++){const p=shoff+i*64;const s=[raw.readUInt32LE(p),raw.readUInt32LE(p+4),u64(p+8),u64(p+16),u64(p+24),u64(p+32),raw.readUInt32LE(p+40),raw.readUInt32LE(p+44),u64(p+48),u64(p+56)];need(s[4]+s[5]<=raw.length,'bounded section');sections.push(s);}
 const textSize=sections[1][5],symbolsAt=Math.ceil((64+textSize)/8)*8;
 const strings=Buffer.from('\0'+abi.map(r=>r.name+'\0').join(''));
 const names=Buffer.from('\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0');
 const symbolSize=(2+abi.length)*24,stringsAt=symbolsAt+symbolSize,namesAt=stringsAt+strings.length;
 const relocAt=Math.ceil((namesAt+names.length)/8)*8,relocationCount=abi.reduce((n,r)=>n+r.call_sites,0),metaAt=relocAt+relocationCount*24,metaSize=32+abi.length*320;
 need(textSize>0&&metaAt+metaSize===shoff,'source-derived producer extent');
 const expectedSections=[[0,0,0,0,0,0,0,0,0,0],[1,1,6,0,64,textSize,0,0,16,0],[7,2,0,0,symbolsAt,symbolSize,3,2,8,24],[15,3,0,0,stringsAt,strings.length,0,0,1,0],[23,3,0,0,namesAt,names.length,0,0,1,0],[33,1,0,0,namesAt+names.length,0,0,0,1,0],[49,4,0,0,relocAt,relocationCount*24,2,1,8,24],[60,1,0,0,metaAt,metaSize,0,0,8,0]];
 need(equal(sections,expectedSections),'all eight complete canonical section records');
 need(raw.subarray(stringsAt,namesAt).equals(strings)&&raw.subarray(namesAt,namesAt+names.length).equals(names),'whole symbol and section name tables');
 need(raw.subarray(64+textSize,symbolsAt).every(x=>x===0)&&raw.subarray(namesAt+names.length,relocAt).every(x=>x===0),'both zero paddings');
 const firstSymbols=Buffer.alloc(48);firstSymbols[28]=3;firstSymbols.writeUInt16LE(1,30);need(raw.subarray(symbolsAt,symbolsAt+48).equals(firstSymbols),'null and section symbol');
 const metadata=Buffer.alloc(metaSize);metadata.write('HIALVW01',0,'ascii');metadata.writeBigUInt64LE(1n,8);metadata.writeBigUInt64LE(BigInt(abi.length),16);metadata.writeBigUInt64LE(320n,24);
 let nameOffset=1;const spans=[];
 abi.forEach((r,i)=>{const p=symbolsAt+(i+2)*24,defined=r.kind===2;need(raw.readUInt32LE(p)===nameOffset&&raw[p+4]===18&&raw[p+5]===0&&raw.readUInt16LE(p+6)===(defined?1:0),'source-bound symbol '+r.name);const value=u64(p+8),size=u64(p+16);if(defined){need(size>0&&value+size<=textSize,'whole export extent');spans.push({name:r.name,offset:value,bytes:size});}else need(value===0&&size===0,'undefined import');const at=32+i*320,put=(off,v)=>metadata.writeBigUInt64LE(BigInt(v),at+off);[r.kind,r.name.length,r.parameters.length,r.result,r.effects].forEach((v,j)=>put(j*8,v));r.parameters.forEach((v,j)=>put(40+j*8,v));metadata.write(r.name,at+168,'ascii');put(296,i+2);put(304,r.call_sites);put(312,1);nameOffset+=r.name.length+1;});
 spans.sort((a,b)=>a.offset-b.offset);need(spans.every((s,i)=>!i||spans[i-1].offset+spans[i-1].bytes<=s.offset),'nonoverlapping export spans');
 need(raw.subarray(metaAt,shoff).equals(metadata),'all source-derived ABI metadata bytes');
 const counts=Object.fromEntries(abi.filter(r=>r.kind===1).map(r=>[r.name,0])),relocations=[];let previousEnd=0;
 for(let i=0;i<relocationCount;i++){const p=relocAt+i*24,offset=u64(p),info=raw.readBigUInt64LE(p+8),symbolIndex=Number(info>>32n),type=Number(info&0xffffffffn),addend=raw.readBigInt64LE(p+16),target=abi[symbolIndex-2];need(target?.kind===1&&type===4&&addend===-4n,'PLT32 source import');need(offset>=1&&offset>=previousEnd&&offset+4<=textSize&&raw.subarray(64+offset-1,64+offset+4).equals(Buffer.from([232,0,0,0,0])),'CALL opcode and disjoint zero rel32');previousEnd=offset+4;counts[target.name]++;relocations.push({offset,import:target.name,symbol_index:symbolIndex,type,addend:-4,patch_bytes:4});}
 need(abi.filter(r=>r.kind===1).every(r=>counts[r.name]===r.call_sites),'source import use tally');
 return {complete_canonical_layout_checked:true,complete_metadata_checked:true,complete_relocations_checked:true,relocations,import_call_counts:counts,metadata:identity(metadata),text:identity(raw.subarray(64,64+textSize)),export_spans:spans};
}
const reviewed=[];
for(let i=0;i<specs.length;i++){const spec=specs[i],component=report.components[i];need(component.id===spec.id&&equal(component.source,spec.source)&&equal(component.object,spec.object)&&component.identical_rebuild===true,'component report binding');const source=read(path.join(scene,spec.id+'.hepta.in'),spec.source),abi=sourceABI(source.toString('utf8'));need(equal(Object.fromEntries(Object.entries(report.inputs[i]).filter(([k])=>k!=='path')),spec.source),'whole source report join');const objects=[];for(let ordinal=1;ordinal<=2;ordinal++){const row=report.commands[i*2+ordinal-1],prefix=spec.id+'-'+ordinal;need(row.component===spec.id&&row.ordinal===ordinal&&row.attempted===true&&row.returncode===0&&equal(row.stdin,spec.source),'original compiler row');need(equal(row.argv,[path.join(scene,'compiler')])&&row.cwd===scene&&equal(row.environment,{PATH:''}),'original exact command description');const object=read(path.join(scene,prefix+'.o'),spec.object),stderr=read(path.join(scene,prefix+'.stderr'));need(stderr.length===0&&equal(identity(stderr),row.stderr)&&equal(identity(object),row.stdout),'whole original output and empty stderr');objects.push(object);const parsed=inspect(object,abi);need(equal(parsed,component.canonical),'independent parsed ELF matches complete canonical report');}need(objects[0].equals(objects[1]),'two whole outputs equal');reviewed.push({id:spec.id,source:spec.source,object:spec.object,source_derived_ABI:abi,canonical:inspect(objects[0],abi),two_complete_original_objects_equal:true});}
for(const [file,raw] of originals)need(fs.readFileSync(file).equals(raw),'whole reviewed input reread');
const result={schema:'heptakernel.scalar-compilation-independent-byte-review.v1',status:'PASS_READ_ONLY_ORIGINAL_COMPILATION_EVIDENCE',original_report:identity(reportRaw),original_files_whole_read_and_reread:originals.size,reported_original_compiler_calls:4,original_exit_codes:[0,0,0,0],original_stderr_bytes:[0,0,0,0],components:reviewed,reviewer_execution:{JavaScript_byte_parsing:true,compiler_calls:0,builder_calls:0,observer_calls:0,linker_calls:0,object_entries:0,guest_calls:0},limits:'This checks retained original report/source/whole objects and complete ELF/ABI/relocation structure. It is not an independent proof of source-to-machine-code semantics, observed function behavior, or actual caller adoption.',runtime_qualified:false};
fs.writeFileSync(path.join(here,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx',mode:0o600});
console.log(JSON.stringify({status:result.status,files:originals.size,objects:4,metadata:reviewed.map(x=>x.canonical.metadata),relocations:reviewed.map(x=>x.canonical.relocations),reviewer_compiler_calls:0,object_entries:0}));
