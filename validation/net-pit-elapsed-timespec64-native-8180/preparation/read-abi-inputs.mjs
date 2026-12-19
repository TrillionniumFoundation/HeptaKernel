// SPDX-License-Identifier: GPL-2.0-only
// Whole-byte and ABI data review only. No compiler, linker, C or object execution.
import fs from "node:fs";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";
const need=(b,m)=>{if(!b)throw Error(m);};
const id=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),
  git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
const same=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;
const pins=[
{role:"component_object",bytes:3056,sha256:"620e6c19411a2c042c42c093e9d88aaa1ab7f0c7ff93878776272f94d4721bf6",git_blob:"e75bdda9de06b0757b94945324afdb736cdac9fd"},
{role:"provider_object",bytes:3968,sha256:"194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2",git_blob:"e34be1f63e9d662bcd92c354c760db0689ce061f"},
{role:"component_source",bytes:2414,sha256:"30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb",git_blob:"1a98880b51f4113e8b719c85857a0e7aba2820b9"},
{role:"provider_source",bytes:3657,sha256:"eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969",git_blob:"e43b9d61a39a7d3c27772270493eeedefb920d49"},
{role:"fixture",bytes:14291,sha256:"2ec3e4c6f13695a7ea5364dc49829c4fe4c05794031f73bd81e545d1f28f4d0c",git_blob:"6c1f8604cd8b2c78f785385e4acc1f8f4f8bfeec"},
{role:"compile_report",bytes:5768,sha256:"65ca20207e897091646226022f9605687aba0fead094018a612bc4eb7c73d0f5",git_blob:"db59997f607d96530bd9228a3cf5c00d130114f6"},
{role:"provider_native_report",bytes:4236,sha256:"19de17f16739c3e2a98b91581514ae825dca9ac24cdb5310cd47cfb75b499b91",git_blob:"3e2cbac17238defde49c0ba6d88a838451579d7a"}
];
function read(p,pin){
  const st=fs.lstatSync(p);need(st.isFile()&&!st.isSymbolicLink()&&st.size===pin.bytes&&st.size<=65536,"bounded input");
  const b=fs.readFileSync(p);need(same(id(b),pin),"whole pinned input "+pin.role);return b;
}
function inspect(b,rows){
  need(b.subarray(0,16).equals(Buffer.from([127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0])),"ELF64 LE");
  need(b.readUInt16LE(16)===1&&b.readUInt16LE(18)===62&&b.readUInt32LE(20)===1,"relocatable x86-64");
  const small=(p)=>{const n=b.readBigUInt64LE(p);need(n<=65536n,"bounded ELF field");return Number(n);};
  const at=small(40),n=b.readUInt16LE(60);
  need(n===8&&b.readUInt16LE(58)===64&&at+n*64===b.length&&b.readUInt16LE(62)===4,"section table");
  const sections=Array.from({length:n},(_,i)=>{const p=at+64*i;const s={nameOffset:b.readUInt32LE(p),type:b.readUInt32LE(p+4),offset:small(p+24),bytes:small(p+32),link:b.readUInt32LE(p+40),entry:small(p+56)};
    need(s.offset+s.bytes<=b.length,"section bounds");return s;});
  const names=sections[4],nameBytes=b.subarray(names.offset,names.offset+names.bytes);
  function stringAt(raw,p){need(p>=0&&p<raw.length,"string offset");const e=raw.indexOf(0,p);need(e>=p,"string NUL");return raw.subarray(p,e).toString("ascii");}
  for(const s of sections)s.name=stringAt(nameBytes,s.nameOffset);
  need(sections.map(s=>s.name).join("|")==="|.text|.symtab|.strtab|.shstrtab|.note.GNU-stack|.rela.text|.hia.abi","section names");
  const text=sections[1],sym=sections[2],str=sections[3],rela=sections[6],meta=sections[7];
  need(text.type===1&&sym.type===2&&sym.entry===24&&sym.bytes===96&&str.type===3&&rela.type===4&&rela.entry===24&&meta.type===1&&meta.bytes===672,"section formats");
  const strings=b.subarray(str.offset,str.offset+str.bytes),expected=Buffer.alloc(672),decoded=[];
  expected.write("HIALVW01",0,"ascii");expected.writeBigUInt64LE(1n,8);expected.writeBigUInt64LE(2n,16);expected.writeBigUInt64LE(320n,24);
  rows.forEach((r,i)=>{
    const m=32+i*320,put=(o,v)=>expected.writeBigUInt64LE(BigInt(v),m+o);
    [r.kind,r.name.length,r.parameters.length,3,12].forEach((v,j)=>put(j*8,v));
    r.parameters.forEach((v,j)=>put(40+j*8,v));expected.write(r.name,m+168,"ascii");put(296,i+2);put(304,r.calls);put(312,1);
    const p=sym.offset+(i+2)*24,defined=r.kind===2,value=small(p+8),size=small(p+16);
    need(stringAt(strings,b.readUInt32LE(p))===r.name&&b[p+4]===18&&b[p+5]===0&&b.readUInt16LE(p+6)===(defined?1:0),"global FUNC binding");
    need(defined?(size>0&&value+size<=text.bytes):(value===0&&size===0),"symbol extent");
    decoded.push({...r,result:3,effects:12,contract:1,symbol:i+2,
      register_words:r.parameters.reduce((a,x)=>a+(x===7?2:1),0),text_offset:value,text_bytes:size});
  });
  const rawMeta=b.subarray(meta.offset,meta.offset+meta.bytes);
  need(rawMeta.equals(expected),"all672 source-expected ABI bytes");
  const relocations=[];
  need(rela.bytes===rows.reduce((a,r)=>a+r.calls,0)*24,"relocation count");
  for(let p=rela.offset;p<rela.offset+rela.bytes;p+=24){
    const offset=small(p),info=b.readBigUInt64LE(p+8),symbol=Number(info>>32n),type=Number(info&0xffffffffn),addend=b.readBigInt64LE(p+16);
    need(symbol===3&&type===4&&addend===-4n&&offset>=1&&offset+4<=text.bytes,"sole import rel32");
    need(b.subarray(text.offset+offset-1,text.offset+offset+4).equals(Buffer.from([232,0,0,0,0])),"CALL patch bytes");
    relocations.push({offset,symbol,type,addend:-4});
  }
  return {whole:id(b),metadata:id(rawMeta),text:id(b.subarray(text.offset,text.offset+text.bytes)),records:decoded,relocations};
}
need(process.argv.length===10,"seven fixed input files plus NEW_RESULT");
const paths=process.argv.slice(2,9),out=process.argv[9];
need(!fs.existsSync(out),"fresh output");
const originals=paths.map((p,i)=>read(p,pins[i]));
const component=inspect(originals[0],[
 {kind:2,name:"native_pit_epoch_elapsed_lower_timespec64",parameters:[7,1,1,1],calls:0},
 {kind:1,name:"native_linux_ns_to_timespec64",parameters:[7,1],calls:1}
]);
const provider=inspect(originals[1],[
 {kind:2,name:"native_linux_ns_to_timespec64",parameters:[7,1],calls:0},
 {kind:2,name:"native_linux_ns_to_kernel_old_timeval64",parameters:[7,1],calls:0}
]);
const report=JSON.parse(originals[5]),native=JSON.parse(originals[6]);
need(report.status==="PASS_COMPILATION_ONLY"&&report.actual_compiler_calls===2&&report.commands.every(x=>x.returncode===0),"original compile report");
need(same(component.whole,report.components[0].object)&&same(component.metadata,report.components[0].canonical.metadata)&&same(component.text,report.components[0].canonical.text),"component report identities");
need(same(provider.whole,native.object)&&same(provider.metadata,native.whole_HIA_metadata_checked_in_linked_image)&&same(provider.text,native.whole_HIA_text_checked_in_linked_image),"provider original native identities");
need(component.records[0].register_words===5&&component.records[1].register_words===3&&provider.records[0].register_words===3,"C word counts");
need(component.records[0].text_offset===1449&&component.records[0].text_bytes===91&&component.relocations[0].offset===1333,"new object export and call extent");
const prototype="extern uint32_t native_pit_epoch_elapsed_lower_timespec64( uint8_t *output,uint64_t output_len, uint64_t first,uint64_t last,uint64_t quota);";
need(originals[4].toString("utf8").replace(/\s+/g," ").includes(prototype),"direct C prototype");
for(let i=0;i<paths.length;i++)need(read(paths[i],pins[i]).equals(originals[i]),"whole input reread");
const self=fs.readFileSync(fileURLToPath(import.meta.url));
const result={schema:"heptakernel.pit-elapsed-fixture-ABI-readback.v1",status:"COMPONENT_AND_PROVIDER_WHOLE_ABI_MATCHES_C_PROTOTYPE",reader:id(self),
  input_files:pins,whole_input_bytes:pins.reduce((a,p)=>a+p.bytes,0),whole_inputs_reread:true,
  component,provider,fixture:id(originals[4]),direct_C_register_order:["RDI=output","RSI=uint64 length","RDX=first","RCX=last","R8=quota"],
  result_type:"uint32_t; complete machine RAX not asserted",source_contract:"Output is a borrowed mutable view (pointer then64-bit length).",
  reviewer_execution:{JavaScript_byte_parsing:true,HIA_compiler:0,C_compiler:0,linker:0,fixture:0,provider:0,native:0,guest:0},
  limits:"Whole identity, selected ELF structure, complete ABI records, symbols and relocation bytes only. No source-to-machine-code semantic proof or actual new-module behavior."};
const bytes=Buffer.from(JSON.stringify(result,null,2)+"\n");need(bytes.length<65536,"result bound");
fs.writeFileSync(out,bytes,{flag:"wx",mode:0o600});need(fs.readFileSync(out).equals(bytes),"whole result readback");
process.stdout.write(JSON.stringify({status:result.status,result:id(bytes)})+"\n");
