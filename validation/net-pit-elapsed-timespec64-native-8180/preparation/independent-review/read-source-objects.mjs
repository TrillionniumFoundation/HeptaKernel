import fs from "node:fs";
import crypto from "node:crypto";
import assert from "node:assert/strict";
const root="/workspace/scratch/8180d1087e74/source-review-02/";
function identity(b){return {bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")};}
const specs=[
["fixture","pit-elapsed-c-fixture/tests/net_pit_elapsed_lower_timespec64_unit.c",14291,"6c1f8604cd8b2c78f785385e4acc1f8f4f8bfeec","2ec3e4c6f13695a7ea5364dc49829c4fe4c05794031f73bd81e545d1f28f4d0c"],
["adapter_source","pit-elapsed-implementation/src/net_pit_elapsed_timespec64.hepta.in",2414,"1a98880b51f4113e8b719c85857a0e7aba2820b9","30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb"],
["provider_source","pit-elapsed-implementation/src/linux_ns_time_pair.hepta.in",3657,"e43b9d61a39a7d3c27772270493eeedefb920d49","eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969"],
["adapter_object","root-pit-elapsed-compile-01/pit-elapsed-timespec64-1.o",3056,"e75bdda9de06b0757b94945324afdb736cdac9fd","620e6c19411a2c042c42c093e9d88aaa1ab7f0c7ff93878776272f94d4721bf6"],
["provider_object","root-scalar-compile-01/ns-time-pair-1.o",3968,"e34be1f63e9d662bcd92c354c760db0689ce061f","194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2"],
["compile_report","root-pit-elapsed-compile-01/report.json",5768,"db59997f607d96530bd9228a3cf5c00d130114f6","65ca20207e897091646226022f9605687aba0fead094018a612bc4eb7c73d0f5"]
];
const inputs=[], raw=new Map();
for(const [role,relative,bytes,git_blob,sha256] of specs){
 const path=root+relative,s=fs.lstatSync(path,{bigint:true});
 assert(s.isFile()&&!s.isSymbolicLink()&&s.size===BigInt(bytes));
 const b=fs.readFileSync(path);
 assert.deepEqual(identity(b),{bytes,sha256,git_blob});
 raw.set(role,b);inputs.push({role,relative,...identity(b),stat:{dev:s.dev.toString(),ino:s.ino.toString(),size:s.size.toString(),mtimeNs:s.mtimeNs.toString(),ctimeNs:s.ctimeNs.toString()}});
}
function parseElf(raw, expectedType) {
  assert(raw.length >= 64 && raw.length < 1048576);
  assert(raw.subarray(0, 7).equals(Buffer.from([127,69,76,70,2,1,1])));
  const u16 = at => raw.readUInt16LE(at);
  const u32 = at => raw.readUInt32LE(at);
  const u64 = at => {
    const value = raw.readBigUInt64LE(at);
    assert(value <= BigInt(Number.MAX_SAFE_INTEGER));
    return Number(value);
  };
  assert.equal(u16(16), expectedType);
  assert.equal(u16(18), 62);
  assert.equal(u32(20), 1);
  assert.equal(u16(52), 64);
  assert.equal(u16(58), 64);
  const sectionOffset = u64(40), sectionCount = u16(60), namesIndex = u16(62);
  assert(sectionCount > 0 && sectionCount <= 128 && namesIndex < sectionCount);
  assert(sectionOffset + sectionCount * 64 <= raw.length);
  const sections = [];
  for (let index = 0; index < sectionCount; ++index) {
    const at = sectionOffset + index * 64;
    const row = {
      index, nameIndex: u32(at), type: u32(at+4), flags: u64(at+8),
      address: u64(at+16), offset: u64(at+24), size: u64(at+32),
      link: u32(at+40), info: u32(at+44), alignment: u64(at+48),
      entrySize: u64(at+56)
    };
    if (row.type !== 8)
      assert(row.offset + row.size <= raw.length);
    sections.push(row);
  }
  function data(row) {
    assert.notEqual(row.type, 8);
    return raw.subarray(row.offset, row.offset + row.size);
  }
  function string(table, at) {
    assert(at >= 0 && at < table.length);
    const end = table.indexOf(0, at);
    assert(end >= at);
    const result = table.subarray(at, end).toString("ascii");
    assert(Buffer.from(result, "ascii").equals(table.subarray(at, end)));
    assert(/^[\x20-\x7e]*$/.test(result));
    return result;
  }
  assert.equal(sections[namesIndex].type, 3);
  const namesBytes = data(sections[namesIndex]);
  const byName = new Map();
  for (const row of sections) {
    row.name = string(namesBytes, row.nameIndex);
    assert.equal(byName.has(row.name), false);
    byName.set(row.name, row);
  }
  const symtab = byName.get(".symtab");
  assert(symtab && symtab.type === 2 && symtab.entrySize === 24);
  assert.equal(symtab.size % 24, 0);
  assert(symtab.link < sectionCount);
  assert.equal(sections[symtab.link].type, 3);
  const symbolBytes = data(symtab), stringBytes = data(sections[symtab.link]);
  const symbols = [];
  for (let at = 0; at < symbolBytes.length; at += 24) {
    const value = symbolBytes.readBigUInt64LE(at + 8);
    const size = symbolBytes.readBigUInt64LE(at + 16);
    assert(value <= BigInt(Number.MAX_SAFE_INTEGER));
    assert(size <= BigInt(Number.MAX_SAFE_INTEGER));
    symbols.push({
      name: string(stringBytes, symbolBytes.readUInt32LE(at)),
      info: symbolBytes[at+4], other: symbolBytes[at+5],
      section: symbolBytes.readUInt16LE(at+6),
      value: Number(value), size: Number(size)
    });
  }
  const phOffset = u64(32), phSize = u16(54), phCount = u16(56);
  const programs = [];
  if (phCount > 0) {
    assert.equal(phSize, 56);
    assert(phCount <= 64 && phOffset + phSize * phCount <= raw.length);
    for (let i = 0; i < phCount; ++i) {
      const at = phOffset + i * phSize;
      const row = {
        type: u32(at), flags: u32(at+4), offset: u64(at+8),
        address: u64(at+16), fileBytes: u64(at+32),
        memoryBytes: u64(at+40), alignment: u64(at+48)
      };
      assert(row.offset + row.fileBytes <= raw.length);
      if (row.type === 1) assert(row.fileBytes <= row.memoryBytes);
      programs.push(row);
    }
  } else {
    assert.equal(phOffset, 0);
  }
  return {sections, byName, data, symbols, programs};
}


function checkObject(role,rows,reloc){
 const object=raw.get(role),elf=parseElf(object,1);
 assert.deepEqual(elf.sections.map(s=>s.name),["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"]);
 const text=elf.data(elf.byName.get(".text")),metadata=elf.data(elf.byName.get(".hia.abi"));
 assert.equal(metadata.length,672);
 const expected=Buffer.alloc(672);expected.write("HIALVW01");
 for(const [at,v]of [[8,1],[16,2],[24,320]])expected.writeBigUInt64LE(BigInt(v),at);
 const records=rows.map((row,index)=>{
  const {name,kind,parameters,calls,offset,bytes}=row,base=32+index*320;
  function put(at,v){expected.writeBigUInt64LE(BigInt(v),base+at);}
  [kind,name.length,parameters.length,3,12].forEach((v,i)=>put(i*8,v));
  parameters.forEach((v,i)=>put(40+8*i,v));expected.write(name,base+168,"ascii");
  put(296,index+2);put(304,calls);put(312,1);
  const symbol=elf.symbols[index+2];
  assert.deepEqual(symbol,{name,info:18,other:0,section:kind===2?1:0,value:offset,size:bytes});
  assert(offset+bytes<=text.length);
  return {...row,symbol:index+2,result:3,effects:12,contract:1,register_words:parameters.reduce((n,p)=>n+(p===7?2:1),0)};
 });
 assert(metadata.equals(expected));
 const rel=elf.data(elf.byName.get(".rela.text"));
 assert.equal(rel.length,reloc.length*24);
 for(let i=0;i<reloc.length;i++){
  const r=reloc[i],at=i*24;
  assert.equal(rel.readBigUInt64LE(at),BigInt(r.offset));
  assert.equal(rel.readBigUInt64LE(at+8),(BigInt(r.symbol)<<32n)|BigInt(r.type));
  assert.equal(rel.readBigInt64LE(at+16),BigInt(r.addend));
  assert(text.subarray(r.offset-1,r.offset+4).equals(Buffer.from([0xe8,0,0,0,0])));
 }
 return{whole:identity(object),text:identity(text),metadata:identity(metadata),records,relocations:reloc};
}
const adapter=checkObject("adapter_object",[
 {name:"native_pit_epoch_elapsed_lower_timespec64",kind:2,parameters:[7,1,1,1],calls:0,offset:1449,bytes:91},
 {name:"native_linux_ns_to_timespec64",kind:1,parameters:[7,1],calls:1,offset:0,bytes:0}
],[{offset:1333,symbol:3,type:4,addend:-4}]);
const provider=checkObject("provider_object",[
 {name:"native_linux_ns_to_timespec64",kind:2,parameters:[7,1],calls:0,offset:2334,bytes:71},
 {name:"native_linux_ns_to_kernel_old_timeval64",kind:2,parameters:[7,1],calls:0,offset:2405,bytes:71}
],[]);
const prior=JSON.parse(raw.get("compile_report").toString("utf8"));
assert.equal(prior.status,"PASS_COMPILATION_ONLY");
assert.equal(prior.actual_compiler_calls,2);
assert(prior.commands.length===2&&prior.commands.every(x=>x.returncode===0));
assert.deepEqual(prior.components[0].object,adapter.whole);
assert.deepEqual(prior.components[0].canonical.text,adapter.text);
assert.deepEqual(prior.components[0].canonical.metadata,adapter.metadata);

const UMAX=(1n<<64n)-1n,FREQ=1193182n,BILLION=1000000000n;
const admitted=(a,b,q)=>q>=1n&&q<=512n&&a<=b&&b<q;
const groupNames=["all_delta_translations","all_quota_edges","boundary_and_sentinel","fixed_seed_full_width"];
const groups=groupNames.map(name=>({name,vectors:0,valid_vectors:0,invalid_vectors:0}));
function tuple(i,a,b,q){const g=groups[i];g.vectors++;if(admitted(a,b,q))g.valid_vectors++;else g.invalid_vectors++;}
for(let d=0n;d<512n;d++){const middle=(511n-d)/2n;tuple(0,0n,d,512n);tuple(0,511n-d,511n,512n);tuple(0,middle,middle+d,512n);tuple(0,0n,d,d+1n);}
for(let q=1n;q<=512n;q++){tuple(1,0n,0n,q);tuple(1,q-1n,q-1n,q);tuple(1,0n,q,q);tuple(1,q,q-1n,q);}
for(const x of [0n,1n,2n,510n,511n,512n,513n,1n<<63n,18446744073709551600n,UMAX]){tuple(2,x,x,512n);tuple(2,0n,x,512n);tuple(2,x,0n,512n);tuple(2,0n,0n,x);tuple(2,0n,511n,x);}
let state=0x17ab6e923cc84f51n;
function next(){state=(state+0x9e3779b97f4a7c15n)&UMAX;let z=state;z=((z^(z>>30n))*0xbf58476d1ce4e5b9n)&UMAX;z=((z^(z>>27n))*0x94d049bb133111ebn)&UMAX;return z^(z>>31n);}
let randomMinQuota=UMAX;
for(let i=0;i<256;i++){const a=next(),b=next(),q=next();tuple(3,a,b,q);if(q<randomMinQuota)randomMinQuota=q;}
const expect=[[2048,2048,0],[2048,1024,1024],[50,17,33],[256,0,256]];
for(let i=0;i<groups.length;i++){
 const g=groups[i];assert.deepEqual([g.vectors,g.valid_vectors,g.invalid_vectors],expect[i]);
 Object.assign(g,{calls:g.vectors*60,short_calls:g.vectors*48,success_calls:g.valid_vectors*12,invalid_calls:g.invalid_vectors*12});
}
const totals={vectors:0,calls:0,short_calls:0,success_calls:0,invalid_calls:0};
for(const g of groups)for(const k of Object.keys(totals))totals[k]+=g[k];
assert.deepEqual(totals,{vectors:4402,calls:264120,short_calls:211296,success_calls:37068,invalid_calls:15756});
totals.whole_backing_bytes=totals.calls*135;assert.equal(totals.whole_backing_bytes,35656200);
function rational(a,b,q,len){
 if(len<16n)return[2n,0n,0n];
 if(!admitted(a,b,q))return[1n,0n,0n];
 const delta=b-a,w=delta<=1n?0n:delta-1n,cycles=w*58976n;
 return[0n,cycles/FREQ,((cycles%FREQ)*BILLION)/FREQ];
}
const sanity=[
[0n,0n,512n,16n,0n,0n,0n],[0n,1n,512n,16n,0n,0n,0n],
[0n,2n,512n,16n,0n,0n,49427497n],[0n,21n,512n,16n,0n,0n,988549944n],
[0n,22n,512n,16n,0n,1n,37977441n],[0n,41n,512n,16n,0n,1n,977099889n],
[0n,42n,512n,16n,0n,2n,26527386n],[0n,511n,512n,16n,0n,25n,208023587n],
[0n,0n,1n,16n,0n,0n,0n],[0n,512n,512n,16n,1n,0n,0n],
[1n,0n,512n,16n,1n,0n,0n],[0n,0n,0n,16n,1n,0n,0n],
[0n,0n,513n,16n,1n,0n,0n],[0n,0n,UMAX,16n,1n,0n,0n],
[UMAX,0n,0n,15n,2n,0n,0n],[18446744073709551600n,UMAX,UMAX,0n,2n,0n,0n]];
for(const r of sanity)assert.deepEqual(rational(...r.slice(0,4)),r.slice(4));
let maxCycles=0n,maxNumerator=0n,maxNs=0n;
for(let d=0n;d<512n;d++){
 const w=d<=1n?0n:d-1n,cycles=w*58976n,numerator=cycles*BILLION,n=numerator/FREQ;
 const r=rational(0n,d,512n,16n);
 assert.equal(r[1]*BILLION+r[2],n);assert(r[2]>=0n&&r[2]<BILLION);
 assert(numerator<=UMAX&&n<(1n<<63n));
 maxCycles=cycles>maxCycles?cycles:maxCycles;maxNumerator=numerator>maxNumerator?numerator:maxNumerator;maxNs=n>maxNs?n:maxNs;
}
assert.equal(maxCycles,30077760n);assert.equal(maxNumerator,30077760000000000n);assert.equal(maxNs,25208023587n);
const lengths=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,31,64],skews=[0,1,7];
let shapes=0;for(const len of lengths)for(const skew of skews){const base=32+skew;assert(base>=32&&len<=64&&base+64+32<=135);if(len>=16)assert(base+16<=base+len);shapes++;}
assert.equal(shapes,60);
const fixture=raw.get("fixture").toString("utf8").replace(/\s+/g," ");
assert(fixture.includes("extern uint32_t native_pit_epoch_elapsed_lower_timespec64( uint8_t *output,uint64_t output_len, uint64_t first,uint64_t last,uint64_t quota);"));
for(const entry of inputs){
 const b=fs.readFileSync(root+entry.relative),s=fs.lstatSync(root+entry.relative,{bigint:true});
 assert(b.equals(raw.get(entry.role)));
 assert.deepEqual({dev:s.dev.toString(),ino:s.ino.toString(),size:s.size.toString(),mtimeNs:s.mtimeNs.toString(),ctimeNs:s.ctimeNs.toString()},entry.stat);
}
const result={
 schema:"heptakernel.pit-elapsed-fixture-independent-data-review.v1",
 status:"PASS_SOURCE_IDENTITIES_ABI_AND_INTEGER_DATA_ONLY",
 method:identity(fs.readFileSync(new URL(import.meta.url))),
 inputs:inputs.map(({stat,...r})=>r),whole_inputs_unchanged:true,
 adapter,provider,groups,totals,
 arithmetic:{tuple_descriptors:4402,all_admitted_differences:512,oracle_sanity_literals:16,allocation_shapes:shapes,random_final_state:state.toString(16),random_min_quota:randomMinQuota.toString(),max_cycles:maxCycles.toString(),max_target_numerator:maxNumerator.toString(),max_lower_ns:maxNs.toString()},
 execution:{new_independent_JavaScript_data_reader:true,original_methods_replayed:0,HIA_compiler:0,C_compiler:0,linker:0,fixture:0,provider:0,custom_loader:0,guest:0},
 limits:"Whole object/source identity, full two-by-672B ABI bytes, ELF symbol and sole call-slot data, descriptor counts and integer math. This does not execute or prove HIA/C/machine semantics."
};
process.stdout.write(JSON.stringify(result,null,2)+"\n");

