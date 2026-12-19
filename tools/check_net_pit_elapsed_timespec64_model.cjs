#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-only
// Handwritten integer / buffer projection; this is NOT a HIA interpreter.
"use strict";
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const INPUTS=[
{path:"src/net_pit_elapsed_timespec64.hepta.in",bytes:2414,sha256:"30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb",git_blob:"1a98880b51f4113e8b719c85857a0e7aba2820b9"},
{path:"src/linux_ns_time_pair.hepta.in",bytes:3657,sha256:"eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969",git_blob:"e43b9d61a39a7d3c27772270493eeedefb920d49"},
{path:"src/net_e1000_pit_clock.hepta",bytes:60774,sha256:"859c8ab0f619abae341924e0b427f56cc792bd20f6b225ee7cffc4d825beb64f",git_blob:"f7753eeab44fffaecd266a9755c780490ff71a3c"},
{path:"tests/net_tcp6_retransmit_support.py",bytes:5664,sha256:"50aa6f8c073907931062b7e83d7303e6604c3aae62191b85596425029b49b9a2",git_blob:"3ce4aa6d1fa64f633b012cc6bbe65846565c5afe"}];
const U64=(1n<<64n)-1n,BILLION=1000000000n,WINDOW=58976n,HZ=1193182n;
const MAX_NUMERATOR=30077760000000000n,MAX_NS=25208023587n;
const LONG=[16,17,24,31,32,63,79],VIEWS=Array.from({length:16},(_,i)=>i).concat(LONG);
function need(ok,message){if(!ok)throw Error(message);}
function identity(b){
  return {bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),
    git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")};
}
function same(a,b){return a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;}
function readExact(name,expected){
  need(Number.isSafeInteger(expected.bytes)&&expected.bytes>=0&&expected.bytes<=1048576,"read bound");
  const fd=fs.openSync(name,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try{
    const st=fs.fstatSync(fd);need(st.isFile()&&st.size===expected.bytes,"file shape "+name);
    const data=Buffer.alloc(expected.bytes+1);let n=0;
    while(n<data.length){const got=fs.readSync(fd,data,n,data.length-n,null);if(!got)break;n+=got;}
    need(n===expected.bytes,"complete EOF "+name);
    const b=data.subarray(0,n);need(same(identity(b),expected),"whole identity "+name);return b;
  }finally{fs.closeSync(fd);}
}
function readSelf(name){
  const st=fs.lstatSync(name);need(st.isFile()&&!st.isSymbolicLink()&&st.size<=1048576,"self shape");
  const b=fs.readFileSync(name);need(b.length===st.size,"self whole read");return b;
}
function providerProjection(out,ns){
  // Nonnegative contract of the frozen provider; no HIA import/evaluation.
  need(ns>=0n&&ns<=MAX_NS,"provider domain");
  let sec=ns/BILLION,sub=ns%BILLION;
  for(let i=0;i<8;i++){out[i]=Number(sec&255n);out[i+8]=Number(sub&255n);sec>>=8n;sub>>=8n;}
  return 0;
}
function projection(before,base,len,first,last,quota){
  const all=Uint8Array.from(before),out=all.subarray(base,base+len);
  const trace={arithmetic:0,subtractions:0,multiplications:0,divisions:0,calls:0,ns:null,numerator:0n,difference:null};
  if(out.length<16)return {status:2,all,trace};
  if(!(quota>=1n&&quota<=512n&&first<=last&&last<quota))return {status:1,all,trace};
  const d=(last-first)&U64;trace.difference=d;trace.arithmetic++;trace.subtractions++;
  let ns=0n;
  if(d>1n){
    const windows=(d-1n)&U64,cycles=(windows*WINDOW)&U64,numerator=(cycles*BILLION)&U64;
    trace.subtractions++;trace.multiplications+=2;trace.divisions++;trace.arithmetic+=4;
    trace.numerator=numerator;ns=numerator/HZ;
  }
  trace.calls++;trace.ns=ns;
  return {status:providerProjection(out,ns),all,trace};
}
function oracle(before,base,len,first,last,quota){
  const all=Uint8Array.from(before);
  if(len<=15)return {status:2,all,calls:0,ns:null};
  const valid=quota>0n&&quota<513n&&first<quota&&last<quota&&first<=last;
  if(!valid)return {status:1,all,calls:0,ns:null};
  const windows=last>first+1n?last-first-1n:0n,cycles=windows*58976n;
  // Independent rational decomposition: whole seconds first, then fraction.
  const seconds=cycles/1193182n,sub=((cycles%1193182n)*1000000000n)/1193182n;
  const v=new DataView(all.buffer,all.byteOffset+base,16);
  v.setBigInt64(0,seconds,true);v.setBigUint64(8,sub,true);
  return {status:0,all,calls:1,ns:seconds*1000000000n+sub};
}
function run(){
  const start=performance.now(),hash=crypto.createHash("sha256");
  const result={cases:0,status_0:0,status_1:0,status_2:0,provider_model_calls:0,
    whole_allocation_bytes_compared:0,bytes_written:0,transcript_bytes:0,categories:{}};
  const deltas=new Set(),quotas=new Set(),shorts=new Set();
  let maximumNumerator=0n,maximumNs=0n,maximumD=0n;
  function check(first,last,quota,len,category){
    const id=result.cases;need(id<200000,"case bound");
    if((id&1023)===0)need(performance.now()-start<=30000,"model time bound");
    need([first,last,quota].every(x=>typeof x==="bigint"&&x>=0n&&x<=U64),"u64 arguments");
    need(Number.isSafeInteger(len)&&len>=0&&len<=79,"view bound");
    const base=32+id%7,tail=32+id%11,total=base+len+tail;need(total<=160,"allocation bound");
    const before=Uint8Array.from({length:total},(_,i)=>(i*73+id*17+(i^id))&255);
    const got=projection(before,base,len,first,last,quota),want=oracle(before,base,len,first,last,quota);
    need(got.status===want.status,"status "+id);need(got.trace.calls===want.calls,"call count "+id);
    need(got.trace.ns===want.ns,"provider argument "+id);need(got.all.length===want.all.length,"allocation size");
    for(let i=0;i<total;i++)need(got.all[i]===want.all[i],"whole allocation "+id+" byte "+i);
    if(want.status!==0){
      need(got.trace.arithmetic===0&&got.trace.difference===null&&got.trace.numerator===0n,"arithmetic before admission");
      for(let i=0;i<total;i++)need(got.all[i]===before[i],"refused write");
    }else{
      const d=last-first,w=d<=1n?0n:d-1n,num=w*58976n*1000000000n;
      need(d<=511n&&num<=MAX_NUMERATOR&&num<(1n<<55n),"arithmetic upper bound");
      need(got.trace.numerator===num&&got.trace.ns>=0n&&got.trace.ns<=MAX_NS,"no wrap");
      need(got.trace.subtractions===(d<=1n?1:2)&&got.trace.multiplications===(d<=1n?0:2)&&got.trace.divisions===(d<=1n?0:1),"admitted arithmetic path");
      if(num>maximumNumerator)maximumNumerator=num;if(want.ns>maximumNs)maximumNs=want.ns;if(d>maximumD)maximumD=d;
      deltas.add(String(d));quotas.add(String(quota));result.bytes_written+=16;
    }
    if(len<16)shorts.add(len);
    const h=Buffer.alloc(56);
    h.writeUInt32LE(id,0);h.writeUInt32LE(base,4);h.writeUInt32LE(len,8);h.writeUInt32LE(tail,12);
    h.writeBigUInt64LE(first,16);h.writeBigUInt64LE(last,24);h.writeBigUInt64LE(quota,32);
    h.writeUInt32LE(got.status,40);h.writeUInt32LE(got.trace.calls,44);h.writeBigUInt64LE(got.trace.ns===null?U64:got.trace.ns,48);
    hash.update(h).update(got.all);
    result.cases++;result["status_"+got.status]++;result.provider_model_calls+=got.trace.calls;
    result.whole_allocation_bytes_compared+=total;result.transcript_bytes+=56+total;
    result.categories[category]=(result.categories[category]||0)+1;
  }
  // Every ordered pair at quota512 covers every translation of every delta.
  for(let a=0;a<512;a++)for(let b=a;b<512;b++)
    check(BigInt(a),BigInt(b),512n,LONG[(a+3*b)%LONG.length],"all_ordered_pairs_quota512");
  // Every delta receives all short lengths and all successful view sizes.
  for(let d=0;d<512;d++)for(const len of VIEWS)check(0n,BigInt(d),512n,len,"every_delta_all_view_sizes");
  // All quotas: boundaries, repeated reads, terminal count and rollback.
  for(let q=1n;q<=512n;q++){
    const ts=[[0n,0n,q],[0n,q-1n,q],[q-1n,q-1n,q],[q,q,q],[0n,q,q],[q,q-1n,q]];
    if(q>1n)ts.push([q-1n,0n,q]);
    for(const t of ts)for(const len of [0,15,16,79])check(...t,len,"all_quota_boundaries");
  }
  const boundary=[0n,1n,2n,510n,511n,512n,513n,1n<<63n,18446744073709551600n,U64];
  for(const x of boundary)for(const t of [[x,x,512n],[0n,x,512n],[x,0n,512n],[0n,0n,x],[0n,511n,x]])
    for(const len of VIEWS)check(...t,len,"sentinel_and_boundary_words");
  let seed=0x8f0b44137e923a65n;
  function word(){
    seed=(seed+0x9e3779b97f4a7c15n)&U64;let z=seed;
    z=((z^(z>>30n))*0xbf58476d1ce4e5b9n)&U64;z=((z^(z>>27n))*0x94d049bb133111ebn)&U64;return(z^(z>>31n))&U64;
  }
  for(let i=0;i<256;i++){const a=word(),b=word(),q=word();for(const len of [0,15,16,79])check(a,b,q,len,"full_width_invalid_samples");}
  need(deltas.size===512&&quotas.size===512&&shorts.size===16,"coverage");
  need(result.categories.all_ordered_pairs_quota512===131328,"pair count");
  need(maximumD===511n&&maximumNumerator===MAX_NUMERATOR&&maximumNs===MAX_NS,"extreme values");
  need(result.provider_model_calls===result.status_0&&result.bytes_written===16*result.status_0,"provider model ownership");
  Object.assign(result,{maximum_delta:String(maximumD),maximum_numerator:String(maximumNumerator),
    maximum_provider_nanoseconds:String(maximumNs),all_512_deltas:true,all_512_quota_boundary_profiles:true,
    all_16_short_lengths:true,successful_view_sizes:LONG,transcript_sha256:hash.digest("hex"),
    elapsed_ms:Math.ceil(performance.now()-start)});
  return result;
}
function main(){
  need(process.argv.length===4,"usage: checker.cjs REPOSITORY NEW_OUTPUT_DIRECTORY");
  const repo=fs.realpathSync(process.argv[2]),out=path.resolve(process.argv[3]),self=fs.realpathSync(__filename);
  need(!fs.existsSync(out),"fresh output directory required");
  const before=readSelf(self),selfIdentity=identity(before);
  for(const x of INPUTS)readExact(path.join(repo,x.path),x);
  const model=run();
  for(const x of INPUTS)readExact(path.join(repo,x.path),x);
  need(readSelf(self).equals(before),"checker changed");
  const report={
    schema:"heptakernel.net-pit-elapsed-lower-timespec64-projection.v1",
    status:"PURE_INTEGER_AND_WHOLE_BUFFER_MODEL_PASS",
    checker:{path:"tools/check_net_pit_elapsed_timespec64_model.cjs",...selfIdentity},
    inputs:INPUTS,inputs_whole_read_pre_and_post:true,
    runtime:{node:process.versions.node,v8:process.versions.v8,platform:process.platform,arch:process.arch},
    model,
    source_relation:"Handwritten projection of pinned HIA plus a modeled nonnegative provider contract; no HIA interpretation or provider invocation.",
    independent_oracle:"Cycles-to-whole-seconds decomposition then fraction-to-nanoseconds floor; DataView LE writes and complete backing-array comparison.",
    caller_obligations:["Two successful active f13 reads from the same uninterrupted clock generation and quota.","Numeric admission alone cannot authenticate snapshot provenance.","Busy/invalid words, stop status and terminal quota count are not successful samples."],
    scope:{new_hia_interpreted:false,new_hia_compiled:false,new_object_executed:false,
      provider_hia_interpreted:false,provider_native_called:false,clock_or_irq_executed:false,
      existing_callers_changed:false,clock_gettime_implemented:false,gettimeofday_implemented:false,getitimer_implemented:false,
      full_u64_input_exhaustive:false,full_all_quotas_all_pairs_exhaustive:false,original_tasks_resumed:false},
    calls:{compiler:0,linker:0,hia:0,native:0,guest:0,project_python:0},
    transcript_format:"56-byte LE header: u32 ordinal,prefix,capacity,suffix; u64 first,last,quota; u32 status,provider_calls; u64 provider_ns or UINT64_MAX; then whole allocation. Hashed without saving large transcript."
  };
  const bytes=Buffer.from(JSON.stringify(report,null,2)+"\n");need(bytes.length<=65536,"report bound");
  fs.mkdirSync(out,{mode:0o700});
  const name=path.join(out,"model-result.json");fs.writeFileSync(name,bytes,{flag:"wx",mode:0o600});
  need(fs.readFileSync(name).equals(bytes),"report whole readback");
  process.stdout.write(JSON.stringify({status:report.status,result:identity(bytes),model})+"\n");
}
try{main();}catch(e){process.stderr.write(String(e&&e.stack||e)+"\n");process.exitCode=1;}
