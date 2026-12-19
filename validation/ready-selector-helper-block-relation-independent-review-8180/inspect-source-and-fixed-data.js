// SPDX-License-Identifier: MIT
(function makeProofPeerDataReader(){
 const parseExact=function parseExactIntegerJSON(text) {
  let p=0; const fail=message=>{throw Error(message+" at "+p);};
  const ws=()=>{while(p<text.length && /[\t\r\n ]/.test(text[p])) p++;};
  function value() {
    ws(); const c=text[p];
    if(c==='"') { const begin=p++; while(p<text.length) {if(text[p]==="\\"){p+=2;continue;}if(text[p++]==='"') return JSON.parse(text.slice(begin,p));}fail("unterminated string"); }
    if(c==="{") {p++;ws();const result={};if(text[p]==="}"){p++;return result;}while(true){ws();if(text[p]!=='"')fail("object key");const k=value();if(Object.hasOwn(result,k))fail("duplicate key");ws();if(text[p++]!==":")fail("colon");Object.defineProperty(result,k,{value:value(),enumerable:true,writable:true,configurable:true});ws();const sep=text[p++];if(sep==="}")return result;if(sep!==",")fail("object comma");}}
    if(c==="[") {p++;ws();const result=[];if(text[p]==="]"){p++;return result;}while(true){result.push(value());ws();const sep=text[p++];if(sep==="]")return result;if(sep!==",")fail("array comma");}}
    for(const [word,v] of [["true",true],["false",false],["null",null]])if(text.slice(p,p+word.length)===word){p+=word.length;return v;}
    const m=/^-?(?:0|[1-9][0-9]*)/.exec(text.slice(p));if(!m)fail("integer");p+=m[0].length;if(/[.eE]/.test(text[p]||" "))fail("non-integer number");const n=BigInt(m[0]);return n>=-9007199254740991n&&n<=9007199254740991n?Number(n):n;
  }
  const result=value();ws();if(p!==text.length)fail("trailing input");return result;
};
 const review=function inspectFixedProofReviewData(t,H,parseExact){
 const need=(x,m)=>{if(!x)throw Error(m);},id=s=>H.identityData(H.utf8Data(s)),same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const pins={
  initial:{bytes:47360,sha256:"29012abd464b4c56101efb4d5544036aedb745a0ac315eb9d177219be409e45e",git_blob:"044a6e8c734d1030016dcfc5125d8603ff20fd76"},
  middle:{bytes:49863,sha256:"b482b28b23b2fbdc03c2322dcd018524cf1a5e208626885134486a44e42e0296",git_blob:"46d448eac48335b1b4384f7d8b41649144fe7ce2"},
  final:{bytes:50684,sha256:"2c120c5fc69bdc3401d03132866d3e5df07dab85fcf807ec195c8c3d408338b3",git_blob:"e3cbdf0affb4d30c4a2c08d554396f165bf70c00"},
  wrapper:{bytes:7862,sha256:"6df71f2da7cfc45085ee41dfc880ff502289b5b25f7132254e1322bbac0a9163",git_blob:"450624733306bf881d31449034cb8cafaae98e0f"},
  decoder:{bytes:788972,sha256:"4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",git_blob:"fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"}
 };
 for(const name of Object.keys(pins))need(same(id(t[name]),pins[name]),"whole fixed "+name);
 function chunks(s){const starts=[...s.matchAll(/^(?:export )?function ([A-Za-z0-9_]+)\(/mg)];const prefix=s.slice(0,starts[0].index),rows=starts.map((m,i)=>({name:m[1],text:s.slice(m.index,starts[i+1]?.index??s.length)}));need(prefix+rows.map(x=>x.text).join("")===s,"complete textual partition");need(new Set(rows.map(x=>x.name)).size===rows.length,"unique top-level name");return {prefix,rows};}
 const stages=[chunks(t.initial),chunks(t.middle),chunks(t.final)],deltas=[];
 for(let k=1;k<stages.length;k++){
  const before=stages[k-1],after=stages[k],map=new Map(before.rows.map(x=>[x.name,x.text]));
  need(before.prefix===after.prefix,"initial constants unchanged");
  deltas.push({from:pins[k===1?"initial":"middle"],to:pins[k===1?"middle":"final"],
   unchanged:after.rows.filter(x=>map.get(x.name)===x.text).map(x=>x.name),
   changed_or_added:after.rows.filter(x=>map.get(x.name)!==x.text).map(x=>({name:x.name,before:map.has(x.name)?id(map.get(x.name)):null,after:id(x.text)})),
   scope:"Exact complete top-level text chunks, including interstitial declarations; not an AST or execution result."});
 }
 const r=parseExact(t.decoder);need(r.instructions.length===328,"all decoded instructions");
 const controlWrites=[],negativeRelative=[],qwordMemory=[];
 for(const row of r.instructions){
  for(const operand of [...row.operands,...row.implicit_operands]){
   if(operand.kind==="register"&&["rbp","rsp"].includes(operand.parent)&&operand.access.includes("write")){
    const start=row.text_offset<71924?70437:71960;
    const role=row.text_offset<start?"prologue":["leave","ret"].includes(row.mnemonic)?"normal_epilogue":row.mnemonic==="call"?"nested_call":"UNEXPECTED";
    need(role!=="UNEXPECTED","unaccounted fixed frame-register write");
    controlWrites.push({offset:row.text_offset,raw_hex:row.raw_hex,parent:operand.parent,access:operand.access,role});
   }
   if(operand.kind==="memory"&&operand.access!=="address"){
    need(operand.width===64&&Number.isSafeInteger(operand.displacement)&&operand.displacement%8===0,"actual qword cell offset");
    qwordMemory.push({offset:row.text_offset,base:operand.base,displacement:operand.displacement,access:operand.access});
   }
   if(operand.kind==="relative_target"){
    const e=operand.encoding;need([8,32].includes(e.encoded_width),"bounded relative");
    let u=0n;for(let j=e.raw_hex.length-2;j>=0;j-=2)u=u*256n+BigInt("0x"+e.raw_hex.slice(j,j+2));
    const bits=BigInt(e.encoded_width),s=(u&(1n<<(bits-1n)))?u-(1n<<bits):u;
    need(BigInt(e.unsigned_value)===u&&BigInt(e.signed_value)===s&&BigInt(e.effective_value)===BigInt.asUintN(64,s),"relative exact annotation");
    need(row.control.target===row.next_offset+Number(s),"relative signed arithmetic");
    if(s<0n)negativeRelative.push({offset:row.text_offset,raw_hex:row.raw_hex,signed:s.toString(),effective_mod_2_64:BigInt.asUintN(64,s).toString(),target:row.control.target});
   }
  }
 }
 const match=/f38:\{entry:0x112e5,end:0x118f4,frame:(0x[0-9a-f]+),scratch:-(0x[0-9a-f]+),result_temp:-(0x[0-9a-f]+)/.exec(t.final),cm=/f39:\{entry:0x118f4,end:0x11ab3,frame:(0x[0-9a-f]+)/.exec(t.final);
 need(match&&cm,"fixed geometry constants");const parent=Number(match[1]),child=Number(cm[1]),arg=-Number(match[2]),out=-Number(match[3]);
 const geometry={return_slot:[-parent-8,-parent],saved_parent_BP:[-parent-16,-parent-8],child_locals:[-parent-16-child,-parent-16],argument:[arg,arg+8],result:[out,out+8]};
 const areas=Object.values(geometry);let comparisons=0;for(let a=0;a<areas.length;a++)for(let b=a+1;b<areas.length;b++){need(areas[a][1]<=areas[b][0]||areas[b][1]<=areas[a][0],"nested nonoverlap");comparisons++;}
 need(areas.every(a=>a.every(x=>Number.isSafeInteger(x)&&x%8===0)),"aligned geometry");
 return {schema:"heptakernel.ready-helper-proof-source-independent-data.v1",status:"SOURCE_IDENTITIES_AND_FIXED_DATA_DIAGNOSTICS_PASS",
  inputs:pins,source_deltas:deltas,all_decoded_instruction_records_read:328,frame_register_writes:controlWrites,
  qword_memory_operand_count:qwordMemory.length,all_qword_offsets_multiple_of_8:true,negative_relative_records:negativeRelative,
  nested_geometry:geometry,pairwise_nonoverlap_comparisons:comparisons,
  scope:{proof_function_calls:0,decoder_calls:0,CPU_emulation:false,target_execution:false,runtime_nonaliasing_observed:false},
  limits:"Reviews source text and fixed decoder records as data. Does not invoke the relation checker, establish its PASS result, or verify runtime memory/stack conditions."};
};
 return (t,H)=>review(t,H,parseExact);
})
