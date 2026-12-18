function reviewCRCSourcePacket(files, identity, utf8) {
  const need=(ok,msg)=>{if(!ok) throw Error(msg);};
  const pins={"compatibility/linux-crc32-abi.json":{"bytes":3504,"sha256":"8e1a7186b3b1601946f4643aaa24d1fc9239db3a0af12327c90b45901549500a","git_blob":"1a4fb3a44d8252bfc6b4172ecc984b2f7d3d1fc3"},"docs/linux-crc32-proof.md":{"bytes":3480,"sha256":"4bdbb73688935504c6ebb736288a9e8a655aa2b6b60ab9ffa6f6b225eb251984","git_blob":"8c298195ff5310ca920a0aaeb080054edc78f93d"},"docs/linux-crc32.md":{"bytes":2667,"sha256":"af5359646807dde3a862e0594fff65f04be4a6eb079332aee532f5dad21f271d","git_blob":"7a37f115ff6523d2142683a34e3f5789e8fee064"},"src/linux_crc32.hepta.in":{"bytes":5377,"sha256":"3443d5c27a9be9cc9849014817e30c4b67a2f444fcdf210f0df612209a710879","git_blob":"903b326501883a108d1eceaa1b0b2057e3a6cd65"},"tests/linux_crc32_native.c":{"bytes":11551,"sha256":"b4f7a60cd66400a075a60896066505fc6e4bda0f7bba037c39724a89456028a9","git_blob":"649a4cf92cf9201cd534e9d184a588d8c1c95a01"},"tests/linux_crc32_reference.h":{"bytes":1983,"sha256":"fe39cac3f17e9482b9234ef71a8318440f8beab1ab8d61ec2df45cadac8c3e9c","git_blob":"7f5557fe2ad609c55c9ef1e62a9e8e44e528e0a5"},"validation/linux-crc32-source-8180/arithmetic-review.json":{"bytes":1032,"sha256":"5a1e1c9c46018397c231affd32a50dc41737fc68fd5111363ffb3beec9d58d81","git_blob":"86d55141bad9861fbf942491b28d93492bfde396"},"validation/linux-crc32-source-8180/inputs/linux/include/linux/crc32.h":{"bytes":4172,"sha256":"1e9d1d38fecd017f477975f5da59a6ae6c81e9b55274c33dc1f39302ac6ce9ca","git_blob":"da78b215ff2e9365188cf6318c111163c0c7af32"},"validation/linux-crc32-source-8180/inputs/linux/include/linux/crc32poly.h":{"bytes":453,"sha256":"c977dc568f0d746b6184dd1230cc922fd1a300c6813892f40b3a2efffd76c92f","git_blob":"ccab711295fab8d78f9c1dae81dc553dad9ce3a9"},"validation/linux-crc32-source-8180/inputs/linux/lib/crc/crc32-main.c":{"bytes":2763,"sha256":"83cf1aab62cf8a05e352fb4acc1fa8cda514ebd4f5601c95e42fa9126a7fb2cb","git_blob":"fbb90c9006e5e4aa85260ffe152722859ac85869"},"validation/linux-crc32-source-8180/inputs/linux/lib/crc/gen_crc32table.c":{"bytes":2032,"sha256":"b2d4fe27ca5ae1cdd14bc3fc2919b62568817dd9dccd9da8a35b41a24f3df3fe","git_blob":"9a7f31658e3554f386ccc2b90fb99694203469d4"},"validation/linux-crc32-source-8180/review_arithmetic.js":{"bytes":3139,"sha256":"0080ecb725f2da3011ac2beb65959bd01a23e8156f6dac8b77f69088e99f0f53","git_blob":"1f446d681a051b3f4beccf0c2c902577c6bedc90"},"validation/linux-crc32-source-8180/source-relation.json":{"bytes":4060,"sha256":"4d870bcb4db31e13db3f95916aad4fd251e2cb59a22553ec03341dcfa5a4231b","git_blob":"1b621785e902e5236599613df90df371fd9f7167"}};
  need(Object.keys(files).length===13,"exact thirteen source files");
  for(const [path,pin] of Object.entries(pins)){
    need(files[path]&&typeof files[path].text==="string","complete source "+path);
    const id=identity(utf8(files[path].text));
    for(const key of ["bytes","sha256","git_blob"])need(id[key]===pin[key],"full source identity "+path);
  }
  const get=path=>files[path].text;
  const src=get("src/linux_crc32.hepta.in"), c=get("tests/linux_crc32_native.c"), header=get("tests/linux_crc32_reference.h");
  const abi=JSON.parse(get("compatibility/linux-crc32-abi.json"));
  const rel=JSON.parse(get("validation/linux-crc32-source-8180/source-relation.json"));
  const publicNames=["native_linux_crc32_le","native_linux_crc32_be","native_linux_crc32c"];
  need(src.split("\n")[1]==="exports("+publicNames.join(",")+")","three exact exports");
  need(!/buffer.store|mutbuf|effects\([^\n]*write/.test(src),"no source writes");
  need(!src.includes("end\n\nfn "),"no top-level blank separator");
  const functionTexts=src.match(/^fn [\s\S]*?^end\n/gm)||[];
  need(functionTexts.length===5,"five exact source definitions");
  const signatures=new Map();
  const splitParams=text=>text?text.split(",").map(p=>{const [name,type]=p.split(":");return {name,type};}):[];
  for(const text of functionTexts){
    const m=/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)/.exec(text);
    need(m&&m[4]==="read,trap","exact function declaration/effects");
    signatures.set(m[1],{name:m[1],params:splitParams(m[2]),result:m[3],entry:m[5],text});
  }
  const functions=[], calls=[];
  for(const sig of signatures.values()){
    const matches=[...sig.text.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end\n)/gm)];
    const blocks=new Map(matches.map(m=>[m[1],{name:m[1],params:splitParams(m[2]),body:m[3]}]));
    need(blocks.size===matches.length&&blocks.has(sig.entry),"unique blocks and entry");
    const names=new Set(), edges=[];
    for(const b of blocks.values()){
      const types=new Map();
      for(const p of b.params){need(!names.has(p.name),"unique block SSA declaration");names.add(p.name);types.set(p.name,p.type);}
      const lines=b.body.trimEnd().split("\n");
      for(const line of lines){
        const m=/^  (\w+):(\w+) = ([\w.]+)\(([^)]*)\)(.*)$/.exec(line);
        if(!m)continue;
        const args=m[4]?m[4].split(","):[];
        for(const arg of args)need(types.has(arg),"block-local use before definition "+sig.name+"/"+arg);
        need(!names.has(m[1]),"unique operation SSA declaration");
        if(m[3]==="call"){
          const a=JSON.parse(m[5].trim()), target=signatures.get(a.function);
          need(target&&target.params.length===args.length&&target.result===m[2],"local call signature");
          args.forEach((arg,i)=>need(types.get(arg)===target.params[i].type,"local call parameter type"));
          calls.push({from:sig.name,to:target.name});
        }
        names.add(m[1]);types.set(m[1],m[2]);
      }
      const terminal=lines[lines.length-1].trim();
      let targets=[];
      let m=/^jump (\w+)\(([^)]*)\)$/.exec(terminal);
      if(m)targets=[[m[1],m[2]]];
      else {
        m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(terminal);
        if(m){need(types.get(m[1])==="bool","branch predicate bool");targets=[[m[2],m[3]],[m[4],m[5]]];}
        else{m=/^ret\((\w+)\)$/.exec(terminal);need(m&&types.get(m[1])===sig.result,"typed return");}
      }
      for(const [name,argsText] of targets){
        const target=blocks.get(name),args=argsText?argsText.split(","):[];
        need(target&&args.length===target.params.length,"block edge arity");
        args.forEach((arg,i)=>need(types.get(arg)===target.params[i].type,"block edge type"));
        edges.push({from:b.name,to:name});
      }
    }
    const seen=new Set([sig.entry]), pending=[sig.entry];
    while(pending.length){const b=pending.pop();for(const e of edges)if(e.from===b&&!seen.has(e.to)){seen.add(e.to);pending.push(e.to);}}
    need(seen.size===blocks.size,"all blocks reachable");
    functions.push({name:sig.name,blocks:blocks.size,unique_typed_declarations:names.size,CFG_edges:edges.length});
  }
  need(functions.reduce((n,f)=>n+f.blocks,0)===17&&calls.length===3,"17 blocks / three private calls");
  for(let i=0;i<3;i++){
    const e=abi.exports[i];need(e.name===publicNames[i]&&JSON.stringify(e.parameter_encoding)==="[3,6]"&&e.result_encoding===3&&e.effects_encoding===10&&e.contract===1&&e.external_call_sites===0,"exact typed ABI");
    need(c.includes("extern uint64_t "+publicNames[i]+"(uint64_t, const void *, size_t);"),"three-machine-word return-carrier prototype");
  }
  need(abi.metadata.expected_bytes===32+3*320&&abi.metadata.imports===0&&abi.metadata.external_calls===0,"992-byte metadata plan");
  need(abi.source_counts.functions===5&&abi.source_counts.blocks===17,"ABI source counts");
  const originalRoot="validation/linux-crc32-source-8180/inputs/linux/";
  const occurrences=(s,t)=>s.split(t).length-1;
  need(rel.complete_upstream_inputs.length===4&&rel.seven_complete_function_bodies.length===7,"complete reference relation");
  for(const r of rel.complete_upstream_inputs){
    const id=identity(utf8(get(originalRoot+r.path)));
    for(const k of ["bytes","sha256","git_blob"])need(id[k]===r[k],"complete original reference identity");
  }
  const fullFunctions=[];
  for(const r of rel.seven_complete_function_bodies){
    need(occurrences(get(originalRoot+r.source),r.body)===1&&occurrences(header,r.body)===1,"whole original declaration/body");
    fullFunctions.push({name:r.name,source:r.source,complete_body:identity(utf8(r.body))});
  }
  const polys=[["CRC32_POLY_LE","0xedb88320"],["CRC32_POLY_BE","0x04c11db7"],["CRC32C_POLY_LE","0x82f63b78"]];
  for(const [name,value] of polys){
    const line="#define "+name+" "+value;
    need(occurrences(get(originalRoot+"include/linux/crc32poly.h"),line)===1&&occurrences(header,line)===1,"exact polynomial macro");
  }
  const fullMain=get(originalRoot+"lib/crc/crc32-main.c");
  for(const [name,base] of [["crc32_le","crc32_le_base"],["crc32_be","crc32_be_base"],["crc32c","crc32c_base"]]){
    need(fullMain.includes("#define "+name+"_arch "+base)&&fullMain.includes("return "+name+"_arch(crc, p, len);"),"generic public route");
  }
  const L=Array.from({length:65},(_,i)=>i).concat([127,128,129,255,256,257,4095,4096,4097]);
  const S=[0,1,2,7,8,31,32,33,255,256,257,4097], seeds=[0,4294967295,1,2147483648,305419896,1431655765,2863311530];
  const counts={vector_cases:L.length*4*seeds.length+256*seeds.length+1};
  counts.ordinary_calls=counts.vector_cases*9;
  counts.streaming_splits=S.reduce((n,x)=>n+(x<=32?x+1:5),0)*7*9;
  counts.streaming_calls=counts.streaming_splits*2;
  counts.ffi_zero_calls=3*7*2;
  counts.attempts=counts.ordinary_calls+counts.streaming_calls+counts.ffi_zero_calls;
  counts.reference_calls=counts.vector_cases*3+S.length*7*3;
  counts.polynomial_calls=counts.reference_calls+counts.streaming_splits;
  counts.input_bytes=L.reduce((a,x)=>a+x,0)*4*7*9+256*7*9+9*9+S.reduce((a,x)=>a+x*(x<=32?x+1:5),0)*7*9;
  counts.whole_buffer_factor=counts.ordinary_calls+counts.streaming_calls;
  for(const [key,value] of Object.entries(counts))need(abi.planned_fixture[key]===value,"independent fixture arithmetic "+key);
  need(c.includes("input_bytes != 5607711")&&c.includes("whole_buffer_bytes_compared != UINT64_C(49023) * capacity"),"final explicit byte/count gates");
  need(c.includes("mprotect(backing, capacity, PROT_READ)")&&c.includes("memcmp(backing, snapshot, capacity)")&&c.includes("const void *pointers[2] = {NULL, mapping};"),"readonly allocation and separate zero FFI");
  const reverse=(n,width)=>{let r=0;for(let i=0;i<width;i++){r=2*r+(n%2);n=Math.floor(n/2);}return r;};
  function recurrence(v,seed,octet){
    let state=BigInt(seed)^(BigInt(octet)<<(v===1?24n:0n));
    const p=[0xedb88320n,0x04c11db7n,0x82f63b78n][v];
    for(let i=0;i<8;i++){
      const bit=v===1?(state>>31n):(state&1n);
      state=v===1?(state*2n)&0xffffffffn:state/2n;
      if(bit)state^=p;
    }
    return Number(state);
  }
  function coefficients(v,seed,octet){
    const reflected=v!==1,normal=v===2?0x1edc6f41:0x04c11db7;
    let state=reflected?reverse(seed,32):seed,byte=reflected?reverse(octet,8):octet;
    const dividend=Array(40).fill(0), divisor=Array(33).fill(0);divisor[32]=1;
    for(let i=0;i<32;i++){dividend[i+8]^=Math.floor(state/2**i)%2;divisor[i]=Math.floor(normal/2**i)%2;}
    for(let i=0;i<8;i++)dividend[i+32]^=Math.floor(byte/2**i)%2;
    for(let high=39;high>=32;high--)if(dividend[high])for(let k=0;k<=32;k++)dividend[high-32+k]^=divisor[k];
    need(dividend.slice(32).every(x=>x===0),"all high polynomial coefficients reduced");
    let result=0;for(let i=0;i<32;i++)result+=dividend[i]*2**i;
    return reflected?reverse(result,32):result;
  }
  let basis=0,singles=0;
  for(let v=0;v<3;v++){
    const vectors=[[0,0],...Array.from({length:32},(_,i)=>[2**i,0]),...Array.from({length:8},(_,i)=>[0,2**i])];
    for(const [s,b] of vectors){need(recurrence(v,s,b)===coefficients(v,s,b),"independent coefficient-basis equality");basis++;}
    for(const s of seeds)for(let b=0;b<256;b++){need(recurrence(v,s,b)===coefficients(v,s,b),"independent coefficient single-byte equality");singles++;}
  }
  const known=[];
  for(let v=0;v<3;v++){let a=0xffffffff,b=0xffffffff;for(const ch of "123456789"){a=recurrence(v,a,ch.charCodeAt(0));b=coefficients(v,b,ch.charCodeAt(0));}need(a===b,"known raw coefficient equality");known.push(a.toString(16).padStart(8,"0"));}
  need(JSON.stringify(known)==='["340bc6d9","0376e6e7","1cf96d7c"]',"three known raw answers");
  return {schema:"heptakernel.linux-crc32-independent-source-data-review.v1",status:"STATIC_SOURCE_DATA_PASS",source_files:13,source_bytes:Object.values(pins).reduce((s,r)=>s+r.bytes,0),
    functions,private_calls:calls,whole_original_functions:fullFunctions,polynomial_macros:polys,counts,basis_checks:basis,single_byte_checks:singles,known_raw_answers:known,
    page4096:{capacity:8192,whole_buffer_bytes_compared:counts.whole_buffer_factor*8192},
    source_bounds:{outer_index:"Read requires index<length; increment cannot exceed length or wrap usize.",inner_steps:"Eight down to zero; subtraction only under remaining>0.",be_byte_shift_max:"255 << 24 = 4278190080 <= UINT32_MAX",be_widened_shift_max:"UINT32_MAX << 1 = 8589934590 < 2^64",polynomial_dividend_degree:39},
    source_arithmetic_assumption:"GF(2) linear recurrence and exact u32 operations; this does not execute the HIA, reference C, compiler or native code.",
    new_compiler_calls:0,new_GCC_calls:0,new_native_calls:0,new_guest_calls:0};
}
