function inspectHashIntegerFixtureData(source,corpus,math,expectedStdout) {
 const need=(ok,message)=>{if(!ok)throw Error(message);};
 const arrayChecks=[];
 for(const [name,type] of [["edge32","uint32_t"],["edge64","uint64_t"],["invalid32","uint32_t"],["invalid64","uint32_t"]]){
  const m=source.match(new RegExp("static const "+type+" "+name+"\\[\\] = \\{([\\s\\S]*?)\\n\\};"));need(m,"array "+name);
  const values=[...m[1].matchAll(/UINT(?:32|64)_C\(([^)]+)\)/g)].map(x=>BigInt(x[1]).toString());
  need(JSON.stringify(values)===JSON.stringify(corpus[name].map(x=>BigInt(x).toString())),"array values "+name);
  arrayChecks.push({name,elements:values.length,whole_values_equal:true});
 }
 const match=source.match(/\n    printf\(([\s\S]*?),\n           count\.returns,/);need(match,"printf");
 const tokens=match[1].match(/"(?:[^"\\]|\\.)*"|PRIu64|PRIx64/g);
 need(!match[1].replace(/"(?:[^"\\]|\\.)*"|PRIu64|PRIx64/g,"").trim(),"format tokens");
 const format=tokens.map(t=>t==="PRIu64"?"u":t==="PRIx64"?"x":JSON.parse(t)).join("");
 const n=math.counts,values=[n.returns,n.raw32,n.checked32,n.checked64,n.defined_Linux_comparisons,n.adapter_status_comparisons,n.valid_checked32,n.invalid_checked32,n.valid_checked64,n.invalid_checked64,math.valid_hash64_bits_above32,math.nonzero_high_bits_discarded_by_u32_return,5,...math.groups,BigInt("0x"+math.fingerprint),BigInt("0x"+math.rng_final)];
 let at=0;const output=format.replace(/%016x|%u/g,t=>{const value=values[at++];return t==="%016x"?value.toString(16).padStart(16,"0"):String(value);});
 need(at===values.length&&output===expectedStdout,"whole expected stdout");
 const M32=(1n<<32n)-1n,C32=0x61c88647n,C64=0x61c8864680b583ebn;
 const controls=[
  ["wrong-mix32-factor",C32,0x61c88646n],
  ["bits-used-as-shift",C32>>31n,C32>>1n],
  ["hash64-narrow-before-shift",(C64>>32n)&M32,(C64&M32)>>32n],
  ["hash64-omitted-u32-return",C64&M32,C64],
  ["invalid-status-aliased-zero",1n<<32n,0n]
 ].map(([name,correct,wrong])=>{need(correct!==wrong,"negative "+name);need(source.includes('"'+name+'"'),"source negative label");return {name,correct:correct.toString(),wrong:wrong.toString(),mismatch:true};});
 const negativeBlock=source.slice(source.indexOf("static void check_negative_controls(void)"),source.indexOf("static void observe("));
 need(negativeBlock&&!negativeBlock.includes("native_linux_"),"negative controls have no HIA calls");
 return {schema:"heptakernel.linux-hash-integer-fixture-data-inspection.v1",status:"SOURCE_DATA_PASS_NO_C_EXECUTION",array_checks:arrayChecks,complete_expected_stdout_bytes:output.length,printf_integer_arguments:at,negative_controls:controls,negative_control_HIA_calls:0,compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0};
}
