function checkJhashFixtureText(c, reference, plan, cases, expected, id, utf8) {
  function need(ok,label){if(!ok)throw Error(label);}
  function array(name){
    const re=new RegExp("static const uint32_t "+name+"\\[\\] = \\{([^}]+)\\};");
    const hit=c.match(re);need(!!hit,"frozen array "+name);
    return Array.from(hit[1].matchAll(/UINT32_C\(0x([0-9a-f]+)\)/g),x=>parseInt(x[1],16));
  }
  for(const [name,values] of [["lengths",plan.lengths],["seeds",plan.seeds],["huge_lengths",plan.huge_lengths],["ffi_short_lengths",plan.ffi_short_lengths]])
    need(JSON.stringify(array(name))===JSON.stringify(values),"whole numeric initializer "+name);
  need(c.includes('extern uint64_t native_linux_jhash2_checked(const unsigned char *, size_t, uint32_t, uint32_t);'),"full checked machine signature");
  need(c.includes("if (got != want)") && !c.includes("(uint32_t)got"),"complete u64 success/error comparison");
  need(c.includes("PROT_READ") && c.includes("memcmp(snapshot, source_bytes, CAPACITY) == 0"),"complete input preservation controls");
  need(c.includes('ffi_no_backing_call') && c.includes("outside the valid readbuf domain"),"invalid-backing probes named and separated");
  need(c.includes("sizeof(size_t) == 8") && c.includes("little-endian byte adapter"),"target width/order checks");
  const referenceCall=c.slice(c.indexOf("static uint32_t linux_reference("),c.indexOf("static uint32_t word_at("));
  need(referenceCall.includes("++linux_calls;") && referenceCall.includes("return jhash2(words, n, seed);"),"original typed reference call");
  need(reference.includes("static inline u32 jhash2(const u32 *k, u32 length, u32 initval)"),"original typed reference body");
  const oracle=c.slice(c.indexOf("static uint32_t bit_add("),c.indexOf("static uint32_t linux_reference("));
  need(!oracle.includes("__jhash_")&&!oracle.includes("rol32(")&&!oracle.includes("native_linux"),"independent oracle primitives");
  const normalCaseFormat=c.slice(c.indexOf('printf("CASE '),c.indexOf('                       vector_id, n, seed, pattern, expected, input_fingerprint);'));
  const summaryStart=c.indexOf('printf("{\\"schema\\":');
  const summaryEnd=c.indexOf('           vector_id, ordinary_returns, short_returns, huge_short_returns,',summaryStart);
  need(summaryStart>=0&&summaryEnd>summaryStart,"full summary format");
  function format(source){
    const expr=source.slice(source.indexOf("(")+1,source.lastIndexOf(","));
    const tokens=Array.from(expr.matchAll(/"(?:[^"\\]|\\.)*"|PRIu32|PRIu64|PRIx32|PRIx64/g),m=>m[0]);
    need(tokens.length>0,"printf literal tokens");
    return tokens.map(t=>t.startsWith('"')?JSON.parse(t):t.startsWith("PRIu")?"u":"x").join("");
  }
  function apply(fmt,values){
    let at=0;
    const out=fmt.replace(/%(0?\d*)?([ux])/g,(_,width,kind)=>{
      need(at<values.length,"printf arity");
      const v=BigInt(values[at++]);let s=v.toString(kind==="x"?16:10);
      if(width)s=s.padStart(Number(width),width.startsWith("0")?"0":" ");
      return s;
    });
    need(at===values.length,"printf all arguments consumed");return out;
  }
  const caseFmt=format(normalCaseFormat),summaryFmt=format(c.slice(summaryStart,summaryEnd));
  let rebuilt="";
  for(const row of cases.rows)rebuilt+=apply(caseFmt,[row.id,row.length,row.seed,row.pattern,row.hash,BigInt("0x"+row.input_fingerprint)]);
  const s=plan.summary;
  rebuilt+=apply(summaryFmt,[s.vectors,s.ordinary_returns,s.short_returns,s.huge_short_returns,s.ffi_zero_returns,s.ffi_short_returns,s.HIA_returns,s.Linux_reference_calls,s.bit_oracle_checks,s.negative_controls,s.reference_words,s.source_bytes_compared,BigInt("0x"+s.fingerprint)]);
  need(rebuilt===expected,"all2520 CASE lines and the complete last summary format");
  need(cases.rows.length===plan.lengths.length*plan.seeds.length*plan.patterns.length,"full Cartesian finite rows");
  const positives=cases.rows.filter(x=>x.length>0).length;
  need(s.ordinary_returns===6*cases.rows.length&&s.short_returns===9*positives,"ordinary/short exact counts");
  need(s.huge_short_returns===plan.huge_lengths.length*2*3*plan.huge_extents.length,"huge-short exact count");
  need(s.ffi_zero_returns===plan.seeds.length*3&&s.ffi_short_returns===plan.ffi_short_lengths.length*2*2,"FFI count");
  need(s.source_bytes_compared===(s.ordinary_returns+s.short_returns+s.huge_short_returns)*s.source_capacity,"complete compared bytes");
  need(s.HIA_returns===s.ordinary_returns+s.short_returns+s.huge_short_returns+s.ffi_zero_returns+s.ffi_short_returns,"complete return count");
  return {schema:"heptakernel.jhash2-checked-fixture-text-data-review.v1",status:"AUTHORED_TEXT_AND_DATA_PASS",C_source:id(utf8(c)),reference:id(utf8(reference)),expected_stdout:id(utf8(expected)),complete_formatted_stdout:id(utf8(rebuilt)),complete_case_lines:cases.rows.length,summary:s,all_four_C_array_initializers_exact:true,full_u64_comparison_checked:true,independent_bit_oracle_body_has_no_reference_or_candidate_calls:true,defined_backing_and_raw_FFI_domains_separate:true,C_compiled:false,C_executed:false,HIA_compiler_calls:0,native_calls:0,guest_calls:0};
}
