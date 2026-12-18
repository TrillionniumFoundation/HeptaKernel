function reviewLastBitData(materials, identity, utf8) {
  function need(ok, why) { if (!ok) throw Error(why); }
  const source=materials.source, abi=JSON.parse(materials.abi), cases=JSON.parse(materials.cases);
  const relation=JSON.parse(materials.relation);
  need(source===relation.new_functions+relation.private_reader.after,"complete reconstructed new source");
  need(materials.provider.includes(relation.private_reader.before),"entire original private reader present");
  need(relation.private_reader.before.replace("fn linux_find_read_word(","fn linux_last_read_word(")===relation.private_reader.after,"one exact reader-name change");
  need(relation.private_reader.after.replace("fn linux_last_read_word(","fn linux_find_read_word(")===relation.private_reader.before,"complete reader inverse");
  const names=[...source.matchAll(/^fn (\w+)\(/gm)].map(m=>m[1]);
  need(JSON.stringify(names)===JSON.stringify(abi.implementation.functions.map(f=>f.name)),"four function order");
  const observed=[];
  for(const name of names){
    const start=source.indexOf("fn "+name+"("), end=source.indexOf("\nend\n",start)+5;
    need(end>start,"complete function end");
    const body=source.slice(start,end), lines=body.split("\n");
    const decl=[...body.matchAll(/(?:^block \w+\(|,)(\w+):(\w+)/gm)];
    const all=[];
    for(const line of lines){
      if(line.startsWith("block ")){
        const inside=line.slice(line.indexOf("(")+1,-1);
        if(inside)for(const p of inside.split(","))all.push(p.split(":")[0]);
      }else{const m=/^  (\w+):\w+ = /.exec(line);if(m)all.push(m[1]);}
    }
    need(new Set(all).size===all.length,"unique typed declarations "+name);
    const facts={
      name,
      blocks:lines.filter(l=>l.startsWith("block ")).length,
      declared_values:all.length,
      instructions:lines.filter(l=>/^  \w+:\w+ = /.test(l)).length,
      calls:lines.filter(l=>/^  \w+:\w+ = call\(/.test(l)).length,
      terminators:lines.filter(l=>/^  (?:branch |jump |ret\()/.test(l)).length
    };
    const wanted=abi.implementation.functions.find(f=>f.name===name);
    for(const key of ["blocks","declared_values","instructions","calls","terminators"])need(facts[key]===wanted[key],"authored count "+name+" "+key);
    observed.push(facts);
  }
  need(!source.includes("\r")&&!source.split("\n").slice(0,-1).some(x=>!x),"no lexical blank lines");
  const meta=[];
  const le=v=>{let n=BigInt(v);need(n>=0n&&n<(1n<<64n),"metadata u64");for(let i=0;i<8;i++){meta.push(Number(n&255n));n>>=8n;}};
  for(const c of "HIALVW01")meta.push(c.charCodeAt(0));
  for(const v of [1,2,320])le(v);
  for(let i=0;i<abi.exports.length;i++){
    const row=abi.exports[i], params=row.parameter_type_codes;
    for(const v of [2,row.name.length,params.length,row.result_type_code,row.effect_mask])le(v);
    for(let p=0;p<16;p++)le(params[p]??0);
    for(let p=0;p<128;p++)meta.push(p<row.name.length?row.name.charCodeAt(p):0);
    for(const v of [i+2,0,1])le(v);
  }
  const hex=meta.map(x=>x.toString(16).padStart(2,"0")).join("")+"\n";
  need(meta.length===672&&hex===materials.metadata,"complete independently reconstructed metadata");
  need(JSON.stringify(identity(meta))===JSON.stringify(abi.metadata.expected_raw),"metadata three identities");
  const start=materials.harness.indexOf("static const struct lfb_case lfb_cases[] = {\n");
  need(start>=0,"fixture array");
  const end=materials.harness.indexOf("\n};",start);
  const rawRows=materials.harness.slice(start,end).split("\n").slice(1);
  need(rawRows.length===153&&cases.rows.length===153,"153 rows");
  const checked=[],stdout=["FIND_LAST_BIT_GUARDED_V1"];
  for(let i=0;i<rawRows.length;i++){
    const fields=[...rawRows[i].matchAll(/UINT64_C\((\d+)\)/g)].map(m=>BigInt(m[1]));
    need(fields.length===7,"seven exact literal fields");
    const row=cases.rows[i], n=fields[0],words=fields.slice(1,6),want=fields[6];
    need(row.row===i&&String(n)===row.size&&String(want)===row.expected&&JSON.stringify(words.map(String))===JSON.stringify(row.words),"C and JSON complete literal row "+i);
    need(n>=0n&&n<=257n&&words.every(w=>w>=0n&&w<(1n<<64n)),"literal bounds");
    let seen=n;
    for(let p=0n;p<n;p++)if((words[Number(p/64n)]>>(p%64n))&1n)seen=p;
    need(seen===want,"independent ascending-bit expected "+i);
    const extent=8n*(n/64n+(n%64n?1n:0n));
    for(let place=0;place<3;place++)for(let fn=0;fn<2;fn++)stdout.push(["ROW",i,place,fn,n,extent,want,want].join(","));
    checked.push({row:i,size:String(n),expected:String(want),extent:String(extent)});
  }
  const max=(1n<<64n)-1n,tailChecks=[];
  for(let r=1n;r<=63n;r++){
    const index=27+Number(r-1n)*2;
    const a=cases.rows[index],b=cases.rows[index+1],poison=max^((1n<<r)-1n);
    need(a.size===String(64n+r)&&b.size===a.size,"all 63 tail sizes");
    need(a.words[0]===String(1n<<63n)&&b.words[0]===a.words[0],"lower-word highest bit");
    need(a.words[1]===String(poison)&&b.words[1]===String(poison|(1n<<(r-1n))),"poison and final-valid-bit exact");
    need(a.expected==="63"&&b.expected===String(63n+r),"tail pair oracle");
    tailChecks.push(Number(r));
  }
  for(let p=0;p<2;p++)for(let fn=0;fn<2;fn++)stdout.push("ZERO,"+p+","+fn+",0");
  stdout.push("DONE,153,3,2,4,922");
  const transcript=stdout.join("\n")+"\n";
  return {status:"PURE_DATA_SOURCE_AND_LITERAL_CHECKS_PASS",function_counts:observed,
    complete_reader_forward_and_inverse:true,no_blank_source_lines:true,
    complete_metadata:identity(meta),rows:checked,tail_widths_checked:tailChecks,
    planned_entries:153*3*2+4,planned_total_O0_O2:2*(153*3*2+4),
    expected_transcript:identity(utf8(transcript)),
    expected_transcript_text:transcript,
    candidate_functions_called:0,compiler_linker_native_Analyzer_calls:0};
}
