"use strict";
return function reviewBitmapFixture(raw, plan, expectedStdout, identity, utf8) {
  function need(ok, text) { if (!ok) throw Error(text); }
  function eqid(a,b) { return ["bytes","sha256","git_blob"].every(k=>a[k]===b[k]); }
  function u32(at) { need(at+4<=raw.length,"u32 bounds"); return raw[at]+raw[at+1]*256+raw[at+2]*65536+raw[at+3]*16777216; }
  function fnv(a) { let n=14695981039346656037n; for(const v of a)n=BigInt.asUintN(64,(n^BigInt(v))*1099511628211n); return n.toString(16).padStart(16,"0"); }
  function makePattern(kind,n,len) {
    const a=new Uint8Array(len);
    function set(bit) { a[Math.floor(bit/8)]|=2**(bit%8); }
    if(kind==="full")a.fill(255);
    else if(kind==="zero"){}
    else if(kind==="first"){if(n)set(0);}
    else if(kind==="last"){if(n)set(n-1);}
    else if(kind==="alternating"){for(let i=0;i<len;i++)a[i]=(i%2)?170:85;}
    else if(kind==="sparse"){for(let i=0;i<n;i+=61)set(i);for(let i=0;i<n;i+=97)set(i);}
    else if(kind==="padding"){
      const whole=Math.floor(n/8),part=n%8;
      a.fill(255,whole+(part?1:0));
      if(part)a[whole]=256-2**part;
    }else throw Error("unknown pattern");
    return a;
  }
  need(raw.length>=16 && Array.from(raw.slice(0,8)).join()===[66,87,71,84,48,49,0,0].join(),"magic");
  const sizes=Array.from({length:193},(_,i)=>i).concat([255,256,257,4095,4096,4097,65535,65536,65537]);
  const patterns=["zero","full","first","last","alternating","sparse","padding"];
  need(JSON.stringify(plan.sizes)===JSON.stringify(sizes),"exact 202 sizes");
  need(JSON.stringify(plan.patterns)===JSON.stringify(patterns),"exact seven patterns");
  need(u32(8)===1414 && plan.records===1414 && plan.rows.length===1414 && u32(12)===8200,"shape");
  const fid=identity(raw);
  need(eqid(fid,plan.fixture),"whole fixture identity");
  let at=16;
  const recipeFailures=[],rows=[],stdout=["BITMAP_WEIGHT_GUARDED_V1"],byPattern={};
  for(let i=0;i<1414;i++){
    const row=u32(at),nbits=u32(at+4),extent=u32(at+8),answer=u32(at+12);at+=16;
    const p=plan.rows[i];
    need(row===i && p.row===i && nbits===p.nbits && extent===p.extent && answer===p.expected,"exact literal row "+i);
    need(nbits===sizes[Math.floor(i/7)] && p.pattern===patterns[i%7],"row ordering "+i);
    need(extent===8*Math.ceil(nbits/64) && extent<=8200 && at+extent<=raw.length,"extent "+i);
    const data=raw.slice(at,at+extent);at+=extent;
    const dataid=identity(data),h=fnv(data);
    need(eqid(dataid,p.payload) && h===p.fnv1a64,"payload identity and FNV "+i);
    let count=0;for(let bit=0;bit<nbits;bit++)count+=(data[Math.floor(bit/8)]>>>(bit%8))&1;
    need(count===answer && count<=nbits,"individual valid-bit count "+i);
    const wanted=makePattern(p.pattern,nbits,extent),bad=[];
    for(let j=0;j<extent;j++)if(data[j]!==wanted[j])bad.push({offset:j,actual:data[j],expected:wanted[j]});
    if(bad.length)recipeFailures.push({row:i,nbits,pattern:p.pattern,extent,wrong_bytes:bad.length,
      first_wrong_bytes:bad.slice(0,8),actual:dataid,required_recipe:identity(wanted)});
    byPattern[p.pattern]??={rows:0,recipe_failures:0};byPattern[p.pattern].rows++;
    if(bad.length)byPattern[p.pattern].recipe_failures++;
    rows.push({row:i,nbits,extent,pattern:p.pattern,count,payload:dataid,fnv1a64:h,recipe_equal:bad.length===0});
    for(let placement=0;placement<3;placement++)for(let fn=0;fn<2;fn++)
      stdout.push(["ROW",i,placement,fn,nbits,extent,count,count,h].join(","));
  }
  need(at===raw.length,"complete EOF");
  for(let pointer=0;pointer<2;pointer++)for(let fn=0;fn<2;fn++)stdout.push(["ZERO",pointer,fn,0].join(","));
  stdout.push("DONE,1414,3,2,4,8488");
  const complete=stdout.join("\n")+"\n";
  need(complete===expectedStdout,"complete planned stdout bytes");
  const controls=[];
  for(const [name,n,pattern,mutant] of [
    ["unmasked_last_word",1,"full",64],["omit_full_prefix",65,"full",1],
    ["ignore_high_half",33,"last",0],["truncate_counter_to_u16",65536,"full",0]]) {
    const p=rows.find(r=>r.nbits===n&&r.pattern===pattern);
    need(p && p.count!==mutant,"negative numerical control "+name);
    controls.push({name,row:p.row,correct:p.count,mutated:mutant,rejected:true});
  }
  return {schema:"heptakernel.bitmap-weight-independent-literal-data-review.v1",
    status:recipeFailures.length?"BLOCKING_FIXTURE_RECIPE_MISMATCH":"INDEPENDENT_LITERAL_DATA_PASS",
    fixture:fid,records:rows.length,payload_bytes:raw.length-16-rows.length*16,
    exact_EOF:at,pattern_counts:byPattern,recipe_failures:recipeFailures,
    planned_stdout:identity(utf8(complete)),planned_stdout_lines:stdout.length,
    native_entries_planned:8488,numerical_negative_controls:controls,rows,
    candidate_functions_called:0,compiler_called:false,native_called:false,solver_called:false};
};