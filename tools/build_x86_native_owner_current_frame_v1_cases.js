(function buildCurrentFrameCases(caller,deferred,I){
 "use strict";
 if(I.identity(caller).git_blob!=="d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5")throw Error("fixed caller");
 if(I.identity(deferred).git_blob!=="28cdc4ef991cc36cd97d71eea100afc6c8dccc6a")throw Error("corrected ISA table");
 const D=JSON.parse(deferred),MAX=(1n<<64n)-1n,LIMIT=1n<<30n,rows=[];
 const original=[];
 for(let task=0;task<2;task++){
  const start=caller.indexOf("capture_task"+task+":\n"),end=caller.indexOf("    jmp capture_checked\n",start);
  const entries=[...caller.slice(start,end).matchAll(/cmpq \$(\d+),(\d+)\(%rbp\)/g)].map(m=>({value:m[1],offset:Number(m[2])}));
  if(entries.length!==15)throw Error("15 original GPR literals");original.push(entries);
 }
 const le=w=>w.map(x=>BigInt(x).toString(16).padStart(16,"0").match(/../g).reverse().join("")).join("");
 function seed(task){const top=D.address_derivation.stack_tops[task],lo=String(1048576+task*4096),hi=String(BigInt(lo)+64n),w=Array(20).fill("0");for(const e of original[task])w[e.offset/8]=e.value;w[15]=lo;w[16]="24";w[17]="514";w[18]=top;w[19]="16";return{current:String(BigInt(top)-160n),stack_top:top,code_begin:lo,code_end:hi,task_index:String(task),frame_words:w};}
 function add(id,input,kind){input.frame_bytes_le_hex=le(input.frame_words);rows.push({ordinal:rows.length,id,kind,input});}
 const clone=x=>JSON.parse(JSON.stringify(x));
 for(let task=0;task<2;task++){
  const base=seed(task);add("task"+task+".canonical",clone(base),"canonical");
  for(let wi=0;wi<20;wi++){
   const old=BigInt(base.frame_words[wi]),vals=[0n,old^1n,old|(1n<<32n),MAX];
   vals.forEach((v,j)=>{const x=clone(base);x.frame_words[wi]=String(v);add(`task${task}.word${wi}.mutation${j}`,x,"full_word");});
  }
  const fields=["current","stack_top","code_begin","code_end","task_index"];
  const values=[0n,1n,2n,7n,8n,15n,16n,159n,160n,16376n,16384n,LIMIT-160n,LIMIT,LIMIT+1n,(1n<<32n)-1n,1n<<32n,1n<<63n,MAX-159n,MAX];
  for(const field of fields)values.forEach((v,j)=>{const x=clone(base);x[field]=String(v);add(`task${task}.${field}.u64.${j}`,x,"u64_numeric");});
  for(const v of [BigInt(base.code_begin)-1n,BigInt(base.code_begin),BigInt(base.code_begin)+1n,BigInt(base.code_end)-1n,BigInt(base.code_end),MAX]){
   const x=clone(base);x.frame_words[15]=String(v);add(`task${task}.rip.${v}`,x,"rip_half_open");
  }
  for(const v of [0n,2n,512n,514n,MAX,MAX^512n,(1n<<63n)|514n,512n|1024n|256n]){
   const x=clone(base);x.frame_words[17]=String(v);add(`task${task}.flags.${v}`,x,"saved_IF_only");
  }
  for(const top of [16384n,16392n,16400n,LIMIT-16n,LIMIT,LIMIT+16n,MAX&~15n]){
   const x=clone(base);x.stack_top=String(top);x.current=String(top-160n);x.frame_words[18]=String(top);add(`task${task}.coupled_top.${top}`,x,"full_extent");
  }
  for(const pair of [[1n,2n],[LIMIT-1n,LIMIT],[LIMIT,LIMIT+1n],[0n,1n],[10n,10n],[11n,10n]]){
   const x=clone(base);x.code_begin=String(pair[0]);x.code_end=String(pair[1]);x.frame_words[15]=String(pair[0]);add(`task${task}.code_pair.${pair[0]}.${pair[1]}`,x,"code_domain");
  }
 }
 for(const row of D.nested_same_stack_capture_arithmetic){
  const task=1-row.old_slot,x=seed(task);if(x.current!==row.required_fresh_frame)throw Error("ISA task mapping");x.current=row.hypothetical_nested_frame;
  add(`isa.old${row.old_slot}.pop${row.popped_words}`,x,"corrected_ISA_current_mismatch");
 }
 return {schema:"heptakernel.owner-current-frame-finite-cases.v1",status:"STATIC_DATA_NOT_EXECUTED",inputs:{caller:I.identity(caller),corrected_deferred_result:I.identity(deferred)},original_GPR_literals:original,isa_address_table:D.nested_same_stack_capture_arithmetic,conditional_layout:D.address_derivation,cases:rows,summary:{cases:rows.length,tasks:2,full_u64_numbers_as_decimal_strings:true,each_case_full_160_bytes:true,isa_table_rows:32,physical_allocation_or_execution_proved:false}};
})
