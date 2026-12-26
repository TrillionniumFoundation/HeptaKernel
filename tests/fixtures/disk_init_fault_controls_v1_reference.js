(function modelDiskInitFaultControls(c){
 const U=(1n<<64n)-1n,u=x=>{const v=BigInt(x);if(v<0n||v>U)throw Error("u64");return v;},wrap=v=>v&U,hex=b=>b.map(v=>v.toString(16).padStart(2,"0")).join(""),bytes=(s,n)=>{if(typeof s!=="string"||s.length!==n*2||!/^[0-9a-f]*$/.test(s))throw Error("complete byte image");return s.match(/../g).map(x=>parseInt(x,16));},le=(v,n)=>Array.from({length:n},(_,k)=>Number((v>>(8n*BigInt(k)))&255n)),word=(b,at)=>b.slice(at,at+8).reduceRight((v,x)=>(v<<8n)|BigInt(x),0n);
 if(c.arguments.length!==3)throw Error("three actual words");const [cap,low,top]=c.arguments.map(u),reg=Object.fromEntries(["cr4","cr0","cr3","cr2"].map(k=>[k,u(c.registers[k])]));
 const prefix=bytes(c.prefix_before_hex,32),frame=bytes(c.frame176_hex,176),record=bytes(c.record256_before_hex,256),runtime=bytes(c.runtime512_before_hex,512);
 const checks={all_16_aligned:((cap|low|top)&15n)===0n,stack_positive:low>0n,top_below_or_equal_1GiB:top<=1073741824n,ordered_stack:top>low,stack_span_16384:wrap(top-low)===16384n,exact_cap:cap===wrap(top-208n),capture_above_stack:cap>=low,capture_end_exact:wrap(cap+208n)===top,capture_add_no_wrap:wrap(cap+208n)>cap,transport_add_no_wrap:wrap(cap+32n)>cap,transport_before_top:wrap(cap+32n)<top,transport176:wrap(top-wrap(cap+32n))===176n};
 const accepted=Object.values(checks).every(Boolean),r={input_id:c.id,checks,accepted,helper_return_u64:accepted?"0":"18446744073709551594",events:[],prefix_progress:[],capture_after_hex:null,record_after_hex:null,runtime_after_hex:null,publisher_called:accepted,publisher_diagnostic_u64:null,fatal_status_u64:null,caller_reserved_bytes:32,caller_released_bytes:32,original_frame_bytes:176,capture_explicit_store_count:0,capture_explicit_changed_bytes:0,read_modify_write_operations:0,private_wrapper_and_callee_stack_accesses:"Required and excluded from this capture-byte model; not zero writes.",physical_execution:false,full_atomic_snapshot_proved:false};
 if(accepted){
  for(const [name,offset] of [["cr4",24],["cr0",16],["cr3",8],["cr2",0]]){
   const value=reg[name];r.events.push({kind:"control_register_read",register:name,value_u64:String(value)});
   for(let half=0;half<2;half++){
    const at=offset+half*4,v=Number((value>>(32n*BigInt(half)))&0xffffffffn),old=prefix.slice(at,at+4),next=le(BigInt(v),4);prefix.splice(at,4,...next);r.capture_explicit_store_count++;
    r.capture_explicit_changed_bytes+=next.reduce((n,b,k)=>n+(b!==old[k]?1:0),0);
    r.events.push({kind:"ordered_u32_store",register:name,half:half===0?"low":"high",capture_offset:at,address_u64:String(cap+BigInt(at)),value_u32:String(v),old_bytes_hex:hex(old),new_bytes_hex:hex(next)});
    r.prefix_progress.push(hex(prefix));
   }
  }
  for(let k=0;k<176;k++)record[k]=frame[k];for(let k=0;k<32;k++)record[176+k]=prefix[k];runtime.splice(16,8,...le(15n,8));
  const diagnostic=wrap(word(frame,120)<<32n)|word(frame,128);r.publisher_diagnostic_u64=String(diagnostic);r.fatal_status_u64=String(diagnostic);
 }else r.fatal_status_u64=r.helper_return_u64;
 r.capture_after_hex=hex(prefix.concat(frame));r.record_after_hex=hex(record);r.runtime_after_hex=hex(runtime);r.prefix_after_hex=hex(prefix);r.control_reads=r.events.filter(e=>e.kind==="control_register_read").map(e=>e.register);
 return r;
})