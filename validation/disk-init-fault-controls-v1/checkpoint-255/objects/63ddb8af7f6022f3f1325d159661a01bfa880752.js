(function makeDiskInitFaultControlsCases(I){
 const U=(1n<<64n)-1n,hex=(seed,n)=>Array.from({length:n},(_,k)=>((seed+k*37+(k>>3))&255).toString(16).padStart(2,"0")).join(""),clone=x=>JSON.parse(JSON.stringify(x)),cases=[];
 const base={id:"canonical",arguments:["4210480","4194304","4210688"],registers:{cr4:"1234605616436508552",cr0:"18446744069414584321",cr3:"9223372041149743103",cr2:"18446744073709551615"},prefix_before_hex:hex(73,32),frame176_hex:hex(131,176),record256_before_hex:hex(211,256),runtime512_before_hex:hex(19,512)};
 const add=(id,kind,f)=>{const c=clone(base);c.id=id;if(f)f(c);cases.push({ordinal:cases.length,id,kind,input:c});};
 add("canonical","canonical");
 for(const low of [16n,4096n,1048576n,4194304n,1073741824n-16384n])add("valid-low:"+low,"valid_extent",c=>{const top=low+16384n;c.arguments=[String(top-208n),String(low),String(top)];});
 const special=[0n,1n,15n,16n,31n,32n,175n,176n,191n,192n,207n,208n,209n,16383n,16384n,16385n,1073741823n,1073741824n,1073741825n,4294967088n,4294967296n,1n<<63n,U-208n,U-207n,U-1n,U];
 for(let arg=0;arg<3;arg++){
  const values=new Set(special.map(String));for(const d of [-209n,-208n,-176n,-32n,-16n,-8n,-1n,1n,8n,16n,32n,176n,208n,209n])values.add(String(BigInt(base.arguments[arg])+d));
  for(const value of values)add("argument"+arg+":"+value,"u64_argument_boundary",c=>{c.arguments[arg]=value;});
 }
 for(const [name,args] of [["zero-wrap",[U-207n,U-16383n,0n]],["high-exact",[U-223n,U-16399n,U-15n]],["past-1GiB",[1073741840n-208n,1073741840n-16384n,1073741840n]],["zero-base",[16384n-208n,0n,16384n]],["reversed",[4096n,8192n,4096n]]])add(name,"joint_arithmetic_boundary",c=>{c.arguments=args.map(String);});
 for(const name of ["cr4","cr0","cr3","cr2"]){
  for(let bit=0;bit<64;bit++)add(name+":single-bit:"+bit,"all64_control_bits",c=>{c.registers[name]=String(1n<<BigInt(bit));});
  for(const value of [0n,U,0xffffffffn,0x100000000n,0xffffffff00000000n,0x0123456789abcdefn,0xfedcba9876543210n])add(name+":pattern:"+value,"full_u64_control_pattern",c=>{c.registers[name]=String(value);});
 }
 const writeWord=(s,offset,v)=>s.slice(0,offset*2)+Array.from({length:8},(_,k)=>Number((v>>(8n*BigInt(k)))&255n).toString(16).padStart(2,"0")).join("")+s.slice((offset+8)*2);
 for(const vector of [0n,1n,14n,255n,0xffffffffn,0x100000000n,U])for(const error of [0n,1n,0x100000000n,1n<<63n,U,0xdeadbeef12345678n])add("diagnostic:"+vector+":"+error,"full_u64_vector_error",c=>{c.frame176_hex=writeWord(writeWord(c.frame176_hex,120,vector),128,error);});
 return {schema:"heptakernel.disk-init-fault-controls-finite-inputs.v1",scope:"Pure complete decimal-u64 and byte images. Conditional addresses do not assert a linked or physical instance. No subject or machine execution.",conditional_reference_stack:{base:"4194304",top:"4210688",cap:"4210480",actual_linked_addresses_claimed:false},cases,summary:{cases:cases.length,all_control_bits:256,diagnostic_cross_product:42,original_frame_bytes:176,prefix_bytes:32,record_bytes:256,runtime_bytes:512}};
})