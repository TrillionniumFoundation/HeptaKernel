function reviewCRCSourceArithmetic() {
  const need=(x,m)=>{if(!x)throw Error(m);};
  function reverse(v,n){let r=0;for(let i=0;i<n;i++){r=((r<<1)|(v&1))>>>0;v>>>=1;}return r;}
  const polynomials=[0xedb88320,0x04c11db7,0x82f63b78];
  function bitStep(v,seed,byte){let c=(seed^(v===1?(byte<<24):byte))>>>0;for(let k=0;k<8;k++)c=v===1?((c<<1)^((c>>>31)?polynomials[v]:0))>>>0:((c>>>1)^((c&1)?polynomials[v]:0))>>>0;return c;}
  function division(v,seed,byte){const reflected=v!==1,normal=v===2?0x1edc6f41:0x04c11db7;let c=reflected?reverse(seed,32):seed,b=reflected?reverse(byte,8):byte,r=(BigInt(c)<<8n)^(BigInt(b)<<32n),p=(1n<<32n)|BigInt(normal);for(let k=39n;k>=32n;k--)if(r&(1n<<k))r^=p<<(k-32n);const out=Number(r);return reflected?reverse(out,32):out;}
  let basis_checks=0;for(let v=0;v<3;v++){for(const [seed,byte] of [[0,0],...Array.from({length:32},(_,k)=>[(2**k)>>>0,0]),...Array.from({length:8},(_,k)=>[0,2**k])]){need(bitStep(v,seed,byte)===division(v,seed,byte),"GF2 basis");basis_checks++;}}
  const seeds=[0,0xffffffff,1,0x80000000,0x12345678,0x55555555,0xaaaaaaaa];let single_byte_checks=0;for(let v=0;v<3;v++)for(const seed of seeds)for(let byte=0;byte<256;byte++){need(bitStep(v,seed,byte)===division(v,seed,byte),"One byte");single_byte_checks++;}
  const text=Array.from("123456789",c=>c.charCodeAt(0)),known=[];for(let v=0;v<3;v++){let a=0xffffffff,b=0xffffffff;for(const octet of text){a=bitStep(v,a,octet);b=division(v,b,octet);}need(a===b,"Known polynomial");known.push(a);}need(JSON.stringify(known)===JSON.stringify([0x340bc6d9,0x0376e6e7,0x1cf96d7c]),"Known raw answers");
  const lengths=Array.from({length:65},(_,i)=>i).concat([127,128,129,255,256,257,4095,4096,4097]),stream=[0,1,2,7,8,31,32,33,255,256,257,4097];
  const vector_cases=lengths.length*4*seeds.length+256*seeds.length+1,ordinary_calls=vector_cases*3*3;
  const per_seed_splits=stream.reduce((s,n)=>s+(n<=32?n+1:5),0),streaming_splits=per_seed_splits*7*3*3,streaming_calls=streaming_splits*2;
  const ffi_zero_calls=3*7*2,attempts=ordinary_calls+streaming_calls+ffi_zero_calls,reference_calls=vector_cases*3+stream.length*7*3,polynomial_calls=reference_calls+streaming_splits;
  const input_bytes=9*(lengths.reduce((a,b)=>a+b,0)*4*7+256*7+9)+stream.reduce((s,n)=>s+n*(n<=32?n+1:5),0)*7*3*3;
  return {schema:"heptakernel.crc32-source-arithmetic.v1",status:"CONTROLLER_ARITHMETIC_PASS_SUBJECT_PENDING",basis_checks,single_byte_checks,known_raw_answers:known.map(x=>x.toString(16).padStart(8,"0")),linearity_argument:"Both one-byte transitions are GF(2)-linear maps from 32 state bits and 8 input bits to 32 result bits. Zero and all 40 basis vectors agree for each polynomial; induction over bytes covers every valid finite input under the stated u32 operations.",expected:{vector_cases,ordinary_calls,streaming_calls,streaming_splits,ffi_zero_calls,attempts,reference_calls,polynomial_calls,input_bytes,whole_buffer_factor:ordinary_calls+streaming_calls},at_page4096:{capacity:8192,whole_buffer_bytes_compared:(ordinary_calls+streaming_calls)*8192},actual_HIA_compiler_calls:0,actual_GCC_calls:0,actual_native_calls:0,actual_guest_entries:0};
}
