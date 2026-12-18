function hweightFixtureArithmetic() {
 const MASK=(1n<<64n)-1n;let digest=1469598103934665603n,cases32=0,cases64=0,hcalls=0,refs=0;
 function pop32(x,bits){x=x>>>0;let n=0;for(let b=0;b<bits;b++)n+=(x>>>b)&1;return n;}
 function record(v){digest=((digest^v)*1099511628211n)&MASK;}
 function c32(x){x=x>>>0;const a=pop32(x,8),b=pop32(x,16),c=pop32(x,32);cases32++;hcalls+=3;refs+=12;record(BigInt(x));record(BigInt(a)+(BigInt(b)<<8n)+(BigInt(c)<<16n));}
 function c64(x){x&=MASK;const n=pop32(Number(x&0xffffffffn),32)+pop32(Number(x>>32n),32);cases64++;hcalls++;refs+=4;record(x);record(BigInt(n));}
 const upper=[0,0xffff0000,0xaaaa0000,0x55550000,0x80000000,0x12340000];
 for(let low=0;low<65536;low++){for(const p of upper)c32(low|p);c64((BigInt(low)<<48n)|(BigInt(low)<<16n)|0x0000ffff00000000n);}
 for(let bit=0;bit<64;bit++){const x=1n<<BigInt(bit);c64(x);c64((~x)&MASK);c32(Number(x&0xffffffffn));c32(Number((~x)&0xffffffffn));}
 const boundaries=[0n,MASK,1n,2n,3n,0xffffffffn,0xffffffff00000000n,0x100000000n,0x8000000000000000n,0x7fffffffffffffffn,0xaaaaaaaaaaaaaaaan,0x5555555555555555n,0x0101010101010101n,0x8080808080808080n,0x0f0f0f0f0f0f0f0fn,0xf0f0f0f0f0f0f0f0n];
 for(const x of boundaries){c64(x);c32(Number(x&0xffffffffn));c32(Number(x>>32n));}
 let state=0x8180d1087e74c93bn;for(let i=0;i<100000;i++){state=(state^(state<<13n))&MASK;state^=state>>7n;state=(state^(state<<17n))&MASK;c64(state);c32(Number(state&0xffffffffn));c32(Number(state>>32n));}
 if(cases32!==593376||cases64!==165680||hcalls!==1945808||refs!==7783232)throw Error("fixture counts");
 const result={schema:"heptakernel.linux-sw-hweight-native-abi.v1",status:"NATIVE_ABI_PASS",data_model:"LP64",cases32,cases64,hia_calls:hcalls,reference_calls:refs,negative_controls_detected:4,checksum_hex:digest.toString(16).padStart(16,"0"),ILP32_native_ABI_qualified:false,kernel_runtime_qualified:false};
 return {result,expected_stdout:JSON.stringify(result)+"\n",final_rng:state.toString(16).padStart(16,"0"),scope:"Independent ordinary JavaScript bit-position counting and exact integer transcript arithmetic; no HIA, C, solver, native or compiler executed."};
}
