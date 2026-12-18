function check_and_arithmetic(values){
 function need(x,m){if(!x)throw Error(m);}
 let truths=0;
 for(let op=0;op<2;op++)for(let a=0;a<256;a++)for(let b=0;b<256;b++)for(let width=0;width<=8;width++){
  let expected=0;
  for(let bit=0;bit<8;bit++){const x=(a>>bit)&1,y=(b>>bit)&1;if(bit<width&&(op?(x&&!y):(x&&y)))expected|=1<<bit;}
  const actual=(a&(op?(b^255):b))&((1<<width)-1);
  need(actual===expected&&(actual!==0)===(expected!==0),"byte truth/mask/nonempty");truths++;
 }
 let words=0;
 const quotients=[0n,1n,2n,(1n<<26n)-2n,(1n<<26n)-1n],all=(1n<<64n)-1n;
 for(const q of quotients)for(let r=0n;r<64n;r++){
  const n=q*64n+r,required=((n+63n)/64n)*8n,full=n/8n,mask=(1n<<(n&7n))-1n;
  need(n<=4294967295n&&n+63n<(1n<<64n)&&required<=536870912n,"wide u32 extent");
  if(n){let result=0n;for(let j=0n;j<8n;j++){const at=required-8n+j;result|=(at<full?255n:at===full?mask:0n)<<(8n*j);}need(result===(all>>((-n)&63n)),"Linux last word");}
  words++;
 }
 const required=n=>8*Math.floor((n+63)/64),nonzero=values.filter(n=>n>0);
 const ordinary=values.length*216,short=nonzero.length*108,exhaustive=131072;
 const padding=Array.from({length:129},(_,i)=>i+1).filter(n=>n%64),padcalls=padding.length*2;
 const success=ordinary-short+exhaustive+padcalls;
 return {status:"PURE_INTEGER_DATA_CHECKS_PASS",byte_truth_mask_cases:truths,word_residue_cases:words,
  planned_native:{attempts:ordinary+exhaustive+padcalls+36,valid_successes:success,valid_short_view_no_write:short,no_access_FFI_probes:36,linux_reference_checks:(success-216)*2,oracle_bits:nonzero.reduce((a,n)=>a+required(n)*8*108,0)+exhaustive*64+padding.reduce((a,n)=>a+required(n)*16,0)},
  bounds:[0,1,7,8,63,64,65,2147483648,4294967232,4294967294,4294967295].map(bits=>({bits,required:required(bits)})),
  scope:"Authored integer equations and static fixture counts. No HIA evaluation, compiler, native code or subprocess.",subject_calls:0};
}
