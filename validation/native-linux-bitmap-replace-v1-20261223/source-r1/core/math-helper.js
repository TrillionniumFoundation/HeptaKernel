function bitmapReplaceFacts(width,length,packedDO,packedNM,rawCount){
 const M=(1n<<32n)-1n,nb=Number(rawCount&M),unit=width/8,d=Number(packedDO&M),o=Number(packedDO>>32n),n=Number(packedNM&M),m=Number(packedNM>>32n),extent=Math.ceil(nb/width)*unit;
 let reason=length>16384?"arena-cap":null;
 if(!reason&&nb!==0){if(nb>32768)reason="nbits-cap";else for(const[k,v]of[["destination",d],["old",o],["new",n],["mask",m]]){if(v>length){reason=k+"-offset";break;}if(extent>length-v){reason=k+"-prefix";break;}}}
 return{width,unit,nb,extent,d,o,n,m,reason};
}
function replaceWordFormula(width,input,pdo,pnm,count){
 const a=Uint8Array.from(input),f=bitmapReplaceFacts(width,a.length,pdo,pnm,count);if(f.reason)return{status:18446744073709551594n,after:a,facts:f};
 const word=at=>{let x=0n;for(let j=0;j<f.unit;j++)x|=BigInt(a[at+j])<<BigInt(8*j);return x;};
 for(let r=0;r<f.extent;r+=f.unit){const old=word(f.o+r),fresh=word(f.n+r),mask=word(f.m+r),v=old^((old^fresh)&mask);for(let j=0;j<f.unit;j++)a[f.d+r+j]=Number((v>>BigInt(8*j))&255n);}
 return{status:0n,after:a,facts:f};
}
function replaceBitSelection(width,input,pdo,pnm,count){
 const a=Uint8Array.from(input),f=bitmapReplaceFacts(width,a.length,pdo,pnm,count);if(f.reason)return{status:18446744073709551594n,after:a,facts:f};
 for(let r=0;r<f.extent;r+=f.unit){const bits=[];for(let j=0;j<width;j++){const which=(a[f.m+r+(j>>3)]>>(j%8))&1,at=(which?f.n:f.o)+r+(j>>3);bits.push((a[at]>>(j%8))&1);}for(let j=0;j<f.unit;j++){let v=0;for(let k=0;k<8;k++)v+=bits[j*8+k]*(2**k);a[f.d+r+j]=v;}}
 return{status:0n,after:a,facts:f};
}
function replacePattern(length,seed){return Uint8Array.from({length},(_,i)=>(seed+37*i+(i*i)%251)&255);}
