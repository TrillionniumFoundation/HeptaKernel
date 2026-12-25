function censusBitmapPosToOrdCorpus(){
const M=(1n<<64n)-1n,L=(1n<<32n)-1n,E=M-21n,R={rows:0,bytes:0,entries:{}},labels=new Map();
const pattern=(n,s)=>Array.from({length:n},(_,i)=>(s+37*i+(i*i)%251)&255);
const intbytes=(x,n)=>Array.from({length:n},(_,i)=>Number((x>>BigInt(8*i))&255n));
for(const w of [32,64]){
const e="native_linux_bitmap_pos_to_ord"+w+"_v1",u=w/8;
R.entries[e]={rows:0,bytes:0,rank:0,refused:0,outside:0,clear:0,high_raw:0,max_capture:0,max_rank:0};
function put(label,length,pr,nr,seed=85,fill=null,initial=null){
const d=initial||(fill===null?pattern(length,seed):Array(length).fill(fill)),p=Number(BigInt(pr)&L),n=Number(BigInt(nr)&L),r=R.entries[e];let a,b,k;
if(d.length>4096||n>32768){a=b=E;k="refused";}
else if(p>=n){a=b=M;k="outside";}
else if((Math.floor(p/w)+1)*u>d.length){a=b=E;k="refused";}
else{if(((d[p>>3]>>(p&7))&1)===0){a=M;k="clear";}else{let c=0;for(let bit=0;bit<p;bit++)c+=(d[bit>>3]>>(bit&7))&1;a=BigInt(c);k="rank";}
let x=0n;for(let i=d.length-1;i>=0;i--)x=(x<<8n)|BigInt(d[i]);if(((x>>BigInt(p))&1n)===0n)b=M;else{let y=x&((1n<<BigInt(p))-1n),c=0n;while(y){y&=y-1n;c++;}b=c;}}
if(a!==b)throw Error(label);
r.rows++;r.bytes+=d.length;r[k]++;r.high_raw+=Number(BigInt(pr)>L||BigInt(nr)>L);r.max_capture=Math.max(r.max_capture,d.length);if(k==="rank")r.max_rank=Math.max(r.max_rank,Number(a));R.rows++;R.bytes+=d.length;const tag=e+"/"+label;labels.set(tag,(labels.get(tag)||0)+1);
}
for(const l of [0,1,3,4,7,8,12,16])for(const p of [0,1,7,8,31,32,63,64,127,4294967295])for(const n of [0,1,7,8,31,32,33,63,64,65,128,32768,32769])for(const f of [0,255])put("grid/"+[l,p,n,f].join("/"),l,p,n,85,f);
for(let p=0;p<128;p++){put("onehot/"+p,16,p,128,85,null,intbytes(1n<<BigInt(p),16));put("prefix/"+p,16,p,128,85,null,intbytes((1n<<BigInt(p+1))-1n,16));}
for(const p of [0,1,7,8,31,32,63,64,127])for(const h of [0n,1n<<32n,1n<<63n,0xffffffff00000000n])put("raw-alias/"+p+"/"+h,16,h|BigInt(p),h|128n,85,255);
let s=0x8d12e73ba94560c1n^BigInt(w);
for(let i=0;i<256;i++){s=(s*6364136223846793005n+1442695040888963407n)&M;const l=Number(s%4100n),p=(s>>17n)%32772n;s=(s*6364136223846793005n+1442695040888963407n)&M;const n=(s>>9n)%32772n;put("lcg/"+i,l,(s&0xffffffff00000000n)|p,((s^0xa5a5a5a500000000n)&0xffffffff00000000n)|n,Number(s&255n));}
const B=[
["zero-empty",0,0,0,0],["outside-empty",0,1,1,0],["outside-full-u32",0,4294967295,32768,0],["outside-high-alias",0,0xffffffff00000001n,1,0],["zero-nbits-high",0,2,0xffffffff00000000n,0],["capture-cap-first",4097,0,0,255],["nbits-cap",0,0,32769,0],["invalid-both",4097,0,32769,255],["target-clear-first",8,0,32768,0],["target-clear-last",4096,32767,32768,0],["maximum-rank",4096,32767,32768,255],["maximum-clear-before-last",4096,32766,32768,0],["logical-tail-ignored",4096,1,2,255],["complete-capture-tail",4096,0,1,255],["last-bit-exact-word",u,w-1,w,255],["outside-one-past-word",u,w,w,255],["short-target-word",u-1,0,1,255],["halfword-profile",4,0,1,255],["pos31-short64",4,31,32,255],["pos32-next-word",8,32,33,255],["pos63",8,63,64,255],["all-zero-large",4096,4095,8192,0],["raw-cap-alias",8,0,0xffffffff00008001n,255],["raw-max-pos",8,M,1,255],["raw-max-count",8,0,M,255],["short-valid-prefix-only",u,1,32768,255]];
for(const[tag,l,p,n,f]of B)put("boundary/"+tag,l,p,n,85,f);
for(let i=0;i<4;i++)put("intentional-identical-duplicate",16,31,128,85,255);
}
R.unique_labels=labels.size;R.duplicate_labels=[...labels].filter(([,n])=>n>1).map(([label,count])=>({label,count}));if(R.rows!==5316||Object.values(R.entries).some(x=>x.rows!==2658))throw Error("row count");
return R;
}
