function math(entry,source,initial,raw){const n=Number(raw&0xffffffffn),width=entry.endsWith("_32_v1")?32:64,from=entry.includes("_from_"),array=Math.ceil(n/64)*8,bmap=Math.ceil(n/width)*width/8,inp=from?array:bmap,out=from?bmap:array;
let reason=null;if(initial.length>4096)reason="destination-cap";else if(source.length>4096)reason="source-cap";else if(n===0)return{status:0n,output:initial.slice(),input:0,required:0,reason:"zero"};else if(n>32768)reason="bounded-count";else if(initial.length<out)reason="short-destination";else if(source.length<inp)reason="short-source";
if(reason)return{status:(1n<<64n)-22n,output:initial.slice(),input:null,required:null,reason};
const result=initial.slice();for(let i=0;i<out;i++)result[i]=0;for(let bit=0;bit<n;bit++){if(source[bit>>>3]&(1<<(bit&7)))result[bit>>>3]|=1<<(bit&7);}
return{status:0n,output:result,input:inp,required:out,reason:"success"};}
