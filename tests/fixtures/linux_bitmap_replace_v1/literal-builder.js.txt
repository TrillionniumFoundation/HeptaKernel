function replacementLiteralSpecs(width){
 const u=width/8,M=4294967295,rows=[],add=(label,length,d,o,n,m,nb,seed=85)=>rows.push({label,length,d,o,n,m,nb:BigInt(nb),seed});
 add("empty-ignore-offsets",0,M,M,M,M,0);add("zero-high-carrier",3,M,M,M,M,18446744069414584320n);
 add("arena-cap-before-zero",16385,0,0,0,0,0);add("count-cap-before-offset",64,M,M,M,M,32769);
 for(const f of ["d","o","n","m"])for(const k of ["offset","prefix"]){const x={d:0,o:0,n:0,m:0};x[f]=k==="offset"?M:65-u;add(f+"-"+k,64,x.d,x.o,x.n,x.m,1);}
 add("full-prefix-end",4*u,3*u,2*u,u,0,1);add("unaligned-prefix-end",4*u+3,3*u+3,2*u+2,u+1,0,1);
 add("maximum-four-disjoint",16384,0,4096,8192,12288,32768);add("maximum-partial-feedback",4097,1,0,1,0,32768);
 for(let i=0;i<32;i++)add("whole-word-alias-"+i,80,16+i%5,15+(i*3)%11,14+(i*5)%13,13+(i*7)%17,[1,width-1,width,width+1,2*width+1][i%5],19+i*13);
 for(let i=0;i<8;i++)add("count-high-alias-"+i,96,3,24,48,72,BigInt([1,width,width+1,0][i%4])|([1n,0x7fffffffn,0xffffffffn][i%3]<<32n),7+i*29);
 for(let i=0;i<8;i++)add("dirty-tail-"+i,96,0,24,48,72,1,31+i*31);
 if(rows.length!==64)throw Error("64 literal descriptors");return rows;
}
