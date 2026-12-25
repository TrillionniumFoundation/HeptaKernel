function verifyReplaceMathFacts(I) {
  const MASK32 = (1n << 32n) - 1n, MASK64 = (1n << 64n) - 1n, EINVAL = (1n << 64n) - 22n;
  const need = (ok, message) => { if (!ok) throw new Error(message); };
  const pack = (lo, hi) => BigInt(lo) | (BigInt(hi) << 32n);
  const hex = a => Array.from(a, b => b.toString(16).padStart(2, "0")).join("");
  const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const pattern = (n, seed) => Uint8Array.from({length:n}, (_, i) => (seed + 37*i + 11*(i%7)) & 255);
  const carrier = x => need(typeof x === "bigint" && x >= 0n && x <= MASK64, "exact static raw-u64 carrier");
  function integerModel(width, arena, p, q, raw) {
    carrier(p); carrier(q); carrier(raw);
    if (arena.length > 16384) return {status:EINVAL, after:arena.slice(), required:null, reason:"captured-cap"};
    const count = Number(raw & MASK32);
    if (count === 0) return {status:0n, after:arena.slice(), required:0, reason:"zero-count"};
    if (count > 32768) return {status:EINVAL, after:arena.slice(), required:null, reason:"bounded-count"};
    const required = Math.ceil(count/width)*(width/8);
    const offsets = [Number(p & MASK32),Number(p >> 32n),Number(q & MASK32),Number(q >> 32n)];
    for (let j=0;j<4;j++) {
      if (offsets[j] > arena.length) return {status:EINVAL,after:arena.slice(),required:null,reason:["destination","old","new","mask"][j]+"-offset"};
      if (required > arena.length-offsets[j]) return {status:EINVAL,after:arena.slice(),required:null,reason:["destination","old","new","mask"][j]+"-whole-word"};
    }
    let state=0n;
    for(let i=arena.length-1;i>=0;i--) state=(state<<8n)|BigInt(arena[i]);
    const wm=(1n<<BigInt(width))-1n, [d,o,n,m]=offsets;
    for(let k=0;k<required;k+=width/8) {
      const old=(state>>BigInt(8*(o+k)))&wm;
      const next=(state>>BigInt(8*(n+k)))&wm;
      const mask=(state>>BigInt(8*(m+k)))&wm;
      const value=(old&(wm^mask))|(next&mask);
      const shift=BigInt(8*(d+k));
      state=(state&~(wm<<shift))|(value<<shift);
    }
    const after=new Uint8Array(arena.length);
    for(let i=0;i<after.length;i++){after[i]=Number(state&255n);state>>=8n;}
    need(state===0n,"bounded full-arena integer");
    return {status:0n,after,required,reason:"replace-sequential-whole-word"};
  }
  function bitModel(width, arena, p, q, raw, mutant) {
    carrier(p);carrier(q);carrier(raw);
    const bits=Number(raw % 4294967296n);
    if(mutant==="cap-after-zero"&&bits===0)return {status:0n,after:arena.slice()};
    if(arena.length>16384)return {status:EINVAL,after:arena.slice()};
    const d=Number(p % 4294967296n),o=Number(p/4294967296n);
    const n=Number(q % 4294967296n),m=Number(q/4294967296n);
    const offsets=mutant==="discard-high-offsets"?[d,0,n,0]:[d,o,n,m];
    if(bits===0&&mutant!=="validate-offsets-before-zero")return {status:0n,after:arena.slice()};
    if(bits>32768)return {status:EINVAL,after:arena.slice()};
    const bytes=Math.floor((bits+width-1)/width)*(width/8);
    for(const start of offsets)if(start>arena.length||start+bytes>arena.length)return {status:EINVAL,after:arena.slice()};
    if(bits===0)return {status:0n,after:arena.slice()};
    const out=arena.slice(), snapshot=arena.slice(), [dst,old,news,mask]=offsets;
    const bit=(a,position)=>(a[Math.floor(position/8)]>>>(position%8))&1;
    const put=(a,position,value)=>{
      const index=Math.floor(position/8), b=position%8;
      a[index]=(a[index] & (255^(1<<b)))|(value<<b);
    };
    for(let offset=0;offset<bytes;offset+=width/8){
      if(mutant==="byte-feedback"){
        for(let k=0;k<width/8;k++){
          const wordBits=[];
          for(let j=0;j<8;j++)wordBits.push(bit(out,8*(mask+offset+k)+j)?bit(out,8*(news+offset+k)+j):bit(out,8*(old+offset+k)+j));
          for(let j=0;j<8;j++)put(out,8*(dst+offset+k)+j,wordBits[j]);
        }
      }else{
        const read=mutant==="whole-prefix-snapshot"?snapshot:out, wordBits=[];
        for(let j=0;j<width;j++)wordBits.push(bit(read,8*(mask+offset)+j)?bit(read,8*(news+offset)+j):bit(read,8*(old+offset)+j));
        for(let j=0;j<width;j++)put(out,8*(dst+offset)+j,wordBits[j]);
      }
    }
    if(mutant==="logical-tail-mask")for(let b=bits;b<bytes*8;b++)put(out,dst*8+b,0);
    return {status:0n,after:out};
  }
  const vectors=[];
  function add(label,width,arena,offsets,raw) {
    const p=pack(offsets[0],offsets[1]),q=pack(offsets[2],offsets[3]);
    vectors.push({label,width,arena,p,q,raw:BigInt(raw)});
  }
  for(const width of [32,64]) {
    const wb=width/8;
    const layouts=[[0,0,0,0],[1,0,16,32],[0,1,17,33],[wb,0,24,40],[0,wb,24,40],
      [8,16,0,32],[16,0,8,8],[16,8,0,8],[0,16,32,48],[3,2,1,0]];
    const counts=[1,width,width+1,2*width,2*width+1];
    layouts.forEach((os,i)=>counts.forEach((c,j)=>add("layout-"+i+"-count-"+j+"-w"+width,width,pattern(64,19+7*i+13*j),os,BigInt(c)+(j%2?(0xa5a5a5a5n<<32n):0n))));
    const huge=[4294967295,4294967295,4294967295,4294967295];
    add("empty-zero-w"+width,width,new Uint8Array(0),huge,0n);
    add("cap-zero-w"+width,width,pattern(16384,7),huge,0n);
    add("over-cap-zero-w"+width,width,pattern(16385,7),huge,0n);
    add("count32769-w"+width,width,pattern(64,7),[0,0,0,0],32769n);
    add("max-raw-count-w"+width,width,pattern(64,7),huge,MASK64);
    add("high-zero-w"+width,width,pattern(3,17),huge,0xffffffff00000000n);
    add("high-one-w"+width,width,pattern(3*wb,17),[0,wb,2*wb,0],0xffffffff00000001n);
    add("short-word-w"+width,width,pattern(wb-1,17),[0,0,0,0],1n);
    for(let j=0;j<4;j++){const os=[0,0,0,0];os[j]=65;add("bad-offset-"+j+"-w"+width,width,pattern(64,27),os,1n);}
    add("max-disjoint-w"+width,width,pattern(16384,5),[0,4096,8192,12288],32768n);
    add("max-exact-alias-w"+width,width,pattern(4096,13),[0,0,0,0],32768n);
    add("four-byte-profile-w"+width,width,pattern(4,31),[0,0,0,0],1n);
    add("max-one-byte-short-w"+width,width,pattern(4095,31),[0,0,0,0],32768n);
    let a=Uint8Array.from({length:8*wb},(_,i)=>i+1);a.fill(0,4*wb);
    add("cross-word-feedback-w"+width,width,a,[wb,0,0,4*wb],4n*BigInt(width));
    a=Uint8Array.from({length:4*wb},(_,i)=>i+1);a.fill(0,2*wb,3*wb);
    add("whole-RHS-before-store-w"+width,width,a,[1,0,wb,2*wb],BigInt(width));
    a=new Uint8Array(4*wb);a.fill(255,wb,2*wb);a.fill(0x55,2*wb,3*wb);a.fill(15,3*wb,4*wb);
    add("unmasked-padded-tail-w"+width,width,a,[0,wb,2*wb,3*wb],1n);
    add("both-high-offset-halves-w"+width,width,pattern(64,49),[0,4294967295,0,4294967295],1n);
    add("exact-end-extents-w"+width,width,pattern(64,63),[64-wb,64-wb,64-wb,64-wb],1n);
    add("zero-invalid-offsets-w"+width,width,pattern(1,63),huge,0n);
  }
  need(vectors.length===144,"144 explicit deterministic static vectors");
  const rows=[],checks=[],mutantWitnesses={};
  const mutants=["whole-prefix-snapshot","byte-feedback","logical-tail-mask","discard-high-offsets","validate-offsets-before-zero","cap-after-zero"];
  for(const v of vectors){
    const a=integerModel(v.width,v.arena,v.p,v.q,v.raw),b=bitModel(v.width,v.arena,v.p,v.q,v.raw);
    const ok=a.status===b.status&&equal(a.after,b.after);
    need(ok,"independent complete bit oracle "+v.label);
    checks.push({name:v.label+":whole-integer-versus-bit-selector",pass:ok});
    need(a.after.length===v.arena.length,"complete allocation length");
    checks.push({name:v.label+":complete-arena-length",pass:true});
    if(a.status===EINVAL){need(equal(a.after,v.arena),"refusal unchanged all bytes");checks.push({name:v.label+":refusal-entire-arena-unchanged",pass:true});}
    if(a.status===0n&&(v.raw&MASK32)===0n){need(equal(a.after,v.arena),"zero unchanged all bytes");checks.push({name:v.label+":zero-no-access-arena-unchanged",pass:true});}
    if(a.status===0n&&a.required>0){
      const d=Number(v.p&MASK32);
      need(equal(a.after.slice(0,d),v.arena.slice(0,d))&&equal(a.after.slice(d+a.required),v.arena.slice(d+a.required)),"outside destination preserved");
      checks.push({name:v.label+":complete-prefix-and-suffix-unchanged",pass:true});
    }
    const row={label:v.label,width:v.width,bytes:v.arena.length,packed_dst_old:v.p.toString(),packed_new_mask:v.q.toString(),raw_nbits:v.raw.toString(),
      before_sha256:I.sha256(v.arena),expected_sha256:I.sha256(a.after),expected_result:a.status.toString(),required:a.required,category:a.reason};
    if(v.arena.length<=128){row.before_hex=hex(v.arena);row.expected_after_hex=hex(a.after);}
    rows.push(row);
    for(const mutant of mutants)if(!mutantWitnesses[mutant]){
      const wrong=bitModel(v.width,v.arena,v.p,v.q,v.raw,mutant);
      if(wrong.status!==a.status||!equal(wrong.after,a.after))mutantWitnesses[mutant]={label:v.label,width:v.width,
        correct_result:a.status.toString(),mutant_result:wrong.status.toString(),correct_sha256:row.expected_sha256,mutant_sha256:I.sha256(wrong.after)};
    }
    if(v.label.startsWith("cross-word-feedback")){
      const wb=v.width/8,expected=v.arena.slice();
      for(let word=1;word<=4;word++)for(let j=0;j<wb;j++)expected[word*wb+j]=j+1;
      need(equal(a.after,expected),"explicit repeated-first-word overlap literal");
      checks.push({name:v.label+":explicit-overlap-literal",pass:true});
    }
    if(v.label.startsWith("unmasked-padded-tail")){
      need(a.after.slice(0,v.width/8).every(x=>x===245),"explicit complete f5 word literal");
      checks.push({name:v.label+":explicit-f5-full-tail-literal",pass:true});
    }
  }
  need(Object.keys(mutantWitnesses).length===mutants.length,"all six real semantic mistakes distinguished");
  for(const name of mutants)checks.push({name:"distinguishes-"+name,pass:true,witness:mutantWitnesses[name].label});
  return {schema:"heptakernel.replace-host-followups-independent-static-mathematics.v1",status:"STATIC_PASS_NOT_EXECUTION",
    vectors:rows,checks,mutant_witnesses:mutantWitnesses,vector_count:rows.length,check_count:checks.length,
    full_original_HOST_raw_body_read:false,project_model_or_VM_calls:0,Python_compilations:0,H_calls:0,process_starts:0,
    method:"A whole-arena BigInt update is compared with per-bit conditional selection that snapshots exactly one complete RHS word before its stores. All complete arrays are compared, including large cap/extent witnesses.",
    qualification:"New data-only drivers remain unexecuted. These are independent arithmetic witnesses, not reexecution of the original subject or proof that original raw streams have been read."};
}
