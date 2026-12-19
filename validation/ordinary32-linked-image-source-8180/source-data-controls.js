function linkedImageDataControls(get,H){
 const checks=[];function need(v,m){if(!v)throw Error(m);}function ck(m,v){need(v,m);checks.push({name:m,status:"PASS"});}
 const id=s=>H.identityData(H.utf8Data(s));
 function funcs(s){const matches=[...s.matchAll(/^def (\w+)\(/gm)],out={};for(let i=0;i<matches.length;i++){let end=matches[i+1]?.index??s.length;const tail=s.indexOf("\nif __name__",matches[i].index);if(tail>=0&&tail<end)end=tail;out[matches[i][1]]=s.slice(matches[i].index,end).trimEnd()+"\n";}return out;}
 function eq(a,b){const c=v=>Array.isArray(v)?"["+v.map(c).join(",")+"]":v&&typeof v==="object"?"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+c(v[k])).join(",")+"}":JSON.stringify(v);return c(a)===c(b);}
 const source=get("ordinary32_linked_image_source"),old=get("blob_79534e50f993217433cdca75b7caad6ffbaebe85"),gate=get("blob_adb5038a528cba02d2a40e669b198abd69ac6269"),depraw=get("blob_a3c4f05fcdc4cac1ad367c9bc3ff4d46e6188b09");
 const f=funcs(source),a=funcs(old),b=funcs(gate),copied=[];
 for(const name of ["need","identity","exact_id","metadata_records","object_view","typed_closure"]){ck("whole frozen preparer declaration/body "+name,f[name]===a[name]);copied.push({name,from:"79534e50f993217433cdca75b7caad6ffbaebe85",identity:id(f[name])});}
 for(const name of ["extent","power2","parse_elf","section_data","mapped_file","verify_mappings","sysv_hash","gnu_hash","check_hash_tables","dynamic_profile"]){ck("whole frozen gate checker declaration/body "+name,f[name]===b[name]);copied.push({name,from:"adb5038a528cba02d2a40e669b198abd69ac6269",identity:id(f[name])});}
 const removed='    need("f0" in exports and exports["f0"]["info"] == 18 and exports["f0"]["text_offset"] == 0,\n         "global f0 anchors the original whole text at offset zero")\n';
 ck("symbol parser only removes the gate-specific f0 anchor",b.symbol_table.split(removed).length===2&&b.symbol_table.replace(removed,"")===f.symbol_table);
 const dep=JSON.parse(depraw),pins=JSON.parse(source.match(/PROVIDER_PINS = json.loads\(r'''([\s\S]*?)'''\)/)[1]);
 const keys=["index","role","archive_member","bytes","sha256","original_text_sha256"],project=x=>Object.fromEntries(keys.map(k=>[k,x[k]]));
 ck("every provider identity/order/text SHA is projected from full frozen dependency",pins.length===31&&eq(pins,dep.mandatory_selection.providers.map(project))&&eq(id(depraw),{bytes:47703,sha256:"639c35f6c8d49fd14593796a4f13b9ab51f88d6c0d87f9685d5b9822ad7b6687",git_blob:"a3c4f05fcdc4cac1ad367c9bc3ff4d46e6188b09"}));
 ck("old index29 plan and index31 stack retained",pins.find(x=>x.index===29).bytes===13656&&pins.find(x=>x.index===29).sha256==="0d11cb3f017fac9907f0ea80262c8bd485a2bf50eaf9fc1dbefad68226e0d283"&&pins.find(x=>x.index===31).bytes===8144&&pins.find(x=>x.index===31).sha256==="54b66119a893daf23f74eed527a13e07f79bf5275d952f4fec8175de216ca104");
 const hex=get("blob_de63874763bf5903d7aa114bd41f71773362313d");need(/^[0-9a-f]+\n$/.test(hex),"original expected metadata hex");const meta=new Uint8Array(hex.trim().match(/../g).map(x=>parseInt(x,16)));
 ck("full fixed candidate metadata decoded from original expected hex",eq(H.identityData(meta),{bytes:1952,sha256:"75ed53fdc0260c4dd1b2f3cfe88f4c5c5b6c5f63c1faf595647e2a3f2fa49a71",git_blob:"ae8f8b83f24de24f09087c3877f505f89a19d49b"}));
 const imports=[...source.matchAll(/^import ([a-z_]+)$/gm)].map(m=>m[1]);
 ck("pure data import boundary has no process/loader/file API",eq(imports,["hashlib","json","re","struct"])&&!/\b(?:subprocess|ctypes|runpy|importlib|mmap|Popen|CDLL|eval|exec|open)\s*(?:[.(])/.test(source));
 const nopHex=["90","6690","0f1f00","0f1f4000","0f1f440000","660f1f440000","0f1f8000000000","0f1f840000000000","660f1f840000000000","662e0f1f840000000000"];
 const observed=[...source.slice(source.indexOf("NOP_ENCODINGS ="),source.indexOf("\n\ndef need")).matchAll(/"([0-9a-f]+)"/g)].map(m=>m[1]);
 ck("source NOP data equals the documented bounded encoding set",eq(observed,nopHex));
 const fromHex=h=>new Uint8Array((h.match(/../g)||[]).map(x=>parseInt(x,16))),nops=nopHex.map(fromHex);
 function accepts(raw){if(raw.length>15)return false;const reachable=new Set([0]);for(let at=0;at<raw.length;at++)if(reachable.has(at))for(const nop of nops)if(at+nop.length<=raw.length&&nop.every((v,i)=>raw[at+i]===v))reachable.add(at+nop.length);return reachable.has(raw.length);}
 const accepted=["",...nopHex,"90".repeat(15),nopHex[9]+nopHex[4]],rejected=["00","cc","eb00","e900000000","66","0f1f","0f1f4400","669000","90".repeat(16),"662e0f1f840000000000cc"];
 ck("independent NOP boundary model accepts complete inert gaps",accepted.every(x=>accepts(fromHex(x))));
 ck("independent NOP boundary model rejects truncation/extra code/oversize gaps",rejected.every(x=>!accepts(fromHex(x))));
 const vectors=[{S:0x3000n,P:0x1001n,A:-4n},{S:0x1000n,P:0x3001n,A:-4n},{S:0x80000003n,P:0n,A:-4n},{S:0n,P:0x7ffffffcn,A:-4n},{S:0x80000004n,P:0n,A:-4n},{S:0n,P:0x7ffffffdn,A:-4n}];
 const arithmetic=vectors.map(v=>{const d=v.S+v.A-v.P,accept=d>=-(1n<<31n)&&d<(1n<<31n);let bytes=null;if(accept){let u=BigInt.asUintN(32,d);bytes=[];for(let i=0;i<4;i++){bytes.push(Number(u&255n));u>>=8n;}let back=0n;for(let i=3;i>=0;i--)back=(back<<8n)|BigInt(bytes[i]);need(BigInt.asIntN(32,back)===d,"little-endian complete rel32 roundtrip");need(v.P+4n+d===v.S,"x86 CALL postoperand target");}return {S:v.S.toString(),P:v.P.toString(),A:"-4",displacement:d.toString(),accepted:accept,little_endian_bytes:bytes};});
 ck("rel32 equation and inclusive/exclusive signed32 boundaries",eq(arithmetic.map(x=>x.accepted),[true,true,true,true,false,false]));
 ck("complete ordered metadata extent equals 32 headers plus 68 records",32*32+68*320===22784&&31*32+62*320+1952===22784);
 return {schema:"heptakernel.ordinary32-linked-image-source-data-controls.v1",status:"PASS_SOURCE_RELATIONS_AND_INDEPENDENT_SCALAR_MODELS_ONLY",source:id(source),check_count:checks.length,checks,copied_functions:copied,symbol_parser_removal:{before:removed,after:""},provider_count:pins.length,provider_bytes:pins.reduce((n,x)=>n+x.bytes,0),candidate_metadata:H.identityData(meta),NOP_model:{accepted:accepted.length,rejected:rejected.length,max_gap_bytes:15},rel32_arithmetic:arithmetic,scope:{Python_parsing_or_execution:false,ELF_parser_execution:false,actual_object_payloads_available:false,successful_ELF_fixture_constructed:false,linked_image_observed:false,linker_invocations:0,gate_loads:0,native_calls:0,whole_linux_qualification:false}};
}
