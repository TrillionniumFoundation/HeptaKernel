"use strict";
/* Authored expected-data generator only. No HIA/C source is evaluated. */
function bitScanFixtureArithmetic() {
    const need = (ok, message) => { if (!ok) throw Error(message); };
    const B32 = 1n << 32n, B64 = 1n << 64n, M32 = B32 - 1n, M64 = B64 - 1n;
    const hex = x => x.toString(16).padStart(16, "0");
    function ffs(x) { return x === 0n ? 0 : (x & -x).toString(2).length; }
    function fls(x) { return x === 0n ? 0 : x.toString(2).length; }
    let fingerprint = 14695981039346656037n;
    function fold(word) {
        for (let byte = 0; byte < 8; byte++) {
            fingerprint = ((fingerprint ^ (word & 255n)) * 1099511628211n) & M64;
            word >>= 8n;
        }
    }
    const u32_groups = [0, 0, 0, 0], u64_groups = [0, 0, 0, 0];
    let u32_cases = 0, u64_cases = 0, zero_u32 = 0, zero_u64 = 0;
    function one32(group, word) {
        need(word >= 0n && word < B32, "u32 case domain");
        const first = ffs(word), last = fls(word);
        if (word === 0n) {
            need(first === 0 && last === 0, "u32 zero");
            zero_u32++;
        } else {
            need(first >= 1 && first <= 32 && last >= first && last <= 32, "u32 ranges");
            const lowest = 1n << BigInt(first - 1), highest = 1n << BigInt(last - 1);
            need(word % lowest === 0n && word % (2n * lowest) !== 0n, "u32 lowest-bit mathematics");
            need(highest <= word && word < highest * 2n, "u32 highest-bit interval");
        }
        [32n, BigInt(group), word, BigInt(first), BigInt(last)].forEach(fold);
        u32_groups[group]++; u32_cases++;
    }
    function one64(group, word) {
        need(word >= 0n && word < B64, "u64 case domain");
        const last = fls(word);
        if (word === 0n) { need(last === 0, "u64 zero"); zero_u64++; }
        else {
            need(last >= 1 && last <= 64, "u64 range");
            const highest = 1n << BigInt(last - 1);
            need(highest <= word && word < highest * 2n, "u64 highest-bit interval");
        }
        [64n, BigInt(group), word, BigInt(last)].forEach(fold);
        u64_groups[group]++; u64_cases++;
    }
    for (let x = 0n; x <= 65535n; x++) {
        one32(0, x); one32(0, x << 16n); one32(0, M32 ^ x);
        one64(0, x); one64(0, x << 16n); one64(0, x << 32n); one64(0, x << 48n);
    }
    for (let b = 0n; b < 32n; b++) {
        const p = 1n << b; one32(1, p); one32(1, p - 1n); one32(1, p + 1n);
    }
    for (let b = 0n; b < 64n; b++) {
        const p = 1n << b; one64(1, p); one64(1, p - 1n); one64(1, p + 1n);
    }
    for (let i = 0n; i < 32n; i++) for (let j = i; j < 32n; j++)
        one32(2, (1n << i) | (1n << j));
    for (let i = 0n; i < 64n; i++) for (let j = i; j < 64n; j++)
        one64(2, (1n << i) | (1n << j));
    let state = 0x243f6a8885a308d3n;
    function random() {
        state = (state ^ (state << 13n)) & M64;
        state = (state ^ (state >> 7n)) & M64;
        state = (state ^ (state << 17n)) & M64;
        return state;
    }
    for (let k = 0; k < 8192; k++) {
        const word = random();
        one32(3, word & M32); one32(3, word >> 32n); one64(3, word);
    }
    need(JSON.stringify(u32_groups) === "[196608,96,528,16384]", "u32 four groups");
    need(JSON.stringify(u64_groups) === "[262144,192,2080,8192]", "u64 four groups");
    need(u32_cases === 213616 && u64_cases === 272608, "all case counts");
    const calls = 2 * u32_cases + u64_cases;
    need(calls === 699840, "three export return count");
    const controls = [
        ["ffs32", 0n, 0, 1],
        ["fls32", 0n, 0, 1],
        ["fls64", 0n, 0, 1],
        ["ffs32", 0x80000000n, 32, 31],
        ["fls32", 0x80000000n, 32, 31],
        ["fls64", 0x8000000000000000n, 64, 63],
        ["ffs32", 0x80000001n, 1, 32],
        ["fls64", 0x7fffffffffffffffn, 63, 64]
    ].map(([operation, word, expected, wrong]) => {
        const result = operation === "ffs32" ? ffs(word) : fls(word);
        need(result === expected && result !== wrong, "wrong-result numeric control");
        return {operation, word:hex(word), expected, wrong, rejected:true};
    });
    const summary = {
        schema:"heptakernel.linux-bit-scan-native.v1", status:"NATIVE_NUMERIC_PASS",
        u32_cases, u64_cases, hia_calls:calls, linux_reference_calls:calls,
        math_oracle_checks:calls, arithmetic_negative_controls:controls.length,
        u32_groups, u64_groups, fingerprint:hex(fingerprint)
    };
    const stdout = JSON.stringify(summary) + "\n";
    return {
        schema:"heptakernel.linux-bit-scan-authored-arithmetic-data.v1",
        status:"AUTHORED_EXPECTED_DATA_PASS", expected_native_summary:summary,
        expected_stdout:stdout, expected_stdout_identity:identity(stdout),
        input_cases:u32_cases + u64_cases, mathematical_result_values:calls,
        zero_u32_cases:zero_u32, zero_u64_cases:zero_u64,
        initial_random_state:"243f6a8885a308d3", final_random_state:hex(state),
        numeric_negative_controls:controls,
        method:"BigInt bit-length and lowest-set-bit mathematics; separate divisibility and power-of-two interval checks. Candidate source and original C are not evaluated.",
        compiler_calls:0, GCC_calls:0, HIA_execution:0, C_execution:0, native_entries:0, guest_entries:0,
        expected_summary_is_not_native_evidence:true
    };
}
function utf8(s){const a=[];for(const ch of s){const c=ch.codePointAt(0);if(c<128)a.push(c);else if(c<2048)a.push(192|c>>6,128|c&63);else if(c<65536)a.push(224|c>>12,128|c>>6&63,128|c&63);else a.push(240|c>>18,128|c>>12&63,128|c>>6&63,128|c&63);}return a;}
function pad(a){const b=Array.from(a),n=BigInt(b.length)*8n;b.push(128);while(b.length%64!==56)b.push(0);for(let i=7;i>=0;i--)b.push(Number(n>>BigInt(i*8)&255n));return b;}
function hx(x){return(x>>>0).toString(16).padStart(8,"0");}
function rol(x,n){return x<<n|x>>>(32-n);}
function ror(x,n){return x>>>n|x<<(32-n);}
function sha1(a){const b=pad(a),h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];for(let p=0;p<b.length;p+=64){const w=[];for(let i=0;i<16;i++){const j=p+i*4;w[i]=b[j]<<24|b[j+1]<<16|b[j+2]<<8|b[j+3];}for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);let[A,B,C,D,E]=h;for(let i=0;i<80;i++){let f,k;if(i<20){f=B&C|~B&D;k=0x5a827999;}else if(i<40){f=B^C^D;k=0x6ed9eba1;}else if(i<60){f=B&C|B&D|C&D;k=0x8f1bbcdc;}else{f=B^C^D;k=0xca62c1d6;}const t=(rol(A,5)+f+E+k+w[i])|0;E=D;D=C;C=rol(B,30);B=A;A=t;}[A,B,C,D,E].forEach((x,i)=>h[i]=(h[i]+x)|0);}return h.map(hx).join("");}
function sha256(a){const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2],b=pad(a),h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];for(let p=0;p<b.length;p+=64){const w=[];for(let i=0;i<16;i++){const j=p+i*4;w[i]=b[j]<<24|b[j+1]<<16|b[j+2]<<8|b[j+3];}for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ror(x,7)^ror(x,18)^x>>>3)+w[i-7]+(ror(y,17)^ror(y,19)^y>>>10))|0;}let[A,B,C,D,E,F,G,H]=h;for(let i=0;i<64;i++){const t1=(H+(ror(E,6)^ror(E,11)^ror(E,25))+(E&F^~E&G)+K[i]+w[i])|0,t2=((ror(A,2)^ror(A,13)^ror(A,22))+(A&B^A&C^B&C))|0;H=G;G=F;F=E;E=(D+t1)|0;D=C;C=B;B=A;A=(t1+t2)|0;}[A,B,C,D,E,F,G,H].forEach((x,i)=>h[i]=(h[i]+x)|0);}return h.map(hx).join("");}
function binaryIdentity(a){return{bytes:a.length,sha256:sha256(a),git_blob:sha1([...utf8("blob "+a.length+"\0"),...a])};}
function identity(s){return binaryIdentity(utf8(s));}
