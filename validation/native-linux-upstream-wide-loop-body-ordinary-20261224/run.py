#!/usr/bin/env python3
"""Execute exact original wide test numeric loop, not module/timing."""
import pathlib as P,sys,hashlib,json,subprocess,tempfile,re,ctypes
root=P.Path(__file__).resolve().parents[2];sys.path.insert(0,str(root/'tests'))
import test_linux_wide_mul_div_v1_native as prior
sys.dont_write_bytecode=True
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
source=P.Path(sys.argv[1]).read_bytes();assert blob(source)=='d12dc05938fb53202aeff6114c67e09a1dca8757'
s=source.decode();table=s[s.index('typedef struct {'):s.index('static u64 test_mul_u64_add_u64_div_u64')];loop=s[s.index('\tfor (i = 0; i < ARRAY_SIZE(test_values); i++)'):s.index('\n\tpr_info("Completed')]
assert 'ktime_get' not in loop and 'tests += 2' in loop
header=(root/'tests/linux_reference/div_u64_locked/include/linux/math64.h').read_text()
def macro(n):
    start=re.search(r'^#\s*define '+n+r'\(',header,re.M).start();ls=[]
    for l in header[start:].splitlines():
        ls.append(l)
        if not l.endswith('\\'):break
    return '\n'.join(ls)+'\n'
mac=macro('mul_u64_u64_div_u64')+macro('mul_u64_u64_div_u64_roundup')
fixture='\ntypedef unsigned int uint;\n#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define pr_err(...) ((void)0)\n'
entry='\nint replay(unsigned int fn_no){int errors=0,tests=0,i;\n'+loop+'\nreturn errors ? -errors : tests;}\n'
gen,x86=prior.originals_source()
base='\n#undef test_mul_u64_add_u64_div_u64\n#define test_mul_u64_add_u64_div_u64 mul_u64_add_u64_div_u64\n'
native='''#include <stdint.h>
typedef uint64_t u64;
extern u64 native_linux_mul_u64_u64_div_u64_PROFILE_v1(u64,u64,u64);
extern u64 native_linux_mul_u64_add_u64_div_u64_generic_PROFILE_v1(u64,u64,u64,u64);
static u64 val(u64 a,u64 b,u64 c,u64 d){return native_linux_mul_u64_add_u64_div_u64_generic_PROFILE_v1(a,b,c,d);}
#define mul_u64_u64_div_u64(a,b,d) native_linux_mul_u64_u64_div_u64_PROFILE_v1(a,b,d)
#define mul_u64_u64_div_u64_roundup(a,b,d) val(a,b,(d)-1,d)
#define test_mul_u64_add_u64_div_u64 val
'''
reports=[]
with tempfile.TemporaryDirectory() as t:
    d=P.Path(t);i=0
    def run(name,c,flags,lib=None,bad=False,case2=False):
        global i
        i+=1;cp=d/f'c{i}.c';so=d/f'c{i}.so'
        if bad:c=c.replace('u64 expected_result = test_values[i].result;','u64 expected_result = test_values[i].result+1;',1)
        cp.write_text(c);cmd=['gcc','-shared','-fPIC',*flags,'-o',str(so),str(cp)]
        if lib:cmd+=['-Wl,--no-as-needed',str(lib.resolve())]
        subprocess.check_call(cmd);f=ctypes.CDLL(str(so)).replay;f.argtypes=[ctypes.c_uint];f.restype=ctypes.c_int
        observed=[f(k) for k in range(3 if case2 else 2)];assert observed==[(-56 if bad else 56)]*len(observed),(name,observed)
        reports.append({'profile':name,'observed':observed,'source_sha256':sha(cp.read_bytes()),'elf_sha256':sha(so.read_bytes()),'wrong_expected':bad})
    c=gen+base+mac+fixture+table+entry
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:run('generic128_'+name,c,flags)
    run('x86_O2',x86+base+mac+fixture+table+entry,['-O2'])
    generic16=c.replace(entry,'\n#define TEST_32BIT_DIV\n#define test_mul_u64_add_u64_div_u64_32bit mul_u64_add_u64_div_u64\n'+entry)
    for name,flags in [('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
        run('generic16_'+name,generic16,flags+['-Dtest_mul_u64_add_u64_div_u64','-DBITS_PER_ITER=16'],case2=True)
    run('generic128_wrong_expected',c,['-O2'],bad=True)
    for lib,want in zip(map(P.Path,sys.argv[2:4]),['fe30595f03a1aeed86210705fb56c80883e510a6c22e05904e5289d404d99861','0dcc463b1b5a68a3992dc604f438248f36d15838d5e873a1519c5624e23757ec']):
        assert sha(lib.read_bytes())==want
        for profile in ('scalar','linked'):
            c=native.replace('PROFILE',profile)+fixture+table+entry
            run(lib.name+'_'+profile,c,['-O2'],lib)
        run(lib.name+'_wrong_expected',c,['-O2'],lib,bad=True)
print(json.dumps({'original_test_blob':blob(source),'exact_table_sha256':sha(table.encode()),'exact_loop_sha256':sha(loop.encode()),'positive_profiles':sum(not p['wrong_expected'] for p in reports),'wrong_expected_profiles':sum(p['wrong_expected'] for p in reports),'results':reports,'scope':'Exact original numeric loop case 0 and 1, each validates 56 original comparisons. Timing, module, logging side effects excluded; case 2 executed in the exact original loop with forced original generic16 C (O2 and UBSan); HIA scalar/linked runs use cases 0/1 only, no false generic16 native backend claim. Native x86-64 ordinary host, not Linux production or kernel test module.'},indent=2,sort_keys=True))
