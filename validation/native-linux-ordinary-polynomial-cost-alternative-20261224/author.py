from pathlib import Path as P
here=P(__file__).resolve().parent;repo=here.parent.parent
old=repo/'validation/native-linux-polynomial-buffer-stack-candidate-20261224'
def gen(name):
 s=(old/name).read_text();linked=name=='linked.hepta'
 a=s.index('block sumcheck(');b=s.index('block malformed()',a)
 s=s[:a]+'''block sumcheck(si:readbuf,so:mutbuf)
  status:u64 = call(si,so) {"function":"poly_sum_write"}
  ret(status)
'''+s[b:]
 a=s.index('fn poly_validate(');b=s.index('fn poly_eval(',a);c=s.index('fn poly_pair_mul_ok(',b)
 v=s[a:b].replace('fn poly_validate(input:readbuf) -> (bool) effects(read,trap)','fn poly_sum_write(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap)').replace('block start(input:readbuf)','block start(input:readbuf,output:mutbuf)')
 # Carry private output descriptor through only the sum route, not the
 # deep strict term-domain route; never write until every check passes.
 changes=[
 ('jump term(input,p,zero)','jump term(input,output,p,zero)'),
 ('block term(ti:readbuf,tp:','block term(ti:readbuf,to:mutbuf,tp:'),
 ('jump degrees(ti,tp,ts,deg,cv)','jump degrees(ti,to,tp,ts,deg,cv)'),
 ('block degrees(di:readbuf,dp:','block degrees(di:readbuf,do:mutbuf,dp:'),
 ('term_div(di,dp,ds,dv) step(di,dp,ds,dk,dv)','term_div(di,do,dp,ds,dv) step(di,do,dp,ds,dk,dv)'),
 ('block step(ei:readbuf,ep:','block step(ei:readbuf,eo:mutbuf,ep:'),
 ('jump degrees(ei,ep,es,smaller,result)','jump degrees(ei,eo,ep,es,smaller,result)'),
 ('block term_div(ri:readbuf,rp:','block term_div(ri:readbuf,ro:mutbuf,rp:'),
 ('jump add_term(ri,rp,rs,rv,rest)','jump add_term(ri,ro,rp,rs,rv,rest)'),
 ('block add_term(ai:readbuf,ap:','block add_term(ai:readbuf,ao:mutbuf,ap:'),
 ('advance(ai,ap,as,part)','advance(ai,ao,ap,as,part)'),
 ('block advance(ni:readbuf,np:','block advance(ni:readbuf,no:mutbuf,np:'),
 ('final_div(ni,sum) term(ni,npnext,sum)','final_div(ni,no,sum) term(ni,no,npnext,sum)'),
 ('block final_div(fi:readbuf,fs:','block final_div(fi:readbuf,fo:mutbuf,fs:'),
 ]
 for before,after in changes:assert before in v;v=v.replace(before,after)
 a2=v.index('  branch empty yes() finish');v=v[:a2]+'''  finalone:i64 = const() {"value":1}
  branch empty result_write(fo,fs,finalone) finish(fo,fs,divider)
block finish(xo:mutbuf,xs:i64,xd:i64)
  allowed_final:bool = call(xs,xd) {"function":"poly_div_ok"}
  branch allowed_final result_write(xo,xs,xd) bad()
block result_write(wo:mutbuf,ws:i64,wd:i64)
'''+('  value_i:i64 = call(ws,wd) {"function":"native_linux_div64_s64_scalar_v1"}\n' if linked else '  value_i:i64 = int.div.checked(ws,wd)\n')+'''  value_u:u64 = int.cast(value_i) {"mode":"wrap"}
  offset:u64 = const() {"value":0}
  wrote:u32 = call(wo,offset,value_u) {"function":"poly_write"}
  ret(offset)
block bad()
  err:u64 = const() {"value":18446744073709551582}
  ret(err)
end
'''
 s=s[:a]+v+s[c:]
 (here/name).write_text(s)
gen('candidate.hepta');gen('linked.hepta')
