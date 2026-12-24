from pathlib import Path as P
here=P(__file__).resolve().parent;repo=here.parent.parent
old=repo/'validation/native-linux-ordinary-polynomial-cost-alternative-20261224'
def gen(name):
 s=(old/name).read_text();linked=name=='linked.hepta'
 a=s.index('block begin(');b=s.index('block sumcheck(',a)
 s=s[:a]+'''block begin(bi:readbuf,bo:mutbuf)
  value:i64 = call(bi) {"function":"poly_checked_scalar"}
  sentinel:i64 = const() {"value":-9223372036854775808}
  ambiguous:bool = compare.eq(value,sentinel)
  branch ambiguous fallback(bi,bo) fastwrite(bo,value)
block fastwrite(wo:mutbuf,wv:i64)
  bits:u64 = int.cast(wv) {"mode":"wrap"}
  offset:u64 = const() {"value":0}
  wrote:u32 = call(wo,offset,bits) {"function":"poly_write"}
  ret(offset)
block fallback(fi:readbuf,fo:mutbuf)
  okay:bool = call(fi) {"function":"poly_terms_valid"}
  branch okay sumcheck(fi,fo) arithmetic()
'''+s[b:]
 a=s.index('fn poly_sum_write(');b=s.index('fn poly_pair_mul_ok(',a)
 v=s[a:b].replace('fn poly_sum_write(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap)','fn poly_checked_scalar(input:readbuf) -> (i64) effects(read,trap)').replace('block start(input:readbuf,output:mutbuf)','block start(input:readbuf)')
 changes=[
 ('jump term(input,output,p,zero)','jump term(input,p,zero)'),
 ('block term(ti:readbuf,to:mutbuf,tp:','block term(ti:readbuf,tp:'),
 ('jump degrees(ti,to,tp,ts,deg,cv)','jump degrees(ti,tp,ts,deg,cv)'),
 ('block degrees(di:readbuf,do:mutbuf,dp:','block degrees(di:readbuf,dp:'),
 ('term_div(di,do,dp,ds,dv) step(di,do,dp,ds,dk,dv)','term_div(di,dp,ds,dv) check(di,dp,ds,dk,dv)'),
 ('block step(ei:readbuf,eo:mutbuf,ep:','block check(ei:readbuf,ep:'),
 ('  result:i64 = call(ev,ex,ed) {"function":"poly_frac_value"}','''  mvalid:bool = call(ev,ex,ed) {"function":"poly_pair_mul_ok"}
  acheck:bool = call(ev,ex,ed) {"function":"poly_pair_add_ok"}
  allowed:bool = bool.and(mvalid,acheck)
  branch allowed step(ei,ep,es,ek,ev,ex,ed) bad()
block step(si:readbuf,sp:u64,ss:i64,sk:u64,sv:i64,sx:i64,sd:i64)
  result:i64 = call(sv,sx,sd) {"function":"poly_frac_value"}'''),
 ('smaller:u64 = int.sub.wrap(ek,one)','smaller:u64 = int.sub.wrap(sk,one)'),
 ('jump degrees(ei,eo,ep,es,smaller,result)','jump degrees(si,sp,ss,smaller,result)'),
 ('block term_div(ri:readbuf,ro:mutbuf,rp:','block term_div(ri:readbuf,rp:'),
 ('jump add_term(ri,ro,rp,rs,rv,rest)','  rok:bool = call(rv,rest) {"function":"poly_div_ok"}\n  branch rok add_term(ri,rp,rs,rv,rest) bad()'),
 ('block add_term(ai:readbuf,ao:mutbuf,ap:','block add_term(ai:readbuf,ap:'),
 ('advance(ai,ao,ap,as,part)','advance(ai,ap,as,part)'),
 ('block advance(ni:readbuf,no:mutbuf,np:','block advance(ni:readbuf,np:'),
 ('final_div(ni,no,sum) term(ni,no,npnext,sum)','final_div(ni,sum) term(ni,npnext,sum)'),
 ('block final_div(fi:readbuf,fo:mutbuf,fs:','block final_div(fi:readbuf,fs:'),
 ('result_write(fo,fs,finalone) finish(fo,fs,divider)','result_value(fs,finalone) finish(fs,divider)'),
 ('block finish(xo:mutbuf,xs:i64,xd:i64)','block finish(xs:i64,xd:i64)'),
 ('result_write(xo,xs,xd)','result_value(xs,xd)'),
 ('block result_write(wo:mutbuf,ws:i64,wd:i64)','block result_value(ws:i64,wd:i64)'),
 ]
 for before,after in changes:assert before in v,before;v=v.replace(before,after)
 a2=v.index('  value_u:u64 = int.cast(value_i)');v=v[:a2]+'''  ret(value_i)
block bad()
  err:i64 = const() {"value":-9223372036854775808}
  ret(err)
end
'''
 s=s[:a]+v+s[a:];(here/name).write_text(s)
gen('candidate.hepta');gen('linked.hepta')
