#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Metadata only: classify exact header-only observations vs original config receipts."""
import argparse,hashlib,json,pathlib,re
P=pathlib.Path
HEAD='3615829ba05c6e4ee717e147766ed9ff97ec1c88'
PIN='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
STOCK_DIRS={'arm':'cross_r2_arm','mips':'cross2_r3_mips','powerpc':'cross2_r3_powerpc','s390':'cross2_r3_s390','loongarch':'cross2_r3_loongarch','um':'cross5_r1_um'}
KEYS=['CONFIG_64BIT','CONFIG_32BIT','CONFIG_CPU_BIG_ENDIAN','CONFIG_CPU_LITTLE_ENDIAN','CONFIG_COMPAT','CONFIG_MIPS32_O32','CONFIG_MIPS32_N32','CONFIG_AEABI','CONFIG_OABI_COMPAT','CONFIG_ARM_THUMB','CONFIG_THUMB2_KERNEL','CONFIG_X86_X32_ABI','CONFIG_X86_32','CONFIG_X86_64','CONFIG_PPC32','CONFIG_PPC64','CONFIG_UML']
LABELS={'loongarch32':'loongarch','mips_n32':'mips','mips_o32':'mips','mips_n32_be':'mips','mips_n64_be':'mips','mips_o32_be':'mips','arm_oabi_header':'arm','arm_thumb_eabi_header':'arm','powerpc32_le':'powerpc','s39031_header':'s390','um_x32_header':'um'}
# Interpretation is narrowly scoped to the pinned receipts. Existing related
# configurations are not additional ABI-specific kernel configs.
CLASS={
 'loongarch32':('HEADER_ONLY_EXPLICIT_CPU_FLAG_REJECTED','GCC32 flags and explicit LLVM la32r rejected; separate generic LLVM32 header result only; stock original config rows are 64-bit.'),
 'mips_n32':('HEADER_ONLY_EXISTING_EXPLICIT_KERNEL_COMPAT_CONTEXT','Already counted explicit MIPS64LE loongson3_defconfig has CONFIG_MIPS32_N32=y; this is existing 64-bit kernel context, not an independent N32 kernel configuration.'),
 'mips_o32':('HEADER_ONLY_EXISTING_STOCK_AND_COMPAT_CONTEXT','Stock MIPS 32-bit LE defconfig exists and explicit MIPS64LE has CONFIG_MIPS32_O32=y; neither proves a separate O32-specific config receipt tied to this probe.'),
 'mips_n32_be':('HEADER_ONLY_NO_MATCHING_INDEPENDENT_KERNEL_CONFIG','Big-endian N32 header observation, no 64-bit BE MIPS Kconfig pair in qualified roster; LE compat context is not BE.'),
 'mips_n64_be':('HEADER_ONLY_NO_MATCHING_INDEPENDENT_KERNEL_CONFIG','Big-endian N64 header observation, no named or stock exact 64-bit BE MIPS Kconfig pair in roster.'),
 'mips_o32_be':('HEADER_ONLY_EXISTING_STOCK_CONTEXT','MIPS 32-bit BE allnoconfig/allmodconfig already exist. Header result not independently joined to new Kconfig; no new stack row.'),
 'arm_oabi_header':('HEADER_ONLY_NO_OABI_KERNEL_CONFIG_JOIN','Locked ARM configs use AEABI, no active OABI_COMPAT value observed. OABI header probe does not establish original OABI kernel configuration.'),
 'arm_thumb_eabi_header':('HEADER_ONLY_EXISTING_STOCK_CONTEXT','Locked ARM stock configs have AEABI/ARM_THUMB=y; one THUMB2_KERNEL=y. Existing stock context, user-target Thumb flags do not identify a new Kconfig pair.'),
 'powerpc32_le':('HEADER_ONLY_NO_MATCHING_INDEPENDENT_KERNEL_CONFIG','Stock PPC LE defconfig is 64-bit; 32-bit named/stock rows are BE. Header probe not 32-bit LE kernel config.'),
 's39031_header':('HEADER_ONLY_NO_MATCHING_INDEPENDENT_KERNEL_CONFIG','All locked s390 stock kernel configs 64-bit BE; -m31 target header does not create separate 31-bit kernel configuration.'),
 'um_x32_header':('HEADER_ONLY_NO_X32_KERNEL_CONFIG_JOIN','UML stock 32/64 configs and named i386 are existing. x32 header uses -mx32; no independent x32 UML kernel Kconfig pair or explicit X86_X32_ABI selection established.')}
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def parse_config(x):
 out={}
 for line in x.decode().splitlines():
  m=re.fullmatch(r'(CONFIG_[^=]+)=(.*)',line);n=re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set',line)
  if m:k,v=m.groups()
  elif n:k,v=n[1],'n'
  else:continue
  assert k not in out;out[k]=v
 return out
def config_pair(root,passes):
 out=[];raw=[];maps=[]
 for phase,r in zip(('initial','cold'),passes):
  x=(root/phase/'.config').read_bytes();z=(root/phase/'include/config/auto.conf').read_bytes()
  assert sha(x)==r['config_sha256'] and sha(z)==r['auto_conf_sha256']
  m=parse_config(x);auto=parse_config(z)
  assert all((m[k] if m.get(k) not in (None,'n') else None)==auto.get(k) for k in KEYS)
  raw.append((x,z));maps.append(m);out.append(dict(phase=phase,config_sha256=sha(x),auto_conf_sha256=sha(z)))
 assert raw[0]==raw[1]
 return out,{k:maps[0].get(k) for k in KEYS}
def main():
 p=argparse.ArgumentParser()
 for n in ('lock','remote-root','local-root','report'):p.add_argument('--'+n,type=P,required=True)
 a=p.parse_args();lock=json.loads(a.lock.read_bytes());assert lock['fixed_head']==HEAD and lock['linux_commit']==PIN
 records={};jr={}
 for e in lock['paths']:
  x=(a.remote_root/e['path']).read_bytes();assert (len(x),sha(x),blob(x))==(e['bytes'],e['sha256'],e['blob']);records[e['path']]=e;jr[e['path']]=json.loads(x)
 def report(n):return jr['validation/'+n+'-20261224/report.json']
 def summary(n):return jr['validation/linux-kconfig-evaluated-'+n+'-20261224/summary.json']
 assert jr['compatibility/linux-source-lock.json']['linux']['commit']==PIN
 union=report('linux-kconfig-evaluated-inventory-r7');assert union['linux_commit']==PIN and union['named_profile_count']==6 and not union['inventory_complete']
 named={}
 for label,sh in union['named_receipt_sha256'].items():
  path='validation/linux-kconfig-explicit-'+label+'-20261224/report.json';assert records[path]['sha256']==sh;named[label]=jr[path]
 extras=[dict(arch=r['arch'],profile=r['profile'],dependencies_sha256=r['dependencies_sha256']) for r in union['profiles'] if r['profile'] not in ('defconfig','allnoconfig','allmodconfig')];assert len(extras)==6
 stock=[]
 for n in ('arm','cross2','um'):
  j=summary(n);assert j['linux_commit']==PIN and not j['inventory_complete']
  for r in j['profiles']:
   arch=r['arch'];profile=r['profile']
   if arch not in STOCK_DIRS:continue
   assert r['cold_raw_outputs_equal']
   b=a.local_root/STOCK_DIRS[arch]/arch/profile;pair,values=config_pair(b,[r,r]);stock.append(dict(arch=arch,profile=profile,bits=r['resolved_bits'],endian=r['resolved_endian'],summary=n,config_pair=pair,values=values))
 assert len(stock)==18
 # The already counted explicit MIPS64LE config is directly relevant to
 # O32/N32 user ABI support; it remains a single previously counted row.
 r=named['mips64'];pair,vals=config_pair(a.local_root/'mips64-explicit-replay-r2',r['passes'])
 assert vals['CONFIG_64BIT']=='y' and vals['CONFIG_CPU_LITTLE_ENDIAN']=='y' and vals['CONFIG_MIPS32_N32']=='y' and vals['CONFIG_MIPS32_O32']=='y'
 mipscontext=dict(profile='mips64le_loongson3_defconfig_already_counted',bits=64,endian='little',config_pair=pair,values=vals)
 # Ensure interpretations agree with pinned original evidence.
 def st(arch):return [x for x in stock if x['arch']==arch]
 assert all(s['bits']==64 for s in st('s390')+st('loongarch'))
 assert {(s['bits'],s['endian']) for s in st('mips')}=={(32,'little'),(32,'big')}
 assert {(s['bits'],s['endian']) for s in st('powerpc')}=={(64,'little'),(64,'big'),(32,'big')}
 assert all(s['values']['CONFIG_AEABI']=='y' and s['values']['CONFIG_ARM_THUMB']=='y' and s['values']['CONFIG_OABI_COMPAT'] in (None,'n') for s in st('arm'))
 assert any(s['values']['CONFIG_THUMB2_KERNEL']=='y' for s in st('arm'))
 assert all(s['values']['CONFIG_X86_X32_ABI'] in (None,'n') for s in st('um'))
 alt=report('linux-uapi-syscall-alternate-profiles');reuse=report('linux-uapi-syscall-reused-target-headers');loong=report('linux-uapi-syscall-loongarch32-llvm-header')
 rows_a={r['profile']:r for r in alt['new_profiles']};rows_r={r['profile']:r for r in reuse['additional_target_profiles']}
 out=[]
 for label,arch in LABELS.items():
  if label=='loongarch32':
   j=loong;identity=j['original_report_sha256'];dirname='syscall-alt-loongarch32-r1';scope=j['status'];parent_report='linux-uapi-syscall-loongarch32-llvm-header';flags=None;context={'GCC32_actual_flag_rejection':j['GCC32_actual_flag_rejection'],'LLVM32_explicit_la32r_actual_flag_rejection':j['LLVM32_explicit_la32r_actual_flag_rejection']}
  else:
   in_alt=label in rows_a;r=(rows_a if in_alt else rows_r)[label];j=alt if in_alt else reuse;identity=r['original_profile_receipt_identity'];dirname=('syscall-alt-r1-' if in_alt else 'syscall-reused-r1-')+label;scope=r['status'];parent_report='linux-uapi-syscall-alternate-profiles' if in_alt else 'linux-uapi-syscall-reused-target-headers';flags=r.get('target_flags',r.get('actual_target_flags'));context={'comparison_profile':r.get('comparison_profile')}
  assert j['target_executed'] is False
  d=a.local_root/dirname;x=(d/'report.json').read_bytes();assert sha(x)==identity;raw=json.loads(x);assert raw['linux_commit']==PIN and raw['target_executed'] is False and raw['cold_raw_outputs_equal']
  def config_keys(v):
   if isinstance(v,dict):return [k for k in v if re.search(r'(^|_)config(_sha|_file|_path|_identity|$)',k.lower())]+[y for k,z in v.items() if k!='values' for y in config_keys(z)]
   if isinstance(v,list):return [y for z in v for y in config_keys(z)]
   return []
  ck=config_keys(raw);assert not ck,ck
  candidates=[p.relative_to(d).as_posix() for p in d.rglob('.config')]+[p.relative_to(d).as_posix() for p in d.rglob('auto.conf')]
  assert not candidates
  cat,note=CLASS[label]
  if label in ('mips_o32','mips_n32'):context['already_counted_explicit_context']='mips64le_loongson3_defconfig_already_counted'
  out.append(dict(profile=label,arch=arch,status=cat,reason=note,remote_observation_report=parent_report,remote_header_status=scope,original_header_report_sha256=sha(x),original_header_report_git_blob=blob(x),original_header_report_relative=dirname+'/report.json',actual_target_flags=flags,context=context,config_named_in_original_header_receipt=False,local_header_probe_config_file_count=0,new_independent_config=False,source_derived_task_bytes=None,actual_usable_stack_bytes=None,related_stock_profile_ids=[s['arch']+'/'+s['profile'] for s in st(arch)]))
 observed=report('linux-kconfig-observed-architecture-inventory');held=[r['arch']+'/'+r['profile'] for r in observed['held_original_profiles']]
 result=dict(status='ELEVEN_HEADER_ONLY_RESIDUALS_CLASSIFIED_NO_NEW_INDEPENDENT_CONFIG',fixed_head=HEAD,linux_commit=PIN,exact_remote_paths_verified=len(records),source_lock_verified=True,r7_named_profile_count=union['named_profile_count'],r7_evaluated_profile_count=union['counts']['evaluated_profiles'],r7_prior_historical_profile_count=union['prior_historical_profile_count'],r7_named_configs=extras,other_original_target_holds=held,other_hold_scope='Original Hexagon/Xtensa separately held; no new claim or arithmetic from their configs',context_stock_pairs_verified=len(stock),already_counted_explicit_context=mipscontext,context_stock_profiles=stock,rows=out,residual_count=len(out),new_independent_configs=0,new_stack_rows=0,missing_local_header_report_count=0,unverified_new_stack_values=11,scope='Read-only metadata; prior stock and already-counted explicit configurations are contextual only. Header ABI target evidence is not a unique kernel configuration. No execution, Kconfig evaluation, compile, boot, stack admission or default/guard change.',inventory_complete=False,full_rewrite_complete=False)
 a.report.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps([(r['profile'],r['status']) for r in out]))
if __name__=='__main__':main()
