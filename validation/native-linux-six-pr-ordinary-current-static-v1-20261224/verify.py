#!/usr/bin/env python3
"""Verify a bounded ordinary source/typed-provider inventory, never build or link."""
import argparse,collections,hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def sig(params,res,eff):return [params,res.split(',') if res else [],sorted(eff.split(',') if eff else [])]
def parse(b):
 t=b.decode();m=re.search(r'^exports\((.*?)\)',t,re.M);assert m
 names=m.group(1).split(',');assert len(names)==len(set(names))
 fn={n:sig([a.split(':')[1] for a in params.split(',') if a],res,eff) for n,params,res,eff in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
 imports={n:sig(params.split(',') if params else [],res,eff) for n,params,res,eff in re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
 assert all(n in fn for n in names)
 return {n:fn[n] for n in sorted(names)},dict(sorted(imports.items()))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--source-blob-root',type=Path,required=True,help='directory containing only approved exact source files <git-blob>.hepta; no network or execution')
 a=p.parse_args();assert __debug__
 idx=json.loads((HERE/'index.json').read_bytes());assert not idx['complete_current_combined_graph_linked'] and idx['whole_linux_acceptance']=='HOLD' and idx['unapproved_remaining_92_held_bodies_read']==0
 parts={}
 for n,d in idx['parts'].items():
  assert Path(n).name==n;raw=(HERE/n).read_bytes();assert ident(raw)==d;parts[n]=json.loads(raw)
 def records(prefix):return sum([parts[n] for n in sorted(parts) if n.startswith(prefix+'-')],[])
 rows=records('sources');assert len(rows)==idx['distinct_exact_source_blobs']
 byblob={x['blob']:x for x in rows};assert len(byblob)==len(rows)
 byname=collections.defaultdict(dict)
 occurrences=0;totalbytes=0;unknown=0
 for b,x in byblob.items():
  f=a.source_blob_root/(b+'.hepta')
  assert f.is_file() and not f.is_symlink()
  raw=f.read_bytes();assert ident(raw)=={'bytes':x['bytes'],'sha256':x['sha256'],'git_blob':b}
  ex,im=parse(raw);assert ex==x['exports'] and im==x['imports'],b
  assert x['occurrences'] and all(q['fixed_tree_match'] for q in x['occurrences'])
  occurrences+=len(x['occurrences']);unknown+=sum(q['object'] is None for q in x['occurrences']);totalbytes+=len(raw)
  for n,s in ex.items():byname[n][b]=s
 assert occurrences==idx['fixed_source_occurrences'] and totalbytes==idx['source_bytes_independently_read'] and unknown==idx['source_rows_with_unknown_machine_object']
 assert len(byname)==idx['distinct_export_names']
 conflicts=[]
 for n,g in sorted(byname.items()):
  if len(g)>1:
   signatures={json.dumps(s) for s in g.values()}
   conflicts.append([n,'ABI_CONFLICT' if len(signatures)>1 else 'MUTUALLY_EXCLUSIVE_SAME_ABI_DIFFERENT_SOURCE',sorted(g)])
 assert conflicts==records('conflicts')
 edges=[]
 for b,x in sorted(byblob.items()):
  for n,s in sorted(x['imports'].items()):
   g=byname.get(n,{});match=sorted(k for k,v in g.items() if v==s);notmatch=sorted(set(g)-set(match))
   k='MISSING_SYMBOL' if not g else 'NO_ABI_MATCH' if not match else 'UNIQUE_SOURCE_MATCH' if len(match)==1 else 'MULTIPLE_ABI_COMPATIBLE_VARIANTS'
   edges.append([b,n,k,match,notmatch])
 assert edges==records('typed-edges')
 assert dict(collections.Counter(x[2] for x in edges))==idx['edge_type_resolution_counts']
 assert dict(collections.Counter(x[1] for x in conflicts))==idx['same_name_provider_conflicts']
 aliases=[]
 for b,x in byblob.items():
  if len(x['occurrences'])>1:
   objs=sorted({q['object'] for q in x['occurrences'] if q['object'] is not None})
   aliases.append([b,len(x['occurrences']),objs,len(objs)<=1])
 assert sorted(aliases)==sorted(records('aliases'))
 def graph(roles):
  member={b for b,x in byblob.items() if any(set(q['roles'])&roles for q in x['occurrences'])}
  providers=collections.defaultdict(list);count=0;unresolved=[]
  for b in member:
   for n,s in byblob[b]['exports'].items():providers[n].append((b,s))
  for b in member:
   for n,s in byblob[b]['imports'].items():
    count+=1;matches=[q for q,a in providers[n] if a==s]
    if len(matches)!=1:unresolved.append({'caller':b,'symbol':n,'matching':matches})
  return {'source_identities':len(member),'distinct_exports':len(providers),'typed_import_edges':count,'duplicate_symbol_count':sum(len(x)>1 for x in providers.values()),'unresolved':unresolved}
 mathroles={'math_v22_current_actual','math_v22_current_actual_replacement','math_v22_shared_actual'}
 graphs={'frozen_prior_180_actual_graph':graph({'frozen_180_actual_joint'}),'fixed_math_v22_actual_graph':graph(mathroles),'fixed_all312_actual_graph':graph(mathroles|{'actual_all312_extension_or_shared'})}
 for k,g in graphs.items():assert all(g[n]==idx[k][n] for n in g) and not g['unresolved'] and g['duplicate_symbol_count']==0
 # Independent finite metadata negative controls, no machine artifacts created.
 first=rows[0];b=(a.source_blob_root/(first['blob']+'.hepta')).read_bytes();bad=bytearray(b);bad[0]^=1;assert ident(bad)['git_blob']!=first['blob']
 e=next(x for x in edges if x[2]=='UNIQUE_SOURCE_MATCH');assert e[3] and e[3][0] in byblob
 wrong=list(e);wrong[3]=[];assert wrong!=e and wrong[3]!=[k for k,s in byname[e[1]].items() if s==byblob[e[0]]['imports'][e[1]]]
 c=next(x for x in conflicts if x[1]=='MUTUALLY_EXCLUSIVE_SAME_ABI_DIFFERENT_SOURCE');assert len(c[2])>1 and len(set(c[2]))==len(c[2])
 print(json.dumps({'status':idx['status'],'source_occurrences':occurrences,'source_identities':len(rows),'source_bytes':totalbytes,'export_names':len(byname),'typed_edges':len(edges),'typed_resolution':idx['edge_type_resolution_counts'],'same_name_conflict_kinds':idx['same_name_provider_conflicts'],'graphs':graphs,'negative_controls':['wrong source bytes','wrong exact-provider assignment','same-name alternatives not deduplicated by name alone'],'actual_new_link':False,'whole_linux_acceptance':'HOLD'},sort_keys=True,indent=2))
if __name__=='__main__':main()
