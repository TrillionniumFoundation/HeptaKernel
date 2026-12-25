"""Exact original semantic/static validation with only no repeated timing after report write."""
import pathlib,hashlib,sys
p=pathlib.Path(sys.argv[1]);b=p.read_bytes();assert hashlib.sha256(b).hexdigest()=='09f1859d56e94057bdfd3cab56b3860602070a6d3e99d19eae84dab7360e1ec8'
old=b" (b/'semantic.json').write_text(json.dumps(semantic,sort_keys=True,indent=2)+'\\n')\n";assert b.count(old)==1
sys.stdout.buffer.write(b.replace(old,old+b' return  # Original semantic/static gate complete; timing intentionally not repeated.\n'))
