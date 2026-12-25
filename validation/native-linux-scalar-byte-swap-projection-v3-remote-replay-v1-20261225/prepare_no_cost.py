"""Only omit prior timing and retain original LP64 C ELF identities for path-difference validation."""
import pathlib,hashlib,sys
p=pathlib.Path(sys.argv[1]);raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()=='ed7d600e72a94aa34bcdf569ddcfdea630e19ba78a2e1ea12fb15c4019b9c0bf'
old=b"   for pair in [('half_v2','projection_v3'),('canonical','projection_v3'),('C-generic','projection_v3'),('C-builtin','projection_v3')]:"
new=b'   for pair in ():';assert raw.count(old)==1;raw=raw.replace(old,new)
old=b'  guard=t/\'guard\';run(';new=b'  for n,so in ref.items():\n   (P(os.environ["SWAB_LP64_IDENTITY_DIR"])/f"{cold}-{n}.so").write_bytes(so.read_bytes())\n  guard=t/\'guard\';run(';assert raw.count(old)==1;raw=raw.replace(old,new)
sys.stdout.buffer.write(raw)
