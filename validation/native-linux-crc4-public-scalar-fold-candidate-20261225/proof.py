#!/usr/bin/env python3
"""Independent finite GF(2) numeric equivalence, no data or operational CRC use."""
import hashlib,json,pathlib,re,struct,sys,random
P=0b10111;M=(1<<64)-1
def clmul(a,b):
 z=0
 while b:
  if b&1:z^=a
  a<<=1;b>>=1
 return z
def reduce(v,p):
 while v.bit_length()>=p.bit_length():v^=p<<(v.bit_length()-p.bit_length())
 return v
def bit_ref(c,x,bits):
 x&=(1<<bits)-1
 for i in range(((bits+3)&~3)-1,-1,-1):
  feedback=((c>>3)^ (x>>i))&1
  c=((c<<1)&15)^(7 if feedback else 0)
 return c
def fold_formula(c,x,bits):
 x&=(1<<bits)-1;pad=(bits+3)&~3
 for k in (7,14,28,56):x^=x>>k
 x&=127
 y=(x<<4)^(c<<(pad%7));y=(y^(y>>7))&127
 for k in (6,5,4):
  if y>=1<<k:y^=P<<(k-4)
 return y
def rows():
 # Exact original fixed values/order.
 rng=random.Random(20261224)
 old=[(c,x,bits,bit_ref(c,x,bits)) for c in range(16) for bits in range(64) for x in (0,1,M,0x123456789abcdef0,rng.getrandbits(64))]
 basis=[]
 for c in range(16):
  for bits in range(64):
   for x in (0,*[1<<k for k in range(64)]):
    w=bit_ref(c,x,bits);pad=(bits+3)&~3;masked=x&((1<<bits)-1)
    assert w==reduce((c<<pad)^(masked<<4),P)==fold_formula(c,x,bits)
    basis.append((c,x,bits,w))
 small=[(c,x,bits,bit_ref(c,x,bits)) for c in range(16) for bits in range(13) for x in range(1<<bits)]
 edge=[]
 for c in range(16):
  for bits in range(64):
   mask=(1<<bits)-1
   for x in (mask,(mask-1)&M,(mask+1)&M,M,0xaaaaaaaaaaaaaaaa,0x5555555555555555):edge.append((c,x,bits,bit_ref(c,x,bits)))
 for c,x,b,w in old+small+edge:assert fold_formula(c,x,b)==w
 return old,basis,small,edge
def main():
 import pathlib
 p=pathlib.Path(sys.argv[1]);raw=p.read_bytes()
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='8e83fbe60bdc9929983bcb7961f9d7f02946e08a'
 table_raw=raw[raw.index(b'static const uint8_t crc4_tab'):raw.index(b'/**\n * crc4 -')]
 table=[int(v,16) for v in re.findall(rb'0x([0-9a-f]+)',table_raw)]
 assert table==[reduce(i<<4,P) for i in range(16)]
 assert clmul(P,0b1011)==(1<<7)|1 and reduce(1<<7,P)==1
 # Independent long division for all 64 basis positions verifies xor-fold.
 for x in (0,*[1<<i for i in range(64)]):
  v=x
  for k in (7,14,28,56):v^=v>>k
  assert v&127==reduce(x,0b10000001)
 groups=rows();old,basis,small,edge=groups
 assert [len(g) for g in groups]==[5120,66560,131056,6144]
 old_digest=hashlib.sha256(b''.join(struct.pack('<BBQB',c,b,x,w) for c,x,b,w in old)).hexdigest()
 assert old_digest=='1336c88e8d5683aa7347df0ef5debdc89c8dd6d1b233c17b30db21528777fdc7'
 print(json.dumps({'scope':'Independent public CRC4 arithmetic only. All bits0..63 and seeds0..15, no original invalid input.','polynomial':P,'z7_plus_1_factor':0b1011,'exact_original_table_entries':16,'xor_fold_basis_checks':65,'all_bits_seed_x_basis_rows':len(basis),'exhaustive_bits_0_through_12_rows':len(small),'masked_edge_rows':len(edge),'original_rows':len(old),'original_CRC4_only_digest':old_digest,'total_rows':sum(map(len,groups)),'linearity':'For fixed bits and seed, mask, carryless xor-fold and polynomial remainder are GF(2)-linear in x; the complete basis plus zero proves the affine fixed-seed mapping. Every initial seed is separately enumerated. Bit-level feedback reference is independent of nibble table; long polynomial division checked on all basis/seed/bits.'},sort_keys=True,indent=2))
if __name__=='__main__':main()
