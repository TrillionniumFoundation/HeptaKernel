// Same ordinary bounded copied-value ABI; original C is actual x64 LE only.
U64 native_linux_lz4_count_supplied_values_v1(const void*a,U64 al,const void*b,U64 bl,U64 n,U64 profile){
 if(n>4096||profile>3||al<n||bl<n)return (U64)1<<63;
 if(!n)return 0;
 return LZ4_count((const BYTE*)a,(const BYTE*)b,(const BYTE*)a+n);
}
