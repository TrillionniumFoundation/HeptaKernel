// Original isolated numeric C do_data adapter; caller-owned scratch contains only initial parameters.
U64 native_linux_842_literal_data_supplied_v1(const void*in,U64 il,void*out,U64 ol,void*scratch,U64 sl){
 if(il!=16||ol!=8||sl!=8)return (U64)1<<63;
 const U8 *s=(const U8*)scratch;U32 m=(U32)s[0]|((U32)s[1]<<8)|((U32)s[2]<<16)|((U32)s[3]<<24);
 if(s[0]==0||s[1]>7||s[2]>8||s[3]>8||s[4]||s[5]||s[6]||s[7])return (U64)1<<63;
 struct sw842_param param={.in=(U8*)in,.ilen=(m>>16)&255,.bit=(m>>8)&255,.out=(U8*)out,.olen=(m>>24)&255};
 int status=do_data(&param,(U8)m);
 return (U8)status|((U64)(param.in-(U8*)in)<<8)|((U64)param.bit<<16)|((U64)param.ilen<<24)|((U64)(param.out-(U8*)out)<<32)|((U64)param.olen<<40);
}
