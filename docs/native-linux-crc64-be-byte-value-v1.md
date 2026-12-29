# Ordinary generic CRC64 supplied byte value

Pinned original Linux generic ECMA-182 table-generation and update slices are independently extracted and tested on a single synthetic local byte. Public trial ABI accepts exactly a u64 supplied seed and u8 supplied octet. The HIA code performs eight ordinary polynomial steps, returns u64, and needs no imports or actual buffer.

98,560 rows (257 boundary seeds crossed with every byte, plus 32,768 seeded random rows; 33,864 high-bit seeds) agree with original C O0/O2/fatal UBSan and independent GF(2) long division of a 72-bit dividend. Two native cold object/link builds match; 197,120 native and 295,680 original calls. Three compiled same-symbol changes (polynomial, tested high bit, byte-shift) each disagree on 4,080 of 4,096 control rows.

Source lock and actual receipt under compatibility/ and validation/; run tools/verify_linux_crc64_be_byte_value_v1.py with the exact ordinary compiler, original flat source paths, and empty build directory. This is generic polynomial math only, with no alternate device polynomial, architecture dispatch, buffer API, actual device, communication, permission or security decision, kernel integration, or production use. Linux replacement and boot remain HOLD.
