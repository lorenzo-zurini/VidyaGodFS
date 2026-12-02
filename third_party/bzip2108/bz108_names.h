/* bz108_names.h - the vendored bzip2 1.0.8 (blocksort.c, huffman.c, crctable.c, randtable.c, compress.c, decompress.c,
 * bzlib.c: unchanged, BSD-style, LICENSE) under names of its own, so that it links beside another libbzip2 (the
 * system's): every symbol those files define, and bz_internal_error (which BZ_NO_STDIO asks its user for), gets the
 * prefix vgbz108_. The vg_*.c beside it include it before each file, and the code that calls them (src/plugins/bzip2.c)
 * includes it first. Generated from `nm` of the seven objects (built with BZ_NO_STDIO); a symbol the list missed would be
 * a link clash, never a silent mix. */
#ifndef BZ108_NAMES_H
#define BZ108_NAMES_H
#define BZ_NO_STDIO 1
#define BZ2_blockSort vgbz108_BZ2_blockSort
#define BZ2_bsInitWrite vgbz108_BZ2_bsInitWrite
#define BZ2_bzBuffToBuffCompress vgbz108_BZ2_bzBuffToBuffCompress
#define BZ2_bzBuffToBuffDecompress vgbz108_BZ2_bzBuffToBuffDecompress
#define BZ2_bzCompress vgbz108_BZ2_bzCompress
#define BZ2_bzCompressEnd vgbz108_BZ2_bzCompressEnd
#define BZ2_bzCompressInit vgbz108_BZ2_bzCompressInit
#define BZ2_bzDecompress vgbz108_BZ2_bzDecompress
#define BZ2_bzDecompressEnd vgbz108_BZ2_bzDecompressEnd
#define BZ2_bzDecompressInit vgbz108_BZ2_bzDecompressInit
#define BZ2_bzlibVersion vgbz108_BZ2_bzlibVersion
#define BZ2_compressBlock vgbz108_BZ2_compressBlock
#define BZ2_crc32Table vgbz108_BZ2_crc32Table
#define BZ2_decompress vgbz108_BZ2_decompress
#define BZ2_hbAssignCodes vgbz108_BZ2_hbAssignCodes
#define BZ2_hbCreateDecodeTables vgbz108_BZ2_hbCreateDecodeTables
#define BZ2_hbMakeCodeLengths vgbz108_BZ2_hbMakeCodeLengths
#define BZ2_indexIntoF vgbz108_BZ2_indexIntoF
#define BZ2_rNums vgbz108_BZ2_rNums
#define bz_internal_error vgbz108_bz_internal_error
#endif
