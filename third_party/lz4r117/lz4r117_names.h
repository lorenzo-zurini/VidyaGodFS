/* lz4r117_names.h - the vendored lz4 r117 (lz4.c: unchanged, BSD-2, LICENSE) under names of its own, so that it links
 * beside the other lz4s (r131 and 1.9.4 in third_party, the system's liblz4 the tests use): every symbol lz4.c defines
 * gets the prefix vglz117_. vg_lz4.c includes it before the file, and the code that calls it (src/plugins/vfs4a.c)
 * includes it first. Generated from `nm` of the object; a symbol the list missed would be a link clash, never a mix. */
#ifndef LZ4R117_NAMES_H
#define LZ4R117_NAMES_H
#define LZ4_compress vglz117_LZ4_compress
#define LZ4_compressBound vglz117_LZ4_compressBound
#define LZ4_compress_continue vglz117_LZ4_compress_continue
#define LZ4_compress_limitedOutput vglz117_LZ4_compress_limitedOutput
#define LZ4_compress_limitedOutput_continue vglz117_LZ4_compress_limitedOutput_continue
#define LZ4_compress_limitedOutput_withState vglz117_LZ4_compress_limitedOutput_withState
#define LZ4_compress_withState vglz117_LZ4_compress_withState
#define LZ4_create vglz117_LZ4_create
#define LZ4_decompress_fast vglz117_LZ4_decompress_fast
#define LZ4_decompress_fast_withPrefix64k vglz117_LZ4_decompress_fast_withPrefix64k
#define LZ4_decompress_safe vglz117_LZ4_decompress_safe
#define LZ4_decompress_safe_partial vglz117_LZ4_decompress_safe_partial
#define LZ4_decompress_safe_withPrefix64k vglz117_LZ4_decompress_safe_withPrefix64k
#define LZ4_free vglz117_LZ4_free
#define LZ4_resetStreamState vglz117_LZ4_resetStreamState
#define LZ4_sizeofState vglz117_LZ4_sizeofState
#define LZ4_sizeofStreamState vglz117_LZ4_sizeofStreamState
#define LZ4_slideInputBuffer vglz117_LZ4_slideInputBuffer
#define LZ4_uncompress vglz117_LZ4_uncompress
#define LZ4_uncompress_unknownOutputSize vglz117_LZ4_uncompress_unknownOutputSize
#endif
