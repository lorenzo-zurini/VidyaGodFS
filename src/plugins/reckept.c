/* reckept.c - record_kept (vgplugin.h) for the shared codecs whose records sit inside other plugins' records: the
 * deflate unit (deflate.h) and the LZ model's body (lzmodel.h). The record families' own helpers are in segrec.c,
 * vgseg.c, segs.c and xseg.c, beside the readers they share. */
#include "deflate.h"
#include "lzmodel.h"

uint64_t vgu_record_kept(const vg_reader *record, uint64_t rec_at, uint64_t n)
{
    unsigned char k;
    if (n == 0 || rec_at > record->size || n > record->size - rec_at || record->read(record->ctx, rec_at, &k, 1) != VG_OK)
        return UINT64_MAX;
    switch (k) {
    case VGU_FAMILY: case VGU_7ZX: case VGU_GOFL: case VGU_IZIP: case VGU_MSZIP: case VGU_MINIZ: case VGU_CFZ: case VGU_SEGZ: case VGU_ZFAR: case VGU_IZFW: case VGU_PK25: return 0;   /* (VGU_PK25, arc-zipgame ZIP 14: PKZIP 2.50's normal setting made exactly: its setting and sizes) */
      /* (VGU_SEGZ, arc-winrarzip: DotNetZip's segmented streams; VGU_ZFAR and VGU_IZFW, arc-zipgame: Far Cry's packer and Info-ZIP's with its own distance limit made exactly; VGU_CFZ, arc-zipmakers2: Cloudflare's zlib made exactly; VGU_7ZX, arc-7zdeflate: 7-Zip's Deflate made exactly; VGU_GOFL, arc-deflatezoo: Go's compress/flate made exactly; VGU_MINIZ, arc-zipmakers: miniz's tdefl made exactly: parameters and sizes) */
    case VGU_TOKENS: case VGU_MODEL: case VGU_7Z: return n;
    default: return UINT64_MAX;
    }
}

uint64_t lzm_record_kept(const unsigned char *body, size_t n)
{
    int fmt;
    uint64_t ops_n;
    return lzm_describe(body, n, &fmt, &ops_n, NULL) == 0 ? (uint64_t)n : UINT64_MAX;
}
