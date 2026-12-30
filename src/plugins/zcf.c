/* zcf.c - Cloudflare's zlib deflate made exact (zcf.h): the fork's deflate.c, trees.c and zutil.c (the .inc files in zcf/, ALTERED
 * copies, every change marked "VidyaGod:" and listed below) compiled here in one translation unit with every external name
 * renamed, so they never meet the system zlib the other plugins link (adler32 and crc32, which only the zlib and gzip
 * wrappers call, are the system zlib's: raw streams never call them).
 *
 * HOW IT WAS FOUND (arc-zipmakers2, 30 December). fastutil 8.5.15's jar (Bnd under JDK 21.0.2, "Oracle Corporation";
 * 12,901 deflated members, 2024) is no zlib or zlib-ng stream; built as oracles in scratch, Cloudflare's fork (branch
 * gcc.amd64, configured with SSE 4.2) at level 6 makes 12,841 of them, and 12,901 when longest_match's nice length is not
 * cut to the lookahead and one deflater is reused from member to member (deflateReset, as java.util.zip does), so a
 * member's last matches compare the bytes the members before left past its end. fastutil 8.5.18's jar (JDK 24.0.1): 12,979
 * of 12,981 so (two members differ mid-stream; not explained).
 *
 * THE CHANGES (each marked in the .inc files): the hash in software (vg_crc32c: the CRC-32C the x86-64 and ARMv8 builds
 * take from an instruction; the fork's generic build hashes otherwise), the unaligned loads as little-endian byte loads
 * (vg_ld32, vg_ld64), __builtin_ctzll for the 64-bit compare, the table slide's saturating subtract in plain C (the SSE2 and
 * NEON builds'; the generic build does not slide them), vg_nocap, no gz functions, and (here) the window image given at
 * the start. Nothing else of the fork is changed; trees.c is the fork's (its 64-bit bit buffer writes zlib's bytes).
 *
 * The code is zlib's and Cloudflare's, under the zlib licence (zcf/LICENSE: Jean-loup Gailly and Mark Adler; Cloudflare's
 * changes under the same licence).
 */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif

#define NO_GZIP
#define deflateInit_ vgzcf_deflateInit_
#define deflateInit2_ vgzcf_deflateInit2_
#define deflateSetDictionary vgzcf_deflateSetDictionary
#define deflateGetDictionary vgzcf_deflateGetDictionary
#define deflateResetKeep vgzcf_deflateResetKeep
#define deflateReset vgzcf_deflateReset
#define deflateSetHeader vgzcf_deflateSetHeader
#define deflatePending vgzcf_deflatePending
#define deflateUsed vgzcf_deflateUsed
#define deflatePrime vgzcf_deflatePrime
#define deflateParams vgzcf_deflateParams
#define deflateTune vgzcf_deflateTune
#define deflateBound vgzcf_deflateBound
#define deflateBound_z vgzcf_deflateBound_z
#define deflate vgzcf_zdeflate
#define deflateEnd vgzcf_deflateEnd
#define deflateCopy vgzcf_deflateCopy
#define deflate_copyright vgzcf_deflate_copyright
#define _tr_init vgzcf_tr_init
#define _tr_stored_block vgzcf_tr_stored_block
#define _tr_flush_bits vgzcf_tr_flush_bits
#define _tr_align vgzcf_tr_align
#define _tr_flush_block vgzcf_tr_flush_block
#define _tr_tally vgzcf_tr_tally
#define _dist_code vgzcf_dist_code
#define _length_code vgzcf_length_code
#define zlibVersion vgzcf_zlibVersion
#define zlibCompileFlags vgzcf_zlibCompileFlags
#define zError vgzcf_zError
#define z_errmsg vgzcf_z_errmsg
#define zcalloc vgzcf_zcalloc
#define zcfree vgzcf_zcfree

#define z_verbose vgzcf_z_verbose
#define z_error vgzcf_z_error
#define gen_trees_header vgzcf_gen_trees_header

#include "zcf/zutil.inc"
#include "zcf/trees.inc"
#include "zcf/deflate.inc"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#include "zcf.h"

struct vgzcf { z_stream z; };

vgzcf *vgzcf_new(int level, int wbits, int memlevel, int strategy, int nocap, const uint8_t *window)
{
    if (level < 1 || level > 9 || wbits < 9 || wbits > 15 || memlevel < 1 || memlevel > 9 || strategy < 0 || strategy > 4) return NULL;
    vg_crc32c_init();
    vgzcf *h = calloc(1, sizeof *h);
    if (!h) return NULL;
    if (deflateInit2(&h->z, level, Z_DEFLATED, -wbits, memlevel, strategy) != Z_OK) { free(h); return NULL; }
    deflate_state *s = (deflate_state *)h->z.state;
    s->vg_nocap = nocap ? 1 : 0;
    /* the window as a reused deflater holds it (zeros where nothing was ever written: zlib's high water zeroing gives
     * exactly those bytes, and is then never needed) */
    zmemzero(s->window, (uInt)s->window_size);
    if (window) zmemcpy(s->window, window, (uInt)(s->window_size < VGZCF_WINDOW ? s->window_size : VGZCF_WINDOW));
    s->high_water = s->window_size;
    return h;
}

int vgzcf_deflate(vgzcf *h, const unsigned char **in, unsigned *in_n, unsigned char **out, unsigned *out_n, int flush)
{
    h->z.next_in = (Bytef *)(uintptr_t)*in;
    h->z.avail_in = *in_n;
    h->z.next_out = *out;
    h->z.avail_out = *out_n;
    int rc = deflate(&h->z, flush);
    *in = h->z.next_in;
    *in_n = h->z.avail_in;
    *out = h->z.next_out;
    *out_n = h->z.avail_out;
    return rc;
}

const uint8_t *vgzcf_window(const vgzcf *h) { return ((const deflate_state *)h->z.state)->window; }

vgzcf *vgzcf_copy(const vgzcf *h)
{
    vgzcf *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    if (deflateCopy(&c->z, (z_streamp)(uintptr_t)&h->z) != Z_OK) { free(c); return NULL; }
    return c;
}

void vgzcf_free(vgzcf *h)
{
    if (!h) return;
    deflateEnd(&h->z);
    free(h);
}

/* ---- the streaming encoder: content pulled 64 KiB at a time (the fork's output does not depend on how its input is cut,
 * as zlib's: checked on both fastutil jars with pieces of 512 to 65536 bytes), Z_FINISH once the last byte is given ---- */
#define ZCF_IN 65536u
#define ZCF_OUT 65536u
struct vgzcf_enc {
    vgzcf *h;
    vgzcf_pull_fn pull;
    void *ctx;
    uint64_t content_n, pulled, out_pos;
    unsigned char in[ZCF_IN], out[ZCF_OUT];
    const unsigned char *inp;
    unsigned in_n;
    int done;
};
struct vgzcf_snap { vgzcf *h; uint64_t content_n, pulled, out_pos; int done; };

vgzcf_enc *vgzcf_enc_new(const vgzcf_params *p, uint64_t content_n, const uint8_t *window, vgzcf_pull_fn pull, void *ctx)
{
    if (!p || p->nocap > 1) return NULL;
    vgzcf_enc *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (!(e->h = vgzcf_new((int)p->level, (int)p->wbits, (int)p->memlevel, (int)p->strategy, (int)p->nocap, window))) { free(e); return NULL; }
    e->pull = pull; e->ctx = ctx; e->content_n = content_n;
    return e;
}

void vgzcf_enc_free(vgzcf_enc *e) { if (e) { vgzcf_free(e->h); free(e); } }

int vgzcf_enc_more(vgzcf_enc *e, const uint8_t **out, size_t *n)
{
    *out = e->out; *n = 0;
    if (e->done) return 0;
    if (e->in_n == 0 && e->pulled < e->content_n) {
        size_t k = e->content_n - e->pulled < ZCF_IN ? (size_t)(e->content_n - e->pulled) : ZCF_IN;
        if (e->pull(e->ctx, e->in, k) != 0) return -1;
        e->pulled += k; e->inp = e->in; e->in_n = (unsigned)k;
    }
    unsigned char *op = e->out;
    unsigned on = ZCF_OUT;
    const int finish = e->pulled == e->content_n;
    int rc = vgzcf_deflate(e->h, &e->inp, &e->in_n, &op, &on, finish ? Z_FINISH : Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) return -1;
    if (rc == Z_STREAM_END) e->done = 1;
    *n = ZCF_OUT - on;
    e->out_pos += *n;
    return 1;
}

vgzcf_snap *vgzcf_save(const vgzcf_enc *e)
{
    if (e->in_n) return NULL;
    vgzcf_snap *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    if (!(s->h = vgzcf_copy(e->h))) { free(s); return NULL; }
    s->content_n = e->content_n; s->pulled = e->pulled; s->out_pos = e->out_pos; s->done = e->done;
    return s;
}
void vgzcf_snap_free(vgzcf_snap *s) { if (s) { vgzcf_free(s->h); free(s); } }
uint64_t vgzcf_snap_out_pos(const vgzcf_snap *s) { return s->out_pos; }
uint64_t vgzcf_snap_pull_from(const vgzcf_snap *s) { return s->pulled; }
vgzcf_enc *vgzcf_restore(const vgzcf_snap *s, vgzcf_pull_fn pull, void *ctx)
{
    vgzcf_enc *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (!(e->h = vgzcf_copy(s->h))) { free(e); return NULL; }
    e->pull = pull; e->ctx = ctx; e->content_n = s->content_n; e->pulled = s->pulled; e->out_pos = s->out_pos; e->done = s->done;
    return e;
}
