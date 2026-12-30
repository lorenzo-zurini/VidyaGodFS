/* z093.c - zlib 0.93's deflate, InstallShield 5's compressor (z093.h).
 *
 * InstallShield 5's data volumes (the _sys1.cab, _user1.cab and single-disc data1.cab of 1997 to 2000 that carry their
 * own header, and data volumes with a data1.hdr of the same era) compress each file as ONE raw deflate stream: the file
 * in pieces of 10240 bytes, each piece deflated with Z_FULL_FLUSH (an empty stored block ends it, the hash is cleared),
 * the last piece too, and the stream is never finished (no last block). How this was found, from the volumes alone:
 * every piece inflates on its own (no distance reaches into the piece before it) and ends with 00 00 FF FF; the first
 * piece of every file was made again by later zlibs, the later pieces were not; zlib 0.9 to 0.93 (zlib.net's fossils,
 * built and run) make every file of Shadow Warrior's and Oni's _SYS1.CAB bit for bit as one stream per file at level 6,
 * memLevel 8, windowBits 15, the default strategy, full flushes every 10240 bytes; zlib 0.94 and every later release do
 * not. What sets 0.93 apart (its source, read): the string at the input's end is inserted into the hash chains with
 * the bytes past the input (the window's stale or zero bytes), the hash is primed only at the stream's very start, and
 * the match search is not capped at the input's end, so a piece's last matches depend on the window as the pieces
 * before it left it: a piece is made again only by running the whole file's stream from its start.
 *
 * InstallShield 5's other layout, 2-byte-length chunks (each chunk its own finished stream: data1.cab of the same era with
 * a data1.hdr, Rollercoaster Tycoon's, Grand Theft Auto: London 1969's), is the same zlib 0.93 at level 6, memLevel 8: one
 * deflate state per file, each piece (10240 or 32768 bytes) deflated with Z_FINISH, then deflateReset, which keeps the
 * window's bytes. A file's last piece, shorter than the one before, reads that piece's bytes past its own end, so only
 * the whole file's run makes it (zlib 0.9 to 0.95, run with deflateReset between pieces, make every such chunk of those
 * volumes that no later zlib does; with the window cleared they do not).
 *
 * The code is zlib 0.93's, under the zlib licence (z093/LICENSE: Jean-loup Gailly and Mark Adler). The files in z093/ are
 * ALTERED copies of zlib 0.93's deflate.c, trees.c (as .inc, so the build does not compile them alone) and their headers;
 * each says so at its top, and every change is marked "VidyaGod:". They are compiled here, in one translation unit, with
 * every external name renamed (vgz093_...), so they never meet the system zlib the other plugins link.
 */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wold-style-definition"
#pragma GCC diagnostic ignored "-Wstrict-prototypes"
#pragma GCC diagnostic ignored "-Wmissing-prototypes"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wparentheses"
#pragma GCC diagnostic ignored "-Wpointer-sign"
#pragma GCC diagnostic ignored "-Wcast-qual"
#pragma GCC diagnostic ignored "-Wdiscarded-qualifiers"
#endif

#include <stdlib.h>
#include <string.h>

#define deflateInit vgz093_deflateInit
#define deflateInit2 vgz093_deflateInit2
#define deflate vgz093_deflate
#define deflateEnd vgz093_deflateEnd
#define deflateCopy vgz093_deflateCopy
#define deflateReset vgz093_deflateReset
#define ct_init vgz093_ct_init
#define ct_tally vgz093_ct_tally
#define ct_flush_block vgz093_ct_flush_block
#define ct_align vgz093_ct_align
#define ct_stored_block vgz093_ct_stored_block
#define zcalloc vgz093_zcalloc
#define zcfree vgz093_zcfree
#define z_errmsg vgz093_z_errmsg
#define z_error vgz093_z_error
#define adler32 vgz093_adler32
#define zlib_version vgz093_zlib_version
#define inflateInit vgz093_inflateInit
#define inflate vgz093_inflate
#define inflateEnd vgz093_inflateEnd
#define inflateInit2 vgz093_inflateInit2
#define inflateSync vgz093_inflateSync
#define inflateReset vgz093_inflateReset
#define compress vgz093_compress
#define uncompress vgz093_uncompress
#define crc32 vgz093_crc32
#define gzopen vgz093_gzopen
#define gzdopen vgz093_gzdopen
#define gzread vgz093_gzread
#define gzwrite vgz093_gzwrite
#define gzflush vgz093_gzflush
#define gzclose vgz093_gzclose
#define gzerror vgz093_gzerror

#include "z093/zutil.h"   /* (deflate.h has no include guard: trees.inc includes it) */

/* zutil.c's few definitions the deflate needs (the rest of zutil.c is not used) */
char *z_errmsg[] = { "stream end", "", "file error", "stream error", "data error", "insufficient memory", "buffer error", "" };
voidp zcalloc(voidp opaque, unsigned items, unsigned size) { (void)opaque; return calloc(items ? items : 1, size ? size : 1); }
void zcfree(voidp opaque, voidp ptr) { (void)opaque; free(ptr); }
/* (read_buf calls it for a zlib header's checksum only: a raw stream never does) */
uLong adler32(uLong adler, Byte *buf, uInt len)
{
    uLong a = adler & 0xffff, b = adler >> 16;
    while (len--) { a = (a + *buf++) % 65521; b = (b + a) % 65521; }
    return b << 16 | a;
}

#include "z093/trees.inc"
#include "z093/deflate.inc"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#include "z093.h"

#include <stdint.h>

struct z093 { z_stream z; };

z093 *z093_new(int level, int wbits, int memlevel, int strategy)
{
    if (level < 1 || level > 9 || wbits < 9 || wbits > 15 || memlevel < 1 || memlevel > 9 || strategy < 0 || strategy > 2) return NULL;
    z093 *h = calloc(1, sizeof *h);
    if (!h) return NULL;
    if (deflateInit2(&h->z, level, DEFLATED, -wbits, memlevel, strategy) != Z_OK) { free(h); return NULL; }
    return h;
}

void z093_free(z093 *h)
{
    if (!h) return;
    if (h->z.state) deflateEnd(&h->z);
    free(h);
}

size_t z093_size(const z093 *h)
{
    const deflate_state *s = (const deflate_state *)h->z.state;
    return sizeof *h + sizeof *s + (size_t)s->w_size * 2 + (size_t)s->w_size * sizeof(Pos) + (size_t)s->hash_size * sizeof(Pos) +
           (size_t)s->lit_bufsize * 2 * sizeof(ush);
}

/* (zlib 0.93's deflateCopy is "to be implemented": every buffer copied here, the pointers into them moved along) */
z093 *z093_dup(const z093 *h)
{
    const deflate_state *s = (const deflate_state *)h->z.state;
    z093 *d = calloc(1, sizeof *d);
    deflate_state *t = calloc(1, sizeof *t);
    if (!d || !t) { free(d); free(t); return NULL; }
    *t = *s;
    d->z = h->z;
    d->z.state = (struct internal_state *)t;
    t->strm = &d->z;
    t->window = malloc((size_t)s->w_size * 2);
    t->prev = malloc((size_t)s->w_size * sizeof(Pos));
    t->head = malloc((size_t)s->hash_size * sizeof(Pos));
    t->pending_buf = malloc((size_t)s->lit_bufsize * 2 * sizeof(ush));
    if (!t->window || !t->prev || !t->head || !t->pending_buf) {
        free(t->window); free(t->prev); free(t->head); free(t->pending_buf); free(t); free(d);
        return NULL;
    }
    memcpy(t->window, s->window, (size_t)s->w_size * 2);
    memcpy(t->prev, s->prev, (size_t)s->w_size * sizeof(Pos));
    memcpy(t->head, s->head, (size_t)s->hash_size * sizeof(Pos));
    memcpy(t->pending_buf, s->pending_buf, (size_t)s->lit_bufsize * 2 * sizeof(ush));
    t->pending_out = t->pending_buf + (s->pending_out - s->pending_buf);
    t->d_buf = (ush *)&t->pending_buf[t->lit_bufsize];
    t->l_buf = (uch *)&t->pending_buf[3 * t->lit_bufsize];
    /* the tree descriptors point at the state's own trees */
    t->l_desc.dyn_tree = t->dyn_ltree;
    t->d_desc.dyn_tree = t->dyn_dtree;
    t->bl_desc.dyn_tree = t->bl_tree;
    return d;
}

size_t z093_bound(size_t n) { return n + n / 8 + 1024; }

int z093_reset(z093 *h) { return deflateReset(&h->z) == Z_OK ? 0 : -1; }

long z093_put(z093 *h, const unsigned char *in, size_t n, int flush, unsigned char *out, size_t cap)
{
    static const unsigned char none[1] = { 0 };
    if (flush < Z093_NO_FLUSH || flush > Z093_FINISH || n > UINT32_MAX || cap < z093_bound(n) || cap > UINT32_MAX) return -1;
    h->z.next_in = (Byte *)(uintptr_t)(n ? in : none);
    h->z.avail_in = (uInt)n;
    h->z.next_out = out;
    h->z.avail_out = (uInt)cap;
    int r = deflate(&h->z, flush);
    /* one call: all its input taken and its output written (the room asked for never fills) */
    if ((r != Z_OK && r != Z_STREAM_END) || h->z.avail_in != 0 || h->z.avail_out == 0 || ((deflate_state *)h->z.state)->pending != 0) return -1;
    return (long)(cap - h->z.avail_out);
}
