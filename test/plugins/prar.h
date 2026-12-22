/* prar.h - what the RAR plugin's tests share (test_rar.c): RAR4 and RAR5 archives and volume sets built here, block by
 * block with their CRCs, and real files (or sets of volumes) coded while streaming: the container read from disk in
 * pieces, the content written to a file in $TMPDIR, the container made again in pieces and compared with the original. */
#ifndef PRAR_H
#define PRAR_H

#include "psimple.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

/* ---- RAR4 blocks ----------------------------------------------------------------------------------------------------- */

static inline void r4_marker(ptest_buf *b) { b_put(b, "Rar!\x1a\x07\x00", 7); }

/* a block: type, flags, the header's bytes after the 7-byte base (h, hn), then data (d, dn) */
static inline void r4_block(ptest_buf *b, unsigned type, unsigned flags, const unsigned char *h, size_t hn, const void *d, size_t dn)
{
    unsigned char *x = malloc(7 + hn);
    x[2] = (unsigned char)type; x[3] = flags & 255; x[4] = (unsigned char)(flags >> 8);
    x[5] = (unsigned char)((7 + hn) & 255); x[6] = (unsigned char)((7 + hn) >> 8);
    if (hn) memcpy(x + 7, h, hn);
    uint32_t c = (uint32_t)crc32(0, x + 2, (uInt)(5 + hn)) & 0xffff;
    x[0] = c & 255; x[1] = (unsigned char)(c >> 8);
    b_put(b, x, 7 + hn);
    b_put(b, d, dn);
    free(x);
}

static inline void r4_main(ptest_buf *b, unsigned flags) { unsigned char z[6] = { 0 }; r4_block(b, 0x73, flags, z, 6, NULL, 0); }
static inline void r4_end(ptest_buf *b, unsigned flags) { r4_block(b, 0x7B, flags, NULL, 0, NULL, 0); }

/* a file block: name (with a Unicode tail un[0, unn) after a NUL when unn > 0), method 0x30.., its data d[0, dn) (packed),
 * its unpacked size, flags (0x01, 0x02 split; 0x10 solid; dictionary bits; 0x8000 is added) */
static inline void r4_file(ptest_buf *b, const char *name, const unsigned char *un, size_t unn, unsigned method, unsigned flags,
                           const void *d, size_t dn, uint32_t unp, uint32_t crc)
{
    ptest_buf h = { 0 };
    size_t nl = strlen(name) + (unn ? 1 + unn : 0);
    b_u32(&h, (uint32_t)dn); b_u32(&h, unp); b_u8(&h, 2); b_u32(&h, crc); b_u32(&h, 0x5A3C2E11u);
    b_u8(&h, 29); b_u8(&h, method); b_u16(&h, (unsigned)nl); b_u32(&h, 0x20);
    b_put(&h, name, strlen(name));
    if (unn) { b_u8(&h, 0); b_put(&h, un, unn); flags |= 0x200; }
    r4_block(b, 0x74, flags | 0x8000, h.p, h.n, d, dn);
    free(h.p);
}

/* a service block (0x7A) named sub ("CMT", "RR") with data d[0, dn), stored */
static inline void r4_sub(ptest_buf *b, const char *sub, const void *d, size_t dn)
{
    ptest_buf h = { 0 };
    b_u32(&h, (uint32_t)dn); b_u32(&h, (uint32_t)dn); b_u8(&h, 2); b_u32(&h, (uint32_t)crc32(0, d, (uInt)dn)); b_u32(&h, 0);
    b_u8(&h, 29); b_u8(&h, 0x30); b_u16(&h, (unsigned)strlen(sub)); b_u32(&h, 0);
    b_put(&h, sub, strlen(sub));
    r4_block(b, 0x7A, 0x8000, h.p, h.n, d, dn);
    free(h.p);
}

/* ---- RAR5 blocks ----------------------------------------------------------------------------------------------------- */

static inline void r5_vint(ptest_buf *b, uint64_t v) { while (v >= 0x80) { b_u8(b, (unsigned)(v & 0x7f) | 0x80); v >>= 7; } b_u8(b, (unsigned)v); }
static inline void r5_sig(ptest_buf *b) { b_put(b, "Rar!\x1a\x07\x01\x00", 8); }

/* a block: the header after its size (type, flags, ... as hb holds them), then data */
static inline void r5_block(ptest_buf *b, const ptest_buf *hb, const void *d, size_t dn)
{
    ptest_buf x = { 0 };
    r5_vint(&x, hb->n);
    b_put(&x, hb->p, hb->n);
    b_u32(b, (uint32_t)crc32(0, x.p, (uInt)x.n));
    b_put(b, x.p, x.n);
    b_put(b, d, dn);
    free(x.p);
}

static inline void r5_main(ptest_buf *b, unsigned aflags, unsigned volno)
{
    ptest_buf h = { 0 };
    r5_vint(&h, 1); r5_vint(&h, 0); r5_vint(&h, aflags);
    if (aflags & 2) r5_vint(&h, volno);
    r5_block(b, &h, NULL, 0);
    free(h.p);
}

static inline void r5_end(ptest_buf *b, unsigned eflags)
{
    ptest_buf h = { 0 };
    r5_vint(&h, 5); r5_vint(&h, 0); r5_vint(&h, eflags);
    r5_block(b, &h, NULL, 0);
    free(h.p);
}

/* a file (type 2) or service (3) block: hflags (0x08, 0x10 split; 0x02 data and 0x01 extra are added as needed), file
 * flags ff (0x01 a folder), compression info ci, the name, an extra area x[0, xn), data d[0, dn) */
static inline void r5_file(ptest_buf *b, unsigned type, unsigned hflags, unsigned ff, uint64_t unp, unsigned ci, const char *name,
                           const unsigned char *x, size_t xn, const void *d, size_t dn)
{
    ptest_buf h = { 0 };
    hflags |= 2 | (xn ? 1 : 0);
    r5_vint(&h, type); r5_vint(&h, hflags);
    if (xn) r5_vint(&h, xn);
    r5_vint(&h, dn);
    r5_vint(&h, ff | 4); r5_vint(&h, unp); r5_vint(&h, 0x20);
    b_u32(&h, (uint32_t)crc32(0, d, (uInt)dn));
    r5_vint(&h, ci); r5_vint(&h, 0); r5_vint(&h, strlen(name)); b_put(&h, name, strlen(name));
    b_put(&h, x, xn);
    r5_block(b, &h, d, dn);
    free(h.p);
}

/* a file block whose data is compressed: unp bytes whose CRC-32 is crc, compression info ci */
static inline void r5_filec(ptest_buf *b, unsigned hflags, uint64_t unp, uint32_t crc, unsigned ci, const char *name, const void *d, size_t dn)
{
    ptest_buf h = { 0 };
    r5_vint(&h, 2); r5_vint(&h, hflags | 2);
    r5_vint(&h, dn);
    r5_vint(&h, 4); r5_vint(&h, unp); r5_vint(&h, 0x20);
    b_u32(&h, crc);
    r5_vint(&h, ci); r5_vint(&h, 0); r5_vint(&h, strlen(name)); b_put(&h, name, strlen(name));
    r5_block(b, &h, d, dn);
    free(h.p);
}

/* ---- real files, streaming ------------------------------------------------------------------------------------------ */

/* a set of files read as one: their bytes back to back */
typedef struct rr_set { int fd[256]; uint64_t at[257]; int n; } rr_set;

static int rr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    rr_set *s = ctx;
    unsigned char *o = buf;
    while (n) {
        int i = 0;
        while (i + 1 < s->n && s->at[i + 1] <= at) ++i;
        uint64_t off = at - s->at[i], left = s->at[i + 1] - at;
        size_t k = n < left ? n : (size_t)left;
        ssize_t r = pread(s->fd[i], o, k, (off_t)off);
        if (r <= 0) return VG_ERR;
        o += r; at += (uint64_t)r; n -= (size_t)r;
    }
    return VG_OK;
}

/* "a+b+c": the files of a set, in order */
static inline int rr_open(rr_set *s, const char *spec)
{
    memset(s, 0, sizeof *s);
    char *t = strdup(spec), *save = NULL;
    for (char *p = strtok_r(t, "+", &save); p && s->n < 256; p = strtok_r(NULL, "+", &save)) {
        int fd = open(p, O_RDONLY);
        struct stat st;
        if (fd < 0 || fstat(fd, &st)) { fprintf(stderr, "  %s: does not open\n", p); free(t); return -1; }
        s->fd[s->n] = fd;
        s->at[s->n + 1] = s->at[s->n] + (uint64_t)st.st_size;
        s->n++;
    }
    free(t);
    return s->n ? 0 : -1;
}

static inline void rr_close(rr_set *s) { for (int i = 0; i < s->n; ++i) close(s->fd[i]); }

/* the content goes to a file */
typedef struct rr_file { int fd; uint64_t n; } rr_file;
static int rr_file_write(void *ctx, const void *b, size_t n)
{
    rr_file *f = ctx;
    const unsigned char *p = b;
    while (n) { ssize_t w = write(f->fd, p, n); if (w <= 0) return VG_ERR; p += w; n -= (size_t)w; f->n += (uint64_t)w; }
    return VG_OK;
}
static int rr_file_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    rr_file *f = ctx;
    unsigned char *o = buf;
    while (n) { ssize_t r = pread(f->fd, o, n, (off_t)at); if (r <= 0) return VG_ERR; o += r; at += (uint64_t)r; n -= (size_t)r; }
    return VG_OK;
}

static inline double rr_now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

/* one real file or set: decode (content to $TMPDIR), list, make it again in 4 MiB pieces and compare; 1: bit for bit */
static inline int rr_real(const vg_plugin *P, const char *spec)
{
    rr_set s;
    if (rr_open(&s, spec)) { CHECK(0); return 0; }
    vg_reader c = { &s, s.at[s.n], rr_read };
    char err[256] = "", path[4096];
    const char *tmp = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/prar-content-%d", tmp ? tmp : "/tmp", (int)getpid());
    const char *keep = getenv("PRAR_KEEP");   /* (a path: the content is left there, for a members census) */
    rr_file cf = { open(keep ? keep : path, O_RDWR | O_CREAT | O_TRUNC, 0600), 0 };
    if (!keep) unlink(path);
    ptest_buf rec = { 0 };
    vg_writer cw = { &cf, rr_file_write }, rw = ptest_writer(&rec);
    int ok = P->recognise(&c) == 1;
    double t0 = rr_now();
    ok = ok && cf.fd >= 0 && P->decode(&c, &cw, &rw, err, sizeof err) == VG_OK;
    double t1 = rr_now();
    size_t members = 0;
    if (ok) ok = P->list(&c, ps_count, &members, err, sizeof err) == VG_OK;
    uint64_t same = 0;
    double t2 = t1, t3 = t1;
    if (ok) {
        vg_reader cr = { &cf, cf.n, rr_file_read };
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
        t2 = rr_now();
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        ok = e && P->encoded_size(&cr, &rr, err, sizeof err) == c.size;
        size_t chunk = 4u << 20;
        unsigned char *a = malloc(chunk), *b = malloc(chunk);
        for (uint64_t at = 0; ok && at < c.size; at += chunk) {
            size_t k = c.size - at < chunk ? (size_t)(c.size - at) : chunk;
            ok = P->encode(e, at, a, k, err, sizeof err) == VG_OK && rr_read(&s, at, b, k) == VG_OK && memcmp(a, b, k) == 0;
            if (ok) same += k;
            else if (!err[0]) snprintf(err, sizeof err, "differs in [%llu, +%zu)", (unsigned long long)at, k);
        }
        t3 = rr_now();
        free(a); free(b);
        if (e) P->encoder_close(e);
    }
    const char *rp = getenv("PRAR_RECORD");   /* (a path: the record is written there, for a look at its segments) */
    if (rp) { FILE *rf = fopen(rp, "wb"); if (rf) { fwrite(rec.p, 1, rec.n, rf); fclose(rf); } }
    fprintf(stderr, "  %s %s: %llu bytes, %zu members, content %llu, record %zu (%.3f%%), decode %.1f MB/s, rebuild %.1f MB/s%s%s\n",
            ok ? "BIT FOR BIT" : "FAILED", spec, (unsigned long long)c.size, members, (unsigned long long)cf.n, rec.n,
            c.size ? 100.0 * (double)rec.n / (double)c.size : 0.0, (double)c.size / 1e6 / (t1 - t0 + 1e-9),
            (double)same / 1e6 / (t3 - t2 + 1e-9), ok ? "" : ": ", ok ? "" : err);
    CHECK(ok);
    if (cf.fd >= 0) close(cf.fd);
    free(rec.p);
    rr_close(&s);
    return ok;
}

/* ---- RAR 2.9 streams written here (fixed tables: every main symbol 9 bits, distances 6, low distances and lengths 5) */

typedef struct r3w {
    ptest_buf b; uint64_t acc; unsigned na;
    unsigned char *out; size_t on, ocap;          /* what the stream decodes to */
    uint32_t olddist[4], lastlen, lastdist, prevlow, lowrep;
    int use_rep16;                               /* send low distance symbol 16 when it fits */
    uint8_t mlen[299]; uint16_t mcode[299];       /* the main table's code lengths and canonical codes */
} r3w;

static const uint8_t W_LBITS[28] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5 };
static const uint16_t W_LBASE[28] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
static const uint8_t W_SBITS[8] = { 2, 2, 3, 4, 5, 6, 6, 6 };
static const uint16_t W_SBASE[8] = { 0, 4, 8, 16, 32, 64, 128, 192 };

static inline void w_bits(r3w *w, uint32_t v, unsigned n)
{
    for (unsigned i = n; i-- > 0;) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->na == 8) { b_u8(&w->b, (unsigned)w->acc & 255); w->na = 0; w->acc = 0; }
    }
}
static inline void w_align(r3w *w) { while (w->na) w_bits(w, 0, 1); }
static inline void w_end(r3w *w) { w_align(w); }
static inline void w_out(r3w *w, unsigned char c)
{
    if (w->on == w->ocap) { w->ocap = w->ocap ? w->ocap * 2 : 4096; w->out = realloc(w->out, w->ocap); }
    w->out[w->on++] = c;
}

/* the tables: main symbols 9 bits but 'a'-'p' 7 and 200-255 10 (canonical codes: shorter first, by symbol within a
 * length), distances 6, low distances and lengths 5 */
static inline void w_tables(r3w *w)
{
    w_align(w);
    w_bits(w, 0, 1);          /* LZ */
    w_bits(w, 0, 1);          /* the old table is not kept: deltas from zeros */
    for (int i = 0; i < 20; ++i) w_bits(w, 5, 4);   /* bit lengths: every one 5 (codes 0..19) */
    for (int i = 0; i < 299; ++i) w->mlen[i] = (uint8_t)(i >= 'a' && i <= 'p' ? 7 : i >= 200 && i <= 255 ? 10 : 9);
    unsigned cnt[16] = { 0 }, next[16], c = 0;
    for (int i = 0; i < 299; ++i) cnt[w->mlen[i]]++;
    for (unsigned l = 1; l < 16; ++l) { next[l] = c; c = (c + cnt[l]) << 1; }
    for (int i = 0; i < 299; ++i) w->mcode[i] = (uint16_t)next[w->mlen[i]]++;
    for (int i = 0; i < 404; ++i) {
        unsigned l = i < 299 ? w->mlen[i] : i < 359 ? 6 : 5;
        w_bits(w, l, 5);
    }
    w->prevlow = w->lowrep = 0;
}
static inline void w_sym(r3w *w, unsigned sym) { w_bits(w, w->mcode[sym], w->mlen[sym]); }

static inline void w_lit(r3w *w, unsigned char c) { w_sym(w, c); w_out(w, c); }
static inline void w_copy(r3w *w, uint32_t len, uint32_t dist) { for (uint32_t i = 0; i < len; ++i) w_out(w, w->out[w->on - dist]); }
static inline void w_push(r3w *w, uint32_t dist) { w->olddist[3] = w->olddist[2]; w->olddist[2] = w->olddist[1]; w->olddist[1] = w->olddist[0]; w->olddist[0] = dist; }

/* a match by an explicit distance: short (len 2, dist <= 256) or long */
static inline void w_match(r3w *w, uint32_t len, uint32_t dist)
{
    if (len == 2 && dist <= 256) {
        int k = 7;
        while (W_SBASE[k] > dist - 1) --k;
        w_sym(w, 263 + (unsigned)k);
        w_bits(w, dist - 1 - W_SBASE[k], W_SBITS[k]);
    } else {
        /* the distance slot (and, while low distances repeat, the distance moved to the repeated low bits) */
        static const uint8_t cnt[19] = { 4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12 };
        uint32_t base = 0, d = dist - 1;
        int slot = 0, bits = 0, found = 0;
        for (int bb = 0; bb < 19 && !found; ++bb)
            for (int i = 0; i < cnt[bb]; ++i, ++slot) { if (d < base + (1u << bb)) { bits = bb; found = 1; break; } base += 1u << bb; }
        uint32_t extra = d - base;
        if (bits && slot > 9 && w->lowrep) { extra = (extra & ~15u) | w->prevlow; dist = base + extra + 1; }
        uint32_t adj = (dist >= 0x2000) + (dist >= 0x40000);
        if (len < 3 + adj) len = 3 + adj;   /* (the shortest a long match at this distance can be) */
        uint32_t l = len - adj;
        int k = 27;
        while (W_LBASE[k] + 3u > l) --k;
        w_sym(w, 271 + (unsigned)k);
        w_bits(w, l - 3 - W_LBASE[k], W_LBITS[k]);
        w_bits(w, (unsigned)slot, 6);
        if (bits) {
            if (slot > 9) {
                if (bits > 4) w_bits(w, extra >> 4, (unsigned)bits - 4);
                if (w->lowrep) w->lowrep--;
                else if (w->use_rep16 && (extra & 15) == w->prevlow) { w_bits(w, 16, 5); w->lowrep = 15; }
                else { w_bits(w, extra & 15, 5); w->prevlow = extra & 15; }
            } else w_bits(w, extra, (unsigned)bits);
        }
    }
    w_push(w, dist);
    w->lastlen = len; w->lastdist = dist;
    w_copy(w, len, dist);
}

/* a match at the k-th old distance (len >= 2) */
static inline void w_rep(r3w *w, unsigned k, uint32_t len)
{
    uint32_t dist = w->olddist[k];
    for (unsigned i = k; i > 0; --i) w->olddist[i] = w->olddist[i - 1];
    w->olddist[0] = dist;
    w_sym(w, 259 + k);
    int s = 27;
    while (W_LBASE[s] + 2u > len) --s;
    w_bits(w, (unsigned)s, 5);
    w_bits(w, len - 2 - W_LBASE[s], W_LBITS[s]);
    w->lastlen = len; w->lastdist = dist;
    w_copy(w, len, dist);
}
static inline void w_again(r3w *w) { w_sym(w, 258); w_copy(w, w->lastlen, w->lastdist); }
static inline void w_newtables(r3w *w) { w_sym(w, 256); w_bits(w, 1, 1); w_tables(w); }
static inline void w_eof(r3w *w, int newtables) { w_sym(w, 256); w_bits(w, 0, 1); w_bits(w, newtables ? 1 : 0, 1); }

/* a mix of every token over text-like bytes, n bytes of output more */
static inline void w_mix(r3w *w, size_t n, unsigned seed)
{
    uint32_t x = seed * 2654435761u + 7;
    size_t end = w->on + n;
    while (w->on < end) {
        x = x * 1103515245u + 12345u;
        unsigned r = (x >> 16) % 16;
        if (w->on < 300 || r < 5) { w_lit(w, (unsigned char)("abcdefghij klmnop"[(x >> 8) % 17])); continue; }
        if (r < 8) { uint32_t d = 1 + (x >> 4) % (w->on < 300000 ? (uint32_t)w->on : 300000); w_match(w, 3 + (x >> 20) % 60, d); continue; }
        if (r < 10) { w_match(w, 2, 1 + (x >> 4) % 256); continue; }
        if (r < 12 && w->olddist[(x >> 9) & 3]) { w_rep(w, (x >> 9) & 3, 2 + (x >> 20) % 40); continue; }
        if (r < 13 && w->lastlen) { w_again(w); continue; }
        w_lit(w, (unsigned char)(x >> 24));
    }
}

#endif
