/* test_iscab.c - the ISCAB plugin, version 1: InstallShield data volumes with their data1.hdr as side input 1.
 *
 * Synthetic sets are written here (a minimal data1.hdr and its volumes, for versions 5, 6 and 17: zlib-made chunks at
 * level 6, stored files, obfuscated files, a chunk zlib does not make, bytes after a stream and after the last chunk, a
 * file split across two volumes, files sharing data, a "link previous" file, duplicate and odd names, invalid files),
 * then listed, decoded, encoded back bit for bit (whole and at random ranges) and their members compared with their
 * files; hostile volumes, header files and records are refused without a crash (a fuzz loop: run it under ASan).
 *
 * Version 2 (self_headed): a version 5 volume carrying its own header (its descriptor and file table inside it, no
 * data1.hdr) with old-compression files (10240-byte chunks, each a raw deflate ended by a sync flush and never finished),
 * an obfuscated one, a stored one and a 2-byte-chunk one: listed, decoded, encoded back whole and at random ranges, the
 * record VGISCAB2 and small; version 1 refuses it; a volume of 2-byte chunks only gives version 1's record; damaged
 * volumes refused; a fuzz loop.
 *
 * Version 3 (plain_flagged): files flagged obfuscated whose bytes are not (Ted Nugent's data1.cab) beside obfuscated and
 * plain ones: version 1 refuses the set, version 3 decodes it (record VGISCAB3) and encodes it back; its record refused
 * with a header that does not flag the file; a flagged file that inflates neither way refused; a set without such files
 * gives version 1's record; a self-headed volume of old compression decoded with its own header as side input.
 *
 * Versions 4 and 5 (exact_versions): zlib 0.93's deflate (z093.h) against known answers of zlib 0.93 itself (built
 * from zlib.net's fossils and run: sizes and CRC-32s of its streams over this file's sources at eight settings); version
 * 4 decodes the synthetic and split sets whose chunks zlib makes (records VGISCAB4, record_kept 0, no unit but family
 * units) and refuses the synthetic set with the chunks zlib does not make (version 3 takes it); version 5 decodes a
 * self-headed volume whose old-compression files are zlib 0.93 streams (levels 6 and 9, obfuscated, a 3 MB one read
 * backwards through its copies of the state) beside a stored and a 2-byte-chunk file, its record a few hundred bytes;
 * version 2's volume (old chunks zlib makes one by one) through the inherited family path; an old chunk that is a stored
 * block of text refused by version 5 (version 2 takes it); version 4 with the volume's own header as side input;
 * record_kept on other versions' records and damaged ones; a fuzz loop.
 *
 * Real sets as arguments (`--version N` before them picks the plugin version, 1 by default): `--real HDR VOLUME [VOLUME...]` (the volumes are joined in that order) and, after one,
 * `--unshield DIR` (unshield's `x` output for that set: every member is compared with its file there). Each is decoded,
 * encoded back whole and compared, its record size reported. ISCAB_FUZZ_ROUNDS sets the fuzz loop's rounds.
 */
#define _GNU_SOURCE
#include "ptest.h"
#include "deflate.h"
#include "z093.h"

#include <zlib.h>

#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const vg_plugin *P;
static char dir[1024];

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* ---- writing sets ------------------------------------------------------------------------------------------------- */

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 0xff); w8(b, (v >> 8) & 0xff); }
static void w32(ptest_buf *b, uint32_t v) { w16(b, v & 0xffff); w16(b, v >> 16); }
static void w64(ptest_buf *b, uint64_t v) { w32(b, (uint32_t)v); w32(b, (uint32_t)(v >> 32)); }
static void put32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
static void put64(unsigned char *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }
static void zeros(ptest_buf *b, size_t n) { while (n--) w8(b, 0); }
static void bw(ptest_buf *b, const void *p, size_t n) { if (n) ptest_buf_write(b, p, n); }

static unsigned char obf(unsigned char p, uint64_t seed)
{
    unsigned x = (p + (uint32_t)seed % 0x47u) & 0xFF;
    x = ((x << 2) | (x >> 6)) & 0xFF;
    return (unsigned char)(x ^ 0xD5);
}

enum { K_ZLIB = 0, K_STORED_BLOCKS = 1, K_FIXED_STORED = 2, K_Z093C = 3 };   /* K_Z093C: (versions 4, 5) zlib 0.93's finished
                                                                               chunks, one state per file reset between them */

typedef struct sfile {
    const char *dir;              /* a directory of the header (its index is found or added) */
    const char *name;             /* raw bytes as the header holds them (UTF-8 here, written as UTF-16 for 17+) */
    const unsigned char *data;
    size_t n;
    int comp, obf, kind;          /* kind: how chunks are made; obf 2: (version 3) flagged obfuscated, its bytes left plain */
    size_t chunk;                 /* inflated bytes per chunk */
    int level;
    size_t chunk_tail;            /* bytes after each chunk's stream, inside its length */
    size_t data_tail;             /* bytes after the last chunk, inside the compressed size */
    int vol;                      /* the volume it starts in (1-based) */
    size_t split;                 /* > 0: this many stored bytes in vol, the rest at the start of vol + 1 */
    int invalid;                  /* flag 8 */
    int share;                    /* > 0: shares file share-1's data (same offset and sizes) */
    int link;                     /* > 0: "link previous" to file link-1 (its own data offset 1, no bytes) */
    int extern_vol;               /* names a volume the set does not have (its data offset points nowhere) */
} sfile;

typedef struct sset {
    uint32_t version;
    int nvol;
    sfile *f;
    int nf;
} sset;

static int major_of(uint32_t v)
{
    uint32_t top = v >> 24, m;
    if (top == 1) m = (v >> 12) & 0xF;
    else m = (v & 0xFFFF) / 100;
    return m < 5 ? 5 : (int)m;
}

/* the stored bytes of a file: chunks (2-byte length, a deflate stream, chunk_tail bytes), data_tail bytes; or the
 * data; obfuscated when asked */
static ptest_buf stored_bytes(const sfile *f)
{
    ptest_buf b = { 0 };
    if (!f->comp) {
        bw(&b, f->data, f->n);
    } else {
        unsigned char *z = malloc(2 * f->chunk + 1024);
        z093 *z93 = f->kind == K_Z093C ? z093_new(f->level, 15, 8, 0) : NULL;
        for (size_t at = 0; at < f->n;) {
            size_t k = f->n - at < f->chunk ? f->n - at : f->chunk;
            size_t zn = 0;
            if (f->kind == K_Z093C) {
                long r = z093_put(z93, f->data + at, k, Z093_FINISH, z, 2 * f->chunk + 1024);
                CHECK(r > 0 && z093_reset(z93) == 0);
                zn = r > 0 ? (size_t)r : 0;
            } else if (f->kind == K_ZLIB) {
                z_stream s;
                memset(&s, 0, sizeof s);
                deflateInit2(&s, f->level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
                s.next_in = (unsigned char *)f->data + at; s.avail_in = (uInt)k;
                s.next_out = z; s.avail_out = (uInt)(2 * f->chunk + 1024);
                deflate(&s, Z_FINISH);
                zn = s.total_out;
                deflateEnd(&s);
            } else {
                /* streams zlib's family does not make: K_STORED_BLOCKS, a stored block of the first half and a final
                 * stored block of the rest (zlib never stores compressible bytes); K_FIXED_STORED, a block of fixed-code
                 * literals for the first half, then a final stored block */
                size_t h = k / 2, r = k - h;
                uint64_t acc = 0;
                int nacc = 0;
#define BPUT(v, nb) do { acc |= (uint64_t)(v) << nacc; nacc += (nb); while (nacc >= 8) { z[zn++] = (unsigned char)acc; acc >>= 8; nacc -= 8; } } while (0)
                if (f->kind == K_FIXED_STORED) {
                    BPUT(0, 1); BPUT(1, 2);
                    for (size_t i = 0; i < h; ++i) {
                        unsigned c = f->data[at + i], code, nb;
                        if (c < 144) { code = 0x30 + c; nb = 8; } else { code = 0x190 + c - 144; nb = 9; }
                        for (int q = (int)nb - 1; q >= 0; --q) BPUT((code >> q) & 1, 1);
                    }
                    BPUT(0, 7);
                } else {
                    BPUT(0, 1); BPUT(0, 2);
                    if (nacc) BPUT(0, 8 - nacc);
                    BPUT(h & 0xFFFF, 16); BPUT(~h & 0xFFFF, 16);
                    memcpy(z + zn, f->data + at, h); zn += h;
                }
                BPUT(1, 1); BPUT(0, 2);
                if (nacc) BPUT(0, 8 - nacc);
                BPUT(r & 0xFFFF, 16); BPUT(~r & 0xFFFF, 16);
#undef BPUT
                memcpy(z + zn, f->data + at + h, r); zn += r;
            }
            for (size_t t = 0; t < f->chunk_tail; ++t) z[zn++] = (unsigned char)(0xA0 + t);
            w16(&b, (unsigned)zn);
            bw(&b, z, zn);
            at += k;
        }
        for (size_t t = 0; t < f->data_tail; ++t) w8(&b, 0x5A);
        free(z);
        z093_free(z93);
    }
    if (f->obf == 1)
        for (size_t i = 0; i < b.n; ++i) b.p[i] = obf(b.p[i], i);
    return b;
}

static void put_string(ptest_buf *b, const char *s, int utf16)
{
    if (!utf16) { ptest_buf_write(b, s, strlen(s) + 1); return; }
    /* UTF-8 in, UTF-16LE out */
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t u;
        if (*p < 0x80) u = *p++;
        else if (*p < 0xE0) { u = (uint32_t)(p[0] & 31) << 6 | (p[1] & 63); p += 2; }
        else if (*p < 0xF0) { u = (uint32_t)(p[0] & 15) << 12 | (uint32_t)(p[1] & 63) << 6 | (p[2] & 63); p += 3; }
        else { u = (uint32_t)(p[0] & 7) << 18 | (uint32_t)(p[1] & 63) << 12 | (uint32_t)(p[2] & 63) << 6 | (p[3] & 63); p += 4; }
        if (u >= 0x10000) { u -= 0x10000; w16(b, 0xD800 + (u >> 10)); w16(b, 0xDC00 + (u & 1023)); }
        else w16(b, u);
    }
    w16(b, 0);
}

/* the header file and the volumes of a set */
static void build(const sset *S, ptest_buf *hdr, ptest_buf *vols)
{
    const int major = major_of(S->version), utf16 = major >= 17, v5 = major <= 5;
    const int nf = S->nf;
    ptest_buf *st = calloc((size_t)nf, sizeof *st);
    uint64_t *off = calloc((size_t)nf, sizeof *off), *cs = calloc((size_t)nf, sizeof *cs);
    for (int i = 0; i < nf; ++i) if (!S->f[i].share && !S->f[i].link) st[i] = stored_bytes(&S->f[i]);
    for (int i = 0; i < nf; ++i) cs[i] = S->f[i].share ? cs[S->f[i].share - 1] : S->f[i].link ? 0 : st[i].n;
    /* the volumes */
    typedef struct vh { uint32_t first, last; uint64_t f_off, f_exp, f_comp, l_off, l_exp, l_comp; int any; } vh;
    vh *H = calloc((size_t)S->nvol + 1, sizeof *H);
    int carry = -1;
    for (int k = 1; k <= S->nvol; ++k) {
        ptest_buf *v = &vols[k - 1];
        memset(v, 0, sizeof *v);
        zeros(v, 512);
        vh *h = &H[k];
        h->first = UINT32_MAX;
        if (carry >= 0) {
            const sfile *f = &S->f[carry];
            h->first = (uint32_t)carry; h->last = (uint32_t)carry; h->any = 1;
            h->f_off = v->n; h->f_comp = st[carry].n - f->split; h->f_exp = f->n;
            if (!f->comp) h->f_exp = h->f_comp;
            bw(v, st[carry].p + f->split, st[carry].n - f->split);
            carry = -1;
        }
        for (int i = 0; i < nf; ++i) {
            const sfile *f = &S->f[i];
            if (f->vol != k) continue;
            if (h->first == UINT32_MAX) h->first = (uint32_t)i;
            h->last = (uint32_t)i;
            h->any = 1;
            if (f->share) { off[i] = off[f->share - 1]; continue; }
            if (f->link) { off[i] = 1; continue; }
            if (f->extern_vol) { off[i] = 512; continue; }
            off[i] = v->n;
            if (f->split) {
                h->l_off = v->n; h->l_comp = f->split; h->l_exp = f->comp ? f->n : f->split;
                bw(v, st[i].p, f->split);
                carry = i;
            } else {
                bw(v, st[i].p, st[i].n);
            }
        }
        if (h->first == UINT32_MAX) h->first = 0;
        unsigned char *p = v->p;
        put32(p, 0x28635349); put32(p + 4, S->version); put32(p + 8, 0); put32(p + 12, 512); put32(p + 16, 0);
        if (v5) {
            put32(p + 20, 512); put32(p + 28, h->first); put32(p + 32, h->last);
            put32(p + 36, (uint32_t)h->f_off); put32(p + 40, (uint32_t)h->f_exp); put32(p + 44, (uint32_t)h->f_comp);
            put32(p + 48, (uint32_t)h->l_off); put32(p + 52, (uint32_t)h->l_exp); put32(p + 56, (uint32_t)h->l_comp);
        } else {
            put64(p + 20, 512); put32(p + 28, h->first); put32(p + 32, h->last);
            put64(p + 36, h->f_off); put64(p + 44, h->f_exp); put64(p + 52, h->f_comp);
            put64(p + 60, h->l_off); put64(p + 68, h->l_exp); put64(p + 76, h->l_comp);
        }
        /* a recognisable pattern in the rest of the header area */
        for (int q = 100; q < 512; q += 7) p[q] = (unsigned char)(q * 13 + k);
    }
    /* the directories */
    const char *dirs[64];
    int ndir = 0;
    for (int i = 0; i < nf; ++i) {
        int found = 0;
        for (int d = 0; d < ndir; ++d) if (strcmp(dirs[d], S->f[i].dir) == 0) found = 1;
        if (!found) dirs[ndir++] = S->f[i].dir;
    }
    /* the header file: common header, cabinet descriptor at 0x200, file table at 0x600 */
    memset(hdr, 0, sizeof *hdr);
    w32(hdr, 0x28635349); w32(hdr, S->version); w32(hdr, 0); w32(hdr, 0x200); w32(hdr, 0x400);
    zeros(hdr, 0x600 - hdr->n);
    ptest_buf ft = { 0 };
    zeros(&ft, 4u * (unsigned)(ndir + (v5 ? nf : 0)));
    uint32_t *doff = calloc((size_t)ndir, sizeof *doff), *noff = calloc((size_t)nf, sizeof *noff);
    for (int d = 0; d < ndir; ++d) { doff[d] = (uint32_t)ft.n; put_string(&ft, dirs[d], utf16); }
    for (int i = 0; i < nf; ++i) { noff[i] = (uint32_t)ft.n; put_string(&ft, S->f[i].name, utf16); }
    while (ft.n % 8) w8(&ft, 0);
    uint32_t ft2 = (uint32_t)ft.n;
    for (int d = 0; d < ndir; ++d) put32(ft.p + 4 * d, doff[d]);
    for (int i = 0; i < nf; ++i) {
        const sfile *f = &S->f[i];
        int di = 0;
        for (int d = 0; d < ndir; ++d) if (strcmp(dirs[d], f->dir) == 0) di = d;
        unsigned flags = (f->comp ? 4u : 0u) | (f->obf ? 2u : 0u) | (f->invalid ? 8u : 0u) | (f->split && !v5 ? 1u : 0u);
        const sfile *src = f->share ? &S->f[f->share - 1] : f;
        uint64_t es = src->n, csz = cs[i];
        if (f->link) { es = S->f[f->link - 1].n; csz = 0; }
        if (v5) {
            put32(ft.p + 4 * (ndir + i), (uint32_t)ft.n);
            w32(&ft, noff[i]); w32(&ft, (uint32_t)di); w16(&ft, flags); w32(&ft, (uint32_t)es); w32(&ft, (uint32_t)csz);
            zeros(&ft, 0x14); w32(&ft, (uint32_t)off[i]); zeros(&ft, 16);
        } else {
            w16(&ft, flags); w64(&ft, es); w64(&ft, csz); w64(&ft, off[i]); zeros(&ft, 16); zeros(&ft, 16);
            w32(&ft, noff[i]); w16(&ft, (unsigned)di); zeros(&ft, 12);
            w32(&ft, f->link ? (uint32_t)(f->link - 1) : 0); w32(&ft, 0); w8(&ft, f->link ? 1 : 0);
            w16(&ft, f->extern_vol ? (unsigned)(S->nvol + 5) : (unsigned)f->vol);
        }
    }
    ptest_buf_write(hdr, ft.p, ft.n);
    unsigned char *cd = hdr->p + 0x200;
    put32(cd + 0x0C, 0x400); put32(cd + 0x14, (uint32_t)ft.n); put32(cd + 0x18, (uint32_t)ft.n);
    put32(cd + 0x1C, (uint32_t)ndir); put32(cd + 0x28, (uint32_t)nf); put32(cd + 0x2C, v5 ? 0 : ft2);
    for (int i = 0; i < nf; ++i) free(st[i].p);
    free(st); free(off); free(cs); free(H); free(ft.p); free(doff); free(noff);
}

/* ---- the plugin's calls over memory ------------------------------------------------------------------------------- */

typedef struct lmember { char *path; uint64_t size, at; uint32_t kind, where; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    const char *slash = strrchr(m->path, '/');
    if (slash) {
        size_t pn = (size_t)(slash - m->path);
        int found = 0;
        for (size_t i = l->n; i-- > 0;)
            if (strlen(l->m[i].path) == pn && memcmp(l->m[i].path, m->path, pn) == 0 && l->m[i].kind == VG_DIR) { found = 1; break; }
        if (!found) l->parents_ok = 0;
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) sum += m->extents[i].n;
    if (sum != m->size || (m->kind == VG_FILE && m->where != VG_IN_CONTENT)) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->nextents ? m->extents[0].at : 0, m->kind, m->where, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}
static void free_listing(listing *l) { for (size_t i = 0; i < l->n; ++i) free(l->m[i].path); free(l->m); memset(l, 0, sizeof *l); }
static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static int do_list(const ptest_buf *c, const ptest_buf *h, listing *l, char *err)
{
    ptest_mem m, hm;
    vg_reader r = ptest_reader(&m, c->p, c->n), side = ptest_reader(&hm, h->p, h->n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list_sides(&r, &side, collect, l, err, 512);
}

static int do_decode(const ptest_buf *c, const ptest_buf *h, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m, hm;
    vg_reader r = ptest_reader(&m, c->p, c->n), side = ptest_reader(&hm, h->p, h->n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode_sides(&r, &side, &cw, &rw, err, 512);
}

/* What a record says about its units, read here only to report: the kinds of its units. */
typedef struct rstat { uint64_t chunks, family, tokens, model, z7, index_n, first_family, plain, z93, z93c; } rstat;
static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 0x7f) << s; if (!(b & 0x80)) return 0; }
    return -1;
}
static uint64_t g64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static rstat record_stats(const vg_reader *rec)
{
    rstat s = { 0 };
    s.first_family = UINT64_MAX;
    if (rec->size < 40) return s;
    unsigned char t[40];
    rec->read(rec->ctx, rec->size - 40, t, 40);
    uint64_t at = g64(t + 24), n = g64(t + 32);
    s.index_n = n + 40;
    unsigned char *b = malloc(n ? n : 1);
    rec->read(rec->ctx, at, b, n);
    size_t i = 0;
    uint64_t nv, nfc, v, rat = 0;
    gv(b, n, &i, &nv);
    for (uint64_t k = 0; k < nv; ++k) { gv(b, n, &i, &v); gv(b, n, &i, &v); }
    gv(b, n, &i, &nfc);
    for (uint64_t j = 0; j < nfc; ++j) {
        uint64_t nc, base, tail;
        gv(b, n, &i, &nc); gv(b, n, &i, &base); gv(b, n, &i, &tail);
        if (t[7] == '2' || t[7] == '3') { gv(b, n, &i, &v); if (v & 2) s.plain++; }   /* (versions 2 and 3) its old | plain varint */
        if (t[7] == '4') {   /* (versions 4 and 5) old | plain << 1 | z93 << 2, then a zlib 0.93 stream's setting */
            gv(b, n, &i, &v);
            if (v & 2) s.plain++;
            if (v & 4) s.z93++;
            if (v & 8) s.z93c++;
            if (v & 12) { i += 5; uint64_t ev; gv(b, n, &i, &ev); }
        }
        for (uint64_t q = 0; q < nc; ++q) {
            uint64_t L, ct, pc, rn, ncp;
            gv(b, n, &i, &L); gv(b, n, &i, &ct); gv(b, n, &i, &pc); gv(b, n, &i, &rn); gv(b, n, &i, &ncp);
            for (uint64_t k = 0; k < ncp; ++k) { gv(b, n, &i, &v); gv(b, n, &i, &v); gv(b, n, &i, &v); gv(b, n, &i, &v); i += 2; }
            unsigned char kind = 0;
            rec->read(rec->ctx, rat, &kind, 1);
            s.chunks++;
            if (kind == VGU_FAMILY) { if (!s.family) s.first_family = rat; s.family++; } else if (kind == VGU_TOKENS) s.tokens++;
            else if (kind == VGU_MODEL) s.model++;
            else if (kind == VGU_7Z) s.z7++;
            rat += rn;
        }
        rat += tail;
    }
    free(b);
    return s;
}

/* decode, then encode whole and at random ranges; 1 when it all holds */
static int round_trip(const char *label, const ptest_buf *c, const ptest_buf *h, ptest_buf *content, ptest_buf *record, int nrandom)
{
    char err[512] = "";
    int ok = do_decode(c, h, content, record, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm, hm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n), side = ptest_reader(&hm, h->p, h->n);
    uint64_t sz = P->encoded_size_sides(&cr, &rr, &side, err, sizeof err);
    CHECK(sz == c->n);
    void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(c->n + 1);
    int whole = P->encode(e, 0, out, c->n, err, sizeof err) == VG_OK && memcmp(out, c->p, c->n) == 0;
    CHECK(whole);
    if (!whole) fprintf(stderr, "  %s: whole encode differs (%s)\n", label, err);
    int ranges = 1;
    for (int k = 0; k < nrandom && c->n; ++k) {
        uint64_t at = rnd() % c->n;
        size_t n = (size_t)(rnd() % 70000) + 1;
        if (n > c->n - at) n = (size_t)(c->n - at);
        if (P->encode(e, at, out, n, err, sizeof err) != VG_OK || memcmp(out, c->p + at, n) != 0) { ranges = 0; fprintf(stderr, "  %s: range %llu+%zu: %s\n", label, (unsigned long long)at, n, err); break; }
    }
    CHECK(ranges);
    /* a reader past the end is refused */
    CHECK(P->encode(e, c->n, out, 1, err, sizeof err) == VG_ERR);
    P->encoder_close(e);
    free(out);
    return whole && ranges;
}

/* every listed file's bytes in the content are its data */
static void check_member(const char *label, const listing *l, const ptest_buf *content, const char *path, const unsigned char *data, size_t n)
{
    const lmember *m = find_member(l, path);
    CHECK(m != NULL);
    if (!m) { fprintf(stderr, "  %s: no member %s\n", label, path); return; }
    CHECK(m->kind == VG_FILE && m->size == n && m->where == VG_IN_CONTENT);
    if (n) CHECK(m->nx == 1 && m->at + n <= content->n && memcmp(content->p + m->at, data, n) == 0);
    else CHECK(m->nx == 0);
}

/* ---- sources ------------------------------------------------------------------------------------------------------ */

static unsigned char *text_src, *rand_src, *mix_src, *zero_src;
static const size_t TEXT_N = 300000, RAND_N = 70000, MIX_N = 200000, ZERO_N = 90000;

static void make_sources(void)
{
    text_src = malloc(TEXT_N); rand_src = malloc(RAND_N); mix_src = malloc(MIX_N); zero_src = calloc(ZERO_N, 1);
    static const char *W[] = { "install", "shield ", "volume ", "data1 ", "cabinet ", "the ", "of ", "chunk ", "zlib\n", "file " };
    for (size_t i = 0; i < TEXT_N;) { const char *w = W[rnd() % 10]; for (const char *p = w; *p && i < TEXT_N; ++p) text_src[i++] = (unsigned char)*p; }
    for (size_t i = 0; i < RAND_N; ++i) rand_src[i] = (unsigned char)rnd();
    for (size_t i = 0; i < MIX_N; ++i) mix_src[i] = (i / 4096) % 2 ? (unsigned char)rnd() : text_src[i % TEXT_N];
}

/* ---- the synthetic suite ------------------------------------------------------------------------------------------ */

typedef struct stats_total { uint64_t family, tokens, model; } stats_total;
static stats_total TOT;

/* one set: list it, decode and encode it, check its members; returns the record's stats */
static rstat run_set(const char *label, const sset *S, int joined_from, int joined_to, listing *lout, ptest_buf *cout)
{
    ptest_buf hdr, vols[8];
    build(S, &hdr, vols);
    ptest_buf c = { 0 };
    for (int k = joined_from; k <= joined_to; ++k) ptest_buf_write(&c, vols[k - 1].p, vols[k - 1].n);
    listing l;
    char err[512] = "";
    int lok = do_list(&c, &hdr, &l, err) == VG_OK;
    CHECK(lok);
    if (!lok) fprintf(stderr, "  %s: list: %s\n", label, err);
    CHECK(l.order_ok && l.parents_ok);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, c.p, c.n);
    CHECK(P->recognise(&r) == 1);
    ptest_buf content = { 0 }, record = { 0 };
    rstat st = { 0 };
    if (round_trip(label, &c, &hdr, &content, &record, 60)) {
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, record.p, record.n);
        st = record_stats(&rr);
        TOT.family += st.family; TOT.tokens += st.tokens; TOT.model += st.model;
        if (P->version >= 4) {
            /* (versions 4, 5) exact only: family units, record_kept 0 */
            CHECK(record.n >= 40 && memcmp(record.p + record.n - 40, "VGISCAB4", 8) == 0);
            CHECK(st.tokens == 0 && st.model == 0 && st.z7 == 0 && st.family == st.chunks);
            CHECK(P->record_kept && P->record_kept(&rr) == 0);
        }
        fprintf(stderr, "  %s: container %zu, content %zu, record %zu (index %llu), %llu chunks: %llu family, %llu model, %llu tokens; %zu members\n",
                label, c.n, content.n, record.n, (unsigned long long)st.index_n, (unsigned long long)st.chunks, (unsigned long long)st.family,
                (unsigned long long)st.model, (unsigned long long)st.tokens, l.n);
    }
    if (lout) *lout = l; else free_listing(&l);
    if (cout) *cout = content; else free(content.p);
    free(record.p);
    free(c.p);
    free(hdr.p);
    for (int k = 0; k < S->nvol; ++k) free(vols[k].p);
    return st;
}

static int exact_run;   /* (versions 4, 5) basic_sets with the chunks zlib does not make made by zlib */
static void basic_sets(void)
{
    for (int pass = 0; pass < 3; ++pass) {
        uint32_t version = pass == 0 ? 0x01005201u : pass == 1 ? 0x0100600Cu : 0x020006A4u;   /* 5, 6, 17 */
        const char *vn = pass == 0 ? "v5" : pass == 1 ? "v6" : "v17";
        sfile F[] = {
            { "", "readme.txt", text_src, 5000, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "text.bin", text_src, TEXT_N, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data\\Sub", "mix.bin", mix_src, MIX_N, 1, 0, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data\\Sub", "random.bin", rand_src, RAND_N, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "obf.bin", text_src + 1000, 100000, 1, 1, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "obfstored.bin", mix_src, 70000, 0, 1, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "zeros.bin", zero_src, ZERO_N, 1, 0, K_ZLIB, 32768, 9, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "stored-blocks.bin", text_src, 40000, 1, 0, K_STORED_BLOCKS, 16384, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "fixed.bin", text_src + 7, 9000, 1, 1, K_FIXED_STORED, 4096, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "tails.bin", text_src + 99, 50000, 1, 0, K_ZLIB, 32768, 6, 3, 5, 1, 0, 0, 0, 0, 0 },
            { "Data", "empty.txt", text_src, 0, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "emptyz.bin", text_src, 0, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Data", "invalid.bin", text_src, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0 },
            { "Other", "shared.bin", NULL, 0, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 2, 0, 0 },
            { "Data", "readme.txt", text_src + 5, 300, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },   /* a duplicate path */
            { "Data\\..\\.", "caf\xc3\xa9 [1].txt", text_src + 3, 777, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "Ext", "elsewhere.bin", text_src, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1 },
            { "Data", "linked.bin", NULL, 0, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 2, 0 },
        };
        int nf = (int)(sizeof F / sizeof F[0]);
        if (exact_run) F[7].kind = F[8].kind = K_ZLIB;
        /* names as the header holds them: Windows-1252 below 17 ("caf\xE9"), UTF-8 written as UTF-16 from 17 */
        if (pass < 2) F[15].name = "caf\xe9 [1]\x81.txt";
        F[13].data = F[1].data; F[13].n = F[1].n;
        F[17].data = F[1].data; F[17].n = F[1].n;
        if (pass == 0) F[17].link = 0, F[17].data = text_src, F[17].n = 10, F[17].comp = 0;   /* (no links in 5) */
        if (pass == 0) F[16].extern_vol = 0, F[16].vol = 1;
        sset S = { version, 1, F, nf };
        listing l;
        ptest_buf content;
        char label[64];
        snprintf(label, sizeof label, "synthetic %s", vn);
        rstat st = run_set(label, &S, 1, 1, &l, &content);
        /* (versions 4, 5: today's zlib's chunks of these sources are zlib 0.93's too, so whole files are taken as its
         * finished chunks; tails.bin's chunks, with bytes after their streams, stay family units) */
        CHECK(P->version >= 4 ? st.z93c >= 5 && st.family >= 2 : st.family >= 20);
        CHECK(exact_run || st.model + st.z7 >= 4);   /* stored-blocks.bin (3 chunks) and fixed.bin (3 chunks): not zlib's; the model's, or
                                         * 7-Zip's emulation's (d7z.h) where it makes them for less */
        if (content.p) {
            check_member(label, &l, &content, "readme.txt", text_src, 5000);
            check_member(label, &l, &content, "Data/text.bin", text_src, TEXT_N);
            check_member(label, &l, &content, "Data/Sub/mix.bin", mix_src, MIX_N);
            check_member(label, &l, &content, "Data/Sub/random.bin", rand_src, RAND_N);
            check_member(label, &l, &content, "Data/obf.bin", text_src + 1000, 100000);
            check_member(label, &l, &content, "Data/obfstored.bin", mix_src, 70000);
            check_member(label, &l, &content, "Data/zeros.bin", zero_src, ZERO_N);
            check_member(label, &l, &content, "Data/stored-blocks.bin", text_src, 40000);
            check_member(label, &l, &content, "Data/fixed.bin", text_src + 7, 9000);
            check_member(label, &l, &content, "Data/tails.bin", text_src + 99, 50000);
            check_member(label, &l, &content, "Data/empty.txt", NULL, 0);
            check_member(label, &l, &content, "Data/emptyz.bin", NULL, 0);
            check_member(label, &l, &content, "Other/shared.bin", text_src, TEXT_N);
            check_member(label, &l, &content, "Data/readme.txt", text_src + 5, 300);
            CHECK(find_member(&l, "Data/invalid.bin") == NULL);
            const lmember *a = find_member(&l, "Data/text.bin"), *b = find_member(&l, "Other/shared.bin");
            CHECK(a && b && a->at == b->at);
            if (pass < 2) check_member(label, &l, &content, "Data/%2E%2E/caf\xc3\xa9 [1]%81.txt", text_src + 3, 777);
            else check_member(label, &l, &content, "Data/%2E%2E/caf\xc3\xa9 [1].txt", text_src + 3, 777);
            if (pass == 0) {
                check_member(label, &l, &content, "Ext/elsewhere.bin", text_src, 100);
                check_member(label, &l, &content, "Data/linked.bin", text_src, 10);
            } else {
                CHECK(find_member(&l, "Ext/elsewhere.bin") == NULL);
                check_member(label, &l, &content, "Data/linked.bin", text_src, TEXT_N);
                const lmember *k = find_member(&l, "Data/linked.bin");
                CHECK(a && k && a->at == k->at);
            }
            /* the content starts with the volume's header, as it is */
            CHECK(content.n > 512 && content.p[0] == 'I' && content.p[1] == 'S' && content.p[2] == 'c' && content.p[3] == '(');
        }
        free(content.p);
        free_listing(&l);
    }
    /* duplicate paths: the second readme.txt at the root is "readme.txt~2" */
    {
        sfile F[] = {
            { "", "a.txt", text_src, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "", "A.txt", text_src + 1, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { ".", "a.txt", text_src + 2, 100, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "a.txt", "b", text_src + 3, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "", "", text_src + 4, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "x\ty", "..", text_src + 5, 100, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
        };
        sset S = { 0x0100600Cu, 1, F, 6 };
        listing l;
        ptest_buf content;
        run_set("names", &S, 1, 1, &l, &content);
        if (content.p) {
            check_member("names", &l, &content, "a.txt~2", text_src, 100);   /* "a.txt" is the folder of a.txt/b */
            check_member("names", &l, &content, "A.txt", text_src + 1, 100);
            check_member("names", &l, &content, "a.txt~3", text_src + 2, 100);
            check_member("names", &l, &content, "a.txt/b", text_src + 3, 100);
            check_member("names", &l, &content, "%2E", text_src + 4, 100);
            check_member("names", &l, &content, "x%09y/%2E%2E", text_src + 5, 100);
            const lmember *d = find_member(&l, "a.txt");
            CHECK(d && d->kind == VG_DIR);
        }
        free(content.p);
        free_listing(&l);
    }
}

/* a file split across two volumes: the joined volumes list it, either volume alone keeps its piece as it is */
static void split_sets(void)
{
    for (int pass = 0; pass < 2; ++pass) {
        uint32_t version = pass ? 0x0100600Cu : 0x01005201u;
        sfile F[] = {
            { "D", "one.bin", text_src, 60000, 1, 1, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "D", "two.bin", mix_src, MIX_N, 1, 1, K_ZLIB, 32768, 6, 0, 0, 1, 40001, 0, 0, 0, 0 },   /* split, obfuscated */
            { "D", "three.bin", rand_src, RAND_N, 0, 0, K_ZLIB, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0 },
            { "D", "four.bin", text_src + 5, 120000, 0, 1, K_ZLIB, 0, 0, 0, 0, 2, 50000, 0, 0, 0, 0 },  /* split, stored */
            { "D", "five.bin", text_src + 9, 90000, 1, 0, K_ZLIB, 32768, 6, 0, 0, 3, 0, 0, 0, 0, 0 },
        };
        sset S = { version, 3, F, 5 };
        listing l;
        ptest_buf content;
        char label[64];
        snprintf(label, sizeof label, "split %s, volumes 1-3 joined", pass ? "v6" : "v5");
        run_set(label, &S, 1, 3, &l, &content);
        if (content.p) {
            check_member(label, &l, &content, "D/one.bin", text_src, 60000);
            check_member(label, &l, &content, "D/two.bin", mix_src, MIX_N);
            check_member(label, &l, &content, "D/three.bin", rand_src, RAND_N);
            check_member(label, &l, &content, "D/four.bin", text_src + 5, 120000);
            check_member(label, &l, &content, "D/five.bin", text_src + 9, 90000);
        }
        free(content.p);
        free_listing(&l);
        snprintf(label, sizeof label, "split %s, volume 1 alone", pass ? "v6" : "v5");
        run_set(label, &S, 1, 1, &l, &content);
        CHECK(find_member(&l, "D/one.bin") != NULL && find_member(&l, "D/two.bin") == NULL && find_member(&l, "D/three.bin") == NULL);
        free(content.p);
        free_listing(&l);
        snprintf(label, sizeof label, "split %s, volume 2 alone", pass ? "v6" : "v5");
        run_set(label, &S, 2, 2, &l, &content);
        CHECK(find_member(&l, "D/two.bin") == NULL && find_member(&l, "D/three.bin") != NULL && find_member(&l, "D/four.bin") == NULL);
        free(content.p);
        free_listing(&l);
        snprintf(label, sizeof label, "split %s, volumes 2-3 joined", pass ? "v6" : "v5");
        run_set(label, &S, 2, 3, &l, &content);
        CHECK(find_member(&l, "D/two.bin") == NULL && find_member(&l, "D/three.bin") != NULL && find_member(&l, "D/four.bin") != NULL &&
              find_member(&l, "D/five.bin") != NULL);
        if (content.p) check_member(label, &l, &content, "D/four.bin", text_src + 5, 120000);
        free(content.p);
        free_listing(&l);
    }
}

/* ---- refusals ----------------------------------------------------------------------------------------------------- */

static void expect_refusal(const char *label, const ptest_buf *c, const ptest_buf *h, const char *needle)
{
    listing l;
    ptest_buf content, record;
    char err[512] = "", err2[512] = "";
    int lr = do_list(c, h, &l, err);
    free_listing(&l);
    int dr = do_decode(c, h, &content, &record, err2);
    free(content.p); free(record.p);
    CHECK(dr == VG_ERR);
    if (dr != VG_ERR) fprintf(stderr, "  %s: decode took it\n", label);
    const char *why = lr == VG_ERR ? err : err2;
    if (needle) {
        CHECK(strstr(why, needle) != NULL || strstr(err2, needle) != NULL);
        if (!strstr(why, needle) && !strstr(err2, needle)) fprintf(stderr, "  %s: refused as \"%s\" / \"%s\", not \"%s\"\n", label, err, err2, needle);
    }
}

static void refusals(void)
{
    sfile F[] = {
        { "D", "a.bin", text_src, 50000, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
        { "D", "b.bin", mix_src, 20000, 0, 1, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
    };
    sset S = { 0x0100600Cu, 1, F, 2 };
    ptest_buf hdr, vol[1];
    build(&S, &hdr, vol);
    ptest_buf c = { 0 }, h = { 0 };
    const size_t hs = 20 + 64;
    /* file a's descriptor: in the file table at 0x600 + ft2 */
    uint32_t ft2 = (uint32_t)hdr.p[0x200 + 0x2C] | (uint32_t)hdr.p[0x200 + 0x2D] << 8;
    unsigned char *d0 = NULL;
#define FRESH() do { free(c.p); free(h.p); c.p = malloc(vol[0].n); memcpy(c.p, vol[0].p, vol[0].n); c.n = c.cap = vol[0].n; \
                     h.p = malloc(hdr.n); memcpy(h.p, hdr.p, hdr.n); h.n = h.cap = hdr.n; d0 = h.p + 0x600 + ft2; } while (0)
    FRESH(); c.n = 100; expect_refusal("truncated volume", &c, &h, "runs past");
    FRESH(); c.p[0] = 'X'; expect_refusal("no signature", &c, &h, "not an InstallShield data volume");
    FRESH(); c.p[5] ^= 1; expect_refusal("another version word", &c, &h, "not an InstallShield data volume");
    FRESH(); h.p[7] = 9; expect_refusal("unknown version", &c, &h, "version word");
    FRESH(); h.n = 0x610; expect_refusal("short header file", &c, &h, "header file");
    FRESH(); put32(h.p + 0x200 + 0x28, 1000000); expect_refusal("too many files", &c, &h, "descriptors");
    FRESH(); put64(d0 + 0x57 + 18, 600); expect_refusal("overlapping files", &c, &h, "overlap");
    FRESH(); put64(d0 + 18, 40); expect_refusal("data over the volume header", &c, &h, "not inside its volume");
    FRESH(); put64(d0 + 2, 50001); expect_refusal("wrong expanded size", &c, &h, "inflate to");
    FRESH(); put64(d0 + 2, 49999); expect_refusal("expanded size short", &c, &h, NULL);
    FRESH(); c.p[512 + 2 + 3] ^= 0xFF; expect_refusal("a damaged chunk", &c, &h, NULL);
    FRESH(); put64(d0 + 2, 1ull << 40); expect_refusal("a decompression bomb", &c, &h, "more bytes than deflate");
    FRESH(); d0[62] = 50; expect_refusal("a directory the header lacks", &c, &h, "directory or name");
    FRESH(); put32(d0 + 58, (uint32_t)hdr.n); expect_refusal("a name the header lacks", &c, &h, "directory or name");
    FRESH(); put64(d0 + 0x57 + 10, 20001); put64(d0 + 0x57 + 2, 20001); expect_refusal("stored file past the container", &c, &h, "runs past");
    /* a record made with one header file does not encode with another */
    {
        FRESH();
        ptest_buf content, record;
        char err[512];
        CHECK(do_decode(&c, &h, &content, &record, err) == VG_OK);
        ptest_mem cm, rm, hm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
        h.p[0x600 + ft2] ^= 2;      /* file a: obfuscated now */
        vg_reader side = ptest_reader(&hm, h.p, h.n);
        void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
        unsigned char *out = malloc(c.n);
        int same = e && P->encode(e, 0, out, c.n, err, sizeof err) == VG_OK && memcmp(out, c.p, c.n) == 0;
        CHECK(!same);
        if (e) P->encoder_close(e);
        h.p[0x600 + ft2] ^= 2;
        put64(h.p + 0x600 + ft2 + 2, 50001);      /* file a: a byte longer */
        side = ptest_reader(&hm, h.p, h.n);
        e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
        CHECK(e == NULL);
        if (e) P->encoder_close(e);
        free(out);
        /* a family unit whose known-answer check this build's zlib does not give is refused when the encoder opens */
        h.p[0x600 + ft2 + 2] = hdr.p[0x600 + ft2 + 2];
        memcpy(h.p, hdr.p, hdr.n);
        side = ptest_reader(&hm, h.p, h.n);
        rr = ptest_reader(&rm, record.p, record.n);
        e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
        CHECK(e != NULL);
        if (e) P->encoder_close(e);
        rstat st = record_stats(&rr);
        CHECK(st.first_family != UINT64_MAX);
        if (st.first_family != UINT64_MAX) {
            record.p[st.first_family + 1 + 5] ^= 0x10;    /* the first byte of its known-answer CRC (after the kind and a 5-byte setting) */
            e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
            CHECK(e == NULL);
            if (e) P->encoder_close(e);
            else CHECK(strstr(err, "chunk 0") != NULL);
        }
        free(content.p); free(record.p);
    }
#undef FRESH
    free(c.p); free(h.p); free(hdr.p); free(vol[0].p);
    (void)hs;
}

/* ---- fuzz --------------------------------------------------------------------------------------------------------- */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

static void fuzz(int rounds)
{
    sfile F[] = {
        { "D", "a.bin", text_src, 40000, 1, 1, K_ZLIB, 16384, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
        { "D", "b.bin", mix_src, 9000, 0, 1, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
        { "E", "c.bin", text_src + 3, 20000, 1, 0, K_FIXED_STORED, 8192, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
        { "E", "d.bin", mix_src, 30000, 1, 0, K_ZLIB, 16384, 6, 0, 0, 2, 0, 0, 0, 0, 0 },
        { "E", "e.bin", text_src, 30000, 1, 1, K_ZLIB, 16384, 6, 0, 0, 2, 2000, 0, 0, 0, 0 },
        { "E", "f.bin", rand_src, 3000, 0, 0, K_ZLIB, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0 },
    };
    sset S = { 0x0100600Cu, 3, F, 6 };
    ptest_buf hdr, vols[3], a = { 0 };
    build(&S, &hdr, vols);
    for (int k = 0; k < 3; ++k) ptest_buf_write(&a, vols[k].p, vols[k].n);
    ptest_buf c0, r0;
    char err[512];
    int base = do_decode(&a, &hdr, &c0, &r0, err) == VG_OK;
    CHECK(base);
    if (!base) { fprintf(stderr, "  fuzz base: %s\n", err); return; }
    unsigned char *x = malloc(a.n), *hx = malloc(hdr.n), *y = malloc(r0.n), *out = malloc(a.n + 1);
    int decoded = 0, opened = 0, wrong = 0;
    for (int it = 0; it < rounds; ++it) {
        /* the volumes or the header file, damaged: whenever decode takes them, encode gives the volumes back exactly */
        memcpy(x, a.p, a.n);
        memcpy(hx, hdr.p, hdr.n);
        int flips = 1 + (int)(rnd() % 6);
        for (int f = 0; f < flips; ++f) {
            int where = (int)(rnd() % 3);
            if (where == 0) {
                size_t at = rnd() % 2 ? (size_t)(rnd() % a.n) : (size_t)(rnd() % 96) + (rnd() % 3) * (vols[0].n);
                if (at >= a.n) at = a.n - 1;
                x[at] = rnd() % 2 ? (unsigned char)rnd() : (unsigned char)(x[at] ^ (1u << (rnd() % 8)));
            } else {
                size_t at = rnd() % 2 ? (size_t)(rnd() % hdr.n) : 0x600 + (size_t)(rnd() % (hdr.n - 0x600));
                if (rnd() % 4 == 0) at = 0x200 + (size_t)(rnd() % 0x30);
                hx[at] = rnd() % 2 ? (unsigned char)rnd() : (unsigned char)(hx[at] ^ (1u << (rnd() % 8)));
            }
        }
        ptest_buf xb = { x, rnd() % 16 == 0 ? (size_t)(rnd() % a.n) : a.n, a.n };
        ptest_buf hb = { hx, rnd() % 32 == 0 ? (size_t)(rnd() % hdr.n) : hdr.n, hdr.n };
        ptest_mem m, hm;
        vg_reader r = ptest_reader(&m, xb.p, xb.n), side = ptest_reader(&hm, hb.p, hb.n);
        size_t count = 0;
        P->recognise(&r);
        P->list_sides(&r, &side, count_member, &count, err, sizeof err);
        ptest_buf c, rec;
        if (do_decode(&xb, &hb, &c, &rec, err) == VG_OK) {
            ++decoded;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
            if (!e || P->encode(e, 0, out, xb.n, err, sizeof err) != VG_OK || memcmp(out, xb.p, xb.n) != 0) ++wrong;
            if (e) P->encoder_close(e);
        }
        free(c.p); free(rec.p);
        /* the record (or the content), damaged: the encoder refuses or gives some bytes, never crashes or hangs */
        memcpy(y, r0.p, r0.n);
        int rf = 1 + (int)(rnd() % 6);
        for (int f = 0; f < rf; ++f) {
            size_t at = rnd() % 2 ? (size_t)(rnd() % r0.n) : r0.n - 1 - (size_t)(rnd() % (r0.n < 300 ? r0.n : 300));
            y[at] = rnd() % 2 ? (unsigned char)rnd() : (unsigned char)(y[at] ^ (1u << (rnd() % 8)));
        }
        size_t yn = rnd() % 16 == 0 ? (size_t)(rnd() % r0.n) : r0.n;
        ptest_mem cm, rm, hm0;
        unsigned char *cc = c0.p;
        size_t cn = rnd() % 16 == 0 ? (size_t)(rnd() % c0.n) : c0.n;
        unsigned char *cdam = NULL;
        if (rnd() % 4 == 0) { cdam = malloc(c0.n); memcpy(cdam, c0.p, c0.n); cdam[rnd() % (c0.n < 4000 ? c0.n : 4000)] ^= (unsigned char)(1u << (rnd() % 8)); cc = cdam; }
        vg_reader cr = ptest_reader(&cm, cc, cn), rr = ptest_reader(&rm, y, yn), side0 = ptest_reader(&hm0, hdr.p, hdr.n);
        uint64_t sz = P->encoded_size_sides(&cr, &rr, &side0, err, sizeof err);
        void *e = P->encoder_open_sides(&cr, &rr, &side0, err, sizeof err);
        if (e) {
            ++opened;
            for (int k = 0; k < 4 && sz != UINT64_MAX && sz; ++k) {
                uint64_t at = rnd() % sz;
                size_t n = (size_t)(rnd() % 40000) + 1;
                if (n > sz - at) n = (size_t)(sz - at);
                if (n <= a.n + 1) P->encode(e, at, out, n, err, sizeof err);
            }
            P->encoder_close(e);
        }
        free(cdam);
    }
    CHECK(wrong == 0);
    fprintf(stderr, "  fuzz: %d rounds, %d damaged sets decoded (each encoded back exactly), %d damaged records opened\n", rounds, decoded, opened);
    free(x); free(hx); free(y); free(out); free(a.p); free(c0.p); free(r0.p); free(hdr.p);
    for (int k = 0; k < 3; ++k) free(vols[k].p);
}

/* ---- real sets ---------------------------------------------------------------------------------------------------- */

/* volumes joined, read through pread */
typedef struct joined { int fd[64]; uint64_t at[65]; int n; } joined;
static int joined_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    joined *j = ctx;
    unsigned char *o = buf;
    while (n) {
        int k = 0;
        while (k + 1 < j->n && j->at[k + 1] <= at) ++k;
        uint64_t off = at - j->at[k];
        size_t m = j->at[k + 1] - at < n ? (size_t)(j->at[k + 1] - at) : n;
        ssize_t r = pread(j->fd[k], o, m, (off_t)off);
        if (r != (ssize_t)m) return VG_ERR;
        o += m; at += m; n -= m;
    }
    return VG_OK;
}

typedef struct fwriter { int fd; uint64_t n; } fwriter;
static int fw_write(void *ctx, const void *b, size_t n)
{
    fwriter *w = ctx;
    const unsigned char *p = b;
    while (n) { ssize_t r = write(w->fd, p, n); if (r <= 0) return VG_ERR; p += r; n -= (size_t)r; w->n += (uint64_t)r; }
    return VG_OK;
}
static int fd_read(void *ctx, uint64_t at, void *buf, size_t n) { return pread(*(int *)ctx, buf, n, (off_t)at) == (ssize_t)n ? VG_OK : VG_ERR; }

/* unshield's path for a member path (its directory: ' ', '<', '>', '[', ']' as '_'; every character past ASCII, as one
 * byte of the header's code page, as '_') */
static void unshield_name(const char *mine, char *out)
{
    const char *slash = strrchr(mine, '/');
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)mine; *p;) {
        int in_dir = slash && (const char *)p < slash;
        unsigned c = *p;
        if (c >= 0x80) { out[o++] = '_'; ++p; while ((*p & 0xC0) == 0x80) ++p; continue; }
        if (in_dir && (c == ' ' || c == '<' || c == '>' || c == '[' || c == ']')) c = '_';
        out[o++] = (char)c;
        ++p;
    }
    out[o] = 0;
}

typedef struct ucmp { const char *udir; int content_fd; uint64_t compared, matched, missing, differ; char **groups; int ngroups; } ucmp;
/* the bytes of member m (in the content) and of the file at path are the same */
static int same_file(const ucmp *u, const vg_member *m, const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat sb;
    fstat(fd, &sb);
    int same = (uint64_t)sb.st_size == m->size;
    unsigned char *a = malloc(1 << 20), *b = malloc(1 << 20);
    uint64_t at = m->nextents ? m->extents[0].at : 0;
    for (uint64_t done = 0; same && done < m->size;) {
        size_t k = m->size - done < (1u << 20) ? (size_t)(m->size - done) : (1u << 20);
        same = pread(fd, a, k, (off_t)done) == (ssize_t)k && pread(u->content_fd, b, k, (off_t)(at + done)) == (ssize_t)k && memcmp(a, b, k) == 0;
        done += k;
    }
    free(a); free(b);
    close(fd);
    return same;
}

/* A member against unshield's output: unshield puts every file under its file group's folder and keeps the last of
 * files that share a path, so a member (its "~N" for a duplicate taken off) is the same when the file at its path in
 * any group's folder is; it is missing when no group has that path. */
static int ucmp_member(void *user, const vg_member *m)
{
    ucmp *u = user;
    if (m->kind != VG_FILE) return VG_OK;
    u->compared++;
    char name[VG_MAX_PATH * 2 + 8], path[16384];
    unshield_name(m->path, name);
    char *t = strrchr(name, '~');
    if (t && t[1] >= '2' && t[1] <= '9' && strspn(t + 1, "0123456789") == strlen(t + 1)) *t = 0;
    int found = 0, same = 0;
    for (int g = 0; g < u->ngroups && !same; ++g) {
        snprintf(path, sizeof path, "%s/%s/%s", u->udir, u->groups[g], name);
        int r = same_file(u, m, path);
        if (r >= 0) found = 1;
        if (r == 1) same = 1;
    }
    if (same) u->matched++;
    else if (!found) { u->missing++; if (u->missing <= 5) fprintf(stderr, "    not in unshield's output: %s\n", m->path); }
    else { u->differ++; if (u->differ <= 10) fprintf(stderr, "    differs from unshield's (in every group): %s\n", m->path); }
    return VG_OK;
}

static void real_set(const char *hdrpath, char **vols, int nvol, const char *udir)
{
    joined J = { { 0 }, { 0 }, 0 };
    for (int k = 0; k < nvol && k < 64; ++k) {
        J.fd[k] = open(vols[k], O_RDONLY);
        if (J.fd[k] < 0) { perror(vols[k]); CHECK(0); return; }
        struct stat sb;
        fstat(J.fd[k], &sb);
        J.at[k + 1] = J.at[k] + (uint64_t)sb.st_size;
        J.n = k + 1;
    }
    size_t hn;
    unsigned char *hp = ptest_slurp(hdrpath, &hn);
    CHECK(hp != NULL);
    if (!hp) return;
    ptest_mem hm;
    vg_reader side = ptest_reader(&hm, hp, hn);
    vg_reader cont = { &J, J.at[J.n], joined_read };
    char cpath[2048], rpath[2048], err[512] = "";
    snprintf(cpath, sizeof cpath, "%s/real.content", dir);
    snprintf(rpath, sizeof rpath, "%s/real.record", dir);
    fwriter cw = { open(cpath, O_RDWR | O_CREAT | O_TRUNC, 0600), 0 }, rw = { open(rpath, O_RDWR | O_CREAT | O_TRUNC, 0600), 0 };
    vg_writer cwr = { &cw, fw_write }, rwr = { &rw, fw_write };
    size_t members = 0;
    CHECK(P->recognise(&cont) == 1);
    int lok = P->list_sides(&cont, &side, count_member, &members, err, sizeof err) == VG_OK;
    CHECK(lok);
    if (!lok) fprintf(stderr, "  real %s: list: %s\n", vols[0], err);
    int dok = P->decode_sides(&cont, &side, &cwr, &rwr, err, sizeof err) == VG_OK;
    CHECK(dok);
    if (!dok) fprintf(stderr, "  real %s: decode: %s\n", vols[0], err);
    if (dok) {
        vg_reader cr = { &cw.fd, cw.n, fd_read }, rr = { &rw.fd, rw.n, fd_read };
        uint64_t sz = P->encoded_size_sides(&cr, &rr, &side, err, sizeof err);
        CHECK(sz == cont.size);
        void *e = P->encoder_open_sides(&cr, &rr, &side, err, sizeof err);
        CHECK(e != NULL);
        if (!e) fprintf(stderr, "  real: encoder_open: %s\n", err);
        int same = e != NULL;
        unsigned char *a = malloc(1 << 20), *b = malloc(1 << 20);
        for (uint64_t at = 0; same && at < cont.size;) {
            size_t k = cont.size - at < (1u << 20) ? (size_t)(cont.size - at) : (1u << 20);
            same = P->encode(e, at, a, k, err, sizeof err) == VG_OK && joined_read(&J, at, b, k) == VG_OK && memcmp(a, b, k) == 0;
            if (!same) fprintf(stderr, "  real: encode differs near %llu: %s\n", (unsigned long long)at, err);
            at += k;
        }
        CHECK(same);
        /* random ranges */
        for (int q = 0; same && q < 200 && cont.size; ++q) {
            uint64_t at = rnd() % cont.size;
            size_t k = (size_t)(rnd() % 300000) + 1;
            if (k > cont.size - at) k = (size_t)(cont.size - at);
            if (k > (1u << 20)) k = 1u << 20;
            same = P->encode(e, at, a, k, err, sizeof err) == VG_OK && joined_read(&J, at, b, k) == VG_OK && memcmp(a, b, k) == 0;
        }
        CHECK(same);
        free(a); free(b);
        if (e) P->encoder_close(e);
        rstat st = record_stats(&rr);
        fprintf(stderr, "  real %s%s (%d volume%s): container %llu, %zu members, content %llu, record %llu (%.4f%% of the container; index %llu), "
                "%llu chunks: %llu family, %llu tokens; %llu files taken as plain; %s\n",
                vols[0], nvol > 1 ? " +" : "", nvol, nvol > 1 ? "s" : "", (unsigned long long)cont.size, members, (unsigned long long)cw.n,
                (unsigned long long)rw.n, 100.0 * (double)rw.n / (double)cont.size, (unsigned long long)st.index_n,
                (unsigned long long)st.chunks, (unsigned long long)st.family, (unsigned long long)st.tokens, (unsigned long long)st.plain, same ? "encoded back bit for bit" : "ENCODE DIFFERS");
        if (udir) {
            ucmp u = { udir, cw.fd, 0, 0, 0, 0, NULL, 0 };
            DIR *d = opendir(udir);
            struct dirent *de;
            while (d && (de = readdir(d))) {
                if (de->d_name[0] == '.') continue;
                u.groups = realloc(u.groups, (size_t)(u.ngroups + 1) * sizeof *u.groups);
                u.groups[u.ngroups++] = strdup(de->d_name);
            }
            if (d) closedir(d);
            P->list_sides(&cont, &side, ucmp_member, &u, err, sizeof err);
            fprintf(stderr, "    against unshield: %llu files compared, %llu the same, %llu not in its output, %llu different\n",
                    (unsigned long long)u.compared, (unsigned long long)u.matched, (unsigned long long)u.missing, (unsigned long long)u.differ);
            CHECK(u.differ == 0);
            CHECK(u.matched > 0);
            for (int g = 0; g < u.ngroups; ++g) free(u.groups[g]);
            free(u.groups);
        }
    }
    close(cw.fd); close(rw.fd);
    unlink(cpath); unlink(rpath);
    for (int k = 0; k < J.n; ++k) close(J.fd[k]);
    free(hp);
}

/* ---- version 2: a volume carrying its own header, InstallShield 5's old compression ------------------------------- */

typedef struct ofile { const char *name; const unsigned char *data; size_t n; int mode, obf; } ofile;   /* mode 0 stored, 1 old, 2 2-byte chunks;
    (versions 4, 5) 3 and 4: one zlib 0.93 stream at level 6, memLevel 8 and at level 9, memLevel 9 (InstallShield 5's);
    5: old chunks that are a stored block of the piece and the flush (no encoder here makes them);
    6: 2-byte-length chunks that are zlib 0.93's finished streams, the state reset between them (London 1969's) */

/* old compression: 10240-byte chunks, each a fresh raw deflate ended by Z_SYNC_FLUSH, never finished */
static ptest_buf old_bytes(const ofile *f)
{
    ptest_buf b = { 0 };
    if (f->mode == 3 || f->mode == 4) {
        /* one zlib 0.93 stream: every 10240 bytes deflated with its full flush, never finished */
        z093 *z = f->mode == 3 ? z093_new(6, 15, 8, 0) : z093_new(9, 15, 9, 0);
        unsigned char *o = malloc(z093_bound(10240));
        for (size_t at = 0; at < f->n; at += 10240) {
            size_t k = f->n - at < 10240 ? f->n - at : 10240;
            long r = z093_put(z, f->data + at, k, Z093_FULL, o, z093_bound(10240));
            CHECK(r > 0);
            if (r > 0) bw(&b, o, (size_t)r);
        }
        free(o);
        z093_free(z);
        return b;
    }
    if (f->mode == 6) {
        z093 *z = z093_new(6, 15, 8, 0);
        unsigned char *o = malloc(z093_bound(10240));
        for (size_t at = 0; at < f->n; at += 10240) {
            size_t k = f->n - at < 10240 ? f->n - at : 10240;
            long r = z093_put(z, f->data + at, k, Z093_FINISH, o, z093_bound(10240));
            CHECK(r > 0 && r <= 0xFFFF && z093_reset(z) == 0);
            if (r > 0) { w16(&b, (unsigned)r); bw(&b, o, (size_t)r); }
        }
        free(o);
        z093_free(z);
        return b;
    }
    if (f->mode == 5) {
        for (size_t at = 0; at < f->n; at += 10240) {
            size_t k = f->n - at < 10240 ? f->n - at : 10240;
            w8(&b, 0); w16(&b, (unsigned)k); w16(&b, (unsigned)~k & 0xFFFF);
            bw(&b, f->data + at, k);
            w8(&b, 0); w16(&b, 0); w16(&b, 0xFFFF);
        }
        return b;
    }
    unsigned char *z = malloc(40000);
    for (size_t at = 0; at < f->n;) {
        size_t k = f->n - at < 10240 ? f->n - at : 10240;
        z_stream s;
        memset(&s, 0, sizeof s);
        deflateInit2(&s, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        s.next_in = (unsigned char *)f->data + at; s.avail_in = (uInt)k; s.next_out = z; s.avail_out = 40000;
        deflate(&s, Z_SYNC_FLUSH);
        if (f->mode == 2) { deflate(&s, Z_FINISH); w16(&b, (unsigned)s.total_out); }
        bw(&b, z, s.total_out);
        deflateEnd(&s);
        at += k;
    }
    free(z);
    return b;
}

/* a version 5 volume: its common header names a cabinet descriptor at 0x200 inside itself (cds bytes), the file table
 * at 0x240, the files' data from `data_at` (0: right after the file table) */
static void self_volume(const ofile *F, int nf, uint32_t data_at, ptest_buf *v)
{
    ptest_buf *st = calloc((size_t)nf, sizeof *st);
    for (int i = 0; i < nf; ++i) {
        if (F[i].mode) st[i] = old_bytes(&F[i]); else bw(&st[i], F[i].data, F[i].n);
        if (F[i].obf) for (size_t q = 0; q < st[i].n; ++q) st[i].p[q] = obf(st[i].p[q], q);
    }
    ptest_buf ft = { 0 };
    zeros(&ft, 4u * (unsigned)(1 + nf));
    uint32_t doff = (uint32_t)ft.n;
    put_string(&ft, "", 0);
    uint32_t *noff = calloc((size_t)nf, sizeof *noff);
    for (int i = 0; i < nf; ++i) { noff[i] = (uint32_t)ft.n; put_string(&ft, F[i].name, 0); }
    while (ft.n % 8) w8(&ft, 0);
    size_t desc0 = ft.n;
    ft.n += (size_t)nf * 58;   /* (the descriptors, filled in below) */
    ptest_buf_write(&ft, "", 0);
    if (ft.n > ft.cap) { ft.p = realloc(ft.p, ft.n); ft.cap = ft.n; }
    memset(ft.p + desc0, 0, (size_t)nf * 58);
    uint32_t D = data_at ? data_at : (uint32_t)((0x240 + ft.n + 15) & ~(size_t)15);
    uint64_t at = D;
    for (int i = 0; i < nf; ++i) {
        unsigned char *e = ft.p + desc0 + 58 * (size_t)i;
        put32(ft.p + 4 * (1 + i), (uint32_t)(desc0 + 58 * (size_t)i));
        put32(e, noff[i]); put32(e + 4, 0); e[8] = (unsigned char)((F[i].mode ? 4 : 0) | (F[i].obf ? 2 : 0)); e[9] = 0;
        put32(e + 10, (uint32_t)F[i].n); put32(e + 14, (uint32_t)st[i].n); put32(e + 38, (uint32_t)at);
        at += st[i].n;
    }
    put32(ft.p, doff);
    memset(v, 0, sizeof *v);
    zeros(v, D);
    unsigned char *p = v->p;
    put32(p, 0x28635349); put32(p + 4, 0x01000004u); put32(p + 8, 0); put32(p + 12, 0x200); put32(p + 16, 0x30);
    put32(p + 20, D); put32(p + 28, 0); put32(p + 32, (uint32_t)nf - 1);
    unsigned char *cd = p + 0x200;
    put32(cd + 0x0C, 0x40); put32(cd + 0x10, (uint32_t)ft.n); put32(cd + 0x14, (uint32_t)ft.n); put32(cd + 0x1C, 1); put32(cd + 0x28, (uint32_t)nf);
    if (0x240 + ft.n <= D) memcpy(p + 0x240, ft.p, ft.n);
    for (int i = 0; i < nf; ++i) { bw(v, st[i].p, st[i].n); free(st[i].p); }
    free(st); free(noff); free(ft.p);
}

static int self_decode(const vg_plugin *Q, const ptest_buf *c, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, c->p, c->n);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return Q->decode(&r, &cw, &rw, err, 512);
}

static void self_headed(void)
{
    const vg_plugin *P2 = vg_plugin_find("ISCAB", 2);
    CHECK(P2 != NULL && P2->nsides == 0 && P2->list && P2->decode && P2->encoder_open);
    if (!P2) return;
    const ofile F[5] = { { "big.txt", text_src, 100000, 1, 0 }, { "obf.bin", mix_src, 45000, 1, 1 }, { "stored.dat", rand_src, 5000, 0, 0 },
                         { "one.txt", text_src + 7, 3000, 1, 0 }, { "chunks.txt", text_src + 99, 30000, 2, 0 } };
    ptest_buf v;
    self_volume(F, 5, 0, &v);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, v.p, v.n);
    CHECK(P2->recognise(&r) == 1);
    listing l = { 0 };
    l.order_ok = l.parents_ok = 1;
    char err[512] = "";
    CHECK(P2->list(&r, collect, &l, err, sizeof err) == VG_OK);
    ptest_buf content = { 0 }, record = { 0 };
    int ok = self_decode(P2, &v, &content, &record, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  self-headed: decode: %s\n", err);
    for (int i = 0; ok && i < 5; ++i) check_member("self-headed", &l, &content, F[i].name, F[i].data, F[i].n);
    CHECK(record.n >= 40 && memcmp(record.p + record.n - 40, "VGISCAB2", 8) == 0);
    CHECK(record.n * 10 < v.n);   /* (every old chunk a zlib family unit: zlib's sync flush, then the END_FLUSH setting) */
    fprintf(stderr, "  self-headed v5 volume: %zu bytes, content %zu, record %zu, %zu members\n", v.n, content.n, record.n, l.n);
    if (ok) {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == v.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e != NULL);
        if (e) {
            unsigned char *out = malloc(v.n);
            CHECK(P2->encode(e, 0, out, v.n, err, sizeof err) == VG_OK && memcmp(out, v.p, v.n) == 0);
            for (int k = 0; k < 80; ++k) {
                uint64_t at = rnd() % v.n;
                size_t n = (size_t)(rnd() % 30000) + 1;
                if (n > v.n - at) n = (size_t)(v.n - at);
                CHECK(P2->encode(e, at, out, n, err, sizeof err) == VG_OK && memcmp(out, v.p + at, n) == 0);
            }
            P2->encoder_close(e);
            free(out);
        }
    }
    /* version 1, given the volume's own header as its side input, refuses the old-compression files */
    {
        ptest_buf c1 = { 0 }, r1 = { 0 };
        ptest_mem cm, hm;
        vg_reader cr = ptest_reader(&cm, v.p, v.n), side = ptest_reader(&hm, v.p, v.n);
        vg_writer cw = ptest_writer(&c1), rw = ptest_writer(&r1);
        CHECK(P->decode_sides(&cr, &side, &cw, &rw, err, sizeof err) == VG_ERR);
        free(c1.p); free(r1.p);
    }
    /* a volume of 2-byte-length chunks only: version 2's record is version 1's (with the volume's header as its side) */
    {
        const ofile G[2] = { { "a.txt", text_src, 40000, 2, 0 }, { "b.dat", rand_src, 3000, 0, 0 } };
        ptest_buf w, c1 = { 0 }, r1 = { 0 }, c2 = { 0 }, r2 = { 0 };
        self_volume(G, 2, 0, &w);
        CHECK(self_decode(P2, &w, &c2, &r2, err) == VG_OK);
        ptest_mem cm, hm;
        vg_reader cr = ptest_reader(&cm, w.p, w.n), side = ptest_reader(&hm, w.p, w.n);
        vg_writer cw = ptest_writer(&c1), rw = ptest_writer(&r1);
        CHECK(P->decode_sides(&cr, &side, &cw, &rw, err, sizeof err) == VG_OK);
        CHECK(r1.n == r2.n && memcmp(r1.p, r2.p, r1.n) == 0 && c1.n == c2.n && memcmp(c1.p, c2.p, c1.n) == 0);
        CHECK(r2.n >= 40 && memcmp(r2.p + r2.n - 40, "VGISCAB1", 8) == 0);
        free(w.p); free(c1.p); free(r1.p); free(c2.p); free(r2.p);
    }
    /* refused: no descriptor inside the volume (not recognised); the last chunk's flush marker cut off; a file's data
     * inside the header */
    {
        ptest_buf w = { 0 };
        bw(&w, v.p, v.n);
        put32(w.p + 12, 0);
        ptest_mem mw; vg_reader rw_ = ptest_reader(&mw, w.p, w.n);
        CHECK(P2->recognise(&rw_) == 0);
        free(w.p);
        const ofile H[1] = { { "x.txt", text_src, 25000, 1, 0 } };
        self_volume(H, 1, 0, &w);
        w.n -= 4;   /* (the marker of the last chunk; the descriptor still says the old size) */
        ptest_buf c = { 0 }, rr = { 0 };
        CHECK(self_decode(P2, &w, &c, &rr, err) == VG_ERR);
        free(w.p); free(c.p); free(rr.p);
        self_volume(H, 1, 0x210, &w);   /* (the data starts inside the descriptor: the table not even written) */
        c.n = rr.n = 0;
        CHECK(self_decode(P2, &w, &c, &rr, err) == VG_ERR);
        free(w.p); free(c.p); free(rr.p);
    }
    /* changed bytes: refused or decoded, never a crash, and what decodes encodes back */
    for (int round = 0; round < 300; ++round) {
        ptest_buf w = { 0 }, c = { 0 }, rr = { 0 };
        bw(&w, v.p, v.n);
        int nch = 1 + (int)(rnd() % 4);
        for (int k = 0; k < nch; ++k) w.p[rnd() % (round % 2 ? 0x400 : w.n)] ^= (unsigned char)(1 + rnd() % 255);
        if (self_decode(P2, &w, &c, &rr, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr2 = ptest_reader(&rm, rr.p, rr.n);
            void *e = P2->encoder_open(&cr, &rr2, err, sizeof err);
            CHECK(e != NULL);
            if (e) { unsigned char *out = malloc(w.n); CHECK(P2->encode(e, 0, out, w.n, err, sizeof err) == VG_OK && memcmp(out, w.p, w.n) == 0); free(out); P2->encoder_close(e); }
        }
        free(w.p); free(c.p); free(rr.p);
    }
    free_listing(&l);
    free(content.p); free(record.p); free(v.p);
}

/* ---- version 3: files flagged obfuscated whose data is plain --------------------------------------------------------- */

static void plain_flagged(void)
{
    const vg_plugin *P1 = P, *P3 = vg_plugin_find("ISCAB", 3);
    CHECK(P3 != NULL && P3->nsides == 1 && P3->decode_sides && P3->encoder_open_sides && P3->list_sides);
    if (!P3) return;
    for (int pass = 0; pass < 2; ++pass) {
        uint32_t version = pass ? 0x0100600Cu : 0x01005201u;
        sfile F[] = {
            { "W", "fake.bin", text_src, 60000, 1, 2, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "real.bin", mix_src, 50000, 1, 1, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "plain.bin", text_src + 5, 30000, 1, 0, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "obfstored.bin", rand_src, 9000, 0, 1, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "fake2.bin", mix_src + 77, 23000, 1, 2, K_STORED_BLOCKS, 8192, 6, 0, 3, 1, 0, 0, 0, 0, 0 },
        };
        sset S = { version, 1, F, 5 };
        ptest_buf hdr, vols[8], content = { 0 }, record = { 0 };
        char err[512] = "";
        build(&S, &hdr, vols);
        /* version 1 refuses it (the flagged file's first chunk does not inflate deobfuscated) */
        P = P1;
        CHECK(do_decode(&vols[0], &hdr, &content, &record, err) == VG_ERR);
        free(content.p); free(record.p);
        /* version 3 decodes it */
        P = P3;
        listing l;
        CHECK(do_list(&vols[0], &hdr, &l, err) == VG_OK);
        if (round_trip(pass ? "plain-flagged v6" : "plain-flagged v5", &vols[0], &hdr, &content, &record, 60)) {
            CHECK(record.n >= 40 && memcmp(record.p + record.n - 40, "VGISCAB3", 8) == 0);
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, record.p, record.n);
            rstat st = record_stats(&rr);
            CHECK(st.plain == 2);
            for (int i = 0; i < 5; ++i) {
                char path[64];
                snprintf(path, sizeof path, "W/%s", F[i].name);
                check_member("plain-flagged", &l, &content, path, F[i].data, F[i].n);
            }
            fprintf(stderr, "  plain-flagged v%d: container %zu, content %zu, record %zu, %llu files taken as plain\n", pass ? 6 : 5,
                    vols[0].n, content.n, record.n, (unsigned long long)st.plain);
            /* the same volume under a header that does not flag fake.bin: its record is refused */
            sfile G[5];
            memcpy(G, F, sizeof G);
            G[0].obf = 0;
            sset S2 = { version, 1, G, 5 };
            ptest_buf hdr2, vols2[8];
            build(&S2, &hdr2, vols2);
            CHECK(vols2[0].n == vols[0].n && memcmp(vols2[0].p, vols[0].p, vols[0].n) == 0);
            ptest_mem cm, rm2, hm;
            vg_reader cr = ptest_reader(&cm, content.p, content.n), rr2 = ptest_reader(&rm2, record.p, record.n), side2 = ptest_reader(&hm, hdr2.p, hdr2.n);
            void *e = P3->encoder_open_sides(&cr, &rr2, &side2, err, sizeof err);
            CHECK(e == NULL);
            if (e) P3->encoder_close(e);
            /* ... and that header's own decode has no plain file: version 1's record exactly */
            ptest_buf c1 = { 0 }, r1 = { 0 }, c3 = { 0 }, r3 = { 0 };
            G[4].obf = 0;
            sset S3 = { version, 1, G, 5 };
            ptest_buf hdr3, vols3[8];
            build(&S3, &hdr3, vols3);
            P = P1; CHECK(do_decode(&vols3[0], &hdr3, &c1, &r1, err) == VG_OK);
            P = P3; CHECK(do_decode(&vols3[0], &hdr3, &c3, &r3, err) == VG_OK);
            CHECK(r1.n == r3.n && r1.n >= 40 && memcmp(r1.p, r3.p, r1.n) == 0 && memcmp(r3.p + r3.n - 40, "VGISCAB1", 8) == 0);
            CHECK(c1.n == c3.n && memcmp(c1.p, c3.p, c1.n) == 0);
            free(c1.p); free(r1.p); free(c3.p); free(r3.p);
            free(hdr2.p); free(hdr3.p);
            for (int k = 0; k < S2.nvol; ++k) { free(vols2[k].p); free(vols3[k].p); }
        }
        free_listing(&l);
        free(content.p); free(record.p);
        /* a flagged file whose first chunk inflates neither way: refused */
        {
            ptest_buf c = { 0 };
            bw(&c, vols[0].p, vols[0].n);
            /* fake.bin's data is the volume's first file: its first chunk's first deflate byte, made a reserved block type */
            ptest_buf sb = stored_bytes(&F[0]);
            const unsigned char *hit = memmem(c.p, c.n, sb.p, sb.n);
            CHECK(hit != NULL);
            if (hit) c.p[(size_t)(hit - c.p) + 2] = 0x07;   /* BFINAL 1, BTYPE 3: a reserved block type */
            free(sb.p);
            ptest_buf c2 = { 0 }, r2 = { 0 };
            CHECK(do_decode(&c, &hdr, &c2, &r2, err) == VG_ERR);
            free(c.p); free(c2.p); free(r2.p);
        }
        free(hdr.p);
        for (int k = 0; k < S.nvol; ++k) free(vols[k].p);
    }
    /* a self-headed volume of old compression, its own header as side input: version 3 reads it as version 2 does */
    {
        const ofile H[3] = { { "old.txt", text_src, 50000, 1, 0 }, { "obf.bin", mix_src, 30000, 1, 1 }, { "two.txt", text_src + 9, 20000, 2, 0 } };
        ptest_buf w, c = { 0 }, r = { 0 };
        self_volume(H, 3, 0, &w);
        char err[512] = "";
        P = P3;
        CHECK(round_trip("self-headed under version 3", &w, &w, &c, &r, 40));
        CHECK(r.n >= 40 && memcmp(r.p + r.n - 40, "VGISCAB2", 8) == 0);
        P = P1;
        ptest_buf c1 = { 0 }, r1 = { 0 };
        CHECK(do_decode(&w, &w, &c1, &r1, err) == VG_ERR);
        free(w.p); free(c.p); free(r.p); free(c1.p); free(r1.p);
    }
    P = P1;
}

/* ---- versions 4 and 5: exact only --------------------------------------------------------------------------------- */

/* zlib 0.93's own streams over this file's sources (zlib.net's zlib-0.93.tar.gz, built and run: every `every` bytes
 * deflated with Z_FULL_FLUSH, never finished, raw): their sizes and CRC-32s */
static void z093_known_answers(void)
{
    static const struct { int src; size_t n; int level, memlevel, strategy, wbits; size_t every, size; uint32_t crc; } K[] = {
        { 0, 100000, 6, 8, 0, 15, 10240, 15096, 0x8775812Du }, { 1, 150000, 9, 9, 0, 15, 10240, 90620, 0x0D96B812u },
        { 0, 100000, 1, 8, 0, 15, 10240, 20290, 0x06950BEEu }, { 1, 150000, 6, 8, 1, 15, 10240, 90950, 0xB38492F1u },
        { 0, 100000, 6, 8, 2, 15, 10240, 52037, 0xB0522691u }, { 0, 100000, 6, 8, 0, 12, 10240, 15187, 0xF2B5C181u },
        { 1, 150000, 4, 7, 0, 14, 32768, 90691, 0x8EB3328Cu }, { 0, 100000, 3, 5, 0, 10, 8192, 19162, 0xBA029FC7u },
    };
    for (size_t c = 0; c < sizeof K / sizeof K[0]; ++c) {
        const unsigned char *src = K[c].src ? mix_src : text_src;
        z093 *z = z093_new(K[c].level, K[c].wbits, K[c].memlevel, K[c].strategy);
        CHECK(z != NULL);
        if (!z) continue;
        unsigned char *o = malloc(z093_bound(K[c].every));
        uLong crc = crc32(0, NULL, 0);
        size_t total = 0;
        for (size_t at = 0; at < K[c].n; at += K[c].every) {
            size_t k = K[c].n - at < K[c].every ? K[c].n - at : K[c].every;
            if (at == 2 * K[c].every) { z093 *d = z093_dup(z); CHECK(d != NULL); if (d) { z093_free(z); z = d; } }   /* (a copy goes on as the original) */
            long r = z093_put(z, src + at, k, Z093_FULL, o, z093_bound(K[c].every));
            CHECK(r > 0);
            if (r <= 0) break;
            crc = crc32(crc, o, (uInt)r);
            total += (size_t)r;
        }
        CHECK(total == K[c].size && crc == K[c].crc);
        if (total != K[c].size || crc != K[c].crc)
            fprintf(stderr, "  zlib 0.93 known answer %zu: %zu bytes, CRC %08lX (zlib 0.93 made %zu, %08X)\n", c, total, (unsigned long)crc, K[c].size, (unsigned)K[c].crc);
        free(o);
        z093_free(z);
    }
    /* parameters zlib 0.93 does not take */
    CHECK(z093_new(0, 15, 8, 0) == NULL && z093_new(6, 16, 8, 0) == NULL && z093_new(6, 8, 8, 0) == NULL && z093_new(6, 15, 10, 0) == NULL && z093_new(6, 15, 8, 3) == NULL);
}

/* decode a self-headed volume with Q (no side input), encode it back whole, at random ranges and backwards; 1 when it all holds */
static int self_round_trip(const vg_plugin *Q, const char *label, const ptest_buf *v, ptest_buf *content, ptest_buf *record, int nrandom)
{
    char err[512] = "";
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    int ok = self_decode(Q, v, content, record, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(Q->encoded_size(&cr, &rr, err, sizeof err) == v->n);
    void *e = Q->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(v->n);
    int good = Q->encode(e, 0, out, v->n, err, sizeof err) == VG_OK && memcmp(out, v->p, v->n) == 0;
    CHECK(good);
    if (!good) fprintf(stderr, "  %s: whole encode differs (%s)\n", label, err);
    for (int k = 0; good && k < nrandom; ++k) {
        uint64_t at = rnd() % v->n;
        size_t n = (size_t)(rnd() % 30000) + 1;
        if (n > v->n - at) n = (size_t)(v->n - at);
        good = Q->encode(e, at, out, n, err, sizeof err) == VG_OK && memcmp(out, v->p + at, n) == 0;
        if (!good) fprintf(stderr, "  %s: range %llu+%zu: %s\n", label, (unsigned long long)at, n, err);
    }
    /* backwards, a few KiB at a time from the end (every step a read before the last one) */
    for (uint64_t end = v->n; good && end > 0;) {
        size_t n = end < 7777 ? (size_t)end : 7777;
        end -= n;
        good = Q->encode(e, end, out, n, err, sizeof err) == VG_OK && memcmp(out, v->p + end, n) == 0;
        if (!good) fprintf(stderr, "  %s: backwards at %llu: %s\n", label, (unsigned long long)end, err);
    }
    CHECK(good);
    Q->encoder_close(e);
    free(out);
    return good;
}

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }

static void exact_versions(void)
{
    const double t0 = now_s();
    const vg_plugin *P4 = vg_plugin_find("ISCAB", 4), *P5 = vg_plugin_find("ISCAB", 5), *P2 = vg_plugin_find("ISCAB", 2), *P1 = P;
    CHECK(P4 != NULL && P4->nsides == 1 && P4->decode_sides && P4->encoder_open_sides && P4->list_sides && P4->record_kept);
    CHECK(P5 != NULL && P5->nsides == 0 && P5->decode && P5->encoder_open && P5->list && P5->record_kept);
    if (!P4 || !P5 || !P2) return;
    z093_known_answers();
    char err[512] = "";

    /* version 4: the sets whose chunks zlib makes (run_set checks VGISCAB4, family units only, record_kept 0) */
    P = P4;
    fprintf(stderr, "the sets with ISCAB 4 (their chunks all zlib's):\n");
    exact_run = 1;
    basic_sets();
    exact_run = 0;
    split_sets();
    /* zlib 0.93's finished chunks in a set with data1.hdr (Rollercoaster Tycoon's: 32768 bytes a chunk, the last shorter),
     * beside a chunk only today's zlib makes: its last 6 bytes match twice before, the later one followed by "Z", the
     * earlier by zeros, and zlib 0.93's search past the input's end (zeros) takes the earlier, today's the later */
    {
        unsigned char ends[3539];
        memcpy(ends, text_src, 1000); memcpy(ends + 1000, "QWERTY", 6); memset(ends + 1006, 0, 20);
        memcpy(ends + 1026, text_src + 1000, 2000); memcpy(ends + 3026, "QWERTYZ", 7); memcpy(ends + 3033, text_src + 3000, 500);
        memcpy(ends + 3533, "QWERTY", 6);
        sfile F[] = {
            { "D", "rct.dat", text_src, 51232, 1, 0, K_Z093C, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "D", "obf.dat", mix_src, 70000, 1, 1, K_Z093C, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "D", "z.dat", ends, sizeof ends, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "D", "s.dat", rand_src, 3000, 0, 0, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
        };
        sset S = { 0x01007000u, 1, F, 4 };   /* (Rollercoaster Tycoon's version word) */
        P = P4;
        listing l;
        ptest_buf content;
        rstat st = run_set("zlib 0.93 finished chunks, version 4", &S, 1, 1, &l, &content);
        CHECK(st.z93c == 2 && st.chunks == 1 && st.family == 1);   /* (z.dat's one chunk: today's zlib's) */
        if (st.z93c != 2 || st.chunks != 2) fprintf(stderr, "  zlib 0.93 chunks: %llu taken as zlib 0.93's, %llu chunks, %llu family\n", (unsigned long long)st.z93c, (unsigned long long)st.chunks, (unsigned long long)st.family);
        if (content.p) {
            check_member("zlib 0.93 chunks", &l, &content, "D/rct.dat", text_src, 51232);
            check_member("zlib 0.93 chunks", &l, &content, "D/obf.dat", mix_src, 70000);
            check_member("zlib 0.93 chunks", &l, &content, "D/z.dat", ends, sizeof ends);
        }
        free(content.p);
        free_listing(&l);
    }
    /* version 3's own case: a file flagged obfuscated whose bytes are plain (Ted Nugent's), beside obfuscated and plain ones */
    {
        sfile F[] = {
            { "W", "fake.bin", text_src, 60000, 1, 2, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "real.bin", mix_src, 50000, 1, 1, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "plain.bin", text_src + 5, 30000, 1, 0, K_ZLIB, 10240, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "W", "obfstored.bin", rand_src, 9000, 0, 1, K_ZLIB, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 },
        };
        sset S = { 0x01005201u, 1, F, 4 };
        P = P4;
        listing l;
        ptest_buf content;
        rstat st = run_set("plain-flagged, version 4", &S, 1, 1, &l, &content);
        CHECK(st.plain == 1);
        if (content.p) {
            check_member("plain-flagged v4", &l, &content, "W/fake.bin", text_src, 60000);
            check_member("plain-flagged v4", &l, &content, "W/real.bin", mix_src, 50000);
        }
        free(content.p);
        free_listing(&l);
    }
    /* ... and refuses the synthetic set with the chunks zlib does not make, which version 3 takes */
    {
        sfile F[] = {
            { "D", "a.bin", text_src, 50000, 1, 0, K_ZLIB, 32768, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
            { "D", "stored-blocks.bin", text_src, 40000, 1, 0, K_STORED_BLOCKS, 16384, 6, 0, 0, 1, 0, 0, 0, 0, 0 },
        };
        sset S = { 0x0100600Cu, 1, F, 2 };
        ptest_buf hdr, vol[1], c = { 0 }, r = { 0 };
        build(&S, &hdr, vol);
        P = P4;
        CHECK(do_decode(&vol[0], &hdr, &c, &r, err) == VG_ERR && strstr(err, "file 1") != NULL);
        free(c.p); free(r.p);
        P = vg_plugin_find("ISCAB", 3);
        CHECK(do_decode(&vol[0], &hdr, &c, &r, err) == VG_OK);
        /* record_kept: version 3's record is not a version 4 record */
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P4->record_kept(&rr) == UINT64_MAX && P5->record_kept(&rr) == UINT64_MAX);
        free(c.p); free(r.p); free(hdr.p); free(vol[0].p);
    }
    P = P1;
    fprintf(stderr, "  [%.1f s] version 4's sets\n", now_s() - t0);

    /* version 5: zlib 0.93 streams in a self-headed volume */
    const size_t BIG = 3u << 20;
    unsigned char *big = malloc(BIG);
    for (size_t i = 0; i < BIG; ++i) big[i] = (i / 65536) % 3 ? (unsigned char)rnd() : text_src[i % TEXT_N];
    const ofile F[8] = { { "a.txt", text_src, 100000, 3, 0 }, { "b.bin", mix_src, 150000, 4, 0 }, { "obf.bin", text_src + 3, 45000, 3, 1 },
                         { "stored.dat", rand_src, 5000, 0, 0 }, { "one.txt", text_src + 7, 3000, 3, 0 }, { "chunks.txt", text_src + 99, 30000, 2, 0 },
                         { "big.bin", big, BIG, 3, 0 }, { "lond.txt", text_src + 11, 29278, 6, 0 } };
    ptest_buf v, content, record;
    self_volume(F, 8, 0, &v);
    if (self_round_trip(P5, "version 5, zlib 0.93 streams", &v, &content, &record, 120)) {
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, record.p, record.n);
        rstat st = record_stats(&rr);
        CHECK(record.n >= 40 && memcmp(record.p + record.n - 40, "VGISCAB4", 8) == 0);
        CHECK(st.z93 == 5 && st.z93c == 1 && st.chunks == 3 && st.family == 3);   /* (chunks.txt's three 2-byte-length chunks: zlib's) */
        CHECK(P5->record_kept(&rr) == 0 && P4->record_kept(&rr) == 0);
        CHECK(record.n < 400);
        fprintf(stderr, "  version 5, zlib 0.93 streams: volume %zu, content %zu, record %zu, %llu streams\n", v.n, content.n, record.n, (unsigned long long)st.z93);
        listing l = { 0 };
        l.order_ok = l.parents_ok = 1;
        ptest_mem m;
        vg_reader r = ptest_reader(&m, v.p, v.n);
        CHECK(P5->list(&r, collect, &l, err, sizeof err) == VG_OK);
        for (int i = 0; i < 8; ++i) check_member("version 5", &l, &content, F[i].name, F[i].data, F[i].n);
        free_listing(&l);
        /* a record with a changed setting: the encoder makes other bytes or refuses, never this volume */
        ptest_buf r2 = { 0 };
        bw(&r2, record.p, record.n);
        unsigned char *hit = NULL;
        for (size_t i = r2.n - 40; i-- > 0 && !hit;) if (r2.p[i] == 6 && r2.p[i + 1] == 15 && r2.p[i + 2] == 8 && r2.p[i + 3] == 0 && r2.p[i + 4] == 2) hit = r2.p + i;
        CHECK(hit != NULL);
        if (hit) {
            hit[0] = 7;
            ptest_mem cm, rm2;
            vg_reader cr = ptest_reader(&cm, content.p, content.n), rr2 = ptest_reader(&rm2, r2.p, r2.n);
            void *e = P5->encoder_open(&cr, &rr2, err, sizeof err);
            if (e) {
                unsigned char *out = malloc(v.n);
                CHECK(P5->encode(e, 0, out, v.n, err, sizeof err) != VG_OK || memcmp(out, v.p, v.n) != 0);
                free(out);
                P5->encoder_close(e);
            }
            hit[0] = 0;   /* (no level 0) */
            vg_reader rr3 = ptest_reader(&rm2, r2.p, r2.n);
            e = P5->encoder_open(&cr, &rr3, err, sizeof err);
            CHECK(e == NULL);
            if (e) P5->encoder_close(e);
            CHECK(P5->record_kept(&rr3) == UINT64_MAX);
        }
        free(r2.p);
    }
    free(content.p); free(record.p);
    /* version 4 with the volume's own header as side input: the same record */
    {
        ptest_buf c4 = { 0 }, r4 = { 0 };
        P = P4;
        const ofile G[3] = { F[0], F[2], F[5] };
        ptest_buf w;
        self_volume(G, 3, 0, &w);
        if (round_trip("version 4, zlib 0.93 streams, the volume's own header as side", &w, &w, &c4, &r4, 40)) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r4.p, r4.n);
            rstat st = record_stats(&rr);
            CHECK(st.z93 == 2 && P4->record_kept(&rr) == 0);
            ptest_buf c5 = { 0 }, r5 = { 0 };
            CHECK(self_decode(P5, &w, &c5, &r5, err) == VG_OK);
            CHECK(r5.n == r4.n && memcmp(r5.p, r4.p, r4.n) == 0 && c5.n == c4.n && memcmp(c5.p, c4.p, c4.n) == 0);
            free(c5.p); free(r5.p);
            /* version 2 takes the same volume, its zlib 0.93 chunks as units of other kinds (no setting per file) */
            ptest_buf c2 = { 0 }, rec2 = { 0 };
            CHECK(self_decode(P2, &w, &c2, &rec2, err) == VG_OK && rec2.n > r4.n * 4);
            free(c2.p); free(rec2.p);
        }
        P = P1;
        free(w.p); free(c4.p); free(r4.p);
    }
    free(v.p);
    fprintf(stderr, "  [%.1f s] zlib 0.93 volumes\n", now_s() - t0);
    /* version 2's own volume (old chunks zlib makes one by one): version 5 decodes it by the inherited family path */
    {
        const ofile H[4] = { { "big.txt", text_src, 100000, 1, 0 }, { "obf.bin", mix_src, 45000, 1, 1 }, { "stored.dat", rand_src, 5000, 0, 0 },
                             { "chunks.txt", text_src + 99, 30000, 2, 0 } };
        ptest_buf w, c = { 0 }, r = { 0 };
        self_volume(H, 4, 0, &w);
        if (self_round_trip(P5, "version 5, version 2's volume", &w, &c, &r, 40)) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            rstat st = record_stats(&rr);
            CHECK(st.z93 == 0 && st.family == st.chunks && st.chunks > 10 && st.tokens == 0 && st.model == 0 && st.z7 == 0);
            CHECK(P5->record_kept(&rr) == 0);
            fprintf(stderr, "  version 5, version 2's volume: %zu bytes, record %zu, %llu family units\n", w.n, r.n, (unsigned long long)st.family);
            /* the same record with its first unit said to be tokens: record_kept counts that unit's bytes */
            if (st.first_family < r.n) {
                r.p[st.first_family] = VGU_TOKENS;
                vg_reader rt = ptest_reader(&rm, r.p, r.n);
                const uint64_t k = P5->record_kept(&rt);
                CHECK(k > 0 && k != UINT64_MAX);
            }
        }
        free(w.p); free(c.p); free(r.p);
    }
    /* an old chunk no encoder here makes (a stored block of text): version 5 refuses the volume, version 2 takes it */
    {
        const ofile H[2] = { { "a.txt", text_src, 30000, 3, 0 }, { "stored-block.txt", text_src + 5, 25000, 5, 0 } };
        ptest_buf w, c = { 0 }, r = { 0 };
        self_volume(H, 2, 0, &w);
        CHECK(self_decode(P5, &w, &c, &r, err) == VG_ERR && strstr(err, "file 1") != NULL);
        if (!strstr(err, "file 1")) fprintf(stderr, "  version 5's refusal: %s\n", err);
        free(c.p); free(r.p);
        c.p = r.p = NULL; c.n = r.n = c.cap = r.cap = 0;
        CHECK(self_decode(P2, &w, &c, &r, err) == VG_OK);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P5->record_kept(&rr) == UINT64_MAX);   /* (a version 2 record) */
        free(w.p); free(c.p); free(r.p);
    }
    fprintf(stderr, "  [%.1f s] the inherited path and a refusal\n", now_s() - t0);
    /* changed bytes of a zlib 0.93 volume: refused or decoded, never a crash, and what decodes encodes back */
    {
        const ofile H[3] = { { "a.txt", text_src, 40000, 3, 0 }, { "b.bin", mix_src, 30000, 4, 1 }, { "s.dat", rand_src, 2000, 0, 0 } };
        ptest_buf w;
        self_volume(H, 3, 0, &w);
        for (int round = 0; round < 200; ++round) {
            ptest_buf x = { 0 }, c = { 0 }, r = { 0 };
            bw(&x, w.p, w.n);
            int nch = 1 + (int)(rnd() % 3);
            for (int k = 0; k < nch; ++k) x.p[rnd() % (round % 2 ? 0x400 : x.n)] ^= (unsigned char)(1 + rnd() % 255);
            if (self_decode(P5, &x, &c, &r, err) == VG_OK) {
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
                CHECK(P5->record_kept(&rr) == 0);
                void *e = P5->encoder_open(&cr, &rr, err, sizeof err);
                CHECK(e != NULL);
                if (e) { unsigned char *out = malloc(x.n); CHECK(P5->encode(e, 0, out, x.n, err, sizeof err) == VG_OK && memcmp(out, x.p, x.n) == 0); free(out); P5->encoder_close(e); }
            }
            free(x.p); free(c.p); free(r.p);
        }
        free(w.p);
    }
    fprintf(stderr, "  [%.1f s] changed bytes\n", now_s() - t0);
    /* record_kept on bytes that are no record */
    {
        unsigned char junk[100];
        for (int i = 0; i < 100; ++i) junk[i] = (unsigned char)rnd();
        ptest_mem jm;
        vg_reader jr = ptest_reader(&jm, junk, sizeof junk);
        CHECK(P4->record_kept(&jr) == UINT64_MAX);
        memcpy(junk + 60, "VGISCAB4", 8);
        jr = ptest_reader(&jm, junk, sizeof junk);
        CHECK(P4->record_kept(&jr) == UINT64_MAX);
    }
    free(big);
}

int main(int argc, char **argv)
{
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/vgfs_ptest_iscab.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir)) { perror(dir); return 2; }
    P = vg_plugin_find("ISCAB", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 1 && P->list_sides && P->decode_sides && P->encoded_size_sides && P->encoder_open_sides && P->encode && P->encoder_close);
    fprintf(stderr, "ISCAB 1 (zlib %s)\n", zlibVersion());
    make_sources();
    int real_only = getenv("ISCAB_REAL_ONLY") != NULL;
    if (getenv("ISCAB_V3_ONLY") && !real_only) { plain_flagged(); real_only = 1; }   /* (version 3's own cases: for mutation runs) */
    if (getenv("ISCAB_V45_ONLY") && !real_only) { exact_versions(); real_only = 1; }   /* (versions 4 and 5's own cases: for mutation runs) */
    if (!real_only) {
        basic_sets();
        split_sets();
        refusals();
        self_headed();
        plain_flagged();
        /* version 3 decodes every set version 1 does, to the same record (none has a plain-flagged file) */
        {
            const vg_plugin *P1 = P;
            P = vg_plugin_find("ISCAB", 3);
            if (P) { fprintf(stderr, "the same sets with ISCAB 3:\n"); basic_sets(); split_sets(); }
            P = P1;
        }
        CHECK(TOT.family > 0 && TOT.model > 0);
        exact_versions();
        fuzz(getenv("ISCAB_FUZZ_ROUNDS") ? atoi(getenv("ISCAB_FUZZ_ROUNDS")) : 1500);
    }
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0 && i + 1 < argc) {   /* the real sets after it: that plugin version */
            P = vg_plugin_find("ISCAB", (uint32_t)atoi(argv[++i]));
            CHECK(P != NULL && P->nsides == 1);
            if (!P || P->nsides != 1) break;
            fprintf(stderr, "real sets with ISCAB %u\n", P->version);
            continue;
        }
        if (strcmp(argv[i], "--real") == 0 && i + 2 < argc) {
            const char *h = argv[++i];
            char **v = &argv[i + 1];
            int n = 0;
            while (i + 1 < argc && strncmp(argv[i + 1], "--", 2) != 0) { ++i; ++n; }
            const char *udir = NULL;
            if (i + 2 < argc && strcmp(argv[i + 1], "--unshield") == 0) { udir = argv[i + 2]; i += 2; }
            real_set(h, v, n, udir);
        }
    }
    rmdir(dir);
    free(text_src); free(rand_src); free(mix_src); free(zero_src);
    return PTEST_DONE();
}
