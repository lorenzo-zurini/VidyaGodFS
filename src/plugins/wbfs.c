/* wbfs.c - the WBFS format plugin, version 1 (vgplugin.h): a Wii Backup File System file (.wbfs, as wbfs_file, Wii
 * Backup Manager and WIT write one disc), its disc as the content, one member "disc.iso". It reads no side inputs.
 *
 * THE FORMAT (big-endian; libwbfs's layout). Byte 0 is the head: "WBFS", the partition's sector count (32 bits), the
 * log2 of its sector size (hd sectors, 512 bytes as a rule) and of its WBFS sector size (2 MiB as a rule), a version
 * byte, a pad byte, then the disc table (a byte per disc slot: nonzero, used). The first disc's info follows at hd sector
 * 1: a copy of the disc's first 0x100 bytes, then the WLBA table, a 16-bit WBFS sector number per WBFS-sector-sized
 * block of the disc (0: the block is not in the file, the disc there is zeros: a scrubbed area). A Wii disc is at most
 * 143432 * 2 sectors of 32 KiB, so the table has that many bytes >> log2(WBFS sector size) entries. Block j of the disc
 * is the WBFS sector its entry names, at entry * WBFS sector size in the file.
 *
 * CONTENT: the disc, its blocks in order up to the last one the file holds, zeros where a block is not in the file (the
 * file does not keep the disc's size, and a scrubbed disc's areas past its data are not its bytes anyway). A Wii disc's partitions are AES-encrypted: they stay so in the content (no key, no decryption code:
 * the library takes Wii discs as decrypted images, the user's decision of 2026-11-29). A GameCube disc kept in a WBFS
 * file is the GCM plugin's.
 *
 * RECORD: every file byte outside the blocks' sectors (the head, the disc info, the rest of the first WBFS sector, any
 * gap) as SPANS of which only the stretches that are not zero are kept. Layout: the kept bytes, then an INDEX of varints
 * (the file's size; the spans: offset and length; the kept stretches: offset delta and length) and a 24-byte trailer
 * "VGWBFSR1", the index's offset and length. The encoder reads the head and the WLBA table back from the spans with the
 * code list uses, and checks that the spans are what the blocks leave.
 *
 * Hostile input: sector sizes 512 B to 4 KiB and 32 KiB to 64 MiB, the first disc slot used, its info within the
 * file, every named WBFS sector past the info and inside the file, no sector named twice.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WII_SECTORS (143432u * 2u)
#define WII_SECTOR_S 15u
#define TRAILER 24u
static const unsigned char TRAILER_MAGIC[8] = { 'V', 'G', 'W', 'B', 'F', 'S', 'R', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t le64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct span { uint64_t at, n; } span;
typedef struct blk { uint64_t at; uint32_t j; } blk;   /* a present block: its sector's offset in the file, its index */
typedef struct wbfs {
    uint64_t size, bs, disc;          /* the file's size, the WBFS sector size, the disc's size */
    uint32_t nblocks;                 /* WLBA entries */
    uint64_t info_at, info_n;
    blk *b;                           /* present blocks, in file order */
    uint32_t nb;
    uint64_t *slot;                   /* per block: its sector's file offset + 1 (0: absent) */
} wbfs;

static void wbfs_free(wbfs *w) { free(w->b); free(w->slot); w->b = NULL; w->slot = NULL; }

static int cmp_blk(const void *a, const void *b)
{
    const blk *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : 0;
}

static int wbfs_parse(const vg_reader *r, wbfs *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    unsigned char h[16];
    if (rd(r, 0, h, 16) || memcmp(h, "WBFS", 4) != 0) { seterr(err, errlen, "WBFS: no WBFS head"); return VG_ERR; }
    const unsigned hs = h[8], ws = h[9];
    if (hs < 9 || hs > 12 || ws < WII_SECTOR_S || ws > 26 || !h[12]) { seterr(err, errlen, "WBFS: sector sizes 2^%u and 2^%u, disc slot %u", hs, ws, h[12]); return VG_ERR; }
    w->size = r->size;
    w->bs = 1ull << ws;
    w->nblocks = WII_SECTORS >> (ws - WII_SECTOR_S);
    const uint64_t hsz = 1ull << hs;
    w->info_at = hsz;
    w->info_n = (0x100 + 2ull * w->nblocks + hsz - 1) / hsz * hsz;
    if (w->info_at + w->info_n > r->size) { seterr(err, errlen, "WBFS: the disc info runs past the file"); return VG_ERR; }
    unsigned char *t = malloc((size_t)w->nblocks * 2);
    w->slot = calloc(w->nblocks, sizeof *w->slot);
    w->b = malloc(sizeof *w->b * w->nblocks);
    if (!t || !w->slot || !w->b) { free(t); wbfs_free(w); seterr(err, errlen, "WBFS: out of memory"); return VG_ERR; }
    if (rd(r, w->info_at + 0x100, t, (size_t)w->nblocks * 2)) { free(t); wbfs_free(w); seterr(err, errlen, "WBFS: the disc info does not read"); return VG_ERR; }
    uint32_t last = 0;
    for (uint32_t j = 0; j < w->nblocks; ++j) {
        const uint32_t e = (uint32_t)t[2 * j] << 8 | t[2 * j + 1];
        if (!e) continue;
        const uint64_t at = (uint64_t)e * w->bs;
        if (at < w->info_at + w->info_n || at > r->size || w->bs > r->size - at) { free(t); wbfs_free(w); seterr(err, errlen, "WBFS: block %u's sector %u is outside the file", j, e); return VG_ERR; }
        w->slot[j] = at + 1;
        w->b[w->nb].at = at;
        w->b[w->nb].j = j;
        w->nb++;
        last = j + 1;
    }
    free(t);
    qsort(w->b, w->nb, sizeof *w->b, cmp_blk);
    for (uint32_t i = 1; i < w->nb; ++i)
        if (w->b[i].at == w->b[i - 1].at) { wbfs_free(w); seterr(err, errlen, "WBFS: a sector is named twice"); return VG_ERR; }
    w->disc = (uint64_t)last * w->bs;
    return VG_OK;
}

/* the spans: the file minus the present blocks' sectors */
static int spans_of(const wbfs *w, span **out, size_t *n)
{
    span *s = malloc(sizeof *s * ((size_t)w->nb + 1));
    if (!s) return -1;
    size_t k = 0;
    uint64_t pos = 0;
    for (uint32_t i = 0; i < w->nb; ++i) {
        if (w->b[i].at > pos) { s[k].at = pos; s[k].n = w->b[i].at - pos; k++; }
        pos = w->b[i].at + w->bs;
    }
    if (pos < w->size) { s[k].at = pos; s[k].n = w->size - pos; k++; }
    *out = s;
    *n = k;
    return 0;
}

static int wbfs_recognise(const vg_reader *r)
{
    unsigned char h[16];
    if (r->size < 1024 || rd(r, 0, h, 16) || memcmp(h, "WBFS", 4) != 0) return 0;
    return h[8] >= 9 && h[8] <= 12 && h[9] >= WII_SECTOR_S && h[9] <= 26 && h[12] != 0;
}

static int wbfs_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    wbfs w;
    if (wbfs_parse(r, &w, err, errlen)) return VG_ERR;
    vg_extent x = { 0, w.disc };
    vg_member m = { "disc.iso", w.disc, VG_FILE, VG_IN_CONTENT, NULL, w.disc ? 1 : 0, &x };
    (void)fn(user, &m);
    wbfs_free(&w);
    return VG_OK;
}

/* ---- varints ------------------------------------------------------------------------------------------------------ */

typedef struct obuf { uint8_t *p; size_t n, cap; int bad; } obuf;
static void ob_put(obuf *o, const void *p, size_t n)
{
    if (o->bad) return;
    if (o->n + n > o->cap) {
        size_t c = o->cap ? o->cap * 2 : 4096;
        while (c < o->n + n) c *= 2;
        uint8_t *q = realloc(o->p, c);
        if (!q) { o->bad = 1; return; }
        o->p = q; o->cap = c;
    }
    memcpy(o->p + o->n, p, n);
    o->n += n;
}
static void ob_v(obuf *o, uint64_t v) { uint8_t b[10]; size_t n = 0; do { b[n] = (uint8_t)(v & 0x7f); v >>= 7; if (v) b[n] |= 0x80; n++; } while (v); ob_put(o, b, n); }
typedef struct ibuf { const uint8_t *p; size_t n, at; int bad; } ibuf;
static uint64_t ib_v(ibuf *b)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (b->at >= b->n) { b->bad = 1; return 0; }
        const uint8_t x = b->p[b->at++];
        v |= (uint64_t)(x & 0x7f) << s;
        if (!(x & 0x80)) return v;
    }
    b->bad = 1;
    return 0;
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct kept { uint64_t at, n, rec; } kept;
typedef struct klist { kept *k; size_t n, cap; uint64_t rec_at; vg_writer *w; } klist;

/* the nonzero stretches of p[0, n) at file offset at: appended to the record and the list */
static int keep(klist *l, uint64_t at, const uint8_t *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        while (i < n && !p[i]) i++;
        if (i == n) break;
        size_t j = i, zeros = 0;
        while (j < n && zeros < 16) { if (p[j]) zeros = 0; else zeros++; j++; }
        const size_t len = j - zeros - i;
        if (l->n == l->cap) {
            const size_t c = l->cap ? l->cap * 2 : 256;
            kept *q = realloc(l->k, c * sizeof *q);
            if (!q) return VG_ERR;
            l->k = q; l->cap = c;
        }
        l->k[l->n].at = at + i; l->k[l->n].n = len; l->k[l->n].rec = l->rec_at; l->n++;
        if (l->w->write(l->w->ctx, p + i, len)) return VG_ERR;
        l->rec_at += len;
        i = j;
    }
    return VG_OK;
}

static void put_kept(obuf *o, const klist *l)
{
    ob_v(o, l->n);
    uint64_t last = 0;
    for (size_t i = 0; i < l->n; ++i) { ob_v(o, l->k[i].at - last); ob_v(o, l->k[i].n); last = l->k[i].at + l->k[i].n; }
}

static int wbfs_decode(const vg_reader *r, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    wbfs w;
    if (wbfs_parse(r, &w, err, errlen)) return VG_ERR;
    span *sp = NULL;
    size_t nsp = 0;
    klist ks = { 0 };
    ks.w = record;
    const size_t CH = 1u << 20;
    uint8_t *buf = malloc(CH), *zero = calloc(1, CH);
    int rc = VG_ERR;
    if (!buf || !zero || spans_of(&w, &sp, &nsp)) { seterr(err, errlen, "WBFS: out of memory"); goto done; }
    /* the spans' nonzero stretches, in file order */
    for (size_t i = 0; i < nsp; ++i)
        for (uint64_t at = 0; at < sp[i].n;) {
            const size_t n = sp[i].n - at < CH ? (size_t)(sp[i].n - at) : CH;
            if (rd(r, sp[i].at + at, buf, n) || keep(&ks, sp[i].at + at, buf, n)) { seterr(err, errlen, "WBFS: the file does not read"); goto done; }
            at += n;
        }
    /* the disc, block by block */
    for (uint32_t j = 0; (uint64_t)j * w.bs < w.disc; ++j)
        for (uint64_t at = 0; at < w.bs; at += CH) {
            const size_t n = w.bs - at < CH ? (size_t)(w.bs - at) : CH;
            const uint8_t *p = zero;
            if (w.slot[j]) { if (rd(r, w.slot[j] - 1 + at, buf, n)) { seterr(err, errlen, "WBFS: the file does not read"); goto done; } p = buf; }
            if (content->write(content->ctx, p, n)) { seterr(err, errlen, "WBFS: the content does not write"); goto done; }
        }
    obuf o = { 0 };
    ob_v(&o, w.size);
    ob_v(&o, nsp);
    for (size_t i = 0; i < nsp; ++i) { ob_v(&o, sp[i].at); ob_v(&o, sp[i].n); }
    put_kept(&o, &ks);
    uint8_t t[TRAILER];
    memcpy(t, TRAILER_MAGIC, 8);
    for (int i = 0; i < 8; ++i) { t[8 + i] = (uint8_t)(ks.rec_at >> (8 * i)); t[16 + i] = (uint8_t)((uint64_t)o.n >> (8 * i)); }
    if (o.bad || record->write(record->ctx, o.p, o.n) || record->write(record->ctx, t, TRAILER)) { free(o.p); seterr(err, errlen, "WBFS: the record does not write"); goto done; }
    free(o.p);
    rc = VG_OK;
done:
    wbfs_free(&w);
    free(sp); free(ks.k); free(buf); free(zero);
    return rc;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct enc {
    const vg_reader *content, *record;
    wbfs w;
    span *sp;
    size_t nsp;
    kept *ks;
    size_t nks;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    wbfs_free(&e->w);
    free(e->sp); free(e->ks);
    free(e);
}

/* bytes [at, at + n) of a region whose nonzero stretches are k[0, nk) (sorted): zeros, then the stretches over them */
static int fill_kept(const vg_reader *record, const kept *k, size_t nk, uint64_t at, uint8_t *p, size_t n)
{
    memset(p, 0, n);
    size_t lo = 0, hi = nk;
    while (lo < hi) { const size_t mid = (lo + hi) / 2; if (k[mid].at + k[mid].n <= at) lo = mid + 1; else hi = mid; }
    for (size_t i = lo; i < nk && k[i].at < at + n; ++i) {
        const uint64_t a = k[i].at > at ? k[i].at : at, z = k[i].at + k[i].n < at + n ? k[i].at + k[i].n : at + n;
        if (rd(record, k[i].rec + (a - k[i].at), p + (a - at), (size_t)(z - a))) return VG_ERR;
    }
    return VG_OK;
}

static int span_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    enc *e = ctx;
    /* (the head and the disc info lie in spans; reading through the kept stretches gives their bytes) */
    size_t lo = 0, hi = e->nsp;
    while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= at) lo = mid + 1; else hi = mid; }
    if (lo == e->nsp || at < e->sp[lo].at || n > e->sp[lo].at + e->sp[lo].n - at) return VG_ERR;
    return fill_kept(e->record, e->ks, e->nks, at, buf, n);
}

static int get_kept(ibuf *b, kept **out, size_t *nout, uint64_t *rat, uint64_t limit, uint64_t size)
{
    const uint64_t n = ib_v(b);
    if (b->bad || n > b->n) return -1;
    kept *k = malloc((n ? n : 1) * sizeof *k);
    if (!k) return -1;
    uint64_t last = 0;
    for (uint64_t i = 0; i < n; ++i) {
        const uint64_t d = ib_v(b), len = ib_v(b);
        k[i].at = last + d; k[i].n = len; k[i].rec = *rat;
        if (b->bad || !len || k[i].at > size || len > size - k[i].at || len > limit - *rat) { free(k); return -1; }
        *rat += len;
        last = k[i].at + len;
    }
    *out = k;
    *nout = (size_t)n;
    return 0;
}

static int read_trailer(const vg_reader *record, uint8_t **ix, uint64_t *at, uint64_t *n, char *err, size_t errlen)
{
    uint8_t t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) || memcmp(t, TRAILER_MAGIC, 8) != 0) { seterr(err, errlen, "WBFS: not a WBFS record"); return VG_ERR; }
    *at = le64(t + 8);
    *n = le64(t + 16);
    if (*n > (1ull << 30) || *at > record->size - TRAILER || *n != record->size - TRAILER - *at) { seterr(err, errlen, "WBFS: the record's index does not fit"); return VG_ERR; }
    *ix = malloc(*n ? (size_t)*n : 1);
    if (!*ix || rd(record, *at, *ix, (size_t)*n)) { free(*ix); *ix = NULL; seterr(err, errlen, "WBFS: the record does not read"); return VG_ERR; }
    return VG_OK;
}

static void *wbfs_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t *ix = NULL;
    uint64_t ix_at = 0, ix_n = 0;
    if (read_trailer(record, &ix, &ix_at, &ix_n, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { free(ix); seterr(err, errlen, "WBFS: out of memory"); return NULL; }
    e->content = content; e->record = record;
    ibuf b = { ix, (size_t)ix_n, 0, 0 };
    const uint64_t size = ib_v(&b), nsp = ib_v(&b);
    if (b.bad || nsp > ix_n) goto bad;
    e->sp = malloc((nsp ? nsp : 1) * sizeof *e->sp);
    if (!e->sp) goto bad;
    e->nsp = (size_t)nsp;
    uint64_t prev = 0;
    for (size_t i = 0; i < e->nsp; ++i) {
        e->sp[i].at = ib_v(&b); e->sp[i].n = ib_v(&b);
        if (b.bad || e->sp[i].at < prev || (i && e->sp[i].at == prev) || !e->sp[i].n || e->sp[i].n > size || e->sp[i].at > size - e->sp[i].n) goto bad;
        prev = e->sp[i].at + e->sp[i].n;
    }
    uint64_t rat = 0;
    if (get_kept(&b, &e->ks, &e->nks, &rat, ix_at, size) || rat != ix_at || b.at != b.n) goto bad;
    vg_reader vr = { e, size, span_read };
    if (wbfs_parse(&vr, &e->w, err, errlen)) { enc_free(e); free(ix); return NULL; }
    span *sp = NULL;
    size_t n2 = 0;
    if (spans_of(&e->w, &sp, &n2)) goto bad;
    int same = n2 == e->nsp;
    for (size_t i = 0; same && i < n2; ++i) same = sp[i].at == e->sp[i].at && sp[i].n == e->sp[i].n;
    free(sp);
    if (!same) goto bad;
    for (size_t i = 0; i < e->nks; ++i) {   /* every kept stretch lies in a span */
        size_t lo = 0, hi = e->nsp;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= e->ks[i].at) lo = mid + 1; else hi = mid; }
        if (lo == e->nsp || e->ks[i].at < e->sp[lo].at || e->ks[i].at + e->ks[i].n > e->sp[lo].at + e->sp[lo].n) goto bad;
    }
    if (content->size != e->w.disc) { seterr(err, errlen, "WBFS: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)e->w.disc); enc_free(e); free(ix); return NULL; }
    free(ix);
    return e;
bad:
    seterr(err, errlen, "WBFS: the record does not read");
    enc_free(e);
    free(ix);
    return NULL;
}

static int wbfs_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = ep;
    const wbfs *w = &e->w;
    uint8_t *p = buf;
    if (at > w->size || n > w->size - at) { seterr(err, errlen, "WBFS: past the file's end"); return VG_ERR; }
    while (n) {
        size_t lo = 0, hi = e->nsp;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo < e->nsp && at >= e->sp[lo].at) {
            const uint64_t k = e->sp[lo].at + e->sp[lo].n - at < n ? e->sp[lo].at + e->sp[lo].n - at : n;
            if (fill_kept(e->record, e->ks, e->nks, at, p, (size_t)k)) { seterr(err, errlen, "WBFS: the record does not read"); return VG_ERR; }
            p += k; at += k; n -= (size_t)k;
            continue;
        }
        lo = 0; hi = w->nb;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (w->b[mid].at + w->bs <= at) lo = mid + 1; else hi = mid; }
        if (lo == w->nb || at < w->b[lo].at) { seterr(err, errlen, "WBFS: no block at %llu", (unsigned long long)at); return VG_ERR; }
        const uint64_t in = at - w->b[lo].at, k = w->bs - in < n ? w->bs - in : n;
        if (rd(e->content, (uint64_t)w->b[lo].j * w->bs + in, p, (size_t)k)) { seterr(err, errlen, "WBFS: the content does not read"); return VG_ERR; }
        p += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

static uint64_t wbfs_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    (void)content;
    uint8_t *ix = NULL;
    uint64_t at, n;
    if (read_trailer(record, &ix, &at, &n, err, errlen)) return UINT64_MAX;
    ibuf b = { ix, (size_t)n, 0, 0 };
    const uint64_t size = ib_v(&b);
    free(ix);
    if (b.bad) { seterr(err, errlen, "WBFS: the record does not read"); return UINT64_MAX; }
    return size;
}

static void wbfs_encoder_close(void *e) { enc_free(e); }

const vg_plugin vg_plugin_wbfs = {
    VG_PLUGIN_ABI, "WBFS", 1,
    "Wii Backup File System file (one disc): the disc image, its scrubbed blocks zero (partitions stay encrypted)",
    wbfs_recognise, wbfs_list, wbfs_decode, wbfs_encoded_size, wbfs_encoder_open, wbfs_encode, wbfs_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
