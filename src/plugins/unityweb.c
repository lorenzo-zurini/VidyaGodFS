/* unityweb.c - the UNITYWEB format plugin, versions 1 and 2 (vgplugin.h): Unity 3 to 5's web bundles (.unity3d, the web
 * player's streamed files and AssetBundles: "UnityWeb", one LZMA stream, and "UnityRaw", stored). It reads no side
 * inputs. (UnityFS bundles, Unity 5 on, are unity.c's.)
 *
 * THE FORMAT (big-endian). "UnityWeb" or "UnityRaw" and a NUL, the format (1, 2 or 3), the Unity version and revision
 * strings ("3.x.x", "3.5.0f1", NUL-terminated), the smallest size to stream, the HEADER's size H, the levels to load
 * before streaming, the number of LEVELS and per level the compressed and the decoded size of the data up to its end
 * (the last level's: the whole data's), from format 2 the file's size, from format 3 the size of the data's file table;
 * then padding up to H. At H the DATA: UnityWeb, one LZMA stream (5 property bytes, its decoded size in 8 bytes little-
 * endian, then its coded bytes) of the last level's compressed size; UnityRaw, the data as it is. The decoded data is a
 * FILE TABLE (the number of files, then per file its path NUL-terminated, its offset in the data and its size), then the
 * files (serialized files, their .resS, …).
 *
 * CONTENT: the decoded data. MEMBERS: every file of its file table, its path cleaned (arcnames.h: '/' and '\' separate),
 * VG_IN_CONTENT at its range.
 *
 * RECORD: the HEAD (the header and, for UnityWeb, the stream's 13-byte LZMA header), the coded bytes when they are kept
 * RAW, the TAIL (whatever follows the data), then the INDEX (varints: the kind (0 stored, 1 made, 2 raw), the head's,
 * the coded bytes' and the tail's sizes, and when made the setting: the price model (0 the LZMA SDK 9.20's, 1 the SDK
 * 4.x's: lzmaenc.h), fb, the algorithm, the match finder's hash bytes (0: hash chain HC4), and an end mark), then a
 * 40-byte trailer: "VGUNWB01", the file's size, the content's size, where the index begins and its length.
 *
 * A stream is MADE when lzmaenc.h's one-shot encoder makes its coded bytes again from the decoded data with its
 * properties at one of the settings tried: the SDK 4.x's prices, normal mode, BT4, fb 273 (Unity 3.5's web bundles) and
 * the same with 9.20's prices; then fb 64 and 128 at each; an end mark only when the stream has one. Otherwise its
 * coded bytes stay RAW (in the record), never a refusal. The encoder makes a made stream whole when it opens (about 2
 * MB/s); a stream decoding to more than WEB_REMAKE_MAX bytes is kept RAW.
 *
 * VERSION 2 reads one more kind of stream: one with a stated size and no end mark whose range coder's last bytes would
 * decode into a few symbols more past that size (version 1 decodes until the input runs out and refuses it: "the data
 * does not decode"). Version 2 decodes such a stream to exactly its stated size, every input byte used (KSP's KSPedia
 * .ksp bundles, Unity 5.2.4: 80 of them, made again by the SDK 4.x's prices at fb 273). Everything else is version 1's;
 * its record's trailer magic is VGUNWB02, and each version refuses the other's records.
 *
 * Recognised: the signature, a format of 1 to 3, version strings of at most 64 bytes, a header that fits, at least one
 * level, and (UnityWeb) an LZMA header whose decoded size is the last level's (or unknown: all 0xFF bytes).
 */
#include "arcnames.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WEB_DATA_MAX (512u << 20)      /* decoded data of at most this many bytes */
#define WEB_REMAKE_MAX (64u << 20)     /* a stream made again whole (about 2 MB/s): above this, RAW */
#define TABLE_PREFIX (1u << 20)        /* the decoded bytes listing reads first for the file table (more if it needs) */
#define TRAILER 40u
static const unsigned char MAGIC[8] = { 'V', 'G', 'U', 'N', 'W', 'B', '0', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'U', 'N', 'W', 'B', '0', '2' };
enum { K_STORED = 0, K_MADE = 1, K_RAW = 2 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t le64(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* a reader over memory */
typedef struct memr { const unsigned char *p; } memr;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { if (n) memcpy(buf, ((const memr *)ctx)->p + at, n); return VG_OK; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct wbuf { unsigned char *p; size_t n, cap; int oom; } wbuf;
static void wb_put(wbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void wb_v(wbuf *b, uint64_t v) { unsigned char t[10]; size_t k = 0; do { t[k++] = (unsigned char)((v & 127) | (v > 127 ? 128 : 0)); v >>= 7; } while (v); wb_put(b, t, k); }
static int get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        const unsigned char c = p[(*i)++];
        *v |= (uint64_t)(c & 127) << s;
        if (!(c & 128)) return 0;
    }
    return -1;
}

/* ---- the header -------------------------------------------------------------------------------------------------- */

typedef struct web {
    int raw;                      /* UnityRaw: the data stored */
    uint64_t hsize;               /* H */
    uint64_t csize, usize;        /* the last level's: the data's stored and decoded sizes */
    uint64_t head;                /* the bytes kept as they are before the coded ones: H (+ 13: the LZMA header) */
    uint64_t body;                /* the coded (or stored) bytes after the head */
    uint64_t tail;                /* the bytes after the data */
    unsigned char props[5];
} web;

static int web_head(const vg_reader *c, web *w)
{
    unsigned char h[256];
    memset(w, 0, sizeof *w);
    const size_t avail = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (avail < 40 || rd(c, 0, h, avail) != VG_OK) return -1;
    if (memcmp(h, "UnityWeb", 9) == 0) w->raw = 0;
    else if (memcmp(h, "UnityRaw", 9) == 0) w->raw = 1;
    else return -1;
    const uint32_t format = be32(h + 9);
    if (format < 1 || format > 3) return -1;
    size_t p = 13;
    for (int s = 0; s < 2; ++s) {
        const unsigned char *z = memchr(h + p, 0, avail - p);
        if (!z || (size_t)(z - (h + p)) > 64) return -1;
        p = (size_t)(z - h) + 1;
    }
    if (p + 16 > avail) return -1;
    w->hsize = be32(h + p + 4);
    const uint32_t levels = be32(h + p + 12);
    p += 16;
    if (levels == 0 || levels > (avail - p) / 8) return -1;
    w->csize = be32(h + p + 8 * (levels - 1));
    w->usize = be32(h + p + 8 * (levels - 1) + 4);
    p += 8u * levels + (format >= 2 ? 4 : 0) + (format >= 3 ? 4 : 0);
    if (p > w->hsize || w->hsize > c->size || w->csize > c->size - w->hsize || w->usize > WEB_DATA_MAX) return -1;
    if (w->raw) {
        if (w->csize != w->usize) return -1;
        w->head = w->hsize;
        w->body = w->csize;
    } else {
        unsigned char l[13];
        if (w->csize < 13 + 5 || rd(c, w->hsize, l, 13) != VG_OK) return -1;
        memcpy(w->props, l, 5);
        const uint64_t stated = le64(l + 5);
        if (l[0] >= 9 * 5 * 5 || (stated != w->usize && stated != UINT64_MAX)) return -1;
        w->head = w->hsize + 13;
        w->body = w->csize - 13;
    }
    w->tail = c->size - w->hsize - w->csize;
    return 0;
}

static int web_recognise(const vg_reader *c)
{
    web w;
    return web_head(c, &w) == 0;
}

/* the decoded data's first `want` bytes (or all), into *out (*made of them); *mark: the stream ends in an end mark (when
 * decoded whole). 0, or -1 when it does not decode */
static int web_data(const vg_reader *c, const web *w, uint64_t want, unsigned char **out, uint64_t *made, int *mark, int ver)
{
    *out = NULL;
    *made = 0;
    *mark = 0;
    if (want > w->usize) want = w->usize;
    unsigned char *d = malloc((size_t)want + 64);
    if (!d) return -1;
    if (w->raw) {
        if (rd(c, w->head, d, (size_t)want) != VG_OK) { free(d); return -1; }
        *out = d;
        *made = want;
        return 0;
    }
    unsigned char *s = malloc(w->body ? (size_t)w->body : 1);
    if (!s || rd(c, w->head, s, (size_t)w->body) != VG_OK) { free(s); free(d); return -1; }
    size_t got = 0, used = 0;
    int status = 0, ok;
    if (want == w->usize) {
        /* whole: room past the end, so a stream with an end mark after its last byte still ends in it */
        ok = lzma1_decode_mem(w->props, s, (size_t)w->body, d, (size_t)want + 64, LZ1_UNTIL, &got, &used, &status) == 0 &&
             got == want && used == w->body && status != LZ1_STATUS_FULL;
        *mark = status == LZ1_STATUS_MARK;
        if (!ok && ver >= 2) {
            /* (version 2) a stream that stops at its stated size with no end mark, whose coder's last bytes would make a
             * few symbols more if decoding went on (KSP's KSPedia bundles, Unity 5.2): exactly the stated bytes */
            ok = lzma1_decode_mem(w->props, s, (size_t)w->body, d, (size_t)want, LZ1_EXACT, &got, &used, &status) == 0 &&
                 got == want && used == w->body;
            *mark = status == LZ1_STATUS_MARK;
        }
    } else {
        ok = lzma1_decode_mem(w->props, s, (size_t)w->body, d, (size_t)want, LZ1_UNTIL, &got, &used, &status) == 0 && got == want;
    }
    free(s);
    if (!ok) { free(d); return -1; }
    *out = d;
    *made = got;
    return 0;
}

/* ---- the file table ------------------------------------------------------------------------------------------------ */

/* the file table of d[0, n) (the data's first n of usize bytes): VG_OK, 1 when it needs more of the data, VG_ERR when
 * it is not one (err set). With fn, every file is given (paths cleaned). */
static int table(const unsigned char *d, uint64_t n, uint64_t usize, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (n < 4) return n < usize ? 1 : (seterr(err, errlen, "unityweb: the data has no file table"), VG_ERR);
    const uint32_t k = be32(d);
    if (k > VG_MAX_MEMBERS || k > usize / 9) { seterr(err, errlen, "unityweb: the file table's count does not fit the data"); return VG_ERR; }
    vgarc_entry *e = fn ? calloc(k ? k : 1, sizeof *e) : NULL;
    if (fn && !e) { seterr(err, errlen, "unityweb: out of memory"); return VG_ERR; }
    uint64_t p = 4;
    for (uint32_t i = 0; i < k; ++i) {
        const unsigned char *z = p < n ? memchr(d + p, 0, (size_t)(n - p)) : NULL;
        if (!z || (uint64_t)(z - d) + 9 > n) {
            free(e);
            if (n < usize) return 1;
            seterr(err, errlen, "unityweb: the file table runs past the data");
            return VG_ERR;
        }
        const uint64_t q = (uint64_t)(z - d) + 1, off = be32(d + q), sz = be32(d + q + 4);
        if ((uint64_t)(z - d) - p > VG_MAX_PATH || off > usize || sz > usize - off) {
            free(e);
            seterr(err, errlen, "unityweb: file %u lies outside the data", i);
            return VG_ERR;
        }
        if (e) { e[i].name = d + p; e[i].name_n = (size_t)((uint64_t)(z - d) - p); e[i].at = sz ? off : 0; e[i].n = sz; }
        p = q + 8;
    }
    int rc = VG_OK;
    if (fn) rc = vgarc_emit(e, k, 0, VG_IN_CONTENT, "unityweb", fn, user, err, errlen);
    free(e);
    return rc;
}

static int web_list_v(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen, int ver)
{
    web w;
    if (web_head(c, &w) != 0) { seterr(err, errlen, "unityweb: not a UnityWeb or UnityRaw bundle"); return VG_ERR; }
    for (uint64_t want = TABLE_PREFIX;; want *= 4) {
        unsigned char *d;
        uint64_t made;
        int mark;
        if (web_data(c, &w, want, &d, &made, &mark, ver) != 0) { seterr(err, errlen, "unityweb: the data does not decode"); return VG_ERR; }
        const int r = table(d, made, w.usize, fn, user, err, errlen);
        free(d);
        if (r != 1) return r;
        if (made >= w.usize) { seterr(err, errlen, "unityweb: the file table runs past the data"); return VG_ERR; }
    }
}

static int web_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return web_list_v(c, fn, user, err, errlen, 1); }
static int web_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return web_list_v(c, fn, user, err, errlen, 2); }

/* ---- making a stream again ------------------------------------------------------------------------------------------ */

typedef struct setting { unsigned model, fb, algo, hb, mark; } setting;

/* the coded bytes of d[0, n) at setting s with the stream's properties (*on of them, a malloc'd buffer), or NULL */
static unsigned char *remake(const unsigned char *d, uint64_t n, const unsigned char props[5], const setting *s, size_t *on)
{
    const unsigned lc = props[0] % 9, lp = props[0] / 9 % 5, pb = props[0] / 45;
    const uint32_t dict = (uint32_t)props[1] | (uint32_t)props[2] << 8 | (uint32_t)props[3] << 16 | (uint32_t)props[4] << 24;
    size_t cap = (size_t)n + (size_t)n / 2 + 4096;
    unsigned char *o = malloc(cap), pr[5];
    if (!o) return NULL;
    const int bt = s->hb != 0, hb = s->hb ? (int)s->hb : 4;
    const int r = s->model == 1 ? lzma_sdk4_encode(d, (size_t)n, dict, (int)lc, (int)lp, (int)pb, (int)s->fb, (int)s->algo, bt, hb, (int)s->mark, pr, o, &cap)
                                : lzma_sdk920_encode(d, (size_t)n, dict, (int)lc, (int)lp, (int)pb, (int)s->fb, (int)s->algo, bt, hb, (int)s->mark, pr, o, &cap);
    if (r != 0 || memcmp(pr, props, 5) != 0) { free(o); return NULL; }
    *on = cap;
    return o;
}

/* ---- decode ---------------------------------------------------------------------------------------------------------- */

static int count_member(void *user, const vg_member *m) { (void)m; ++*(uint64_t *)user; return VG_OK; }

/* the bundle made from content + record: its parts (the head, the coded bytes (made: a malloc'd buffer), the tail)
 * and sizes. 0, or -1 with err set. */
typedef struct webrec {
    uint64_t size, kind, head_n, body_n, tail_n, head_at, body_at, tail_at;   /* (places in the record) */
    setting s;
    unsigned char *made;          /* K_MADE: the coded bytes */
} webrec;

static int rec_read(const vg_reader *content, const vg_reader *record, webrec *R, int make, int ver, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(R, 0, sizeof *R);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, ver >= 2 ? MAGIC2 : MAGIC, 8) != 0) {
        seterr(err, errlen, "unityweb: not a record of this plugin");
        return -1;
    }
    R->size = le64(t + 8);
    const uint64_t csize = le64(t + 16), iat = le64(t + 24), in = le64(t + 32);
    if (csize != content->size || iat > record->size - TRAILER || in != record->size - TRAILER - iat || in > 256) {
        seterr(err, errlen, "unityweb: the record's trailer does not fit it");
        return -1;
    }
    unsigned char ix[256];
    if (rd(record, iat, ix, (size_t)in) != VG_OK) { seterr(err, errlen, "unityweb: the record does not read"); return -1; }
    size_t i = 0;
    uint64_t v[5] = { 0 };
    if (get_v(ix, (size_t)in, &i, &R->kind) || get_v(ix, (size_t)in, &i, &R->head_n) || get_v(ix, (size_t)in, &i, &R->body_n) ||
        get_v(ix, (size_t)in, &i, &R->tail_n) || R->kind > K_RAW) goto bad;
    if (R->kind == K_MADE) {
        for (int k = 0; k < 5; ++k) if (get_v(ix, (size_t)in, &i, &v[k])) goto bad;
        if (v[0] > 1 || v[1] < 5 || v[1] > 273 || v[2] > 1 || v[3] > 4 || v[3] == 1 || v[4] > 1) goto bad;
        R->s.model = (unsigned)v[0]; R->s.fb = (unsigned)v[1]; R->s.algo = (unsigned)v[2]; R->s.hb = (unsigned)v[3]; R->s.mark = (unsigned)v[4];
    }
    if (i != in) goto bad;
    /* the record: head, (raw) body, tail, index */
    const uint64_t rb = R->kind == K_RAW ? R->body_n : 0;
    if (R->head_n > iat || rb > iat - R->head_n || R->tail_n != iat - R->head_n - rb) goto bad;
    R->head_at = 0;
    R->body_at = R->head_n;
    R->tail_at = R->head_n + rb;
    if (R->head_n > R->size || R->body_n > R->size - R->head_n || R->tail_n != R->size - R->head_n - R->body_n) goto bad;
    if (R->kind == K_STORED && R->body_n != content->size) goto bad;
    if (R->kind == K_MADE && make) {
        if (content->size > WEB_REMAKE_MAX) goto bad;
        unsigned char *d = malloc(content->size ? (size_t)content->size : 1), props[13];
        if (!d) { seterr(err, errlen, "unityweb: out of memory"); return -1; }
        if (rd(content, 0, d, (size_t)content->size) != VG_OK || R->head_n < 13 || rd(record, R->head_n - 13, props, 13) != VG_OK) {
            free(d);
            seterr(err, errlen, "unityweb: content or record does not read");
            return -1;
        }
        size_t on = 0;
        R->made = remake(d, content->size, props, &R->s, &on);
        free(d);
        if (!R->made || on != R->body_n) { free(R->made); R->made = NULL; seterr(err, errlen, "unityweb: the stream is not made again at the record's setting"); return -1; }
    }
    return 0;
bad:
    seterr(err, errlen, "unityweb: the record's index does not read");
    return -1;
}

typedef struct webenc { const vg_reader *content, *record; webrec R; } webenc;

static int enc_read(webenc *h, uint64_t at, unsigned char *buf, size_t n, char *err, size_t errlen)
{
    const webrec *R = &h->R;
    if (at > R->size || n > R->size - at) { seterr(err, errlen, "unityweb: a read past the bundle's end"); return VG_ERR; }
    while (n) {
        const vg_reader *src;
        uint64_t from, left;
        if (at < R->head_n) { src = h->record; from = R->head_at + at; left = R->head_n - at; }
        else if (at < R->head_n + R->body_n) {
            const uint64_t o = at - R->head_n;
            left = R->body_n - o;
            if (R->kind == K_MADE) {
                const size_t k = (size_t)(n < left ? n : left);
                memcpy(buf, R->made + o, k);
                buf += k; at += k; n -= k;
                continue;
            }
            src = R->kind == K_STORED ? h->content : h->record;
            from = R->kind == K_STORED ? o : R->body_at + o;
        } else { src = h->record; from = R->tail_at + (at - R->head_n - R->body_n); left = R->size - at; }
        const size_t k = (size_t)(n < left ? n : left);
        if (rd(src, from, buf, k) != VG_OK) { seterr(err, errlen, "unityweb: content or record does not read"); return VG_ERR; }
        buf += k; at += k; n -= k;
    }
    return VG_OK;
}

static int web_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int ver)
{
    web w;
    uint64_t nm = 0;
    if (web_list_v(c, count_member, &nm, err, errlen, ver) != VG_OK || web_head(c, &w) != 0) return VG_ERR;
    unsigned char *d = NULL, *src = NULL;
    uint64_t made;
    int mark, rc = VG_ERR;
    wbuf rb = { 0 };
    if (web_data(c, &w, w.usize, &d, &made, &mark, ver) != 0 || made != w.usize) { seterr(err, errlen, "unityweb: the data does not decode"); goto done; }
    /* the head as it is */
    src = malloc(w.head > w.tail ? (size_t)w.head + 1 : (size_t)w.tail + 1);
    if (!src || rd(c, 0, src, (size_t)w.head) != VG_OK) { seterr(err, errlen, "unityweb: out of memory or the bundle does not read"); goto done; }
    wb_put(&rb, src, (size_t)w.head);
    uint64_t kind = w.raw ? K_STORED : K_RAW;
    setting won = { 0, 0, 0, 0, 0 };
    if (!w.raw && w.usize <= WEB_REMAKE_MAX) {
        unsigned char *coded = malloc(w.body ? (size_t)w.body : 1);
        if (!coded || rd(c, w.head, coded, (size_t)w.body) != VG_OK) { free(coded); seterr(err, errlen, "unityweb: the bundle does not read"); goto done; }
        static const unsigned FB[3] = { 273, 64, 128 };
        for (unsigned f = 0; f < 3 && kind == K_RAW; ++f)
            for (unsigned m = 2; m-- > 0 && kind == K_RAW;) {
                const setting s = { m, FB[f], 1, 4, (unsigned)mark };
                size_t on = 0;
                unsigned char *o = remake(d, made, w.props, &s, &on);
                if (o && on == w.body && memcmp(o, coded, on) == 0) { kind = K_MADE; won = s; }
                free(o);
            }
        if (kind == K_RAW) wb_put(&rb, coded, (size_t)w.body);
        free(coded);
    }
    const uint64_t head_n = w.head;
    if (rd(c, c->size - w.tail, src, (size_t)w.tail) != VG_OK) { seterr(err, errlen, "unityweb: the bundle does not read"); goto done; }
    wb_put(&rb, src, (size_t)w.tail);
    const uint64_t iat = rb.n;
    wb_v(&rb, kind); wb_v(&rb, head_n); wb_v(&rb, w.body); wb_v(&rb, w.tail);
    if (kind == K_MADE) { wb_v(&rb, won.model); wb_v(&rb, won.fb); wb_v(&rb, won.algo); wb_v(&rb, won.hb); wb_v(&rb, won.mark); }
    unsigned char t[TRAILER];
    memcpy(t, ver >= 2 ? MAGIC2 : MAGIC, 8);
    wr64(t + 8, c->size); wr64(t + 16, made); wr64(t + 24, iat); wr64(t + 32, rb.n - iat);
    wb_put(&rb, t, TRAILER);
    if (rb.oom) { seterr(err, errlen, "unityweb: out of memory"); goto done; }
    /* read back as the encoder reads it: the whole bundle, compared (a made stream's bytes were compared as they were
     * made: the encoder's own run makes them the same way) */
    {
        memr cm = { d }, rm = { rb.p };
        vg_reader cr = { &cm, made, mem_read }, rr = { &rm, rb.n, mem_read };
        unsigned char *whole = malloc(c->size ? (size_t)c->size : 1), *orig = malloc(c->size ? (size_t)c->size : 1);
        webenc h;
        memset(&h, 0, sizeof h);
        h.content = &cr;
        h.record = &rr;
        int same = whole && orig && rd(c, 0, orig, (size_t)c->size) == VG_OK && rec_read(&cr, &rr, &h.R, 0, ver, err, errlen) == 0;
        if (same && kind == K_MADE) h.R.made = orig + head_n;
        same = same && enc_read(&h, 0, whole, (size_t)c->size, err, errlen) == VG_OK && memcmp(whole, orig, (size_t)c->size) == 0;
        free(whole);
        free(orig);
        if (!same) { seterr(err, errlen, "unityweb: the record does not make the bundle again"); goto done; }
    }
    if (content->write(content->ctx, d, (size_t)made) != VG_OK || record->write(record->ctx, rb.p, rb.n) != VG_OK) {
        seterr(err, errlen, "unityweb: a writer failed");
        goto done;
    }
    rc = VG_OK;
done:
    free(d);
    free(src);
    free(rb.p);
    return rc;
}

static int web_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return web_decode_v(c, content, record, err, errlen, 1); }
static int web_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return web_decode_v(c, content, record, err, errlen, 2); }

/* ---- the encoder ------------------------------------------------------------------------------------------------------ */

static uint64_t web_encoded_size_v(const vg_reader *content, const vg_reader *record, char *err, size_t errlen, int ver)
{
    webrec R;
    if (rec_read(content, record, &R, 0, ver, err, errlen) != 0) return UINT64_MAX;
    return R.size;
}
static uint64_t web_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return web_encoded_size_v(content, record, err, errlen, 1); }
static uint64_t web_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return web_encoded_size_v(content, record, err, errlen, 2); }

static void *web_encoder_open_v(const vg_reader *content, const vg_reader *record, char *err, size_t errlen, int ver)
{
    webenc *h = calloc(1, sizeof *h);
    if (!h) { seterr(err, errlen, "unityweb: out of memory"); return NULL; }
    h->content = content;
    h->record = record;
    if (rec_read(content, record, &h->R, 1, ver, err, errlen) != 0) { free(h); return NULL; }
    return h;
}
static void *web_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return web_encoder_open_v(content, record, err, errlen, 1); }
static void *web_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return web_encoder_open_v(content, record, err, errlen, 2); }

static int web_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return enc_read((webenc *)e, at, (unsigned char *)buf, n, err, errlen);
}

static void web_encoder_close(void *e)
{
    webenc *h = (webenc *)e;
    if (h) free(h->R.made);
    free(h);
}

const vg_plugin vg_plugin_unityweb = {
    VG_PLUGIN_ABI,
    "UNITYWEB",
    1,
    "Unity 3-4 web bundle (\"UnityWeb\": one LZMA stream, made again by the LZMA SDK 4.x's or 9.20's encoder; \"UnityRaw\": stored), its files the members",
    web_recognise,
    web_list,
    web_decode,
    web_encoded_size,
    web_encoder_open,
    web_encode,
    web_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_unityweb2 = {
    VG_PLUGIN_ABI,
    "UNITYWEB",
    2,
    "Unity 3-5 web bundle (\"UnityWeb\": one LZMA stream, made again by the LZMA SDK 4.x's or 9.20's encoder, also one that stops at its stated size without an end mark; \"UnityRaw\": stored), its files the members",
    web_recognise,
    web_list2,
    web_decode2,
    web_encoded_size2,
    web_encoder_open2,
    web_encode,
    web_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
