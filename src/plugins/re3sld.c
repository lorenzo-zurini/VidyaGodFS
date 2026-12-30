/* re3sld.c - the RE3SLD format plugin, version 1 (vgplugin.h): Resident Evil 3: Nemesis's background masks, the
 * DATA_A/BSS/R*.SLD files inside rofs8.dat (and the PlayStation original's), one per room, read by BIOHAZARD(R) 3 PC.exe
 * (its loader at 0x4268B0 and the decompressor at 0x427370). Each holds one compressed TIM image per camera of the room:
 * a compression wrapper around files a modder replaces. The content is the TIMs, decompressed, back to back. It reads no
 * side inputs.
 *
 * THE FILE (little-endian): one entry per camera, in camera order, to the end of the file. An empty entry (a camera
 * without a mask) is 8 zero bytes. Otherwise: the word 1, the entry's size in bytes (these 8 bytes included), then the
 * stream: a count of items (32-bit) and the items, then 0 to 3 bytes that make the size a multiple of 4 (whatever the
 * tool's buffer held: zeros in most). An item is a byte c: c & 0x80, a run of the c & 0x7F literal bytes that follow;
 * else c and the next byte make v = c << 8 | next: a copy of (v >> 11) + 2 bytes (2 to 17) from (v & 0x7FF) + 4 bytes
 * back (4 to 2051), byte by byte (a copy may overlap what it makes). The decoded bytes are a TIM (8bpp, with a CLUT)
 * and 12 more bytes the tool wrote after it.
 *
 * THE ENCODER. Capcom's compressor is not in the game. The real streams follow a simple rule: the longest copy (ties to
 * the farthest), of 2 bytes or more, or of 3 or more while a literal run of fewer than 127 bytes is open; else a literal,
 * literal runs as long as they can be (127 at most). About one copy in seventeen is another one (a shorter or nearer
 * copy), and a few literals stand where a copy of 3 or more was possible: those are kept as EXCEPTIONS.
 * Decode makes every stream again from the TIM and the exceptions before it succeeds.
 *
 * MEMBERS: "<camera number, two digits>.tim" for each entry that has a mask (the number counts empty entries too).
 *
 * RECORD (layout RE3SLD/1, stable): "VGRE3SL1", the number of entries (32-bit), then per entry one byte: 0 empty;
 * 1 coded, followed by its size (32-bit), its item count (32-bit), its decoded size (32-bit), the padding's length (one
 * byte) and bytes, the number of exceptions (LEB128) and each exception: the decoded position's distance from the
 * previous exception's (LEB128) and its item as a 16-bit word (0xFFFF a literal; else the copy's two stream bytes, c
 * first).
 *
 * Recognised: the entries walk to exactly the file's end, at least one has a mask, and its stream walks inside it.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXENT 4096u
#define MAXOUT (16u << 20)
#define MAXIN (16u << 20)

static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'E', '3', 'S', 'L', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'R', 'E', '3', 'S', 'L', '2' };   /* version 2 (arc-capcom): no exceptions */

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

typedef struct sent { uint32_t at, size, count, used, out; uint64_t cat; int coded; } sent;   /* used: count + items' bytes */
typedef struct slay { sent *e; unsigned n; uint64_t content; } slay;

/* the items' lengths only: the bytes they take (4 + items) and the bytes they make; 0 when they do not fit */
static int walk_stream(const unsigned char *pl, size_t n, uint32_t *count, uint32_t *used, uint32_t *out)
{
    if (n < 4) return 0;
    uint32_t c = rd32(pl);
    uint64_t i = 4, o = 0;
    for (uint32_t k = 0; k < c; ++k) {
        if (i >= n) return 0;
        unsigned b = pl[i++];
        if (b & 0x80) {
            unsigned m = b & 0x7F;
            if (!m || i + m > n) return 0;
            i += m;
            o += m;
        } else {
            if (i >= n) return 0;
            unsigned v = b << 8 | pl[i++];
            if (o < (v & 0x7FF) + 4u) return 0;          /* (a copy from before the start) */
            o += (v >> 11) + 2;
        }
        if (o > MAXOUT) return 0;
    }
    *count = c;
    *used = (uint32_t)i;
    *out = (uint32_t)o;
    return 1;
}

static void lay_free(slay *L) { free(L->e); memset(L, 0, sizeof *L); }

static int parse(const vg_reader *c, slay *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    if (c->size < 8 || c->size > UINT32_MAX) { seterr(err, errlen, "re3sld: not a mask file"); return 0; }
    L->e = calloc(MAXENT, sizeof *L->e);
    unsigned char *pl = NULL;
    if (!L->e) { seterr(err, errlen, "re3sld: out of memory"); return 0; }
    uint64_t p = 0, cat = 0;
    int any = 0;
    while (p < c->size) {
        unsigned char h[8];
        if (L->n == MAXENT || p + 8 > c->size || c->read(c->ctx, p, h, 8) != VG_OK) { seterr(err, errlen, "re3sld: an entry past the end"); goto bad; }
        sent *e = &L->e[L->n++];
        e->at = (uint32_t)p;
        uint32_t flag = rd32(h), size = rd32(h + 4);
        if (!flag && !size) { e->size = 8; p += 8; continue; }
        if (flag != 1 || size < 16 || size % 4 || size > MAXIN || p + size > c->size) { seterr(err, errlen, "re3sld: a damaged entry at %llu", (unsigned long long)p); goto bad; }
        e->size = size;
        e->coded = 1;
        free(pl);
        pl = malloc(size - 8);
        if (!pl || c->read(c->ctx, p + 8, pl, size - 8) != VG_OK) { seterr(err, errlen, "re3sld: an entry does not read"); goto bad; }
        if (!walk_stream(pl, size - 8, &e->count, &e->used, &e->out) || size - 8 - e->used > 3 || e->out == 0) {
            seterr(err, errlen, "re3sld: entry %u's stream does not fill it", L->n - 1);
            goto bad;
        }
        e->cat = cat;
        cat += e->out;
        any = 1;
        p += size;
    }
    free(pl);
    if (!any) { seterr(err, errlen, "re3sld: no camera has a mask"); goto bad0; }
    L->content = cat;
    return 1;
bad:
    free(pl);
bad0:
    lay_free(L);
    return 0;
}

static int sl_recognise(const vg_reader *c)
{
    slay L;
    if (c->size > MAXIN * 8u || !parse(c, &L, NULL, 0)) return 0;
    lay_free(&L);
    return 1;
}

static int sl_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    slay L;
    if (!parse(c, &L, err, errlen)) return VG_ERR;
    int rc = VG_OK;
    char name[32];
    for (unsigned i = 0; i < L.n; ++i) {
        const sent *e = &L.e[i];
        if (!e->coded) continue;
        snprintf(name, sizeof name, "%02u.tim", i);
        vg_extent x = { e->cat, e->out };
        vg_member m = { name, e->out, VG_FILE, VG_IN_CONTENT, NULL, 1, &x };
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { rc = r; break; }
    }
    lay_free(&L);
    return rc;
}

/* ---- the model ---- */
typedef struct model {
    const unsigned char *o;
    size_t n;
    int32_t *next;        /* the next place holding the same byte (-1: none) */
    int32_t cur[256];     /* per byte value, a place at or after the window's start (moves forward only) */
} model;

static int model_open(model *m, const unsigned char *o, size_t n)
{
    m->o = o;
    m->n = n;
    m->next = malloc(sizeof *m->next * (n ? n : 1));
    if (!m->next) return 0;
    int32_t last[256];
    for (int v = 0; v < 256; ++v) last[v] = -1, m->cur[v] = -1;
    for (size_t q = 0; q < n; ++q) {
        unsigned v = o[q];
        m->next[q] = -1;
        if (last[v] >= 0) m->next[last[v]] = (int32_t)q;
        else m->cur[v] = (int32_t)q;
        last[v] = (int32_t)q;
    }
    return 1;
}

/* the rule's choice at pos: a copy (*d, *l) or *l = 0 (a literal); positions go forward only. A copy needs `minl` bytes
 * (2; 3 while a literal run of fewer than 127 bytes is open: the tool does not break a run for 2 bytes) */
static void model_choose(model *m, size_t pos, unsigned minl, unsigned *d, unsigned *l)
{
    const unsigned char *o = m->o;
    size_t lo = pos > 2051 ? pos - 2051 : 0;
    unsigned want = m->n - pos < 17 ? (unsigned)(m->n - pos) : 17, best = 1, bd = 0;
    int32_t q = m->cur[o[pos]];
    while (q >= 0 && (size_t)q < lo) q = m->next[q];
    m->cur[o[pos]] = q;
    for (; q >= 0 && (size_t)q + 4 <= pos; q = m->next[q]) {
        unsigned k = 0;
        while (k < want && o[q + k] == o[pos + k]) ++k;
        if (k > best) {
            best = k;
            bd = (unsigned)(pos - (size_t)q);
            if (best == want) break;
        }
    }
    *d = bd;
    *l = best >= minl ? best : 0;
}

/* ---- the encoder of one stream: the model, overridden at the exceptions' positions ---- */
typedef struct exc { uint64_t pos; unsigned code; } exc;   /* code 0xFFFF a literal, else c << 8 | next */
typedef int (*exc_next_fn)(void *u, exc *e);

/* the stream (count, items) of o[0, n) into out (cap bytes); its size, or 0 on failure */
static size_t make_stream(const unsigned char *o, size_t n, unsigned char *out, size_t cap, exc_next_fn next, void *u, uint32_t *count)
{
    model m;
    if (!model_open(&m, o, n)) return 0;
    size_t w = 4, run = 0;     /* run: where the open literal run's byte is (0: none) */
    uint32_t items = 0;
    exc e;
    int have = next(u, &e);
    size_t ok = 0;
    if (have < 0) goto done;
    for (size_t pos = 0; pos < n;) {
        unsigned d, l;
        if (have && e.pos == pos) {
            if (e.code == 0xFFFF) l = 0, d = 0;
            else {
                d = (e.code & 0x7FF) + 4;
                l = (e.code >> 11) + 2;
                if (e.code & 0x8000 || d > pos || l > n - pos) goto done;
                for (unsigned k = 0; k < l; ++k)
                    if (o[pos + k] != o[pos + k - d]) goto done;
            }
            have = next(u, &e);
            if (have < 0 || (have && e.pos <= pos)) goto done;
        } else
            model_choose(&m, pos, run && out[run] != 0xFF ? 3 : 2, &d, &l);
        if (!l) {
            if (!run || out[run] == 0xFF) {                  /* (a new run: none open, or the open one holds 127) */
                if (w + 2 > cap) goto done;
                run = w++;
                out[run] = 0x80;
                ++items;
            }
            out[run]++;
            out[w++] = o[pos++];
        } else {
            if (w + 2 > cap) goto done;
            unsigned v = (l - 2) << 11 | (d - 4);
            out[w++] = (unsigned char)(v >> 8);
            out[w++] = (unsigned char)v;
            ++items;
            run = 0;
            pos += l;
        }
    }
    if (have) goto done;
    wr32(out, items);
    *count = items;
    ok = w;
done:
    free(m.next);
    return ok;
}

typedef struct exlist { const exc *v; size_t n, i; } exlist;
static int exlist_next(void *u, exc *e)
{
    exlist *l = u;
    if (l->i >= l->n) return 0;
    *e = l->v[l->i++];
    return 1;
}

/* ---- LEB128 ---- */
typedef struct buf { unsigned char *p; size_t n, cap; } buf;
static int put(buf *b, const void *p, size_t n)
{
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 256;
        while (cap < b->n + n) cap *= 2;
        unsigned char *q = realloc(b->p, cap);
        if (!q) return 0;
        b->p = q;
        b->cap = cap;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return 1;
}
static int put_leb(buf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7F); v >>= 7; if (v) t[n] |= 0x80; ++n; } while (v);
    return put(b, t, n);
}
static int get_leb(const vg_reader *r, uint64_t *at, uint64_t *v)
{
    *v = 0;
    for (unsigned i = 0; i < 9; ++i) {
        unsigned char x;
        if (*at >= r->size || r->read(r->ctx, *at, &x, 1) != VG_OK) return 0;
        ++*at;
        *v |= (uint64_t)(x & 0x7F) << (7 * i);
        if (!(x & 0x80)) return 1;
    }
    return 0;
}

static int sl_decode_v(int ver, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    slay L;
    if (!parse(c, &L, err, errlen)) return VG_ERR;
    int rc = VG_ERR;
    buf rec = { 0 };
    exc *ex = NULL;
    size_t excap = 0;
    unsigned char *pl = NULL, *o = NULL, *again = NULL;
    unsigned char h[12];
    memcpy(h, ver == 2 ? MAGIC2 : MAGIC, 8);
    wr32(h + 8, L.n);
    if (!put(&rec, h, 12)) { seterr(err, errlen, "re3sld: out of memory"); goto done; }
    for (unsigned i = 0; i < L.n; ++i) {
        const sent *e = &L.e[i];
        unsigned char kind = (unsigned char)e->coded;
        if (!put(&rec, &kind, 1)) { seterr(err, errlen, "re3sld: out of memory"); goto done; }
        if (!e->coded) continue;
        free(pl); free(o); free(again);
        pl = malloc(e->size);
        o = malloc(e->out);
        again = malloc(e->size);
        if (!pl || !o || !again || c->read(c->ctx, e->at + 8, pl, e->size - 8) != VG_OK) { seterr(err, errlen, "re3sld: an entry does not read"); goto done; }
        /* decode, and the decisions at each item */
        size_t ip = 4, op = 0, nex = 0;
        model m;
        for (uint32_t k = 0; k < e->count; ++k) {
            unsigned b = pl[ip++];
            if (b & 0x80) {
                memcpy(o + op, pl + ip, b & 0x7F);
                ip += b & 0x7F;
                op += b & 0x7F;
            } else {
                unsigned v = b << 8 | pl[ip++], d = (v & 0x7FF) + 4, l = (v >> 11) + 2;
                for (unsigned q = 0; q < l; ++q, ++op) o[op] = o[op - d];
            }
        }
        if (!model_open(&m, o, e->out)) { seterr(err, errlen, "re3sld: out of memory"); goto done; }
        ip = 4;
        op = 0;
        unsigned prevrun = 0;              /* the previous item's literal count (0: a copy, or none) */
        for (uint32_t k = 0; k < e->count; ++k) {
            unsigned b = pl[ip];
            unsigned n = b & 0x80 ? (b & 0x7F) : 1;
            for (unsigned t = 0; t < n; ++t) {               /* (a literal run: each of its bytes is a decision) */
                unsigned d, l, code;
                int open = b & 0x80 ? t > 0 : prevrun > 0 && prevrun < 127;
                model_choose(&m, op, open ? 3 : 2, &d, &l);
                int differs;
                if (b & 0x80) { differs = l != 0; code = 0xFFFF; }
                else {
                    unsigned v = b << 8 | pl[ip + 1];
                    code = v;
                    differs = l != (v >> 11) + 2 || d != (v & 0x7FF) + 4;
                }
                if (differs) {
                    if (nex == excap) {
                        size_t cap = excap ? excap * 2 : 1024;
                        exc *q = realloc(ex, cap * sizeof *q);
                        if (!q) { free(m.next); seterr(err, errlen, "re3sld: out of memory"); goto done; }
                        ex = q;
                        excap = cap;
                    }
                    ex[nex].pos = op;
                    ex[nex].code = code;
                    ++nex;
                }
                op += b & 0x80 ? 1 : (unsigned)((b << 8 | pl[ip + 1]) >> 11) + 2;
            }
            ip += b & 0x80 ? 1 + (b & 0x7F) : 2;
            prevrun = b & 0x80 ? (b & 0x7F) : 0;
        }
        free(m.next);
        if (ver == 2 && nex) { seterr(err, errlen, "re3sld: entry %u needs %zu choices the model does not make (Capcom's compressor is not known)", i, nex); goto done; }
        /* made again, or refused */
        exlist xl = { ex, nex, 0 };
        uint32_t cnt = 0;
        size_t got = make_stream(o, e->out, again, e->size - 8, exlist_next, &xl, &cnt);
        if (got != e->used || cnt != e->count || memcmp(again, pl, e->used) != 0) { seterr(err, errlen, "re3sld: entry %u is not made again", i); goto done; }
        unsigned char t[13];
        wr32(t, e->size);
        wr32(t + 4, e->count);
        wr32(t + 8, e->out);
        t[12] = (unsigned char)(e->size - 8 - e->used);
        if (!put(&rec, t, 13) || !put(&rec, pl + e->used, t[12]) || !put_leb(&rec, nex)) { seterr(err, errlen, "re3sld: out of memory"); goto done; }
        for (size_t k = 0; k < nex; ++k) {
            unsigned char cb[2] = { (unsigned char)(ex[k].code >> 8), (unsigned char)ex[k].code };
            if (!put_leb(&rec, k ? ex[k].pos - ex[k - 1].pos : ex[k].pos) || !put(&rec, cb, 2)) { seterr(err, errlen, "re3sld: out of memory"); goto done; }
        }
        if (content->write(content->ctx, o, e->out) != VG_OK) { seterr(err, errlen, "re3sld: out of room"); goto done; }
    }
    if (record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "re3sld: out of room"); goto done; }
    rc = VG_OK;
done:
    free(pl); free(o); free(again); free(ex); free(rec.p);
    lay_free(&L);
    return rc;
}

/* ---- encode ---- */
typedef struct rent { uint64_t at, recat, cat; uint32_t size, count, out; unsigned pad; int coded; } rent;
typedef struct enc {
    const vg_reader *content, *record;
    rent *e;
    unsigned n;
    uint64_t size;
    long cached;
    unsigned char *blk, *data;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    free(e->e);
    free(e->blk);
    free(e->data);
    free(e);
}

typedef struct exrec { const vg_reader *r; uint64_t at, left, pos; int first; } exrec;
static int exrec_next(void *u, exc *e)
{
    exrec *x = u;
    if (!x->left) return 0;
    uint64_t d;
    unsigned char cb[2];
    if (!get_leb(x->r, &x->at, &d) || x->at + 2 > x->r->size || x->r->read(x->r->ctx, x->at, cb, 2) != VG_OK) return -1;
    x->at += 2;
    if (!x->first && !d) return -1;
    x->pos = x->first ? d : x->pos + d;
    x->first = 0;
    --x->left;
    e->pos = x->pos;
    e->code = (unsigned)cb[0] << 8 | cb[1];
    return 1;
}

static enc *enc_open_v(int ver, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[12];
    if (record->size < 12 || record->read(record->ctx, 0, h, 12) != VG_OK || memcmp(h, ver == 2 ? MAGIC2 : MAGIC, 8) != 0) { seterr(err, errlen, "re3sld: not its record"); return NULL; }
    uint32_t n = rd32(h + 8);
    if (!n || n > MAXENT) { seterr(err, errlen, "re3sld: a damaged record"); return NULL; }
    enc *e = calloc(1, sizeof *e);
    if (!e || !(e->e = calloc(n, sizeof *e->e))) { enc_free(e); seterr(err, errlen, "re3sld: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->n = n;
    e->cached = -1;
    uint64_t r = 12, at = 0, cat = 0, maxsize = 0, maxout = 0;
    int any = 0;
    for (uint32_t i = 0; i < n; ++i) {
        rent *x = &e->e[i];
        unsigned char k;
        if (r >= record->size || record->read(record->ctx, r, &k, 1) != VG_OK || k > 1) goto damaged;
        ++r;
        x->at = at;
        if (!k) { x->size = 8; at += 8; continue; }
        unsigned char t[13];
        if (r + 13 > record->size || record->read(record->ctx, r, t, 13) != VG_OK) goto damaged;
        x->coded = 1;
        x->size = rd32(t);
        x->count = rd32(t + 4);
        x->out = rd32(t + 8);
        x->pad = t[12];
        if (x->size < 16 || x->size % 4 || x->size > MAXIN || x->pad > 3 || x->out == 0 || x->out > MAXOUT) goto damaged;
        x->recat = r;
        r += 13 + x->pad;
        uint64_t ne, v;
        if (!get_leb(record, &r, &ne) || ne > x->out || (ver == 2 && ne)) goto damaged;
        for (uint64_t q = 0; q < ne; ++q)
            if (!get_leb(record, &r, &v) || (r += 2) > record->size) goto damaged;
        x->cat = cat;
        cat += x->out;
        at += x->size;
        if (x->size > maxsize) maxsize = x->size;
        if (x->out > maxout) maxout = x->out;
        any = 1;
    }
    if (r != record->size || !any || cat != content->size) { seterr(err, errlen, "re3sld: the record is not the content's"); enc_free(e); return NULL; }
    e->size = at;
    e->blk = malloc(maxsize);
    e->data = malloc(maxout);
    if (!e->blk || !e->data) { enc_free(e); seterr(err, errlen, "re3sld: out of memory"); return NULL; }
    return e;
damaged:
    seterr(err, errlen, "re3sld: a damaged record");
    enc_free(e);
    return NULL;
}

static enc *enc_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open_v(1, content, record, err, errlen); }
static int sl_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return sl_decode_v(1, c, content, record, err, errlen); }
static uint64_t sl_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = enc_open(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    enc_free(e);
    return n;
}

static void *sl_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open(content, record, err, errlen); }

/* entry k whole (its 8 header bytes, its stream, its padding) into e->blk */
static int make(enc *e, unsigned k)
{
    if (e->cached == (long)k) return 1;
    rent *x = &e->e[k];
    wr32(e->blk, 1);
    wr32(e->blk + 4, x->size);
    if (e->content->read(e->content->ctx, x->cat, e->data, x->out) != VG_OK) return 0;
    exrec xr = { e->record, x->recat + 13 + x->pad, 0, 0, 1 };
    if (!get_leb(e->record, &xr.at, &xr.left)) return 0;
    uint32_t cnt = 0;
    size_t got = make_stream(e->data, x->out, e->blk + 8, x->size - 8, exrec_next, &xr, &cnt);
    if (!got || cnt != x->count || got + 8 + x->pad != x->size) return 0;
    if (x->pad && e->record->read(e->record->ctx, x->recat + 13, e->blk + 8 + got, x->pad) != VG_OK) return 0;
    e->cached = (long)k;
    return 1;
}

static int sl_encode(void *hd, uint64_t at, void *outp, size_t n, char *err, size_t errlen)
{
    enc *e = hd;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "re3sld: a read past the end"); return VG_ERR; }
    unsigned char *o = outp;
    uint64_t end = at + n;
    unsigned lo = 0, hi = e->n;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (e->e[mid].at + e->e[mid].size <= at) lo = mid + 1;
        else hi = mid;
    }
    for (unsigned k = lo; k < e->n && e->e[k].at < end; ++k) {
        rent *x = &e->e[k];
        uint64_t from = x->at > at ? x->at : at, to = x->at + x->size < end ? x->at + x->size : end;
        if (!x->coded) { memset(o + (from - at), 0, (size_t)(to - from)); continue; }
        if (!make(e, k)) { seterr(err, errlen, "re3sld: entry %u is not made again", k); return VG_ERR; }
        memcpy(o + (from - at), e->blk + (from - x->at), (size_t)(to - from));
    }
    return VG_OK;
}

static void sl_encoder_close(void *hd) { enc_free(hd); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t sl_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_re3sld = {
    VG_PLUGIN_ABI,
    "RE3SLD",
    1,
    "Resident Evil 3's background masks (BSS/R*.SLD): one compressed TIM per camera (a byte-oriented LZ), made again by a model encoder and its exceptions",
    sl_recognise,
    sl_list,
    sl_decode,
    sl_encoded_size,
    sl_encoder_open,
    sl_encode,
    sl_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sl_record_kept
};

/* ---- record_kept (vgplugin.h): per coded entry its sizes, item count and padding are layout; its EXCEPTIONS against the
 * model (their count and each one) are kept ---- */
static uint64_t sl_record_kept(const vg_reader *record)
{
    unsigned char h[12];
    if (record->size < 12 || record->read(record->ctx, 0, h, 12) != VG_OK || memcmp(h, MAGIC, 8) != 0) return UINT64_MAX;
    uint32_t n = rd32(h + 8);
    if (!n || n > MAXENT) return UINT64_MAX;
    uint64_t r = 12, kept = 0;
    for (uint32_t i = 0; i < n; ++i) {
        unsigned char k, t[13];
        if (r >= record->size || record->read(record->ctx, r, &k, 1) != VG_OK || k > 1) return UINT64_MAX;
        ++r;
        if (!k) continue;
        if (r + 13 > record->size || record->read(record->ctx, r, t, 13) != VG_OK || t[12] > 3) return UINT64_MAX;
        r += 13 + t[12];
        uint64_t e0 = r, ne, v;
        if (!get_leb(record, &r, &ne) || ne > rd32(t + 8)) return UINT64_MAX;
        for (uint64_t q = 0; q < ne; ++q)
            if (!get_leb(record, &r, &v) || (r += 2) > record->size) return UINT64_MAX;
        kept += r - e0;
    }
    return r == record->size ? kept : UINT64_MAX;
}

/* ---- arc-capcom (12-30): version 2, no exceptions (USER 12-28: no fallbacks). RECORD LAYOUT RE3SLD/2: RE3SLD/1's with the
 * magic "VGRE3SL2" and every coded entry's exception count 0: each mask is made from its TIM alone by the model's rule
 * (version 1's exact path); a file with an entry the rule does not make is refused (Capcom's compressor is not known:
 * arc-capcom's report). record_kept: 0 for a record that reads, UINT64_MAX otherwise. ---- */
static int sl_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return sl_decode_v(2, c, content, record, err, errlen); }
static uint64_t sl_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = enc_open_v(2, content, record, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    enc_free(e);
    return n;
}
static void *sl_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open_v(2, content, record, err, errlen); }
static uint64_t sl_record_kept2(const vg_reader *record)
{
    unsigned char h[12];
    if (record->size < 12 || record->read(record->ctx, 0, h, 12) != VG_OK || memcmp(h, MAGIC2, 8) != 0) return UINT64_MAX;
    uint32_t n = rd32(h + 8);
    if (!n || n > MAXENT) return UINT64_MAX;
    uint64_t r = 12;
    for (uint32_t i = 0; i < n; ++i) {
        unsigned char k, t[13];
        if (r >= record->size || record->read(record->ctx, r, &k, 1) != VG_OK || k > 1) return UINT64_MAX;
        ++r;
        if (!k) continue;
        if (r + 13 > record->size || record->read(record->ctx, r, t, 13) != VG_OK || t[12] > 3) return UINT64_MAX;
        r += 13 + t[12];
        uint64_t ne;
        if (!get_leb(record, &r, &ne) || ne) return UINT64_MAX;
    }
    return r == record->size ? 0 : UINT64_MAX;
}

const vg_plugin vg_plugin_re3sld2 = {
    VG_PLUGIN_ABI,
    "RE3SLD",
    2,
    "Resident Evil 3's background masks (BSS/R*.SLD): each compressed TIM made again from the TIM alone by the model's rule, or the file is refused",
    sl_recognise,
    sl_list,
    sl_decode2,
    sl_encoded_size2,
    sl_encoder_open2,
    sl_encode,
    sl_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sl_record_kept2
};
