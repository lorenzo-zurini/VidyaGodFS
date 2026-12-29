/* rofs.c - the ROFS format plugin, version 1 (vgplugin.h): Resident Evil 3: Nemesis's PC volumes rofs1.dat to rofs15.dat
 * (Capcom/Sourcenext's port; BIOHAZARD(R) 3 PC.exe reads them). Each holds one folder of files; each file is split into
 * blocks of up to 32 KiB, each block XORed with a byte stream the game makes from a key in the file's header (the
 * game's own schedule: no key from outside; USER 12-14) and, for most files, compressed with Capcom's Hi_Comp LZSS
 * (hicomp.c). The content is the files, decoded, back to back. It reads no side inputs.
 *
 * THE VOLUME (little-endian): the words 3, 1, 4, 0x10100, 0x400, a zero byte, the top folder's name (NUL-ended), the
 * directory's place / 8 and size in bytes, the folder's name (NUL-ended), zeros to the directory. The directory: a count,
 * then per file its place / 8, its size in the volume and its 8.3 name (NUL-ended). Files sit at 2048-byte boundaries in
 * directory order, zeros between. A file of size 0 is an empty entry (one in rofs8.dat shares its place with the next
 * file): it is listed empty and nothing of it is decoded. Members are "<top>/<folder>/<name>".
 *
 * A FILE: a 16-bit header size (16 + 8 * blocks), the 16-bit number of blocks, the 32-bit decoded size, an 8-byte
 * scrambled kind (its first 7 bytes XORed with decoded size mod 20 read "Hi_Comp" or "NotComp"), each block's 32-bit key
 * (which is also the CRC-32 of its plain bytes, without the final inversion: the game checks it), each block's size;
 * then the blocks. A block decodes to 32 KiB (the last to what is left). The XOR stream of a key: s = key; each step
 * s = s * 0x5D588B65 + 0x8000000B and the step's byte is s >> 24. The first step's byte is the XOR value, the second
 * mod 63 picks a run length from RUNS; after a run of RUNS[i] + 1 bytes the next two steps pick a new run (first)
 * and a new XOR value (second). A NotComp block is the plain bytes; a Hi_Comp block the LZSS stream.
 *
 * Hi_Comp blocks are made again by hicomp's model encoder, with the places the real block chose otherwise kept as
 * EXCEPTIONS (Capcom's own encoder is not known: the model gets most of every block; the exceptions are what is left).
 *
 * VERSION 2 (layout ROFS/2) is the same record with "VGROFS2\0" and its exceptions and ranks taken against hicomp's model
 * 2 (a used place first among equal matches: see hicomp.h), which Capcom's blocks follow more closely; version 1 stays
 * as it was for the records it made.
 *
 * RECORD (layout ROFS/1, stable): "VGROFS1\0", the volume's size (64-bit), the size H of its head (the directory's end,
 * 32-bit) and the head's bytes; then each file of nonzero size's header bytes, in directory order; then for each
 * Hi_Comp block, in order: the last byte's unused low bits (one byte, as they sit in that byte), the number of
 * exceptions (LEB128), and each exception: the number of items since the previous one (LEB128), its length (one byte:
 * 1 a literal, 2 to 17 a match) and, for a match, its rank (LEB128; hicomp_rank: how many older places match as far).
 *
 * VERSION 3 (arc-capcom, 12-30; layout ROFS/3, at the end of this file): no exceptions. Each Hi_Comp block is made by
 * model 2 or model 1 with none (the exact paths of versions 2 and 1), or the volume is refused.
 *
 * Recognised: the five words at 0.
 */
#include "hicomp.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK 0x8000u
#define MAXFILES 65536u
#define MAXDIR (16u << 20)
#define MAXBLOCKS 65536u

static const unsigned char MAGIC1[8] = { 'V', 'G', 'R', 'O', 'F', 'S', '1', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'R', 'O', 'F', 'S', '2', 0 };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'R', 'O', 'F', 'S', '3', 0 };
static const unsigned char *magic_of(int ver) { return ver == 3 ? MAGIC3 : ver == 2 ? MAGIC2 : MAGIC1; }

/* the model of a version: 1 hicomp's model 1, 2 its model 2 (the same stream; fewer exceptions) */
static hicomp_item v_choose(int ver, const hicomp_model *m, const unsigned char *d, size_t n) { return ver == 2 ? hicomp_model2_choose(m, d, n) : hicomp_model_choose(m, d, n); }
static int v_rank(int ver, const hicomp_model *m, hicomp_item it, const unsigned char *d, size_t n) { return ver == 2 ? hicomp_rank2(m, it, d, n) : hicomp_rank(m, it, d, n); }
static hicomp_item v_by_rank(int ver, const hicomp_model *m, unsigned len, unsigned rank, const unsigned char *d, size_t n) { return ver == 2 ? hicomp_by_rank2(m, len, rank, d, n) : hicomp_by_rank(m, len, rank, d, n); }
static const unsigned char HEAD5[20] = { 3, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 1, 1, 0, 0, 4, 0, 0 };

/* the run lengths of the XOR stream (the game builds this table on its stack) */
static const uint16_t RUNS[64] = {
    230, 420, 230, 453, 304, 232, 987, 139, 321, 398, 942, 313, 240, 634, 713, 432,
    503, 129, 312, 645, 602, 347, 783, 821, 740, 502, 323, 209, 823, 901, 123, 198,
    821, 321, 390, 673, 589, 834, 507, 997, 432, 109, 320, 192, 902, 363, 523, 154,
    577, 222, 350, 858, 603, 340, 104, 744, 801, 113, 432, 562, 729, 611, 356, 656,
};

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static unsigned rd16(const unsigned char *p) { return (unsigned)p[0] | (unsigned)p[1] << 8; }

static unsigned xstep(uint32_t *s)
{
    *s = *s * 0x5D588B65u + 0x8000000Bu;
    return *s >> 24;
}

/* XOR a block with its key's stream (its own inverse) */
static void xor_block(unsigned char *b, size_t n, uint32_t key)
{
    uint32_t s = key;
    unsigned x = xstep(&s), run = xstep(&s) % 63, cnt = 0;
    for (size_t i = 0; i < n; ++i) {
        if (cnt > RUNS[run]) {
            run = xstep(&s) % 63;
            x = xstep(&s);
            cnt = 0;
        }
        b[i] ^= (unsigned char)x;
        ++cnt;
    }
}

/* ---- the layout ---- */
typedef struct rblock { uint64_t at, cat; uint32_t len, out, key; } rblock;
typedef struct rfile {
    char name[64];
    uint64_t at, cat;          /* in the volume; in the content */
    uint32_t fs, dsize;
    unsigned hl, nk, comp;     /* comp: 1 Hi_Comp, 0 NotComp */
    unsigned b0;               /* its first block's number */
} rfile;
typedef struct rlay {
    unsigned char *head;       /* [0, headn) */
    uint32_t headn;
    char top[64], sub[64];
    rfile *f;
    unsigned nf;
    rblock *b;
    unsigned nb;
    uint64_t content, size;
} rlay;

static void lay_free(rlay *L)
{
    free(L->head);
    free(L->f);
    free(L->b);
    memset(L, 0, sizeof *L);
}

static int name_ok(const char *s)
{
    if (!*s || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
    for (; *s; ++s)
        if ((unsigned char)*s < 0x20 || *s == '/' || *s == '\\' || *s == 0x7F) return 0;
    return 1;
}

/* a NUL-ended name in p[0, n) into out (at most 63 bytes); its length + 1, or 0 */
static size_t take_name(const unsigned char *p, size_t n, char out[64])
{
    for (size_t i = 0; i < n && i < 64; ++i)
        if (!p[i]) {
            memcpy(out, p, i + 1);
            return name_ok(out) ? i + 1 : 0;
        }
    return 0;
}

/* parse the volume's head, directory and file headers (from the volume, or from the encoder's skeleton of it) */
static int parse(const vg_reader *c, rlay *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char h[256];
    size_t hn = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (c->size < 64 || c->read(c->ctx, 0, h, hn) != VG_OK || memcmp(h, HEAD5, 20) != 0 || h[20] != 0) { seterr(err, errlen, "rofs: not a Resident Evil 3 volume"); return 0; }
    size_t k = take_name(h + 21, hn - 21, L->top), at = 21 + k;
    if (!k || at + 9 > hn) { seterr(err, errlen, "rofs: a damaged head"); return 0; }
    uint64_t doff = (uint64_t)rd32(h + at) * 8;
    uint32_t dsz = rd32(h + at + 4);
    size_t k2 = take_name(h + at + 8, hn - at - 8, L->sub);
    if (!k2 || dsz < 4 || dsz > MAXDIR || doff < at + 8 + k2 || doff + dsz > c->size) { seterr(err, errlen, "rofs: a damaged head"); return 0; }
    L->headn = (uint32_t)(doff + dsz);
    L->size = c->size;
    L->head = malloc(L->headn);
    if (!L->head) { seterr(err, errlen, "rofs: out of memory"); return 0; }
    if (c->read(c->ctx, 0, L->head, L->headn) != VG_OK) { seterr(err, errlen, "rofs: the directory does not read"); goto bad; }
    const unsigned char *d = L->head + doff;
    uint32_t cnt = rd32(d);
    if (cnt > MAXFILES || cnt > (dsz - 4) / 10) { seterr(err, errlen, "rofs: a damaged directory"); goto bad; }
    L->f = calloc(cnt ? cnt : 1, sizeof *L->f);
    if (!L->f) { seterr(err, errlen, "rofs: out of memory"); goto bad; }
    size_t p = 4;
    uint64_t prev_end = L->headn, cat = 0;
    unsigned nb = 0;
    for (uint32_t i = 0; i < cnt; ++i) {
        rfile *f = &L->f[i];
        if (p + 9 > dsz) { seterr(err, errlen, "rofs: a damaged directory"); goto bad; }
        f->at = (uint64_t)rd32(d + p) * 8;
        f->fs = rd32(d + p + 4);
        size_t kn = take_name(d + p + 8, dsz - p - 8, f->name);
        if (!kn) { seterr(err, errlen, "rofs: a damaged name in the directory"); goto bad; }
        p += 8 + kn;
        if (!f->fs) continue;
        if (f->at < prev_end || f->at + f->fs > c->size) { seterr(err, errlen, "rofs: files out of order or past the end"); goto bad; }
        prev_end = f->at + f->fs;
        unsigned char fh[16];
        if (f->fs < 16 || c->read(c->ctx, f->at, fh, 16) != VG_OK) { seterr(err, errlen, "rofs: a damaged file header"); goto bad; }
        f->hl = rd16(fh);
        f->nk = rd16(fh + 2);
        f->dsize = rd32(fh + 4);
        char kind[8];
        for (int j = 0; j < 7; ++j) kind[j] = (char)(fh[8 + j] ^ (f->dsize % 20));
        kind[7] = 0;
        if (!strcmp(kind, "Hi_Comp")) f->comp = 1;
        else if (!strcmp(kind, "NotComp")) f->comp = 0;
        else { seterr(err, errlen, "rofs: %s is neither Hi_Comp nor NotComp", f->name); goto bad; }
        if (!f->nk || f->hl != 16 + 8 * f->nk || f->hl > f->fs || f->dsize > (uint64_t)f->nk * BLOCK || f->dsize <= (uint64_t)(f->nk - 1) * BLOCK) {
            seterr(err, errlen, "rofs: %s: a damaged file header", f->name);
            goto bad;
        }
        f->b0 = nb;
        nb += f->nk;
        if (nb > MAXBLOCKS * 16) { seterr(err, errlen, "rofs: too many blocks"); goto bad; }
        f->cat = cat;
        cat += f->dsize;
    }
    if (p != dsz) { seterr(err, errlen, "rofs: the directory's size is not its entries'"); goto bad; }
    L->nf = cnt;
    L->content = cat;
    L->nb = nb;
    L->b = calloc(nb ? nb : 1, sizeof *L->b);
    if (!L->b) { seterr(err, errlen, "rofs: out of memory"); goto bad; }
    for (uint32_t i = 0; i < cnt; ++i) {
        rfile *f = &L->f[i];
        if (!f->fs) continue;
        unsigned char *kl = malloc(8u * f->nk);
        if (!kl || c->read(c->ctx, f->at + 16, kl, 8u * f->nk) != VG_OK) { free(kl); seterr(err, errlen, "rofs: a file header does not read"); goto bad; }
        uint64_t bat = f->at + f->hl, sum = f->hl;
        for (unsigned j = 0; j < f->nk; ++j) {
            rblock *b = &L->b[f->b0 + j];
            b->key = rd32(kl + 4 * j);
            b->len = rd32(kl + 4 * f->nk + 4 * j);
            b->out = j + 1 < f->nk ? BLOCK : f->dsize - j * BLOCK;
            b->at = bat;
            b->cat = f->cat + (uint64_t)j * BLOCK;
            bat += b->len;
            sum += b->len;
            if (b->len > BLOCK || (!f->comp && b->len != b->out)) { free(kl); seterr(err, errlen, "rofs: %s: a block of a size the game does not read", f->name); goto bad; }
        }
        free(kl);
        if (sum != f->fs) { seterr(err, errlen, "rofs: %s: its blocks are not its size", f->name); goto bad; }
    }
    return 1;
bad:
    lay_free(L);
    return 0;
}

static int rf_recognise(const vg_reader *c)
{
    unsigned char h[21];
    return c->size >= 64 && c->read(c->ctx, 0, h, 21) == VG_OK && memcmp(h, HEAD5, 20) == 0 && h[20] == 0;
}

typedef struct named { const char *name; unsigned i; } named;
static int cmp_named(const void *a, const void *b) { return strcmp(((const named *)a)->name, ((const named *)b)->name); }

static int rf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rlay L;
    if (!parse(c, &L, err, errlen)) return VG_ERR;
    named *nm = malloc(sizeof *nm * (L.nf ? L.nf : 1));
    int rc = VG_ERR;
    char path[200];
    if (!nm) { seterr(err, errlen, "rofs: out of memory"); goto done; }
    for (unsigned i = 0; i < L.nf; ++i) { nm[i].name = L.f[i].name; nm[i].i = i; }
    qsort(nm, L.nf, sizeof *nm, cmp_named);
    for (unsigned i = 1; i < L.nf; ++i)
        if (!strcmp(nm[i - 1].name, nm[i].name)) { seterr(err, errlen, "rofs: two files named %s", nm[i].name); goto done; }
    rc = VG_OK;
    for (int lvl = 0; lvl < 2; ++lvl) {                  /* the folders */
        if (lvl == 0) snprintf(path, sizeof path, "%s", L.top);
        else snprintf(path, sizeof path, "%s/%s", L.top, L.sub);
        vg_member m = { path, 0, VG_DIR, VG_IN_CONTENT, NULL, 0, NULL };
        int r = fn(user, &m);
        if (r == VG_STOP) goto done;
        if (r != VG_OK) { rc = r; goto done; }
    }
    for (unsigned j = 0; j < L.nf; ++j) {
        const rfile *f = &L.f[nm[j].i];
        snprintf(path, sizeof path, "%s/%s/%s", L.top, L.sub, f->name);
        uint64_t size = f->fs ? f->dsize : 0;
        vg_extent e = { f->cat, size };
        vg_member m = { path, size, VG_FILE, VG_IN_CONTENT, NULL, size ? 1 : 0, &e };
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { rc = r; break; }
    }
done:
    free(nm);
    lay_free(&L);
    return rc;
}

/* ---- LEB128 into a growing buffer ---- */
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
    do {
        t[n] = (unsigned char)(v & 0x7F);
        v >>= 7;
        if (v) t[n] |= 0x80;
        ++n;
    } while (v);
    return put(b, t, n);
}

/* a LEB128 from a reader at *at (at most 9 bytes); 0 when it does not read */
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

/* ---- a Hi_Comp block made again: the model, with exceptions taken from `next` ---- */
typedef struct exc { uint64_t item; unsigned len, rank; } exc;
typedef int (*exc_next_fn)(void *u, exc *e);       /* 1: one more; 0: none left; -1: damaged */

/* make block `data` (n bytes) as a stream of exactly `len` bytes, its last byte's unused bits `pad`; 0 on failure */
static int make_block(int ver, hicomp_model *m, const unsigned char *data, size_t n, unsigned char *out, size_t len, unsigned pad, exc_next_fn next, void *u)
{
    hicomp_model_init(m);
    hicomp_bits w = { out, len, 0, 0, 0 };
    exc e;
    int have = next(u, &e);
    if (have < 0) return 0;
    uint64_t idx = 0;
    for (size_t pos = 0; pos < n; ++idx) {
        hicomp_item it;
        if (have && e.item == idx) {
            if (e.len == 1) { it.place = 0; it.len = 1; }
            else {
                it = v_by_rank(ver, m, e.len, e.rank, data + pos, n - pos);
                if (!it.len) return 0;
            }
            have = next(u, &e);
            if (have < 0 || (have && e.item <= idx)) return 0;
        } else
            it = v_choose(ver, m, data + pos, n - pos);
        if (hicomp_put_item(&w, it, data[pos]) != 0) return 0;
        hicomp_model_apply(m, it, data + pos);
        pos += it.len;
    }
    if (have) return 0;                                   /* (an exception past the block's items) */
    if (w.nacc) {
        unsigned free_bits = 8 - w.nacc;
        if (pad >> free_bits) return 0;
        if (hicomp_put(&w, pad, free_bits) != 0) return 0;
    } else if (pad)
        return 0;
    return w.n == len;
}

/* no exceptions at all (version 3) */
static int exnone_next(void *u, exc *e) { (void)u; (void)e; return 0; }

/* exceptions from a list in memory */
typedef struct exlist { const exc *v; size_t n, i; } exlist;
static int exlist_next(void *u, exc *e)
{
    exlist *l = u;
    if (l->i >= l->n) return 0;
    *e = l->v[l->i++];
    return 1;
}

/* exceptions from the record */
typedef struct exrec { const vg_reader *r; uint64_t at, left, item; int first; } exrec;
static int exrec_next(void *u, exc *e)
{
    exrec *x = u;
    if (!x->left) return 0;
    uint64_t d, rank = 0;
    unsigned char len;
    if (!get_leb(x->r, &x->at, &d) || x->at >= x->r->size || x->r->read(x->r->ctx, x->at, &len, 1) != VG_OK) return -1;
    ++x->at;
    if (len < 1 || len > HICOMP_MAXLEN) return -1;
    if (len >= 2 && (!get_leb(x->r, &x->at, &rank) || rank >= HICOMP_RING)) return -1;
    if (d > BLOCK) return -1;
    x->item = x->first ? d : x->item + 1 + d;
    x->first = 0;
    --x->left;
    e->item = x->item;
    e->len = len;
    e->rank = (unsigned)rank;
    return 1;
}

/* ---- decode ---- */
typedef struct items { hicomp_item *v; size_t n, cap; } items;
static int push_item(void *u, hicomp_item it)
{
    items *I = u;
    if (I->n == I->cap) {
        size_t cap = I->cap ? I->cap * 2 : 4096;
        hicomp_item *q = realloc(I->v, cap * sizeof *q);
        if (!q) return 1;
        I->v = q;
        I->cap = cap;
    }
    I->v[I->n++] = it;
    return 0;
}

static int rf_decode_v(int ver, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rlay L;
    if (!parse(c, &L, err, errlen)) return VG_ERR;
    int rc = VG_ERR;
    unsigned char *src = malloc(BLOCK), *dst = malloc(BLOCK), *again = malloc(BLOCK), *fh = malloc(16u + 8u * 65535u), zeros[4096];
    hicomp_model *m = malloc(sizeof *m);
    items I = { 0 };
    exc *ex = NULL;
    size_t excap = 0;
    buf rec = { 0 };
    memset(zeros, 0, sizeof zeros);
    if (!src || !dst || !again || !fh || !m) { seterr(err, errlen, "rofs: out of memory"); goto done; }
    unsigned char h[20];
    memcpy(h, magic_of(ver), 8);
    for (int i = 0; i < 8; ++i) h[8 + i] = (unsigned char)(L.size >> (8 * i));
    for (int i = 0; i < 4; ++i) h[16 + i] = (unsigned char)(L.headn >> (8 * i));
    if (!put(&rec, h, 20) || !put(&rec, L.head, L.headn)) { seterr(err, errlen, "rofs: out of memory"); goto done; }
    /* the gaps hold zeros (checked); the file headers go to the record */
    uint64_t at = L.headn;
    for (unsigned i = 0; i < L.nf; ++i) {
        const rfile *f = &L.f[i];
        if (!f->fs) continue;
        for (uint64_t g = at; g < f->at;) {
            size_t k = f->at - g < sizeof zeros ? (size_t)(f->at - g) : sizeof zeros;
            unsigned char t[4096];
            if (c->read(c->ctx, g, t, k) != VG_OK || memcmp(t, zeros, k) != 0) { seterr(err, errlen, "rofs: bytes other than zeros between files"); goto done; }
            g += k;
        }
        if (c->read(c->ctx, f->at, fh, f->hl) != VG_OK || !put(&rec, fh, f->hl)) { seterr(err, errlen, "rofs: a file header does not read"); goto done; }
        at = f->at + f->fs;
    }
    for (uint64_t g = at; g < L.size;) {
        size_t k = L.size - g < sizeof zeros ? (size_t)(L.size - g) : sizeof zeros;
        unsigned char t[4096];
        if (c->read(c->ctx, g, t, k) != VG_OK || memcmp(t, zeros, k) != 0) { seterr(err, errlen, "rofs: bytes other than zeros after the files"); goto done; }
        g += k;
    }
    /* the blocks */
    for (unsigned i = 0; i < L.nf; ++i) {
        const rfile *f = &L.f[i];
        if (!f->fs) continue;
        for (unsigned j = 0; j < f->nk; ++j) {
            const rblock *b = &L.b[f->b0 + j];
            if (c->read(c->ctx, b->at, src, b->len) != VG_OK) { seterr(err, errlen, "rofs: a block does not read"); goto done; }
            xor_block(src, b->len, b->key);
            if (!f->comp) {
                if (content->write(content->ctx, src, b->len) != VG_OK) { seterr(err, errlen, "rofs: out of room"); goto done; }
                continue;
            }
            I.n = 0;
            int64_t bits = hicomp_decode(src, b->len, dst, b->out, push_item, &I);
            if (bits < 0 || (uint64_t)(bits + 7) / 8 != b->len) { seterr(err, errlen, "rofs: %s: block %u is not a whole Hi_Comp stream", f->name, j); goto done; }
            unsigned pad = bits % 8 ? src[bits / 8] & ((1u << (8 - bits % 8)) - 1) : 0;
            if (ver == 3) {
                /* version 3: a block one of the earlier versions' models makes with no exception (model 2's path, then
                 * model 1's), else the volume is refused: Capcom's Hi_Comp encoder is not known, and nothing is kept */
                unsigned char mb = 0;
                for (int mdl = 2; mdl >= 1 && !mb; --mdl)
                    if (make_block(mdl, m, dst, b->out, again, b->len, pad, exnone_next, NULL) && memcmp(again, src, b->len) == 0) mb = (unsigned char)mdl;
                if (!mb) { seterr(err, errlen, "rofs: %s: block %u is not what any encoder here makes (Capcom's Hi_Comp encoder is not known)", f->name, j); goto done; }
                unsigned char pb = (unsigned char)pad;
                if (!put(&rec, &pb, 1) || !put(&rec, &mb, 1)) { seterr(err, errlen, "rofs: out of memory"); goto done; }
                if (content->write(content->ctx, dst, b->out) != VG_OK) { seterr(err, errlen, "rofs: out of room"); goto done; }
                continue;
            }
            /* the exceptions: where the real block did not do what the model does */
            size_t nex = 0;
            hicomp_model_init(m);
            size_t pos = 0;
            for (size_t k = 0; k < I.n; ++k) {
                hicomp_item want = I.v[k], got = v_choose(ver, m, dst + pos, b->out - pos);
                if (got.len != want.len || (want.len > 1 && got.place != want.place)) {
                    int r = want.len > 1 ? v_rank(ver, m, want, dst + pos, b->out - pos) : 0;
                    if (r < 0) { seterr(err, errlen, "rofs: %s: block %u has a match that does not match", f->name, j); goto done; }
                    if (nex == excap) {
                        size_t cap = excap ? excap * 2 : 1024;
                        exc *q = realloc(ex, cap * sizeof *q);
                        if (!q) { seterr(err, errlen, "rofs: out of memory"); goto done; }
                        ex = q;
                        excap = cap;
                    }
                    ex[nex].item = k;
                    ex[nex].len = want.len;
                    ex[nex].rank = (unsigned)r;
                    ++nex;
                }
                hicomp_model_apply(m, want, dst + pos);
                pos += want.len;
            }
            /* made again from the decoded bytes and the exceptions: the same stream, or refused */
            exlist l = { ex, nex, 0 };
            if (!make_block(ver, m, dst, b->out, again, b->len, pad, exlist_next, &l) || memcmp(again, src, b->len) != 0) {
                seterr(err, errlen, "rofs: %s: block %u is not made again", f->name, j);
                goto done;
            }
            unsigned char pb = (unsigned char)pad;
            if (!put(&rec, &pb, 1) || !put_leb(&rec, nex)) { seterr(err, errlen, "rofs: out of memory"); goto done; }
            for (size_t k = 0; k < nex; ++k) {
                unsigned char lb = (unsigned char)ex[k].len;
                if (!put_leb(&rec, k ? ex[k].item - ex[k - 1].item - 1 : ex[k].item) || !put(&rec, &lb, 1) || (lb >= 2 && !put_leb(&rec, ex[k].rank))) {
                    seterr(err, errlen, "rofs: out of memory");
                    goto done;
                }
            }
            if (content->write(content->ctx, dst, b->out) != VG_OK) { seterr(err, errlen, "rofs: out of room"); goto done; }
        }
    }
    if (record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "rofs: out of room"); goto done; }
    rc = VG_OK;
done:
    free(src);
    free(dst);
    free(again);
    free(fh);
    free(m);
    free(I.v);
    free(ex);
    free(rec.p);
    lay_free(&L);
    return rc;
}

/* ---- encode ---- */
typedef struct enc {
    int ver;
    const vg_reader *content, *record;
    rlay L;
    uint64_t *hdrat;            /* each file's header in the record (0: none) */
    uint64_t *excat;            /* each block's pad byte in the record (Hi_Comp blocks) */
    long cached;                /* the block in `blk` (-1: none) */
    unsigned char blk[BLOCK], data[BLOCK];
    hicomp_model m;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    lay_free(&e->L);
    free(e->hdrat);
    free(e->excat);
    free(e);
}

/* the volume as far as the layout needs it: head from the record, file headers from the record, zeros elsewhere */
typedef struct skel { const vg_reader *rec; uint64_t size; uint32_t headn; uint64_t *fat; uint64_t *frec; unsigned *fhl; unsigned nf; } skel;
static int skel_read(void *ctx, uint64_t at, void *b, size_t n)
{
    const skel *s = ctx;
    unsigned char *o = b;
    if (at > s->size || n > s->size - at) return VG_ERR;
    memset(o, 0, n);
    if (at < s->headn) {
        size_t k = s->headn - at < n ? (size_t)(s->headn - at) : n;
        if (s->rec->read(s->rec->ctx, 20 + at, o, k) != VG_OK) return VG_ERR;
    }
    for (unsigned i = 0; i < s->nf; ++i) {
        uint64_t a = s->fat[i], z = a + s->fhl[i];
        if (z <= at || a >= at + n) continue;
        uint64_t from = a > at ? a : at, to = z < at + n ? z : at + n;
        if (s->rec->read(s->rec->ctx, s->frec[i] + (from - a), o + (from - at), (size_t)(to - from)) != VG_OK) return VG_ERR;
    }
    return VG_OK;
}

static enc *enc_open(int ver, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[20];
    if (record->size < 20 || record->read(record->ctx, 0, h, 20) != VG_OK || memcmp(h, magic_of(ver), 8) != 0) { seterr(err, errlen, "rofs: not its record"); return NULL; }
    uint64_t size = 0;
    for (int i = 0; i < 8; ++i) size |= (uint64_t)h[8 + i] << (8 * i);
    uint32_t headn = rd32(h + 16);
    if (headn < 64 || headn > MAXDIR + 65536u || 20ull + headn > record->size || headn > size) { seterr(err, errlen, "rofs: a damaged record"); return NULL; }
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "rofs: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cached = -1;
    e->ver = ver;
    /* pass 1: the directory from the record's head, to find the file headers' places */
    unsigned char *head = malloc(headn);
    skel s = { record, size, headn, NULL, NULL, NULL, 0 };
    if (!head || record->read(record->ctx, 20, head, headn) != VG_OK) { free(head); seterr(err, errlen, "rofs: the record does not read"); goto bad; }
    {
        size_t k = 0, at = 21;
        char t[64];
        k = memcmp(head, HEAD5, 20) == 0 ? take_name(head + 21, headn - 21, t) : 0;
        at += k;
        if (!k || at + 9 > headn) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad; }
        uint64_t doff = (uint64_t)rd32(head + at) * 8;
        uint32_t dsz = rd32(head + at + 4);
        if (doff + dsz != headn || dsz < 4) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad; }
        uint32_t cnt = rd32(head + doff);
        if (cnt > MAXFILES || cnt > (dsz - 4) / 10) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad; }
        s.fat = calloc(cnt ? cnt : 1, sizeof *s.fat);
        s.frec = calloc(cnt ? cnt : 1, sizeof *s.frec);
        s.fhl = calloc(cnt ? cnt : 1, sizeof *s.fhl);
        if (!s.fat || !s.frec || !s.fhl) { free(head); seterr(err, errlen, "rofs: out of memory"); goto bad2; }
        size_t p = doff + 4;
        uint64_t r = 20ull + headn;
        for (uint32_t i = 0; i < cnt; ++i) {
            char nm[64];
            if (p + 9 > headn) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
            uint64_t fat = (uint64_t)rd32(head + p) * 8;
            uint32_t fs = rd32(head + p + 4);
            size_t kn = take_name(head + p + 8, headn - p - 8, nm);
            if (!kn) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
            p += 8 + kn;
            if (!fs) continue;
            unsigned char fh[2];
            if (r + 2 > record->size || record->read(record->ctx, r, fh, 2) != VG_OK) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
            unsigned hl = rd16(fh);
            if (hl < 24 || r + hl > record->size || hl > fs) { free(head); seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
            s.fat[s.nf] = fat;
            s.frec[s.nf] = r;
            s.fhl[s.nf] = hl;
            ++s.nf;
            r += hl;
        }
        free(head);
        /* pass 2: the layout, parsed from the skeleton as from a volume */
        vg_reader sk = { &s, size, skel_read };
        if (!parse(&sk, &e->L, err, errlen)) goto bad2;
        e->hdrat = calloc(e->L.nf ? e->L.nf : 1, sizeof *e->hdrat);
        e->excat = calloc(e->L.nb ? e->L.nb : 1, sizeof *e->excat);
        if (!e->hdrat || !e->excat) { seterr(err, errlen, "rofs: out of memory"); goto bad2; }
        for (unsigned i = 0, j = 0; i < e->L.nf; ++i)
            if (e->L.f[i].fs) e->hdrat[i] = s.frec[j++];
        if (content && e->L.content != content->size) { seterr(err, errlen, "rofs: the record's files are not the content's size"); goto bad2; }   /* (NULL: record_kept) */
        /* the exceptions' places */
        for (unsigned i = 0; i < e->L.nf; ++i) {
            const rfile *f = &e->L.f[i];
            if (!f->fs || !f->comp) continue;
            for (unsigned j = 0; j < f->nk; ++j) {
                e->excat[f->b0 + j] = r;
                if (ver == 3) {
                    unsigned char pm[2];
                    if (r + 2 > record->size || record->read(record->ctx, r, pm, 2) != VG_OK || (pm[1] != 1 && pm[1] != 2)) { seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
                    r += 2;
                    continue;
                }
                uint64_t at2 = r + 1, n, v;
                if (!get_leb(record, &at2, &n) || n > BLOCK) { seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
                for (uint64_t x = 0; x < n; ++x) {
                    unsigned char len;
                    if (!get_leb(record, &at2, &v) || at2 >= record->size || record->read(record->ctx, at2, &len, 1) != VG_OK) { seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
                    ++at2;
                    if (len >= 2 && !get_leb(record, &at2, &v)) { seterr(err, errlen, "rofs: a damaged record"); goto bad2; }
                }
                r = at2;
            }
        }
        if (r != record->size) { seterr(err, errlen, "rofs: the record has bytes past its blocks"); goto bad2; }
    }
    free(s.fat);
    free(s.frec);
    free(s.fhl);
    return e;
bad2:
    free(s.fat);
    free(s.frec);
    free(s.fhl);
bad:
    enc_free(e);
    return NULL;
}

static uint64_t rf_encoded_size_v(int ver, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = enc_open(ver, content, record, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->L.size;
    enc_free(e);
    return n;
}

static int rf_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rf_decode_v(1, c, content, record, err, errlen); }
static int rf_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rf_decode_v(2, c, content, record, err, errlen); }
static uint64_t rf_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return rf_encoded_size_v(1, content, record, err, errlen); }
static uint64_t rf_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return rf_encoded_size_v(2, content, record, err, errlen); }
static void *rf_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open(1, content, record, err, errlen); }
static int rf_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rf_decode_v(3, c, content, record, err, errlen); }
static uint64_t rf_encoded_size3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return rf_encoded_size_v(3, content, record, err, errlen); }
static void *rf_encoder_open3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open(3, content, record, err, errlen); }
static void *rf_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open(2, content, record, err, errlen); }

/* block k (encrypted) into e->blk */
static int make(enc *e, unsigned fi, unsigned k)
{
    if (e->cached == (long)k) return 1;
    const rfile *f = &e->L.f[fi];
    const rblock *b = &e->L.b[k];
    if (b->out > BLOCK || e->content->read(e->content->ctx, b->cat, e->data, b->out) != VG_OK) return 0;
    if (!f->comp) memcpy(e->blk, e->data, b->len);
    else {
        unsigned char pad;
        uint64_t at = e->excat[k];
        if (e->ver == 3) {
            unsigned char pm[2];
            if (e->record->read(e->record->ctx, at, pm, 2) != VG_OK || (pm[1] != 1 && pm[1] != 2)) return 0;
            if (!make_block(pm[1], &e->m, e->data, b->out, e->blk, b->len, pm[0], exnone_next, NULL)) return 0;
            xor_block(e->blk, b->len, b->key);
            e->cached = (long)k;
            return 1;
        }
        if (e->record->read(e->record->ctx, at, &pad, 1) != VG_OK) return 0;
        exrec x = { e->record, at + 1, 0, 0, 1 };
        if (!get_leb(e->record, &x.at, &x.left)) return 0;
        if (!make_block(e->ver, &e->m, e->data, b->out, e->blk, b->len, pad, exrec_next, &x)) return 0;
    }
    xor_block(e->blk, b->len, b->key);
    e->cached = (long)k;
    return 1;
}

static int rf_encode(void *hd, uint64_t at, void *out, size_t n, char *err, size_t errlen)
{
    enc *e = hd;
    if (at > e->L.size || n > e->L.size - at) { seterr(err, errlen, "rofs: a read past the end"); return VG_ERR; }
    unsigned char *o = out;
    uint64_t end = at + n;
    memset(o, 0, n);
    if (at < e->L.headn) memcpy(o, e->L.head + at, (size_t)((end < e->L.headn ? end : e->L.headn) - at));
    for (unsigned i = 0; i < e->L.nf; ++i) {                /* (files in order: a binary search would do; volumes hold few) */
        const rfile *f = &e->L.f[i];
        if (!f->fs || f->at + f->fs <= at) continue;
        if (f->at >= end) break;
        if (f->at < end && f->at + f->hl > at) {               /* its header */
            uint64_t from = f->at > at ? f->at : at, to = f->at + f->hl < end ? f->at + f->hl : end;
            if (e->record->read(e->record->ctx, e->hdrat[i] + (from - f->at), o + (from - at), (size_t)(to - from)) != VG_OK) { seterr(err, errlen, "rofs: the record does not read"); return VG_ERR; }
        }
        for (unsigned j = 0; j < f->nk; ++j) {
            const rblock *b = &e->L.b[f->b0 + j];
            if (b->at + b->len <= at || b->at >= end) continue;
            if (!make(e, i, f->b0 + j)) { seterr(err, errlen, "rofs: %s: block %u is not made again", f->name, j); return VG_ERR; }
            uint64_t from = b->at > at ? b->at : at, to = b->at + b->len < end ? b->at + b->len : end;
            memcpy(o + (from - at), e->blk + (from - b->at), (size_t)(to - from));
        }
    }
    return VG_OK;
}

static void rf_encoder_close(void *hd) { enc_free(hd); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t rf_record_kept(const vg_reader *record);
static uint64_t rf_record_kept2(const vg_reader *record);
static uint64_t rf_record_kept3(const vg_reader *record);

const vg_plugin vg_plugin_rofs = {
    VG_PLUGIN_ABI,
    "ROFS",
    1,
    "Resident Evil 3 PC's rofs*.dat volumes: files in blocks XORed with the game's key schedule, Capcom's Hi_Comp LZSS made again by a model encoder and its exceptions",
    rf_recognise,
    rf_list,
    rf_decode,
    rf_encoded_size,
    rf_encoder_open,
    rf_encode,
    rf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rf_record_kept
};

/* ---- arc-gamekeys-b (12-22): version 2, hicomp's model 2 (layout ROFS/2: ROFS/1's with "VGROFS2\0" and model 2's ranks) ---- */
const vg_plugin vg_plugin_rofs2 = {
    VG_PLUGIN_ABI,
    "ROFS",
    2,
    "Resident Evil 3 PC's rofs*.dat volumes: as version 1, with a closer model of Capcom's Hi_Comp encoder (fewer exceptions in the record)",
    rf_recognise,
    rf_list,
    rf_decode2,
    rf_encoded_size2,
    rf_encoder_open2,
    rf_encode,
    rf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rf_record_kept2
};

/* ---- record_kept (vgplugin.h): the head and the files' header bytes are layout; per Hi_Comp block its last byte's unused
 * bits (one byte) are layout and its EXCEPTIONS against hicomp's model (the rest of its bytes) are kept. The record is
 * read by the encoder's own open, without a content. ---- */
static uint64_t rf_record_kept_v(int ver, const vg_reader *record)
{
    char err[160];
    enc *e = enc_open(ver, NULL, record, err, sizeof err);
    if (!e) return UINT64_MAX;
    uint64_t first = UINT64_MAX, nb = 0;
    for (unsigned i = 0; i < e->L.nf; ++i) {
        const rfile *f = &e->L.f[i];
        if (!f->fs || !f->comp) continue;
        for (unsigned j = 0; j < f->nk; ++j) { if (e->excat[f->b0 + j] < first) first = e->excat[f->b0 + j]; ++nb; }
    }
    enc_free(e);
    if (!nb) return 0;
    return record->size - first >= nb ? record->size - first - nb : UINT64_MAX;
}
static uint64_t rf_record_kept(const vg_reader *record) { return rf_record_kept_v(1, record); }
static uint64_t rf_record_kept2(const vg_reader *record) { return rf_record_kept_v(2, record); }

/* ---- arc-capcom (12-30): version 3, no exceptions (USER 12-28: no fallbacks). RECORD LAYOUT ROFS/3: "VGROFS3\0", the
 * volume's size (64-bit), the head's size H (32-bit) and its bytes, each file of nonzero size's header bytes in
 * directory order, then per Hi_Comp block two bytes: its last byte's unused low bits, and the model that makes it with no
 * exception: 2 (hicomp's model 2: ROFS 2's exact path) or 1 (model 1: ROFS 1's exact path). A volume with a Hi_Comp block
 * neither model makes exactly is refused (Capcom's Hi_Comp encoder is not known: arc-capcom's report). NotComp volumes and
 * blocks are layout only. record_kept: 0 for a record that reads, UINT64_MAX otherwise. ---- */
static uint64_t rf_record_kept3(const vg_reader *record)
{
    char err[160];
    enc *e = enc_open(3, NULL, record, err, sizeof err);
    if (!e) return UINT64_MAX;
    enc_free(e);
    return 0;
}

const vg_plugin vg_plugin_rofs3 = {
    VG_PLUGIN_ABI,
    "ROFS",
    3,
    "Resident Evil 3 PC's rofs*.dat volumes: files in blocks XORed with the game's key schedule; every Hi_Comp block made again with no exception by one of the earlier versions' models, or the volume is refused",
    rf_recognise,
    rf_list,
    rf_decode3,
    rf_encoded_size3,
    rf_encoder_open3,
    rf_encode,
    rf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rf_record_kept3
};
