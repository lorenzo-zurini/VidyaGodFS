/* dfpacked.c - the DFPACKED format plugin, version 1 (vgplugin.h): The Elder Scrolls II: Daggerfall's CD installer pack,
 * DAGGER/ARENA2/PACKED.DAT on the CD (DFCD), which the CD's INSTALL.EXE (Watcom, CauseWay, with PKWARE's Data
 * Compression Library) unpacks into the game's ARENA2 folder: ARCH3D.BSA and DAGGER.SND (the CD's DATA/DAG_*.LST say
 * so: "#dagger\arena2\packed.dat arena2\dagger.snd arena2\"). Each file is cut into chunks of 256 KiB, each chunk
 * imploded with the DCL (dcl.c, which implodes them again exactly). The content is the files, back to back. It reads no
 * side inputs.
 *
 * THE FORMAT (little-endian): the directory's place D and the folder table's place F; then each file's chunks, file
 * after file: a 36-byte chunk header (two words the packer always writes, 0x491038 and 0x4D2038 in the real pack, the
 * chunk's size, its stream's size twice, its size again, 0x80000, the CRC-32 of the chunk without the final inversion,
 * and 0x549754), then the chunk's DCL stream. At D, one entry of 25 bytes per file: its size, its folder's number, its
 * 8.3 name in 13 bytes (NUL-padded) and the place of its first chunk header; then, at F, the folders' names (NUL-ended)
 * and zeros to the end. Members are "<folder>/<name>"; only folder 0 (the first name) is read.
 *
 * RECORD (layout DFPACKED/1, stable): "VGDFPAK1", the number of chunks (32-bit), the pack's first 8 bytes; per chunk its
 * 36-byte header and one byte: 0 when dcl_implode makes its stream again (the stream's two header bytes, mode and
 * dictionary bits, follow), 1 when not (the stream follows as it is); then the bytes from D to the end.
 *
 * Recognised: D and F inside the pack with whole 25-byte entries between them, the first entry's chunk at 8, and the
 * chunk header there holding a stream size twice and a DCL stream header after it.
 *
 * VERSION 2 (arc-implode, 12-29: the no-fallback ruling of 12-28) reads the same packs and keeps version 1's exact path:
 * every chunk made again by dcl.c's implode with the stream's mode and dictionary bits (flag 0). It keeps no stream: a
 * chunk implode does not make refuses the pack (a plugin gap, named in the refusal), where version 1 kept it (flag 1).
 * RECORD: layout DFPACKED/2, version 1's with the magic "VGDFPAK2"; its encoder refuses a record with a flag 1 chunk.
 * record_kept: 0 (chunk headers, the streams' two header bytes, the directory: layout and parameters), UINT64_MAX when
 * the record does not read as version 2's (version 1 counted none). The real pack (Daggerfall's CD, 134 chunks) is made
 * by version 1's exact path alone. Seeking: each 256 KiB chunk is its own stream, made again alone.
 */
#include "dcl.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK 0x40000u
#define CHDR 36u
#define ENT 25u
#define MAXFILES 4096u
#define MAXCHUNKS (1u << 20)

static const unsigned char MAGIC[8] = { 'V', 'G', 'D', 'F', 'P', 'A', 'K', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'D', 'F', 'P', 'A', 'K', '2' };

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

typedef struct dchunk { uint64_t at, cat; uint32_t out, comp; } dchunk;
typedef struct dfile { char name[14]; uint64_t size, cat; uint32_t first, nchunks, c0; } dfile;
typedef struct dlay {
    uint32_t D, F;
    char folder[64];
    dfile *f;
    unsigned nf;
    dchunk *c;
    unsigned nc;
    uint64_t content, size;
    unsigned char *tail;      /* [D, size) */
} dlay;

static void lay_free(dlay *L)
{
    free(L->f);
    free(L->c);
    free(L->tail);
    memset(L, 0, sizeof *L);
}

static int name_ok(const char *s)
{
    if (!*s || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
    for (; *s; ++s)
        if ((unsigned char)*s < 0x20 || *s == '/' || *s == '\\' || *s == 0x7F) return 0;
    return 1;
}

/* the layout from the pack's head, its tail [D, size) and its chunk headers (read through `c`) */
static int parse(const vg_reader *c, dlay *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char h[8];
    if (c->size < 8 + CHDR + ENT || c->size > UINT32_MAX || c->read(c->ctx, 0, h, 8) != VG_OK) { seterr(err, errlen, "dfpacked: not a Daggerfall pack"); return 0; }
    L->size = c->size;
    L->D = rd32(h);
    L->F = rd32(h + 4);
    if (L->D < 8 + CHDR || L->F < L->D || L->F >= c->size || (L->F - L->D) % ENT || (L->F - L->D) / ENT > MAXFILES || L->F == L->D) { seterr(err, errlen, "dfpacked: not a Daggerfall pack"); return 0; }
    L->tail = malloc(c->size - L->D);
    L->nf = (L->F - L->D) / ENT;
    L->f = calloc(L->nf, sizeof *L->f);
    if (!L->tail || !L->f) { seterr(err, errlen, "dfpacked: out of memory"); goto bad; }
    if (c->read(c->ctx, L->D, L->tail, (size_t)(c->size - L->D)) != VG_OK) { seterr(err, errlen, "dfpacked: its directory does not read"); goto bad; }
    const unsigned char *fol = L->tail + (L->F - L->D);
    size_t fn = c->size - L->F, k = 0;
    while (k < fn && k < sizeof L->folder - 1 && fol[k]) { L->folder[k] = (char)fol[k]; ++k; }
    if (k == fn || fol[k] || !name_ok(L->folder)) { seterr(err, errlen, "dfpacked: a damaged folder name"); goto bad; }
    uint64_t at = 8, cat = 0, nc = 0;
    for (unsigned i = 0; i < L->nf; ++i) {
        const unsigned char *e = L->tail + (size_t)i * ENT;
        dfile *f = &L->f[i];
        f->size = rd32(e);
        if (rd32(e + 4) != 0) { seterr(err, errlen, "dfpacked: a file in a folder other than the first"); goto bad; }
        memcpy(f->name, e + 8, 13);
        f->name[13] = 0;
        for (unsigned j = (unsigned)strlen(f->name); j < 13; ++j)
            if (e[8 + j]) { seterr(err, errlen, "dfpacked: a damaged name"); goto bad; }
        f->first = rd32(e + 21);
        if (!name_ok(f->name) || f->first != at) { seterr(err, errlen, "dfpacked: a file's chunks are not where the last one's end"); goto bad; }
        for (unsigned j = 0; j < i; ++j)
            if (!strcmp(L->f[j].name, f->name)) { seterr(err, errlen, "dfpacked: two files named %s", f->name); goto bad; }
        f->nchunks = (uint32_t)((f->size + CHUNK - 1) / CHUNK);
        f->c0 = (uint32_t)nc;
        f->cat = cat;
        nc += f->nchunks;
        if (nc > MAXCHUNKS) { seterr(err, errlen, "dfpacked: too many chunks"); goto bad; }
        cat += f->size;
        /* walk this file's chunk headers to find where the next file starts */
        uint64_t p = at;
        for (uint32_t j = 0; j < f->nchunks; ++j) {
            unsigned char ch[CHDR];
            if (p + CHDR > L->D || c->read(c->ctx, p, ch, CHDR) != VG_OK) { seterr(err, errlen, "dfpacked: a chunk header past the directory"); goto bad; }
            uint32_t out = rd32(ch + 8), comp = rd32(ch + 12);
            uint32_t want = j + 1 < f->nchunks ? CHUNK : (uint32_t)(f->size - (uint64_t)j * CHUNK);
            if (out != want || rd32(ch + 16) != comp || comp < 4 || p + CHDR + comp > L->D) { seterr(err, errlen, "dfpacked: %s: a damaged chunk header", f->name); goto bad; }
            p += CHDR + comp;
        }
        at = p;
    }
    if (at != L->D) { seterr(err, errlen, "dfpacked: the chunks do not end at the directory"); goto bad; }
    L->nc = (unsigned)nc;
    L->content = cat;
    L->c = calloc(nc ? nc : 1, sizeof *L->c);
    if (!L->c) { seterr(err, errlen, "dfpacked: out of memory"); goto bad; }
    at = 8;
    for (unsigned i = 0; i < L->nf; ++i)
        for (uint32_t j = 0; j < L->f[i].nchunks; ++j) {
            unsigned char ch[CHDR];
            if (c->read(c->ctx, at, ch, CHDR) != VG_OK) { seterr(err, errlen, "dfpacked: a chunk header does not read"); goto bad; }
            dchunk *d = &L->c[L->f[i].c0 + j];
            d->at = at;
            d->out = rd32(ch + 8);
            d->comp = rd32(ch + 12);
            d->cat = L->f[i].cat + (uint64_t)j * CHUNK;
            at += CHDR + d->comp;
        }
    return 1;
bad:
    lay_free(L);
    return 0;
}

static int dp_recognise(const vg_reader *c)
{
    unsigned char h[8], ch[CHDR + 2], e[ENT];
    if (c->size < 8 + CHDR + ENT || c->size > UINT32_MAX || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    uint32_t D = rd32(h), F = rd32(h + 4);
    if (D < 8 + CHDR || F <= D || F >= c->size || (F - D) % ENT) return 0;
    if (c->read(c->ctx, D, e, ENT) != VG_OK || rd32(e + 21) != 8 || c->read(c->ctx, 8, ch, CHDR + 2) != VG_OK) return 0;
    return rd32(ch + 12) == rd32(ch + 16) && rd32(ch + 8) <= CHUNK && ch[CHDR] <= 1 && ch[CHDR + 1] >= 4 && ch[CHDR + 1] <= 6;
}

typedef struct named { const char *name; unsigned i; } named;
static int cmp_named(const void *a, const void *b) { return strcmp(((const named *)a)->name, ((const named *)b)->name); }

static int dp_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dlay L;
    if (!parse(c, &L, err, errlen)) return VG_ERR;
    named nm[MAXFILES];
    for (unsigned i = 0; i < L.nf; ++i) { nm[i].name = L.f[i].name; nm[i].i = i; }
    qsort(nm, L.nf, sizeof *nm, cmp_named);
    char path[96];
    int rc = VG_OK;
    vg_member d = { L.folder, 0, VG_DIR, VG_IN_CONTENT, NULL, 0, NULL };
    int r = fn(user, &d);
    if (r != VG_OK) { rc = r == VG_STOP ? VG_OK : r; goto done; }
    for (unsigned j = 0; j < L.nf; ++j) {
        const dfile *f = &L.f[nm[j].i];
        snprintf(path, sizeof path, "%s/%s", L.folder, f->name);
        vg_extent e = { f->cat, f->size };
        vg_member m = { path, f->size, VG_FILE, VG_IN_CONTENT, NULL, f->size ? 1 : 0, &e };
        r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { rc = r; break; }
    }
done:
    lay_free(&L);
    return rc;
}

static int dp_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int v2)
{
    dlay L;
    if (!parse(c, &L, err, errlen)) return VG_ERR;
    int rc = VG_ERR;
    dcl *w = dcl_new();
    unsigned char *src = NULL, *out = malloc(CHUNK), *again = NULL, h[20];
    size_t srccap = 0;
    if (!w || !out) { seterr(err, errlen, "dfpacked: out of memory"); goto done; }
    memcpy(h, v2 ? MAGIC2 : MAGIC, 8);
    wr32(h + 8, L.nc);
    if (c->read(c->ctx, 0, h + 12, 8) != VG_OK || record->write(record->ctx, h, 20) != VG_OK) { seterr(err, errlen, "dfpacked: out of room"); goto done; }
    for (unsigned k = 0; k < L.nc; ++k) {
        const dchunk *d = &L.c[k];
        if (d->comp + (size_t)CHDR > srccap) {
            srccap = d->comp + (size_t)CHDR;
            free(src);
            free(again);
            src = malloc(srccap);
            again = malloc(srccap);
            if (!src || !again) { seterr(err, errlen, "dfpacked: out of memory"); goto done; }
        }
        if (c->read(c->ctx, d->at, src, CHDR + (size_t)d->comp) != VG_OK) { seterr(err, errlen, "dfpacked: a chunk does not read"); goto done; }
        size_t got = 0, len = 0;
        if (dcl_explode(w, src + CHDR, d->comp, out, CHUNK, &got) != 0 || got != d->out) { seterr(err, errlen, "dfpacked: chunk %u does not explode to its size", k); goto done; }
        unsigned char mode = src[CHDR], dbits = src[CHDR + 1], flag;
        int same = dcl_implode(w, out, got, mode, dbits, again, d->comp, &len) == 0 && len == d->comp && memcmp(again, src + CHDR, d->comp) == 0;
        flag = same ? 0 : 1;
        if (v2 && !same) {
            unsigned fi = 0;
            while (fi + 1 < L.nf && L.f[fi + 1].c0 <= k) ++fi;
            seterr(err, errlen, "dfpacked: chunk %u of %s is not one PKWARE's implode makes again (a plugin gap; version 2 keeps no stream)", k - L.f[fi].c0, L.f[fi].name);
            goto done;
        }
        if (record->write(record->ctx, src, CHDR) != VG_OK || record->write(record->ctx, &flag, 1) != VG_OK ||
            (same ? record->write(record->ctx, src + CHDR, 2) : record->write(record->ctx, src + CHDR, d->comp)) != VG_OK ||
            content->write(content->ctx, out, got) != VG_OK) {
            seterr(err, errlen, "dfpacked: out of room");
            goto done;
        }
    }
    if (record->write(record->ctx, L.tail, (size_t)(L.size - L.D)) != VG_OK) { seterr(err, errlen, "dfpacked: out of room"); goto done; }
    rc = VG_OK;
done:
    dcl_free(w);
    free(src);
    free(out);
    free(again);
    lay_free(&L);
    return rc;
}

/* ---- encode ---- */
typedef struct enc {
    const vg_reader *content, *record;
    uint64_t size, D, tailat;
    unsigned nc;
    uint64_t *at, *recat, *cat;     /* each chunk's place in the pack, its entry in the record, its data in the content */
    uint32_t *out, *comp;
    unsigned char head[8];
    long cached;
    unsigned char *buf, *data;      /* the cached chunk's stream; a chunk's data */
    size_t bufcap;
    dcl *w;
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    free(e->at);
    free(e->recat);
    free(e->cat);
    free(e->out);
    free(e->comp);
    free(e->buf);
    free(e->data);
    dcl_free(e->w);
    free(e);
}

/* the pack's skeleton from the record (head, chunk headers, tail; zeros for the streams), for the layout parser */
typedef struct skel { const enc *e; } skel;
static int skel_read(void *ctx, uint64_t at, void *b, size_t n)
{
    const enc *e = ((const skel *)ctx)->e;
    unsigned char *o = b;
    if (at > e->size || n > e->size - at) return VG_ERR;
    memset(o, 0, n);
    uint64_t end = at + n;
    if (at < 8) memcpy(o, e->head + at, (size_t)((end < 8 ? end : 8) - at));
    for (unsigned k = 0; k < e->nc; ++k) {
        uint64_t a = e->at[k], z = a + CHDR;
        if (z <= at || a >= end) continue;
        uint64_t from = a > at ? a : at, to = z < end ? z : end;
        if (e->record->read(e->record->ctx, e->recat[k] + (from - a), o + (from - at), (size_t)(to - from)) != VG_OK) return VG_ERR;
    }
    if (end > e->D) {
        uint64_t from = at > e->D ? at : e->D;
        if (e->record->read(e->record->ctx, e->tailat + (from - e->D), o + (from - at), (size_t)(end - from)) != VG_OK) return VG_ERR;
    }
    return VG_OK;
}

static enc *enc_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen, int v2)
{
    unsigned char h[20];
    if (record->size < 20 || record->read(record->ctx, 0, h, 20) != VG_OK || memcmp(h, v2 ? MAGIC2 : MAGIC, 8) != 0) { seterr(err, errlen, "dfpacked: not its record"); return NULL; }
    uint32_t nc = rd32(h + 8);
    if (nc > MAXCHUNKS || nc > (record->size - 20) / (CHDR + 3)) { seterr(err, errlen, "dfpacked: a damaged record"); return NULL; }
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "dfpacked: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->nc = nc;
    e->cached = -1;
    memcpy(e->head, h + 12, 8);
    e->at = calloc(nc ? nc : 1, sizeof *e->at);
    e->recat = calloc(nc ? nc : 1, sizeof *e->recat);
    e->cat = calloc(nc ? nc : 1, sizeof *e->cat);
    e->out = calloc(nc ? nc : 1, sizeof *e->out);
    e->comp = calloc(nc ? nc : 1, sizeof *e->comp);
    e->data = malloc(CHUNK);
    e->w = dcl_new();
    if (!e->at || !e->recat || !e->cat || !e->out || !e->comp || !e->data || !e->w) { seterr(err, errlen, "dfpacked: out of memory"); goto bad; }
    uint64_t r = 20, at = 8, cat = 0;
    for (uint32_t k = 0; k < nc; ++k) {
        unsigned char ch[CHDR + 1];
        if (r + CHDR + 1 > record->size || record->read(record->ctx, r, ch, CHDR + 1) != VG_OK || ch[CHDR] > 1) { seterr(err, errlen, "dfpacked: a damaged record"); goto bad; }
        if (v2 && ch[CHDR]) { seterr(err, errlen, "dfpacked: a DFPACKED/2 record keeps no bytes (chunk %u is kept)", k); goto bad; }
        e->recat[k] = r;
        e->at[k] = at;
        e->out[k] = rd32(ch + 8);
        e->comp[k] = rd32(ch + 12);
        e->cat[k] = cat;
        if (e->out[k] > CHUNK || e->comp[k] < 4) { seterr(err, errlen, "dfpacked: a damaged record"); goto bad; }
        r += CHDR + 1 + (ch[CHDR] ? e->comp[k] : 2);
        at += CHDR + (uint64_t)e->comp[k];
        cat += e->out[k];
    }
    if (r > record->size || cat != content->size) { seterr(err, errlen, "dfpacked: the record is not the content's"); goto bad; }
    e->D = at;
    e->tailat = r;
    e->size = at + (record->size - r);
    /* the layout, parsed from the skeleton as from a pack: the same rules the pack had to follow */
    skel s = { e };
    vg_reader sk = { &s, e->size, skel_read };
    dlay L;
    if (!parse(&sk, &L, err, errlen)) goto bad;
    int okl = L.nc == nc && L.D == e->D && L.content == content->size;
    lay_free(&L);
    if (!okl) { seterr(err, errlen, "dfpacked: the record's chunks are not its directory's"); goto bad; }
    return e;
bad:
    enc_free(e);
    return NULL;
}

static int dp_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return dp_decode_v(c, content, record, err, errlen, 0); }

static uint64_t dp_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = enc_open(content, record, err, errlen, 0);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    enc_free(e);
    return n;
}

static void *dp_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return enc_open(content, record, err, errlen, 0);
}

/* chunk k's header and stream into e->buf */
static int make(enc *e, unsigned k)
{
    if (e->cached == (long)k) return 1;
    size_t need = CHDR + (size_t)e->comp[k];
    if (need > e->bufcap) {
        unsigned char *b = realloc(e->buf, need);
        if (!b) return 0;
        e->buf = b;
        e->bufcap = need;
    }
    unsigned char flag;
    if (e->record->read(e->record->ctx, e->recat[k], e->buf, CHDR) != VG_OK || e->record->read(e->record->ctx, e->recat[k] + CHDR, &flag, 1) != VG_OK) return 0;
    if (flag) {
        if (e->record->read(e->record->ctx, e->recat[k] + CHDR + 1, e->buf + CHDR, e->comp[k]) != VG_OK) return 0;
    } else {
        unsigned char md[2];
        size_t len = 0;
        if (e->record->read(e->record->ctx, e->recat[k] + CHDR + 1, md, 2) != VG_OK) return 0;
        if (e->content->read(e->content->ctx, e->cat[k], e->data, e->out[k]) != VG_OK) return 0;
        if (dcl_implode(e->w, e->data, e->out[k], md[0], md[1], e->buf + CHDR, e->comp[k], &len) != 0 || len != e->comp[k]) return 0;
    }
    e->cached = (long)k;
    return 1;
}

static int dp_encode(void *hd, uint64_t at, void *outp, size_t n, char *err, size_t errlen)
{
    enc *e = hd;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "dfpacked: a read past the end"); return VG_ERR; }
    unsigned char *o = outp;
    uint64_t end = at + n;
    if (at < 8) memcpy(o, e->head + at, (size_t)((end < 8 ? end : 8) - at));
    /* the first chunk the range touches (binary search over the places) */
    unsigned lo = 0, hi = e->nc;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (e->at[mid] + CHDR + e->comp[mid] <= at) lo = mid + 1;
        else hi = mid;
    }
    for (unsigned k = lo; k < e->nc && e->at[k] < end; ++k) {
        if (!make(e, k)) { seterr(err, errlen, "dfpacked: chunk %u is not made again", k); return VG_ERR; }
        uint64_t a = e->at[k], z = a + CHDR + e->comp[k], from = a > at ? a : at, to = z < end ? z : end;
        memcpy(o + (from - at), e->buf + (from - a), (size_t)(to - from));
    }
    if (end > e->D) {
        uint64_t from = at > e->D ? at : e->D;
        if (e->record->read(e->record->ctx, e->tailat + (from - e->D), o + (from - at), (size_t)(end - from)) != VG_OK) { seterr(err, errlen, "dfpacked: the record does not read"); return VG_ERR; }
    }
    return VG_OK;
}

static void dp_encoder_close(void *hd) { enc_free(hd); }

const vg_plugin vg_plugin_dfpacked = {
    VG_PLUGIN_ABI,
    "DFPACKED",
    1,
    "The Elder Scrolls II: Daggerfall's CD installer pack (ARENA2/PACKED.DAT): files in 256 KiB chunks, each imploded with PKWARE's DCL, a directory at the end",
    dp_recognise,
    dp_list,
    dp_decode,
    dp_encoded_size,
    dp_encoder_open,
    dp_encode,
    dp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* ==== version 2 (arc-implode, 12-29): no fallback, record_kept ======================================================== */

static int dp2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return dp_decode_v(c, content, record, err, errlen, 1); }

static uint64_t dp2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = enc_open(content, record, err, errlen, 1);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    enc_free(e);
    return n;
}

static void *dp2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return enc_open(content, record, err, errlen, 1); }

/* record_kept: every byte of a DFPACKED/2 record is layout (the pack's head, the chunk headers, the directory) or a
 * parameter (each stream's mode and dictionary bits); a record with a kept chunk, or one that does not read, UINT64_MAX */
static uint64_t dp2_record_kept(const vg_reader *record)
{
    unsigned char h[20];
    if (record->size < 20 || record->read(record->ctx, 0, h, 20) != VG_OK || memcmp(h, MAGIC2, 8) != 0) return UINT64_MAX;
    uint32_t nc = rd32(h + 8);
    if (nc > MAXCHUNKS || nc > (record->size - 20) / (CHDR + 3)) return UINT64_MAX;
    uint64_t r = 20;
    for (uint32_t k = 0; k < nc; ++k) {
        unsigned char ch[CHDR + 1];
        if (r + CHDR + 3 > record->size || record->read(record->ctx, r, ch, CHDR + 1) != VG_OK || ch[CHDR] != 0) return UINT64_MAX;
        r += CHDR + 3;
    }
    return 0;
}

const vg_plugin vg_plugin_dfpacked2 = {
    VG_PLUGIN_ABI,
    "DFPACKED",
    2,
    "The Elder Scrolls II: Daggerfall's CD installer pack (ARENA2/PACKED.DAT): files in 256 KiB chunks, each made again by PKWARE's implode; no fallback",
    dp_recognise,
    dp_list,
    dp2_decode,
    dp2_encoded_size,
    dp2_encoder_open,
    dp_encode,
    dp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dp2_record_kept
};
