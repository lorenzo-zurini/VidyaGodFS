/* molebox.c - the MOLEBOX format plugin, version 1 (vgplugin.h): MoleBox's external packages, the data file a game
 * wrapped by MoleBox Pro (Teggo's file virtualiser, 2000s casual games) reads through its hooked file calls: Cradle of
 * Rome's res.pak (Awem Studio, 2007; its CradleOfRome.exe carries the MoleBox stub, which opens res.pak and serves the
 * game's Levels\, Textures\, Settings\ files from it). It reads no side inputs. Over the shared engine (vgseg.h), the
 * container SEEN DECRYPTED (below).
 *
 * THE FORMAT (little-endian; reverse-engineered from the stub's code, unpacked in memory, 2026-12-14).
 *   - The files' data from offset 0, each file: a table of its CHUNK sizes (one 32-bit word per 64 KiB of the file: the
 *     chunk's stored size, bit 31 set when the chunk is stored as it is, else a zlib stream that inflates to 64 KiB, the
 *     last one to what is left), then its chunks back to back, then a few filler bytes (2 to 14 here: random, kept).
 *   - The DIRECTORY at its offset: the files' names (NUL-terminated, '\' between folders), then per file 16 bytes: where
 *     its name is in the directory, where its data begins (just after its table), its size and its flags; then padding.
 *   - A 44-byte TRAILER ending the file: the directory's size (twice: as stored and as read), its offset, the names'
 *     size, the file count, the package's own size, the MD5 of the plain directory, and a 32-bit word the stub checks
 *     against its own (kept as it is).
 *   - ENCRYPTION. The directory is IDEA (idea.h) in ECB mode over its whole 8-byte blocks; each chunk of a file whose
 *     flags are 0x33 is IDEA-ECB over its own whole 8-byte blocks from its first byte, the bytes after its last whole
 *     block plain; tables, filler and trailer are plain. (Other flags exist in MoleBox: 0x10 a one-byte xor, no 2 a
 *     cipher running across a file's chunks: not met in the library, refused.)
 *   - THE KEY is the game's, the same in every copy: MoleBox keeps it in the stub's settings block (beside the package's
 *     name), which the stub unpacks only in memory. The keys this plugin knows are below, by game; the MD5 in the
 *     trailer picks the one that decrypts the directory. The key is also kept in the record (data, not code), so the
 *     encoder needs nothing but the record.
 *
 * THE VIEW. The container with every encrypted block decrypted: a plain package (directory and chunks plain), parsed into
 * PIECES (each chunk: VGS_ZLIB or VGS_STORED) and gaps (tables, filler, the plain directory, the trailer) and made content
 * + record by vgseg.h (a zlib chunk is a zlib family unit: nothing of it kept when zlib makes it again; else its tokens;
 * a damaged one RAW). MEMBERS: each file by its name, '\' separating folders (arcnames.h), its chunks' decoded bytes.
 *
 * RECORD: vgseg.h's record of the view (magic "VGMBOX1\0"), then the KEY (16 bytes) and the ENCRYPTED RANGES (per range:
 * varints of the bytes from the end of the one before to its start, and its 8-byte blocks), then a 32-byte footer: magic
 * "VGMBOXK1", the vgseg record's size and the key-and-ranges' size (64-bit), the number of ranges and the CRC-32 of the
 * key-and-ranges (32-bit). The encoder makes the view's bytes and encrypts the blocks of each range again. Decode checks itself: the view
 * made again bit for bit by vgseg.h (its own check), the cipher's known answer, every range's first block decrypted and
 * encrypted back, and the key-and-ranges read back as the encoder reads them.
 *
 * Recognised: a trailer whose size field is the file's own, a directory that fits, and a known key whose decryption of
 * the directory has the trailer's MD5.
 */
#include "vgsegplug.h"

#include "idea.h"
#include "md5.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'M', 'B', 'O', 'X', '1', 0 };
static const unsigned char KMAGIC[8] = { 'V', 'G', 'M', 'B', 'O', 'X', 'K', '1' };
#define WHO "molebox"
#define TRAILER 44u
#define FOOTER 32u
#define DIR_MAX (64u << 20)
#define TAIL_MAX (256u << 20)
#define CHUNK 0x10000u
#define FLAGS_IDEA 0x33u

/* the keys of the games whose packages are known, pre-baked (one key for every copy of a game) */
static const struct mkey { const char *game; uint8_t key[16]; } KEYS[] = {
    { "Cradle of Rome (Awem Studio, 2007)",
      { 0x94, 0xB6, 0x99, 0xBE, 0xE4, 0xB0, 0x62, 0x30, 0x84, 0x32, 0x63, 0xA9, 0x13, 0x78, 0x77, 0xF6 } },
};

typedef struct mtrail { uint32_t dsz, dsz2, doff, nsz, cnt, total; uint8_t md5[16]; } mtrail;
typedef struct mrange { uint64_t at, n8; } mrange;   /* n8: bytes, a multiple of 8 */

/* the trailer, checked against the container: 1 when it is one, else 0 */
static int trailer(const vg_reader *c, mtrail *t)
{
    unsigned char b[TRAILER];
    if (c->size < TRAILER || c->size > 0xFFFFFFFFull || rd(c, c->size - TRAILER, b, TRAILER) != VG_OK) return 0;
    t->dsz = le32(b); t->dsz2 = le32(b + 4); t->doff = le32(b + 8); t->nsz = le32(b + 12); t->cnt = le32(b + 16); t->total = le32(b + 20);
    memcpy(t->md5, b + 24, 16);
    if (t->total != c->size || t->dsz != t->dsz2 || t->dsz < 16 || t->dsz > DIR_MAX || t->doff > c->size - TRAILER ||
        t->dsz > c->size - TRAILER - t->doff || t->cnt > VG_MAX_MEMBERS || t->nsz > t->dsz || (uint64_t)t->cnt * 16 > t->dsz - t->nsz)
        return 0;
    return 1;
}

/* the plain directory (malloc'd) and its key, the first known key whose decryption has the trailer's MD5; VG_ERR when
 * none does (or it does not read) */
static int plain_dir(const vg_reader *c, const mtrail *t, unsigned char **out, uint8_t key[16])
{
    unsigned char *raw = malloc(t->dsz), *d = malloc(t->dsz);
    if (!raw || !d || rd(c, t->doff, raw, t->dsz) != VG_OK) { free(raw); free(d); return VG_ERR; }
    for (size_t i = 0; i < sizeof KEYS / sizeof KEYS[0]; ++i) {
        vg_idea k;
        uint8_t h[16];
        vg_idea_init(&k, KEYS[i].key);
        memcpy(d, raw, t->dsz);
        vg_idea_ecb(&k, 1, d, t->dsz / 8);
        vg_md5_of(d, t->dsz, h);
        if (memcmp(h, t->md5, 16) == 0) { memcpy(key, KEYS[i].key, 16); free(raw); *out = d; return VG_OK; }
    }
    free(raw);
    free(d);
    return VG_ERR;
}

typedef struct mparse {
    vgs_parse P;
    mrange *r;
    size_t nr, capr;
    uint8_t key[16];
} mparse;

static void mparse_free(mparse *M) { vgs_parse_free(&M->P); free(M->r); M->r = NULL; }

static int add_range(mparse *M, uint64_t at, uint64_t n)
{
    n &= ~(uint64_t)7;
    if (!n) return VG_OK;
    if (M->nr == M->capr) {
        size_t c = M->capr ? 2 * M->capr : 256;
        mrange *q = realloc(M->r, c * sizeof *q);
        if (!q) return VG_ERR;
        M->r = q;
        M->capr = c;
    }
    M->r[M->nr].at = at;
    M->r[M->nr].n8 = n;
    M->nr++;
    return VG_OK;
}

static int range_cmp(const void *a, const void *b)
{
    const mrange *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : x->n8 < y->n8 ? -1 : x->n8 > y->n8;
}

/* the files, their pieces and the encrypted ranges, by the plain directory */
static int parse(const vg_reader *c, mparse *M, char *err, size_t errlen)
{
    memset(M, 0, sizeof *M);
    mtrail t;
    if (!trailer(c, &t)) { seterr(err, errlen, "molebox: no MoleBox package trailer"); return VG_ERR; }
    unsigned char *d = NULL, *tab = NULL;
    if (plain_dir(c, &t, &d, M->key) != VG_OK) { seterr(err, errlen, "molebox: no known key decrypts the directory (its MD5 differs)"); return VG_ERR; }
    int rc = VG_ERR;
    size_t tabcap = 0;
    for (uint32_t i = 0; i < t.cnt; ++i) {
        const unsigned char *e = d + t.nsz + 16 * (size_t)i;
        uint32_t no = le32(e), off = le32(e + 4), size = le32(e + 8), fl = le32(e + 12);
        const unsigned char *z = no < t.nsz ? memchr(d + no, 0, t.nsz - no) : NULL;
        if (!z) { seterr(err, errlen, "molebox: file %u's name is outside the names", i); goto done; }
        if (fl != FLAGS_IDEA) { seterr(err, errlen, "molebox: file %u has flags 0x%x (only 0x33, IDEA per chunk, is read)", i, fl); goto done; }
        vgs_add_file(&M->P, d + no, (size_t)(z - (d + no)));
        uint64_t n = ((uint64_t)size + CHUNK - 1) / CHUNK;
        if (!n) continue;
        if (4 * n > off || off > t.doff) { seterr(err, errlen, "molebox: file %u's chunk table is outside the data", i); goto done; }
        if (4 * n > tabcap) {
            unsigned char *q = realloc(tab, (size_t)(4 * n));
            if (!q) { seterr(err, errlen, "molebox: out of memory"); goto done; }
            tab = q;
            tabcap = (size_t)(4 * n);
        }
        if (rd(c, off - 4 * n, tab, (size_t)(4 * n)) != VG_OK) { seterr(err, errlen, "molebox: file %u's chunk table does not read", i); goto done; }
        uint64_t at = off;
        for (uint64_t k = 0; k < n; ++k) {
            uint32_t v = le32(tab + 4 * k), L = v & 0x7FFFFFFFu;
            uint64_t dn = k + 1 < n ? CHUNK : size - k * CHUNK;
            if (L > t.doff || at > t.doff - L) { seterr(err, errlen, "molebox: file %u's chunk %llu runs into the directory", i, (unsigned long long)k); goto done; }
            if ((v >> 31) && L != dn) { seterr(err, errlen, "molebox: file %u's stored chunk %llu is %u bytes, not %llu", i, (unsigned long long)k, L, (unsigned long long)dn); goto done; }
            vgs_add_piece(&M->P, at, L, dn, (v >> 31) ? VGS_STORED : VGS_ZLIB);
            if (add_range(M, at, L) != VG_OK) { seterr(err, errlen, "molebox: out of memory"); goto done; }
            at += L;
        }
    }
    if (add_range(M, t.doff, t.dsz) != VG_OK || M->P.oom) { seterr(err, errlen, "molebox: out of memory"); goto done; }
    /* the ranges in order, the very same chunk (two files sharing it) once, none overlapping */
    qsort(M->r, M->nr, sizeof *M->r, range_cmp);
    size_t w = 0;
    for (size_t i = 0; i < M->nr; ++i) {
        if (w && M->r[i].at == M->r[w - 1].at && M->r[i].n8 == M->r[w - 1].n8) continue;
        if (w && M->r[i].at < M->r[w - 1].at + M->r[w - 1].n8) { seterr(err, errlen, "molebox: two encrypted ranges overlap at %llu", (unsigned long long)M->r[i].at); goto done; }
        M->r[w++] = M->r[i];
    }
    M->nr = w;
    rc = VG_OK;
done:
    free(d);
    free(tab);
    if (rc != VG_OK) mparse_free(M);
    return rc;
}

/* ---- the cipher over ranges ---------------------------------------------------------------------------------------- */

typedef int (*src_fn)(void *ctx, uint64_t at, void *buf, size_t n);

/* buf holds bytes [at, at + n) as src gives them; every block of a range in them is decrypted (or encrypted). A block
 * that runs past either end is fetched from src whole (8 bytes at its start) and its part copied. VG_OK or VG_ERR. */
static int transform(const mrange *r, size_t nr, const vg_idea *k, int decrypt, uint64_t at, unsigned char *buf, size_t n,
                     src_fn src, void *ctx)
{
    if (!n) return VG_OK;
    uint64_t end = at + n;
    size_t lo = 0, hi = nr;   /* the first range ending after at */
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r[mid].at + r[mid].n8 <= at) lo = mid + 1;
        else hi = mid;
    }
    for (size_t i = lo; i < nr && r[i].at < end; ++i) {
        uint64_t a = r[i].at > at ? r[i].at : at, b = r[i].at + r[i].n8 < end ? r[i].at + r[i].n8 : end;
        for (uint64_t blk = r[i].at + ((a - r[i].at) & ~(uint64_t)7); blk < b; blk += 8) {
            if (blk >= at && blk + 8 <= end) vg_idea_ecb(k, decrypt, buf + (blk - at), 1);
            else {
                unsigned char t[8];
                if (src(ctx, blk, t, 8) != VG_OK) return VG_ERR;
                vg_idea_ecb(k, decrypt, t, 1);
                uint64_t s = blk > at ? blk : at, e = blk + 8 < end ? blk + 8 : end;
                memcpy(buf + (s - at), t + (s - blk), (size_t)(e - s));
            }
        }
    }
    return VG_OK;
}

/* the container seen decrypted */
typedef struct mview { vg_reader r; const vg_reader *base; const mrange *rg; size_t nr; vg_idea k; } mview;

static int base_read(void *ctx, uint64_t at, void *buf, size_t n) { const vg_reader *b = ctx; return rd(b, at, buf, n); }

static int view_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    mview *v = ctx;
    if (rd(v->base, at, buf, n) != VG_OK) return VG_ERR;
    return transform(v->rg, v->nr, &v->k, 1, at, buf, n, base_read, (void *)v->base);
}

/* ---- the key and ranges in the record ------------------------------------------------------------------------------ */

static size_t put_varint(unsigned char *p, uint64_t v)
{
    size_t n = 0;
    while (v >= 0x80) { p[n++] = (unsigned char)(v | 0x80); v >>= 7; }
    p[n++] = (unsigned char)v;
    return n;
}

static int get_varint(const unsigned char *p, size_t n, size_t *at, uint64_t *v)
{
    uint64_t x = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*at >= n) return VG_ERR;
        unsigned char b = p[(*at)++];
        x |= (uint64_t)(b & 0x7F) << s;
        if (!(b & 0x80)) { *v = x; return VG_OK; }
    }
    return VG_ERR;
}

static void put64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* the key and ranges as bytes (malloc'd) */
static unsigned char *tail_make(const mparse *M, size_t *n)
{
    unsigned char *p = malloc(16 + 20 * (M->nr ? M->nr : 1));
    if (!p) return NULL;
    memcpy(p, M->key, 16);
    size_t at = 16;
    uint64_t prev = 0;
    for (size_t i = 0; i < M->nr; ++i) {
        at += put_varint(p + at, M->r[i].at - prev);
        at += put_varint(p + at, M->r[i].n8 / 8);
        prev = M->r[i].at + M->r[i].n8;
    }
    *n = at;
    return p;
}

/* the key and ranges from bytes p[0, n) holding nr ranges, every one inside [0, limit): VG_OK, or VG_ERR with err set */
static int tail_read(const unsigned char *p, size_t n, uint32_t nr, uint64_t limit, uint8_t key[16], mrange **out, char *err, size_t errlen)
{
    if (n < 16 || nr > n) { seterr(err, errlen, "molebox: the record's key and ranges are short"); return VG_ERR; }
    memcpy(key, p, 16);
    mrange *r = malloc((nr ? nr : 1) * sizeof *r);
    if (!r) { seterr(err, errlen, "molebox: out of memory"); return VG_ERR; }
    size_t at = 16;
    uint64_t prev = 0;
    for (uint32_t i = 0; i < nr; ++i) {
        uint64_t gap, nb;
        if (get_varint(p, n, &at, &gap) != VG_OK || get_varint(p, n, &at, &nb) != VG_OK || !nb || gap > limit || nb > limit / 8 ||
            prev > limit - gap || nb * 8 > limit - prev - gap) {
            free(r);
            seterr(err, errlen, "molebox: the record's range %u does not read", i);
            return VG_ERR;
        }
        r[i].at = prev + gap;
        r[i].n8 = nb * 8;
        prev = r[i].at + r[i].n8;
    }
    if (at != n) { free(r); seterr(err, errlen, "molebox: the record's ranges end before their bytes do"); return VG_ERR; }
    *out = r;
    return VG_OK;
}

/* the footer: the vgseg record's size, the key-and-ranges' size, the number of ranges and their bytes' CRC-32 */
static int footer(const vg_reader *rec, uint64_t *vlen, uint64_t *tlen, uint32_t *nr, uint32_t *crc, char *err, size_t errlen)
{
    unsigned char f[FOOTER];
    if (rec->size < FOOTER || rd(rec, rec->size - FOOTER, f, FOOTER) != VG_OK || memcmp(f, KMAGIC, 8) != 0) {
        seterr(err, errlen, "molebox: not a MOLEBOX record");
        return VG_ERR;
    }
    *vlen = le64(f + 8);
    *tlen = le64(f + 16);
    *nr = le32(f + 24);
    *crc = le32(f + 28);
    if (*tlen > TAIL_MAX || *tlen < 16 || *vlen > rec->size - FOOTER || *tlen != rec->size - FOOTER - *vlen) {
        seterr(err, errlen, "molebox: the record's footer does not add up");
        return VG_ERR;
    }
    return VG_OK;
}

/* the vgseg record: record [0, vlen) */
typedef struct mwin { vg_reader r; const vg_reader *rec; } mwin;
static int win_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    mwin *w = ctx;
    if (at > w->r.size || n > w->r.size - at) return VG_ERR;
    return rd(w->rec, at, buf, n);
}
static void win_init(mwin *w, const vg_reader *rec, uint64_t vlen)
{
    w->rec = rec;
    w->r.ctx = w;
    w->r.size = vlen;
    w->r.read = win_read;
}

/* ---- the plugin ---------------------------------------------------------------------------------------------------- */

static int molebox_recognise(const vg_reader *c)
{
    mtrail t;
    unsigned char *d = NULL;
    uint8_t key[16];
    if (!trailer(c, &t) || plain_dir(c, &t, &d, key) != VG_OK) return 0;
    free(d);
    return 1;
}

static int molebox_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    mparse M;
    if (parse(c, &M, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&M.P, c->size, 0, WHO, fn, user, err, errlen);
    mparse_free(&M);
    return rc;
}

typedef struct mcount { vg_writer w; vg_writer *inner; uint64_t n; } mcount;
static int count_write(void *ctx, const void *buf, size_t n)
{
    mcount *m = ctx;
    if (m->inner->write(m->inner->ctx, buf, n) != VG_OK) return VG_ERR;
    m->n += n;
    return VG_OK;
}

static int molebox_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (vg_idea_selftest() != 0) { seterr(err, errlen, "molebox: this build's IDEA fails its known answer"); return VG_ERR; }
    mparse M;
    if (parse(c, &M, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    unsigned char *tail = NULL;
    mrange *back = NULL;
    mview v;
    v.base = c;
    v.rg = M.r;
    v.nr = M.nr;
    vg_idea_init(&v.k, M.key);
    v.r.ctx = &v;
    v.r.size = c->size;
    v.r.read = view_read;
    /* every range's first block decrypts and encrypts back to itself */
    for (size_t i = 0; i < M.nr; ++i) {
        unsigned char a[8], b[8];
        if (rd(c, M.r[i].at, a, 8) != VG_OK) { seterr(err, errlen, "molebox: range %zu does not read", i); goto done; }
        vg_idea_decrypt(&v.k, a, b);
        vg_idea_encrypt(&v.k, b, b);
        if (memcmp(a, b, 8)) { seterr(err, errlen, "molebox: the cipher does not invert"); goto done; }
    }
    mcount cw = { { NULL, count_write }, record, 0 };
    cw.w.ctx = &cw;
    if (vgs_decode_parsed(&v.r, &M.P, MAGIC, WHO, content, &cw.w, NULL, err, errlen) != VG_OK) goto done;
    size_t tn;
    tail = tail_make(&M, &tn);
    if (!tail) { seterr(err, errlen, "molebox: out of memory"); goto done; }
    /* the key and ranges read back as the encoder reads them */
    uint8_t key2[16];
    if (tail_read(tail, tn, (uint32_t)M.nr, c->size, key2, &back, err, errlen) != VG_OK) goto done;
    if (memcmp(key2, M.key, 16) != 0 || (M.nr && memcmp(back, M.r, M.nr * sizeof *back) != 0)) { seterr(err, errlen, "molebox: the ranges do not read back"); goto done; }
    unsigned char f[FOOTER];
    memcpy(f, KMAGIC, 8);
    put64(f + 8, cw.n);
    put64(f + 16, tn);
    put64(f + 24, (uint32_t)M.nr);
    uint32_t crc = (uint32_t)crc32(0L, tail, (uInt)tn);
    for (int i = 0; i < 4; ++i) f[28 + i] = (unsigned char)(crc >> (8 * i));
    if (record->write(record->ctx, tail, tn) != VG_OK || record->write(record->ctx, f, FOOTER) != VG_OK) { seterr(err, errlen, "molebox: the record does not write"); goto done; }
    rc = VG_OK;
done:
    free(tail);
    free(back);
    mparse_free(&M);
    return rc;
}

static uint64_t molebox_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint64_t vlen, tlen;
    uint32_t nr, crc;
    if (footer(record, &vlen, &tlen, &nr, &crc, err, errlen) != VG_OK) return UINT64_MAX;
    mwin w;
    win_init(&w, record, vlen);
    return vgs_encoded_size(MAGIC, WHO, content, &w.r, err, errlen);
}

typedef struct menc {
    mwin w;
    void *inner;
    mrange *r;
    size_t nr;
    vg_idea k;
    uint64_t size;
} menc;

static void molebox_encoder_close(void *e)
{
    menc *m = e;
    if (!m) return;
    if (m->inner) vgs_encoder_close(m->inner);
    free(m->r);
    free(m);
}

static void *molebox_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint64_t vlen, tlen;
    uint32_t nr, crc;
    if (footer(record, &vlen, &tlen, &nr, &crc, err, errlen) != VG_OK) return NULL;
    menc *m = calloc(1, sizeof *m);
    unsigned char *tail = m ? malloc((size_t)tlen) : NULL;
    if (!m || !tail) { free(m); seterr(err, errlen, "molebox: out of memory"); return NULL; }
    win_init(&m->w, record, vlen);
    uint8_t key[16];
    m->size = vgs_encoded_size(MAGIC, WHO, content, &m->w.r, err, errlen);
    int ok = m->size != UINT64_MAX;
    if (ok && (rd(record, vlen, tail, (size_t)tlen) != VG_OK || (uint32_t)crc32(0L, tail, (uInt)tlen) != crc)) { seterr(err, errlen, "molebox: the record's key and ranges do not read (or their CRC differs)"); ok = 0; }
    if (ok && tail_read(tail, (size_t)tlen, nr, m->size, key, &m->r, err, errlen) != VG_OK) ok = 0;
    if (!ok) {
        free(tail);
        molebox_encoder_close(m);
        return NULL;
    }
    free(tail);
    m->nr = nr;
    vg_idea_init(&m->k, key);
    m->inner = vgs_encoder_open(MAGIC, WHO, content, &m->w.r, err, errlen);
    if (!m->inner) { molebox_encoder_close(m); return NULL; }
    return m;
}

typedef struct msrc { void *inner; char *err; size_t errlen; } msrc;
static int plain_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    msrc *s = ctx;
    return vgs_encode(s->inner, at, buf, n, s->err, s->errlen);
}

static int molebox_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    menc *m = e;
    if (at > m->size || n > m->size - at) { seterr(err, errlen, "molebox: a read past the package's end"); return VG_ERR; }
    if (vgs_encode(m->inner, at, buf, n, err, errlen) != VG_OK) return VG_ERR;
    msrc s = { m->inner, err, errlen };
    return transform(m->r, m->nr, &m->k, 0, at, buf, n, plain_read, &s);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t molebox_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_molebox = {
    VG_PLUGIN_ABI, "MOLEBOX", 1,
    "MoleBox external package (a MoleBox-wrapped game's data file: Cradle of Rome's res.pak): files in 64 KiB chunks, zlib "
    "(the zlib family) or stored, IDEA-ECB with the game's pre-baked key (kept in the record)",
    molebox_recognise, molebox_list, molebox_decode, molebox_encoded_size, molebox_encoder_open, molebox_encode,
    molebox_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = molebox_record_kept
};

/* ---- record_kept (vgplugin.h): the inner vgseg record (record [0, vlen)) by vgs_record_kept; the key and the encrypted
 * ranges after it are parameters ---- */
static uint64_t molebox_record_kept(const vg_reader *record)
{
    char err[160];
    uint64_t vlen, tlen;
    uint32_t nr, crc;
    if (footer(record, &vlen, &tlen, &nr, &crc, err, sizeof err) != VG_OK) return UINT64_MAX;
    mwin w;
    win_init(&w, record, vlen);
    return vgs_record_kept(MAGIC, &w.r);
}
