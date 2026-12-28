/* fpdat.c - the FPDAT and FPDATRAW format plugins, version 1 (vgplugin.h): 11 bit studios' resource archives, as
 * Frostpunk ships them (Windows and macOS, 2018 to 2025: animations, archives, common, localizations, scenes, sequences,
 * templates and textures-s3 .dat, gzip; sounds and videos .dat, stored). Each archive is three files of one name: the
 * DATA (.dat), the INDEX (.idx) and the NAMES (.str). Both plugins read the .dat as the container and TWO SIDE INPUTS, in
 * this order: 1) the .idx beside it, 2) the .str beside it (the same name with .idx and .str for .dat).
 *
 * Frostpunk's Windows depot ships only archives.str: FPDATH and FPDATRAWH (the end of this file) are the same formats
 * over the .idx alone, every resource named by its hash in 8 hex digits; content and record as FPDAT's and FPDATRAW's.
 *
 * THE FORMAT (little-endian; read from the real files, no published description).
 *   .idx: a head of 11 bytes (00 02 01, the count N as 32 bits, then 4 bytes, 0 in every file seen), then N records of
 *         29 bytes in ascending order of their first field: a 32-bit hash of the resource's name; its bytes in the .dat
 *         (64 bits); its decoded size (64 bits); where it begins in the .dat (64 bits); a flag byte (1: gzip, 0: stored).
 *   .str: the same 11-byte head, then N names in the .idx's order: the hash (the .idx record's), a 32-bit length and the
 *         name's bytes ("worldmaps/endless_sitelayout8winterhome.reslist", "tutorial/09_hunters.ogv").
 *   .dat: the resources at their places. A gzip resource is one gzip member left OPEN: a 10-byte header (1F 8B 08, the
 *         rest 0), a deflate stream ended by a sync flush, no trailer (gzip.c reads such members). A stored resource is
 *         its bytes. Resources lie back to back in the order of their places; a patched archive also holds bytes no
 *         record names (an older copy of a resource the patch moved): gzip members too, in the gzip archives.
 *
 * FPDAT (every record flag 1): a CODED format, the GZIP plugin's version 1 as it is (gzip.c). CONTENT: GZIP 1's content
 * of the .dat, the decoded bytes of all its members in the file's order; RECORD: GZIP 1's record, as it is (its layout:
 * gzip.c's comment, magic "VGGZIPR1"). The content and record are those GZIP 1 makes of the same .dat: a .dat stored
 * once as GZIP keeps its content and record. MEMBERS: every record's resource by its name (arcnames.h: '/' and '\'
 * separate folders; a name twice gets "~2"), VG_IN_CONTENT, at its decoded bytes' place in the content: the decoded
 * sizes of everything before it in the .dat (records' sizes, and the decoded sizes of the unnamed members between them,
 * which list inflates). Unnamed bytes are content in no member. Decode inflates every record's bytes and refuses unless
 * each gives exactly its decoded size, and unless GZIP 1's content is exactly as long as the walk says, so the listing is
 * the content's.
 *
 * SEEKING: a gzip .dat is not one stream: every resource is its own gzip member (thousands per archive, the largest
 * a few MB decoded), and GZIP 1's record keeps deflate checkpoints inside a long one (deflate.h), so a read restarts at
 * the member (or checkpoint) before it, never at the .dat's start.
 *
 * FPDATRAW (every record flag 0, its bytes in the .dat its decoded size): a LISTED-ONLY format: every resource is one
 * range of the .dat (VG_IN_CONTAINER, names as FPDAT's); no decode, no encoder, no record.
 *
 * Recognised (the container alone): FPDAT, a .dat beginning with the 10-byte header 1F 8B 08 00 00 00 00 00 00 00;
 * FPDATRAW, any .dat (the side inputs decide). The sides must agree: heads equal, counts that fit, hashes in the same
 * order, every record inside the .dat, no two records overlapping (two records of one range may share it).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

extern const vg_plugin vg_plugin_gzip;

#define FP_HEAD 11u
#define FP_REC 29u
#define FP_STR_MAX (256u << 20)
#define BUFN (1u << 20)

static void seterr(char *err, size_t errlen, const char *who, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "%s: ", who);
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct fprec {
    uint64_t comp, size, at;      /* its bytes in the .dat, its decoded bytes, its place */
    uint64_t pos;                 /* FPDAT: its decoded bytes' place in the content */
    const unsigned char *name;
    size_t name_n;
    uint8_t flag;
} fprec;

typedef struct fparc {
    fprec *r;
    uint32_t n;
    unsigned char *str;           /* the .str's bytes (names point into them) */
    uint32_t *order;              /* the records by place */
} fparc;

static void fparc_free(fparc *a) { free(a->r); free(a->str); free(a->order); memset(a, 0, sizeof *a); }

typedef struct fpkey { uint64_t at, comp; uint32_t i; } fpkey;
static int by_place(const void *x, const void *y)
{
    const fpkey *a = x, *b = y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    if (a->comp != b->comp) return a->comp < b->comp ? -1 : 1;
    return a->i < b->i ? -1 : a->i > b->i;
}

/* The sides read and checked against the .dat; flag: the flag every record must have. */
/* named: the sides are the .idx and the .str; else the .idx alone (every resource named by its hash) */
static int read_sides(const vg_reader *c, const vg_reader *sides, int named, int flag, fparc *a, const char *who, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    const vg_reader *ix = &sides[0], *sx = named ? &sides[1] : NULL;
    unsigned char h[FP_HEAD], h2[FP_HEAD];
    if (rd(ix, 0, h, FP_HEAD) != VG_OK || h[0] != 0 || h[1] != 2 || h[2] != 1) { seterr(err, errlen, who, "the .idx (side 1) has no head 00 02 01"); return VG_ERR; }
    if (sx && (rd(sx, 0, h2, FP_HEAD) != VG_OK || memcmp(h, h2, FP_HEAD) != 0)) { seterr(err, errlen, who, "the .str (side 2) does not begin with the .idx's head"); return VG_ERR; }
    const uint32_t n = rd32(h + 3);
    if (n > VG_MAX_MEMBERS || ix->size != FP_HEAD + (uint64_t)n * FP_REC) { seterr(err, errlen, who, "the .idx holds %llu bytes, not a head and %u records", (unsigned long long)ix->size, n); return VG_ERR; }
    if (sx && (sx->size > FP_STR_MAX || sx->size < FP_HEAD + 8ull * n)) { seterr(err, errlen, who, "a .str of %llu bytes for %u names", (unsigned long long)sx->size, n); return VG_ERR; }
    unsigned char *ib = malloc((size_t)ix->size + 1);
    a->str = malloc(sx ? (size_t)sx->size + 1 : (size_t)n * 9 + 1);
    a->r = calloc(n ? n : 1, sizeof *a->r);
    a->order = malloc((n ? n : 1) * sizeof *a->order);
    if (!ib || !a->str || !a->r || !a->order) { seterr(err, errlen, who, "out of memory"); free(ib); fparc_free(a); return VG_ERR; }
    if (rd(ix, 0, ib, (size_t)ix->size) != VG_OK || (sx && rd(sx, 0, a->str, (size_t)sx->size) != VG_OK)) { seterr(err, errlen, who, "a side input does not read"); free(ib); fparc_free(a); return VG_ERR; }
    a->n = n;
    uint64_t sp = FP_HEAD;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = ib + FP_HEAD + (size_t)i * FP_REC;
        fprec *r = &a->r[i];
        r->comp = rd64(e + 4); r->size = rd64(e + 12); r->at = rd64(e + 20); r->flag = e[28];
        if (!sx) {   /* the hash in 8 hex digits */
            char *nm = (char *)a->str + (size_t)i * 9;
            static const char X[] = "0123456789abcdef";
            for (int k = 0; k < 8; ++k) nm[k] = X[(rd32(e) >> (28 - 4 * k)) & 15];
            nm[8] = 0;
            r->name = (const unsigned char *)nm; r->name_n = 8;
        } else if (sx->size - sp < 8 || rd32(a->str + sp) != rd32(e)) { seterr(err, errlen, who, "name %u of the .str is not record %u's (hash %08x)", i, i, rd32(e)); free(ib); fparc_free(a); return VG_ERR; }
        if (sx) {
            const uint32_t ln = rd32(a->str + sp + 4);
            if (ln > VG_MAX_PATH || ln > sx->size - sp - 8) { seterr(err, errlen, who, "name %u does not fit the .str", i); free(ib); fparc_free(a); return VG_ERR; }
            r->name = a->str + sp + 8; r->name_n = ln;
            sp += 8 + (uint64_t)ln;
        }
        if (r->flag != flag) { seterr(err, errlen, who, "record %u has flag %u, this format's records %d", i, r->flag, flag); free(ib); fparc_free(a); return VG_ERR; }
        if (r->at > c->size || r->comp > c->size - r->at) { seterr(err, errlen, who, "record %u (%llu bytes at %llu) is not inside the .dat", i, (unsigned long long)r->comp, (unsigned long long)r->at); free(ib); fparc_free(a); return VG_ERR; }
        if (flag == 0 && r->comp != r->size) { seterr(err, errlen, who, "stored record %u has %llu bytes and a size of %llu", i, (unsigned long long)r->comp, (unsigned long long)r->size); free(ib); fparc_free(a); return VG_ERR; }
        if (flag == 1 && (r->comp < 10 || r->size > r->comp * 1032 + 258)) { seterr(err, errlen, who, "record %u: %llu bytes cannot be a gzip member of %llu decoded bytes", i, (unsigned long long)r->comp, (unsigned long long)r->size); free(ib); fparc_free(a); return VG_ERR; }
    }
    free(ib);
    if (sx && sp != sx->size) { fparc_free(a); seterr(err, errlen, who, "the .str has %llu bytes after its names", (unsigned long long)(sx->size - sp)); return VG_ERR; }
    fpkey *key = malloc((n ? n : 1) * sizeof *key);
    if (!key) { fparc_free(a); seterr(err, errlen, who, "out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < n; ++i) { key[i].at = a->r[i].at; key[i].comp = a->r[i].comp; key[i].i = i; }
    qsort(key, n, sizeof *key, by_place);
    for (uint32_t i = 0; i < n; ++i) a->order[i] = key[i].i;
    free(key);
    for (uint32_t k = 1; k < n; ++k) {
        const fprec *p = &a->r[a->order[k - 1]], *q = &a->r[a->order[k]];
        if (q->at < p->at + p->comp && !(q->at == p->at && q->comp == p->comp)) { seterr(err, errlen, who, "records %u and %u overlap", a->order[k - 1], a->order[k]); fparc_free(a); return VG_ERR; }
    }
    return VG_OK;
}

/* ---- FPDAT: gzip members as gzip.c reads them, over a window of the .dat ------------------------------------------ */

/* The decoded bytes of the gzip members that fill [from, to) exactly (gzip.c's rules: a member's header, its deflate
 * stream to its last block, or open to a byte boundary between blocks that 1F 8B 08 or the window's end follows, its
 * trailer when finished). VG_OK with *usize, or VG_ERR when the window is not members back to back. */
static int window_members(const vg_reader *c, uint64_t from, uint64_t to, unsigned char *in, unsigned char *out, uint64_t *usize)
{
    uint64_t pos = from, total = 0;
    while (pos < to) {
        unsigned char h[10];
        if (to - pos < 11 || rd(c, pos, h, 10) != VG_OK || h[0] != 0x1f || h[1] != 0x8b || h[2] != 8 || h[3] != 0) return VG_ERR;
        z_stream z;
        memset(&z, 0, sizeof z);
        if (inflateInit2(&z, -15) != Z_OK) return VG_ERR;
        uint64_t p = pos + 10, tin = 0, tout = 0, cand_in = 0, cand_out = 0;
        int ended = 0, open = 0, have = 0;
        for (;;) {
            if (z.avail_in == 0 && p < to) {
                size_t k = to - p < BUFN ? (size_t)(to - p) : BUFN;
                if (rd(c, p, in, k) != VG_OK) break;
                z.next_in = in; z.avail_in = (uInt)k; p += k;
            }
            uInt bi = z.avail_in;
            z.next_out = out; z.avail_out = 65536;
            int r = inflate(&z, Z_BLOCK);
            tin += bi - z.avail_in; tout += 65536 - z.avail_out;
            if (r == Z_STREAM_END) { ended = 1; break; }
            if (r != Z_OK && r != Z_BUF_ERROR) break;
            if (r == Z_BUF_ERROR && z.avail_in == 0 && p >= to) break;
            if ((z.data_type & 128) && !(z.data_type & 64) && (z.data_type & 7) == 0 && tin > 0) {
                have = 1; cand_in = tin; cand_out = tout;
                unsigned char nx[3];
                const uint64_t q = pos + 10 + tin;
                if (q == to || (to - q >= 3 && rd(c, q, nx, 3) == VG_OK && nx[0] == 0x1f && nx[1] == 0x8b && nx[2] == 8)) { open = 1; break; }
            }
        }
        inflateEnd(&z);
        if (!ended && !open) {
            if (!have) return VG_ERR;
            tin = cand_in; tout = cand_out; open = 1;
        }
        total += tout;
        pos += 10 + tin;
        if (ended) {
            if (to - pos < 8) return VG_ERR;
            pos += 8;
        }
    }
    *usize = total;
    return pos == to ? VG_OK : VG_ERR;
}

/* Every record's place in the content. all: inflate every record too (decode) and check its size; else only the bytes
 * between records. *content: the content's size the walk gives (records and unnamed members, the tail left out when it
 * is not members). */
static int place(const vg_reader *c, fparc *a, int all, uint64_t *content, char *err, size_t errlen)
{
    unsigned char *in = malloc(BUFN), *out = malloc(65536);
    if (!in || !out) { free(in); free(out); seterr(err, errlen, "fpdat", "out of memory"); return VG_ERR; }
    uint64_t at = 0, pos = 0;
    int rc = VG_OK;
    const fprec *prev = NULL;
    for (uint32_t k = 0; k < a->n && rc == VG_OK; ++k) {
        fprec *r = &a->r[a->order[k]];
        if (prev && r->at == prev->at && r->comp == prev->comp) { r->pos = prev->pos; continue; }   /* one range, two records */
        uint64_t u = 0;
        if (r->at > at) {
            if (window_members(c, at, r->at, in, out, &u) != VG_OK) { seterr(err, errlen, "fpdat", "the bytes %llu to %llu (no record's) are not gzip members", (unsigned long long)at, (unsigned long long)r->at); rc = VG_ERR; break; }
            pos += u;
        }
        r->pos = pos;
        if (all) {
            if (window_members(c, r->at, r->at + r->comp, in, out, &u) != VG_OK || u != r->size) {
                seterr(err, errlen, "fpdat", "record %u (%llu bytes at %llu) does not inflate to its %llu bytes", a->order[k], (unsigned long long)r->comp, (unsigned long long)r->at, (unsigned long long)r->size);
                rc = VG_ERR; break;
            }
        }
        pos += r->size;
        at = r->at + r->comp;
        prev = r;
    }
    if (rc == VG_OK && content) {
        uint64_t u = 0;
        if (at < c->size && window_members(c, at, c->size, in, out, &u) == VG_OK) pos += u;
        *content = pos;
    }
    free(in); free(out);
    return rc;
}

static int emit(const fparc *a, uint32_t where, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e = calloc(a->n ? a->n : 1, sizeof *e);
    if (!e) { seterr(err, errlen, who, "out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < a->n; ++i) {
        const fprec *r = &a->r[i];
        e[i].name = r->name; e[i].name_n = r->name_n;
        e[i].at = where == VG_IN_CONTENT ? r->pos : r->at;
        e[i].n = r->size;
    }
    int rc = vgarc_emit(e, a->n, 0, where, who, fn, user, err, errlen);
    free(e);
    return rc;
}

static int fp_recognise(const vg_reader *c)
{
    static const unsigned char H[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0 };
    unsigned char h[10];
    return c->size >= 16 && rd(c, 0, h, 10) == VG_OK && memcmp(h, H, 10) == 0;
}

static int fp_list_n(const vg_reader *c, const vg_reader *sides, int named, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    fparc a;
    if (read_sides(c, sides, named, 1, &a, "fpdat", err, errlen) != VG_OK) return VG_ERR;
    int rc = place(c, &a, 0, NULL, err, errlen);
    if (rc == VG_OK) rc = emit(&a, VG_IN_CONTENT, "fpdat", fn, user, err, errlen);
    fparc_free(&a);
    return rc;
}

typedef struct cnt { vg_writer *w; uint64_t n; } cnt;
static int cnt_write(void *ctx, const void *b, size_t n) { cnt *x = ctx; x->n += n; return x->w->write(x->w->ctx, b, n); }

static int fp_decode_n(const vg_reader *c, const vg_reader *sides, int named, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    fparc a;
    if (read_sides(c, sides, named, 1, &a, "fpdat", err, errlen) != VG_OK) return VG_ERR;
    uint64_t want = 0;
    int rc = place(c, &a, 1, &want, err, errlen);
    fparc_free(&a);
    if (rc != VG_OK) return VG_ERR;
    cnt k = { content, 0 };
    vg_writer w = { &k, cnt_write };
    if (vg_plugin_gzip.decode(c, &w, record, err, errlen) != VG_OK) return VG_ERR;
    if (k.n != want) { seterr(err, errlen, "fpdat", "GZIP's content has %llu bytes, the records and the members between them %llu", (unsigned long long)k.n, (unsigned long long)want); return VG_ERR; }
    return VG_OK;
}

static int fp_list(const vg_reader *c, const vg_reader *s, vg_member_fn fn, void *u, char *err, size_t errlen) { return fp_list_n(c, s, 1, fn, u, err, errlen); }
static int fp_decode(const vg_reader *c, const vg_reader *s, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return fp_decode_n(c, s, 1, ct, rc, err, errlen); }
static int fph_list(const vg_reader *c, const vg_reader *s, vg_member_fn fn, void *u, char *err, size_t errlen) { return fp_list_n(c, s, 0, fn, u, err, errlen); }
static int fph_decode(const vg_reader *c, const vg_reader *s, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return fp_decode_n(c, s, 0, ct, rc, err, errlen); }

static uint64_t fp_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return vg_plugin_gzip.encoded_size(content, record, err, errlen);
}
static void *fp_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return vg_plugin_gzip.encoder_open(content, record, err, errlen);
}
static int fp_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return vg_plugin_gzip.encode(e, at, buf, n, err, errlen); }
static void fp_encoder_close(void *e) { vg_plugin_gzip.encoder_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t fp_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_fpdat = {
    VG_PLUGIN_ABI,
    "FPDAT",
    1,
    "11 bit studios' gzip resource archive (Frostpunk's .dat: open gzip members, one a resource), named by two side "
    "inputs: 1) the .idx beside it, 2) the .str beside it; GZIP 1's content and record, every resource listed",
    fp_recognise,
    NULL, NULL, NULL, NULL,
    fp_encode,
    fp_encoder_close,
    2, fp_list, fp_decode, fp_encoded_size, fp_encoder_open,
    .record_kept = fp_record_kept
};

/* ---- FPDATRAW ------------------------------------------------------------------------------------------------------ */

static int raw_recognise(const vg_reader *c)
{
    unsigned char h[4];
    return c->size >= 4 && rd(c, 0, h, 4) == VG_OK && memcmp(h, "OggS", 4) == 0;
}

static int raw_list_n(const vg_reader *c, const vg_reader *sides, int named, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    fparc a;
    if (read_sides(c, sides, named, 0, &a, "fpdatraw", err, errlen) != VG_OK) return VG_ERR;
    int rc = emit(&a, VG_IN_CONTAINER, "fpdatraw", fn, user, err, errlen);
    fparc_free(&a);
    return rc;
}

static int raw_list(const vg_reader *c, const vg_reader *s, vg_member_fn fn, void *u, char *err, size_t errlen) { return raw_list_n(c, s, 1, fn, u, err, errlen); }
static int rawh_list(const vg_reader *c, const vg_reader *s, vg_member_fn fn, void *u, char *err, size_t errlen) { return raw_list_n(c, s, 0, fn, u, err, errlen); }

const vg_plugin vg_plugin_fpdatraw = {
    VG_PLUGIN_ABI,
    "FPDATRAW",
    1,
    "11 bit studios' stored resource archive (Frostpunk's sounds.dat and videos.dat: Ogg files at their places), named by "
    "two side inputs: 1) the .idx beside it, 2) the .str beside it; listed",
    raw_recognise,
    NULL, NULL, NULL, NULL, NULL, NULL,
    2, raw_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- arc-screen1 (12-22, later): the Windows depot's archives have no .str (only archives.str ships): the same
 * formats over the .idx alone, every resource named by its name's hash in 8 hex digits ("0398d60d"). ------------------ */

const vg_plugin vg_plugin_fpdath = {
    VG_PLUGIN_ABI,
    "FPDATH",
    1,
    "11 bit studios' gzip resource archive (Frostpunk's .dat) with one side input, the .idx beside it: every resource "
    "named by its hash; GZIP 1's content and record",
    fp_recognise,
    NULL, NULL, NULL, NULL,
    fp_encode,
    fp_encoder_close,
    1, fph_list, fph_decode, fp_encoded_size, fp_encoder_open,
    .record_kept = fp_record_kept
};

const vg_plugin vg_plugin_fpdatrawh = {
    VG_PLUGIN_ABI,
    "FPDATRAWH",
    1,
    "11 bit studios' stored resource archive (Frostpunk's sounds.dat, videos.dat) with one side input, the .idx beside "
    "it: every resource named by its hash; listed",
    raw_recognise,
    NULL, NULL, NULL, NULL, NULL, NULL,
    1, rawh_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- record_kept (vgplugin.h): the record is GZIP 1's, counted by GZIP 1 ---- */
static uint64_t fp_record_kept(const vg_reader *record) { return vg_plugin_gzip.record_kept ? vg_plugin_gzip.record_kept(record) : UINT64_MAX; }
