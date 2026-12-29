/* fpdat.c - the FPDAT and FPDATRAW format plugins, version 1 (vgplugin.h), and FPDAT 2 and FPDATH 2 (arc-fpdat, 12-29:
 * the section at this file's end: zlib's members of no bytes made again exactly, GZIP 3 for the rest, no fallback):
 * 11 bit studios' resource archives, as Frostpunk ships them (Windows and macOS, 2018 to 2025: animations, archives,
 * common, localizations, scenes, sequences, templates and textures-s3 .dat, gzip; sounds and videos .dat, stored). Each
 * archive is three files of one name: the DATA (.dat), the INDEX (.idx) and the NAMES (.str). Both plugins read the
 * .dat as the container and TWO SIDE INPUTS, in this order: 1) the .idx beside it, 2) the .str beside it (the same name
 * with .idx and .str for .dat).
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
#include "cutshort.h"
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

/* FPDAT 2: the members of no bytes zlib made (by place, and the form: 0 zlib before 1.2.6, 1 zlib 1.2.6 and later) */
typedef struct fpempty { uint64_t *at; uint8_t *form; uint32_t n, cap; } fpempty;
static const unsigned char FP_HDR[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0 };
static const unsigned char FP_EMPTY_OLD[6] = { 0x02, 0x00, 0x00, 0x00, 0xff, 0xff };   /* zlib 1.2.0 to 1.2.5.2 */
static const unsigned char FP_EMPTY_NEW[5] = { 0x00, 0x00, 0x00, 0xff, 0xff };         /* zlib 1.2.6 and later */
static unsigned fp_empty_n(unsigned form) { return form ? 15u : 16u; }

/* The decoded bytes of the gzip members that fill [from, to) exactly (gzip.c's rules: a member's header, its deflate
 * stream to its last block, or open to a byte boundary between blocks that 1F 8B 08 or the window's end follows, its
 * trailer when finished). VG_OK with *usize, or VG_ERR when the window is not members back to back. ev (FPDAT 2): the
 * place and form of every member that is FP_HDR and then FP_EMPTY_OLD or FP_EMPTY_NEW, appended in order. */

static int window_members(const vg_reader *c, uint64_t from, uint64_t to, unsigned char *in, unsigned char *out, uint64_t *usize, fpempty *ev)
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
        if (ev && open && tout == 0 && (tin == 6 || tin == 5)) {   /* FPDAT 2: zlib's member of no bytes? */
            unsigned char m[16];
            const unsigned form = tin == 5;
            if (rd(c, pos, m, 10 + (size_t)tin) == VG_OK && !memcmp(m, FP_HDR, 10) && !memcmp(m + 10, form ? FP_EMPTY_NEW : FP_EMPTY_OLD, (size_t)tin)) {
                if (ev->n == ev->cap) {
                    uint32_t nc = ev->cap ? ev->cap * 2 : 64;
                    uint64_t *na = realloc(ev->at, (size_t)nc * sizeof *na);
                    if (na) ev->at = na;
                    uint8_t *nf = na ? realloc(ev->form, nc) : NULL;
                    if (!nf) return VG_ERR;
                    ev->form = nf; ev->cap = nc;
                }
                ev->at[ev->n] = pos; ev->form[ev->n++] = (uint8_t)form;
            }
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
static int place(const vg_reader *c, fparc *a, int all, uint64_t *content, fpempty *ev, char *err, size_t errlen)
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
            if (window_members(c, at, r->at, in, out, &u, ev) != VG_OK) { seterr(err, errlen, "fpdat", "the bytes %llu to %llu (no record's) are not gzip members", (unsigned long long)at, (unsigned long long)r->at); rc = VG_ERR; break; }
            pos += u;
        }
        r->pos = pos;
        if (all) {
            if (window_members(c, r->at, r->at + r->comp, in, out, &u, ev) != VG_OK || u != r->size) {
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
        if (at < c->size) {
            const uint32_t keep = ev ? ev->n : 0;
            if (window_members(c, at, c->size, in, out, &u, ev) == VG_OK) pos += u;
            else if (ev) ev->n = keep;   /* the tail is not members: none of its places counts */
        }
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
    int rc = place(c, &a, 0, NULL, NULL, err, errlen);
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
    int rc = place(c, &a, 1, &want, NULL, err, errlen);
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


/* ==== arc-fpdat (12-29): FPDAT 2 and FPDATH 2 ========================================================================
 *
 * WHAT MADE FROSTPUNK'S STREAMS. Every resource of every gzip .dat is one call of zlib's deflate at level 6 (raw, a
 * 32 KiB window, memLevel 8, the default strategy) over the resource's bytes, ended by Z_SYNC_FLUSH, with a zlib from
 * before 1.2.6 (1.2.0 to 1.2.5.2). Found by differential testing against zlib's own releases (zlib licence; built in
 * scratch as oracles, 12-29): over all 152 resources of the macOS scenes.dat (Depot 323192, 2021-02-24), zlib 1.2.3,
 * 1.2.5, 1.2.5.1 and 1.2.5.2 make every stream bit for bit; zlib 1.2.6 makes the 114 resources that have bytes and none
 * of the 38 that have none. zlib 1.2.6 changed the end of deflate_slow and deflate_fast: before it a flush always
 * flushed a block, an EMPTY one with the fixed codes when no symbol was pending; from 1.2.6 on it flushes a block only
 * when symbols are pending. So a resource of no bytes is, under the older zlib, an empty fixed block (the 3 bits 010 and
 * the 7-bit end-of-block code) and then the sync flush's empty stored block: the 6 bytes 02 00 00 00 FF FF, whatever the
 * level (1 to 9), window, memLevel and strategy. zlib 1.2.6 and later write only the stored block: 00 00 00 FF FF. The
 * zlib family (zfamily.h) makes neither: its call pattern gives deflate no flush call for a content of no bytes. For a
 * resource with bytes the two zlibs make the same stream (the pending symbols are always flushed), which is why GZIP 1
 * found every such stream in the family and kept only the empty ones, as model units (FPDAT 1's record_kept: 1,026
 * bytes in scenes.dat, 27 per empty member).
 *
 * VERSION 2 (FPDAT 2, and FPDATH 2 over the .idx alone; side inputs, members and content as version 1's). An EMPTY
 * MEMBER is a member of no bytes that zlib made, in one of two FORMS: 0, the 16 bytes 1F 8B 08 00 00 00 00 00 00 00 02
 * 00 00 00 FF FF (FPDAT's header and zlib 1.2.0 to 1.2.5.2's deflate of nothing with a sync flush: Frostpunk's); 1, the
 * 15 bytes of the same header and 00 00 00 FF FF (zlib 1.2.6 and later). It may lie anywhere in the .dat (a record's
 * member, or an unnamed one between records). Decode walks the .dat as version 1 does, finds the empty members, and
 * gives GZIP 3 (gzip.c, unchanged) the .dat WITHOUT them (the VIEW): their content is no bytes, so the view's content is
 * the .dat's, byte for byte. GZIP 3 rebuilds the view exactly or refuses (the zlib family with zlib 1.0's engines and
 * the end-of-content flush, 7-Zip's, Go's and Info-ZIP's deflate; open and finished members; headers; trailers; the
 * tail): every exact path of version 1 (GZIP 1's exact paths, which GZIP 2 and 3 carry), with no fallback. Encode puts
 * each empty member's bytes back at its place.
 *
 * RECORD (layout FPDAT/2): GZIP 3's record of the view, as it is (layout GZIP/3); then the INDEX, varints: the number
 * of empty members, then for each in order its place in the .dat minus the end of the one before it (minus 0 for the
 * first), times two, plus its form; then a 40-byte trailer: "VGFPDAT2", the .dat's size, the content's size, where the
 * index begins (the GZIP 3 record's length) and how long it is. Only layout: record_kept is GZIP 3's count of its
 * record (0 when it reads) and 0 for the rest. A .dat with no empty member has the one-byte index 0, and its record is
 * GZIP 3's of the .dat.
 *
 * Refused: what GZIP 3 refuses in the view (any stream no exact encoder makes, an empty member in a form no zlib
 * writes among them), a .dat of empty members only (the view has no member for GZIP 3), and a .dat CUT SHORT (below,
 * in list too; listing is otherwise version 1's). Seeking: as GZIP 3's (a stream is made again from its start or from
 * the nearest copy of its encoder's state); an empty member is its bytes. */

extern const vg_plugin vg_plugin_gzip3;

/* CUT SHORT (cutshort.h, GAPBRIEF 12-28): a .dat that ends before its .idx's records do is refused, in list and decode,
 * with exactly "cut short: the format says N bytes, the file has M": N the end of the record that ends last (where it
 * begins plus its bytes), M the .dat's size. 1 when cut short (err set), 0 otherwise (the sides are then read as by
 * version 1, which gives every other refusal). */
static int fp2_cut_short(const vg_reader *c, const vg_reader *sides, char *err, size_t errlen)
{
    const vg_reader *ix = &sides[0];
    unsigned char h[FP_HEAD], e[FP_REC];
    if (rd(ix, 0, h, FP_HEAD) != VG_OK || h[0] != 0 || h[1] != 2 || h[2] != 1) return 0;
    const uint32_t n = rd32(h + 3);
    if (n > VG_MAX_MEMBERS || ix->size != FP_HEAD + (uint64_t)n * FP_REC) return 0;
    uint64_t end = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (rd(ix, FP_HEAD + (uint64_t)i * FP_REC, e, FP_REC) != VG_OK) return 0;
        const uint64_t comp = rd64(e + 4), at = rd64(e + 20);
        if (comp > UINT64_MAX - at) return 0;   /* not a size: version 1's refusal */
        if (at + comp > end) end = at + comp;
    }
    if (end <= c->size) return 0;
    vg_cut_short(err, errlen, end, c->size);
    return 1;
}

#define FP2_TRAILER 40
static const unsigned char FP2_MAGIC[8] = { 'V', 'G', 'F', 'P', 'D', 'A', 'T', '2' };

static void wr64le(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static size_t putv(unsigned char *p, uint64_t v) { size_t n = 0; while (v >= 0x80) { p[n++] = (unsigned char)(v | 0x80); v >>= 7; } p[n++] = (unsigned char)v; return n; }
static int getv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

/* The empty members of a .dat: their places (ascending), forms, and the bytes of all of them before each one. */
typedef struct fpholes { uint64_t *at, *cum; uint8_t *form; uint32_t n; uint64_t total; } fpholes;
static void holes_free(fpholes *h) { free(h->at); free(h->cum); free(h->form); memset(h, 0, sizeof *h); }
/* takes at and form (malloc'd); VG_ERR when they overlap, do not fit size, or memory runs out (both freed then) */
static int holes_make(fpholes *h, uint64_t *at, uint8_t *form, uint32_t n, uint64_t size)
{
    memset(h, 0, sizeof *h);
    h->at = at; h->form = form; h->n = n;
    h->cum = malloc((n ? n : 1) * sizeof *h->cum);
    if (!h->cum) { holes_free(h); return VG_ERR; }
    uint64_t end = 0;
    for (uint32_t k = 0; k < n; ++k) {
        const unsigned len = fp_empty_n(form[k]);
        if (form[k] > 1 || at[k] < end || at[k] > size || len > size - at[k]) { holes_free(h); return VG_ERR; }
        h->cum[k] = h->total; h->total += len; end = at[k] + len;
    }
    return VG_OK;
}

/* The view: the .dat without its empty members. */
typedef struct fpview { const vg_reader *c; const fpholes *h; } fpview;
static int view_read(void *ctx, uint64_t v, void *buf, size_t n)
{
    const fpview *w = ctx;
    const fpholes *h = w->h;
    unsigned char *o = buf;
    /* k: the empty members whose place in the view (at - cum) is at or before v: all of them are behind v */
    uint32_t lo = 0, hi = h->n;
    while (lo < hi) { uint32_t m = lo + (hi - lo) / 2; if (h->at[m] - h->cum[m] <= v) lo = m + 1; else hi = m; }
    uint32_t k = lo;
    while (n) {
        const uint64_t skipped = k ? h->cum[k - 1] + fp_empty_n(h->form[k - 1]) : 0;
        const uint64_t d = v + skipped;                                    /* the .dat's offset */
        const uint64_t lim = k < h->n ? h->at[k] - d : w->c->size - d;    /* bytes until the next empty member */
        size_t take = lim < n ? (size_t)lim : n;
        if (take && rd(w->c, d, o, take) != VG_OK) return VG_ERR;
        o += take; v += take; n -= take;
        if (n) { if (k >= h->n) return VG_ERR; ++k; }
    }
    return VG_OK;
}

typedef struct cntw { vg_writer *w; uint64_t n; } cntw;
static int cntw_write(void *ctx, const void *b, size_t n) { cntw *x = ctx; x->n += n; return x->w->write(x->w->ctx, b, n); }

static int fp2_decode_n(const vg_reader *c, const vg_reader *sides, int named, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (fp2_cut_short(c, sides, err, errlen)) return VG_ERR;
    fparc a;
    if (read_sides(c, sides, named, 1, &a, "fpdat", err, errlen) != VG_OK) return VG_ERR;
    uint64_t want = 0;
    fpempty ev = { NULL, NULL, 0, 0 };
    int rc = place(c, &a, 1, &want, &ev, err, errlen);
    fparc_free(&a);
    if (rc != VG_OK) { free(ev.at); free(ev.form); return VG_ERR; }
    fpholes h;
    if (holes_make(&h, ev.at, ev.form, ev.n, c->size) != VG_OK) { seterr(err, errlen, "fpdat", "the walk's empty members do not lie in order"); return VG_ERR; }
    if (h.total >= c->size) { holes_free(&h); seterr(err, errlen, "fpdat", "the .dat is empty members only: no member for GZIP 3"); return VG_ERR; }
    fpview w = { c, &h };
    vg_reader v = { &w, c->size - h.total, view_read };
    cntw k = { content, 0 }, r = { record, 0 };
    vg_writer cw = { &k, cntw_write }, rw = { &r, cntw_write };
    char why[256] = "";
    if (vg_plugin_gzip3.decode(&v, &cw, &rw, why, sizeof why) != VG_OK) { seterr(err, errlen, "fpdat", "GZIP 3 refuses the .dat%s: %s", h.n ? " without its empty members" : "", why); holes_free(&h); return VG_ERR; }
    if (k.n != want) { holes_free(&h); seterr(err, errlen, "fpdat", "GZIP 3's content has %llu bytes, the records and the members between them %llu", (unsigned long long)k.n, (unsigned long long)want); return VG_ERR; }
    /* the index and the trailer */
    unsigned char *ix = malloc(10 + (size_t)h.n * 10);
    if (!ix) { holes_free(&h); seterr(err, errlen, "fpdat", "out of memory"); return VG_ERR; }
    size_t in = putv(ix, h.n);
    uint64_t end = 0;
    for (uint32_t j = 0; j < h.n; ++j) { in += putv(ix + in, (h.at[j] - end) * 2 + h.form[j]); end = h.at[j] + fp_empty_n(h.form[j]); }
    holes_free(&h);
    unsigned char t[FP2_TRAILER];
    memcpy(t, FP2_MAGIC, 8); wr64le(t + 8, c->size); wr64le(t + 16, k.n); wr64le(t + 24, r.n); wr64le(t + 32, in);
    rc = record->write(record->ctx, ix, in) == VG_OK && record->write(record->ctx, t, FP2_TRAILER) == VG_OK ? VG_OK : VG_ERR;
    free(ix);
    if (rc != VG_OK) seterr(err, errlen, "fpdat", "the record could not be written");
    return rc;
}

/* A record read back: the .dat's size, the GZIP 3 record's length and the empty members, checked against the content. */
typedef struct fp2rec { uint64_t size, content_n, inner_n; fpholes h; } fp2rec;
static int fp2_trailer(const vg_reader *record, uint64_t *inner_n, uint64_t *in, unsigned char t[FP2_TRAILER])
{
    if (record->size < FP2_TRAILER || rd(record, record->size - FP2_TRAILER, t, FP2_TRAILER) != VG_OK || memcmp(t, FP2_MAGIC, 8) != 0) return VG_ERR;
    *inner_n = rd64(t + 24); *in = rd64(t + 32);
    if (*inner_n > record->size - FP2_TRAILER || *in != record->size - FP2_TRAILER - *inner_n || *in == 0) return VG_ERR;
    return VG_OK;
}
static int fp2_load(const vg_reader *record, uint64_t content_n, fp2rec *x, char *err, size_t errlen)
{
    memset(x, 0, sizeof *x);
    unsigned char t[FP2_TRAILER];
    uint64_t in = 0;
    if (fp2_trailer(record, &x->inner_n, &in, t) != VG_OK) { seterr(err, errlen, "fpdat", "not an FPDAT/2 record (its trailer)"); return VG_ERR; }
    x->size = rd64(t + 8); x->content_n = rd64(t + 16);
    if (x->content_n != content_n) { seterr(err, errlen, "fpdat", "the content is not the size its record says"); return VG_ERR; }
    if (in > 10 + (x->size / 15) * 10) { seterr(err, errlen, "fpdat", "the record's index is longer than its .dat's empty members could be"); return VG_ERR; }
    unsigned char *b = malloc((size_t)in);
    if (!b || rd(record, x->inner_n, b, (size_t)in) != VG_OK) { free(b); seterr(err, errlen, "fpdat", "the record's index does not read"); return VG_ERR; }
    size_t i = 0;
    uint64_t n = 0, end = 0;
    uint64_t *at = NULL;
    uint8_t *form = NULL;
    int bad = getv(b, (size_t)in, &i, &n) || n > x->size / 15 || n > in;
    if (!bad) {
        at = malloc((n ? (size_t)n : 1) * sizeof *at); form = malloc(n ? (size_t)n : 1);
        if (!at || !form) { free(at); free(form); free(b); seterr(err, errlen, "fpdat", "out of memory"); return VG_ERR; }
    }
    for (uint64_t j = 0; !bad && j < n; ++j) {
        uint64_t d;
        if (getv(b, (size_t)in, &i, &d) || d / 2 > x->size - end) { bad = 1; break; }
        at[j] = end + d / 2; form[j] = (uint8_t)(d & 1);
        end = at[j] + fp_empty_n(form[j]);
        if (end > x->size) { bad = 1; break; }
    }
    free(b);
    if (bad || i != in) { free(at); free(form); seterr(err, errlen, "fpdat", "the record's index is not consistent"); return VG_ERR; }
    if (holes_make(&x->h, at, form, (uint32_t)n, x->size) != VG_OK || x->h.total >= x->size) {
        holes_free(&x->h); seterr(err, errlen, "fpdat", "the record's empty members do not fit its .dat"); return VG_ERR;
    }
    return VG_OK;
}

/* the GZIP 3 record inside: record bytes [0, inner_n) */
typedef struct subr { const vg_reader *r; } subr;
static int subr_read(void *ctx, uint64_t at, void *buf, size_t n) { const subr *s = ctx; return s->r->read(s->r->ctx, at, buf, n); }

typedef struct fp2enc { void *g; subr s; vg_reader inner; fp2rec x; } fp2enc;

static uint64_t fp2_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    fp2rec x;
    if (fp2_load(record, content->size, &x, err, errlen) != VG_OK) return UINT64_MAX;
    subr s = { record };
    vg_reader inner = { &s, x.inner_n, subr_read };
    const uint64_t vn = vg_plugin_gzip3.encoded_size(content, &inner, err, errlen);
    const uint64_t want = x.size - x.h.total;
    holes_free(&x.h);
    if (vn == UINT64_MAX) return UINT64_MAX;
    if (vn != want) { seterr(err, errlen, "fpdat", "GZIP 3's record makes %llu bytes, the record's .dat without its empty members %llu", (unsigned long long)vn, (unsigned long long)want); return UINT64_MAX; }
    return x.size;
}

static void *fp2_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    if (fp2_encoded_size(content, record, sides, err, errlen) == UINT64_MAX) return NULL;
    fp2enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "fpdat", "out of memory"); return NULL; }
    if (fp2_load(record, content->size, &e->x, err, errlen) != VG_OK) { free(e); return NULL; }
    e->s.r = record;
    e->inner.ctx = &e->s; e->inner.size = e->x.inner_n; e->inner.read = subr_read;
    e->g = vg_plugin_gzip3.encoder_open(content, &e->inner, err, errlen);
    if (!e->g) { holes_free(&e->x.h); free(e); return NULL; }
    return e;
}

static int fp2_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    fp2enc *e = ep;
    const fpholes *h = &e->x.h;
    unsigned char *o = buf;
    if (at > e->x.size || n > e->x.size - at) { seterr(err, errlen, "fpdat", "a read past the .dat's end"); return VG_ERR; }
    /* k: the empty members that begin at or before `at` */
    uint32_t lo = 0, hi = h->n;
    while (lo < hi) { uint32_t m = lo + (hi - lo) / 2; if (h->at[m] <= at) lo = m + 1; else hi = m; }
    uint32_t k = lo;
    while (n) {
        const uint64_t skipped = k ? h->cum[k - 1] + fp_empty_n(h->form[k - 1]) : 0;
        if (k > 0 && at < h->at[k - 1] + fp_empty_n(h->form[k - 1])) {   /* inside empty member k - 1 */
            const unsigned len = fp_empty_n(h->form[k - 1]);
            const unsigned char *s2 = h->form[k - 1] ? FP_EMPTY_NEW : FP_EMPTY_OLD;
            const uint64_t off = at - h->at[k - 1];
            size_t take = len - off < n ? (size_t)(len - off) : n;
            for (size_t j = 0; j < take; ++j) o[j] = off + j < 10 ? FP_HDR[off + j] : s2[off + j - 10];
            o += take; at += take; n -= take;
            continue;
        }
        const uint64_t lim = k < h->n ? h->at[k] - at : e->x.size - at;
        size_t take = lim < n ? (size_t)lim : n;
        if (take && vg_plugin_gzip3.encode(e->g, at - skipped, o, take, err, errlen) != VG_OK) return VG_ERR;
        o += take; at += take; n -= take;
        if (n) ++k;
    }
    return VG_OK;
}

static void fp2_encoder_close(void *ep)
{
    fp2enc *e = ep;
    if (!e) return;
    vg_plugin_gzip3.encoder_close(e->g);
    holes_free(&e->x.h);
    free(e);
}

static uint64_t fp2_record_kept(const vg_reader *record)
{
    unsigned char t[FP2_TRAILER];
    uint64_t inner_n = 0, in = 0;
    if (fp2_trailer(record, &inner_n, &in, t) != VG_OK) return UINT64_MAX;
    subr s = { record };
    vg_reader inner = { &s, inner_n, subr_read };
    return vg_plugin_gzip3.record_kept ? vg_plugin_gzip3.record_kept(&inner) : UINT64_MAX;
}

static int fp2_list(const vg_reader *c, const vg_reader *s, vg_member_fn fn, void *u, char *err, size_t errlen) { return fp2_cut_short(c, s, err, errlen) ? VG_ERR : fp_list_n(c, s, 1, fn, u, err, errlen); }
static int fph2_list(const vg_reader *c, const vg_reader *s, vg_member_fn fn, void *u, char *err, size_t errlen) { return fp2_cut_short(c, s, err, errlen) ? VG_ERR : fp_list_n(c, s, 0, fn, u, err, errlen); }
static int fp2_decode(const vg_reader *c, const vg_reader *s, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return fp2_decode_n(c, s, 1, ct, rc, err, errlen); }
static int fph2_decode(const vg_reader *c, const vg_reader *s, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return fp2_decode_n(c, s, 0, ct, rc, err, errlen); }

const vg_plugin vg_plugin_fpdat2 = {
    VG_PLUGIN_ABI,
    "FPDAT",
    2,
    "11 bit studios' gzip resource archive (Frostpunk's .dat) as version 1, named by two side inputs: 1) the .idx beside "
    "it, 2) the .str beside it; every stream made again exactly (GZIP 3's encoders, and zlib's member of no bytes, "
    "before and after 1.2.6), else refused",
    fp_recognise,
    NULL, NULL, NULL, NULL,
    fp2_encode,
    fp2_encoder_close,
    2, fp2_list, fp2_decode, fp2_encoded_size, fp2_encoder_open,
    .record_kept = fp2_record_kept
};

const vg_plugin vg_plugin_fpdath2 = {
    VG_PLUGIN_ABI,
    "FPDATH",
    2,
    "11 bit studios' gzip resource archive (Frostpunk's .dat) as FPDAT 2, with one side input, the .idx beside it: every "
    "resource named by its hash",
    fp_recognise,
    NULL, NULL, NULL, NULL,
    fp2_encode,
    fp2_encoder_close,
    1, fph2_list, fph2_decode, fp2_encoded_size, fp2_encoder_open,
    .record_kept = fp2_record_kept
};
/* (end arc-fpdat) */
