/* dbpf.c - the DBPF format plugin, version 1 (vgplugin.h): Maxis's Database Packed Files, version 1.0 with index 7.0
 * (SimCity 4: its regions' cities .sc4 and its plugins' .dat). Over segs.h: a stored resource is a COPY, a compressed
 * one (QFS: RefPack) a REFPACKM segment (its opcodes as the LZ model's body, lzmodel.h; or REFPACK) after its 4-byte
 * size, so every stream is made again exactly whatever compressor made it. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from all 305 distinct real files: a 96-byte header: "DBPF", the version 1.0, 12
 * bytes (unused), two dates, the index's version (7), the number of index entries, the index's offset and length, the
 * holes' count, offset and length (free space the game left: kept as they are), the index's minor version (0) and
 * zeros. The INDEX: per resource its type, group and instance (32-bit each), its offset and its stored length. A
 * resource of type 0xE86B1EEF is the DIRECTORY of compressed resources: per one its type, group, instance and decoded
 * length. A compressed resource is its stored length (32-bit) then a RefPack stream (0x10FB, the decoded length
 * 24-bit big-endian, …).
 * MEMBERS: every resource named "TTTTTTTT-GGGGGGGG-IIIIIIII" (hexadecimal; a later one of the same name "~2"), its bytes
 * decoded. Resources of one range share it (QFS when the directory names any of them); resources must not overlap. Everything outside them (the header, the
 * index, holes, padding) is RAW.
 * RECORD LAYOUT DBPF/1 = segs.h's record with magic "VGDBPF1\0".
 * VERSION 2 (arc-refpack, 12-28; layout DBPF/2: segs.h's record with magic "VGDBPF2\0"): NO FALLBACK. Every QFS stream
 * is made again exactly by one of refpackx.h's RefPack encoders, segs.h's REFPACKX (the variant byte and the head), or
 * the file is refused. SimCity 4's own: its shipped .dat files and most of a saved city's resources are RPX_TOEND, a
 * saved city's large ones (its terrain and network maps) RPX_TOEND_SKIP, which the game writes when it saves. Version 1 had no exact path for a stream to carry
 * (its opcodes and model bodies are what version 2 drops); stored resources, holes and the index stay as they were.
 * Recognised: "DBPF", version 1.0, index version 7.0 with 20-byte entries, an index inside the file and resources
 * inside the file.
 */
#include "arcnames.h"
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'D', 'B', 'P', 'F', '1', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'D', 'B', 'P', 'F', '2', 0 };
#define WHO "dbpf"
#define DBPF_INDEX_MAX (256u << 20)
#define T_DIR 0xE86B1EEFu

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct res { uint32_t t, g, i; uint64_t at, n, dec; int comp; uint32_t piece; } res;
typedef struct pc { uint64_t at, n, dec, content_at; int comp; } pc;
typedef struct arc { res *r; size_t nr; pc *p; size_t np; uint64_t content; } arc;

static void afree(arc *a) { free(a->r); free(a->p); memset(a, 0, sizeof *a); }

static int cmp_res(const void *x, const void *y)
{
    const res *a = *(res *const *)x, *b = *(res *const *)y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    if (a->n != b->n) return a->n < b->n ? -1 : 1;
    return a < b ? -1 : a > b;
}
static int cmp_tgi(const void *x, const void *y)
{
    const uint32_t *a = x, *b = y;
    for (int k = 0; k < 3; ++k) if (a[k] != b[k]) return a[k] < b[k] ? -1 : 1;
    return 0;
}

static int aread(const vg_reader *c, arc *a, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[96];
    if (c->size < 96 || c->size > UINT32_MAX || rd(c, 0, h, 96) != VG_OK || memcmp(h, "DBPF", 4) != 0 || le32(h + 4) != 1 || le32(h + 8) != 0) {
        seterr(err, errlen, WHO ": not a DBPF 1.0 file");
        return VG_ERR;
    }
    const uint32_t iv = le32(h + 32), cnt = le32(h + 36), ioff = le32(h + 40), isz = le32(h + 44), imv = le32(h + 60);
    if (iv != 7 || imv != 0 || (uint64_t)cnt * 20 != isz || isz > DBPF_INDEX_MAX || (uint64_t)ioff + isz > c->size || cnt > VG_MAX_MEMBERS) {
        seterr(err, errlen, WHO ": an index other than 7.0 of 20-byte entries inside the file");
        return VG_ERR;
    }
    unsigned char *ix = malloc(isz ? isz : 1);
    res **ord = NULL;
    uint32_t *dir = NULL;
    size_t ndir = 0;
    int rc = VG_ERR;
    a->r = calloc(cnt ? cnt : 1, sizeof *a->r);
    if (!ix || !a->r) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, ioff, ix, isz) != VG_OK) { seterr(err, errlen, WHO ": the index does not read"); goto done; }
    a->nr = cnt;
    for (uint32_t k = 0; k < cnt; ++k) {
        const unsigned char *e = ix + 20 * (size_t)k;
        res *r = &a->r[k];
        r->t = le32(e); r->g = le32(e + 4); r->i = le32(e + 8);
        r->at = le32(e + 12); r->n = le32(e + 16);
        r->dec = r->n;
        if (r->at > c->size || r->n > c->size - r->at) { seterr(err, errlen, WHO ": resource %u lies outside the file", k); goto done; }
        if (r->t == T_DIR && !dir && r->n % 16 == 0 && r->n <= DBPF_INDEX_MAX) {
            dir = malloc(r->n ? (size_t)r->n : 1);
            if (!dir) { seterr(err, errlen, WHO ": out of memory"); goto done; }
            ndir = (size_t)r->n / 16;
            unsigned char *db = (unsigned char *)dir;
            if (rd(c, r->at, db, (size_t)r->n) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
            for (size_t q = 0; q < 4 * ndir; ++q) dir[q] = le32(db + 4 * q);
        }
    }
    if (ndir) qsort(dir, ndir, 16, cmp_tgi);
    for (size_t k = 0; k < cnt; ++k) {
        res *r = &a->r[k];
        if (!ndir || r->n < 9) continue;
        uint32_t key[4] = { r->t, r->g, r->i, 0 };
        if (!bsearch(key, dir, ndir, 16, cmp_tgi)) continue;
        unsigned char q[9];
        if (rd(c, r->at, q, 9) != VG_OK || le32(q) != r->n) continue;
        size_t len;
        uint64_t dec;
        if (vgsc_refpack_head(q + 4, 5, &len, &dec) != 0 || dec > VGSC_STREAM_MAX) continue;
        r->comp = 1;
        r->dec = dec;
    }
    ord = malloc((cnt ? cnt : 1) * sizeof *ord);
    a->p = calloc(cnt ? cnt : 1, sizeof *a->p);
    if (!ord || !a->p) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    for (size_t k = 0; k < cnt; ++k) ord[k] = &a->r[k];
    qsort(ord, cnt, sizeof *ord, cmp_res);
    uint64_t end = 0;
    for (size_t k = 0; k < cnt; ++k) {
        res *r = ord[k];
        r->piece = UINT32_MAX;
        if (!r->n) continue;
        if (a->np && a->p[a->np - 1].at == r->at && a->p[a->np - 1].n == r->n) {
            pc *p = &a->p[a->np - 1];
            if (r->comp && !p->comp) { p->comp = 1; p->dec = r->dec; }   /* (one directory entry makes the range QFS) */
            r->piece = (uint32_t)(a->np - 1);
            continue;
        }
        if (r->at < end) { seterr(err, errlen, WHO ": two resources overlap"); goto done; }
        pc *p = &a->p[a->np];
        p->at = r->at; p->n = r->n; p->dec = r->dec; p->comp = r->comp;
        r->piece = (uint32_t)a->np++;
        end = r->at + r->n;
    }
    for (size_t k = 0; k < a->np; ++k) { a->p[k].content_at = a->content; a->content += a->p[k].dec; }
    for (size_t k = 0; k < cnt; ++k) if (a->r[k].piece != UINT32_MAX) a->r[k].dec = a->p[a->r[k].piece].dec;
    rc = VG_OK;
done:
    free(ix);
    free(ord);
    free(dir);
    if (rc != VG_OK) afree(a);
    return rc;
}

static int db_recognise(const vg_reader *c)
{
    arc a;
    if (aread(c, &a, NULL, 0) != VG_OK) return 0;
    afree(&a);
    return 1;
}

static int db_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    arc a;
    if (aread(c, &a, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *v = calloc(a.nr ? a.nr : 1, sizeof *v);
    char *nm = malloc(a.nr * 27 + 1);
    int rc = VG_ERR;
    if (!v || !nm) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    for (size_t k = 0; k < a.nr; ++k) {
        const res *r = &a.r[k];
        v[k].name = (const unsigned char *)nm + 27 * k;
        v[k].name_n = (size_t)snprintf(nm + 27 * k, 28, "%08X-%08X-%08X", r->t, r->g, r->i);
        if (r->piece != UINT32_MAX && r->dec) { v[k].at = a.p[r->piece].content_at; v[k].n = r->dec; }
    }
    rc = vgarc_emit(v, a.nr, VGARC_FLAT, VG_IN_CONTENT, WHO, fn, user, err, errlen);
done:
    free(v);
    free(nm);
    afree(&a);
    return rc;
}

static int db_decode_v(const vg_reader *c, int ver, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    arc a;
    if (aread(c, &a, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    vgsc_build *b = vgsc_begin(c, content, record, WHO);
    if (!b || (ver >= 2 ? vgsc_exact(b) : vgsc_model(b)) != VG_OK) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t k = 0; k < a.np; ++k) {
        const pc *q = &a.p[k];
        if (vgsc_raw(b, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        int r = q->comp ? (vgsc_raw(b, q->at, 4, err, errlen) == VG_OK ? vgsc_refpack(b, q->at + 4, q->n - 4, q->dec, err, errlen) : VG_ERR)
                        : vgsc_copy(b, q->at, q->n, err, errlen);
        if (r != VG_OK) goto done;
        pos = q->at + q->n;
    }
    if (vgsc_raw(b, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    if (vgsc_content_at(b) != a.content) { seterr(err, errlen, WHO ": the content is not the size its resources state"); goto done; }
    rc = vgsc_end(b, ver >= 2 ? MAGIC2 : MAGIC, NULL, err, errlen);
done:
    vgsc_free(b);
    afree(&a);
    return rc;
}
static int db_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return db_decode_v(c, 1, content, record, err, errlen); }
static int db2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return db_decode_v(c, 2, content, record, err, errlen); }
static uint64_t db2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC2, WHO, err, errlen);
}
static void *db2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC2, WHO, err, errlen);
}

static uint64_t db_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, WHO, err, errlen);
}
static void *db_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, WHO, err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t dbpf_record_kept(const vg_reader *record);
static uint64_t dbpf2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_dbpf = {
    VG_PLUGIN_ABI, "DBPF", 1,
    "Maxis DBPF 1.0 (SimCity 4 .sc4, .dat): resources stored or QFS (RefPack), every stream made again from its opcodes",
    db_recognise, db_list, db_decode, db_encoded_size, db_encoder_open, vgsc_read, vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dbpf_record_kept
};

const vg_plugin vg_plugin_dbpf2 = {
    VG_PLUGIN_ABI, "DBPF", 2,
    "Maxis DBPF 1.0 (SimCity 4 .sc4, .dat): resources stored or QFS (RefPack), every stream made again exactly by Maxis's RefPack encoder (else refused); record DBPF/2",
    db_recognise, db_list, db2_decode, db2_encoded_size, db2_encoder_open, vgsc_read, vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dbpf2_record_kept
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) ---- */
static uint64_t dbpf_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
static uint64_t dbpf2_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC2); }
