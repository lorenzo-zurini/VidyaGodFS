/* ccd.c - the CCD format plugin, version 1 (vgplugin.h): EA UK's link files (.ccd, magic "FKNL"), the archives of Harry
 * Potter: Quidditch World Cup (2003): a header that names the files, then ONE RefPack stream of all their bytes back to
 * back. It reads no side inputs.
 *
 * THE FORMAT (little-endian). "FKNL", the version (2), the header's size H (where the stream begins), the decoded size
 * of the stream, the stream's size (the file's size - H), the number of files, the number of folders, 4 bytes nothing
 * reads (left as the tool's memory had them). Then the FOLDERS, 24 bytes each: where its name is (in the header), a
 * place in the tool's memory, where its files' entries begin and end in the header, its number of files and of
 * folders directly in it (a folder of no files: its two places equal, anywhere); the first is the root (its name empty),
 * and each folder's folders follow it in pre-order. Then
 * the FILES, 16 bytes each: where its name is, where its bytes begin in the decoded stream, and its size twice. Then the
 * names (NUL-terminated) and, up to H, bytes nothing reads (the tool's memory again). The stream at H is EA's RefPack
 * with a head of its own: 0x15 0xFB, then the decoded size in 4 bytes (big-endian), then RefPack's opcodes: what
 * RefPack writes as 0x90 0xFB (4-byte sizes, no compressed size).
 *
 * CONTENT: the decoded stream (every file's bytes back to back, as the stream holds them). MEMBERS: every file, as
 * "<folder>/…/<name>" (arcnames.h), VG_IN_CONTENT at its bytes. RECORD: the stream read as RefPack (pview.h: its head
 * byte 0x15 seen as 0x90) and kept as segs.h keeps it (the header RAW, the stream REFPACKM: the LZ model's body, a few
 * percent of the opcodes, or REFPACK, its opcodes; a stream that does not decode exactly is RAW, its decoded bytes still
 * the content), then pview.h's trailer (magic "VGCCDP1\0") naming the one patch.
 *
 * VERSION 2 (arc-refpack, 12-28; record layout CCD/2: segs.h's record with magic "VGCCDS2\0" inside pview.h's trailer
 * "VGCCDP2\0"): NO FALLBACK. The stream is made again exactly by one of refpackx.h's RefPack encoders (Quidditch
 * World Cup's tool: RPX_EAC16, a 16 KiB window; all 502 real .ccd files), segs.h's REFPACKX (the variant byte and the
 * head), or the file is refused. Version 1 had no exact path to carry (its opcodes and model bodies are what
 * version 2 drops).
 *
 * Recognised: "FKNL", version 2, a header inside the file whose stream fills the rest of it, and the stream's head
 * (0x15 0xFB and the decoded size the header gives). A listing is refused unless every folder and file entry is inside
 * the header, every folder's files are entries of the file table (none taken twice), the folders' pre-order uses them
 * all, every name ends inside the header and every file's bytes are inside the decoded stream with its two sizes equal.
 */
#include "arcnames.h"
#include "pview.h"
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEAD_MAX (64u << 20)     /* a header (folders, files, names) of at most this many bytes */
#define DEPTH_MAX 256u           /* folders inside folders */

static const unsigned char MAGIC_SEGS[8] = { 'V', 'G', 'C', 'C', 'D', 'S', '1', 0 };
static const unsigned char MAGIC[8] = { 'V', 'G', 'C', 'C', 'D', 'P', '1', 0 };
static const unsigned char MAGIC_SEGS2[8] = { 'V', 'G', 'C', 'C', 'D', 'S', '2', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'C', 'C', 'D', 'P', '2', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct ccdhead {
    uint32_t hsize, total, nfiles, ndirs;
} ccdhead;

/* the fixed header and the stream's head. 1: a CCD; 0: not */
static int head(const vg_reader *c, ccdhead *h)
{
    unsigned char b[32], s[6];
    if (c->size < 32 || c->read(c->ctx, 0, b, 32) != VG_OK || memcmp(b, "FKNL", 4) != 0 || rd32(b + 4) != 2) return 0;
    h->hsize = rd32(b + 8);
    h->total = rd32(b + 12);
    h->nfiles = rd32(b + 20);
    h->ndirs = rd32(b + 24);
    if (h->hsize < 32 || h->hsize > HEAD_MAX || (uint64_t)h->hsize + rd32(b + 16) != c->size || c->size - h->hsize < 7) return 0;
    if (h->ndirs == 0 || h->nfiles > VG_MAX_MEMBERS || h->ndirs > VG_MAX_MEMBERS) return 0;
    if (32ull + 24ull * h->ndirs + 16ull * h->nfiles > h->hsize) return 0;
    if (c->read(c->ctx, h->hsize, s, 6) != VG_OK || s[0] != 0x15 || s[1] != 0xFB || be32(s + 2) != h->total) return 0;
    return 1;
}

static int ccd_recognise(const vg_reader *c)
{
    ccdhead h;
    return head(c, &h);
}

/* a name at `at` of the header: its length (to its NUL), or -1 when it does not end inside */
static long name_len(const unsigned char *hd, uint32_t hn, uint32_t at)
{
    if (at >= hn) return -1;
    const unsigned char *z = memchr(hd + at, 0, hn - at);
    return z ? (long)(z - (hd + at)) : -1;
}

static int ccd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ccdhead h;
    if (!head(c, &h)) { seterr(err, errlen, "ccd: not an EA link file (\"FKNL\" version 2 and its RefPack stream)"); return VG_ERR; }
    unsigned char *hd = malloc(h.hsize);
    vgarc_entry *e = calloc(h.nfiles ? h.nfiles : 1, sizeof *e);
    unsigned char *used = calloc(h.nfiles ? h.nfiles : 1, 1);
    char **dpath = calloc(h.ndirs, sizeof *dpath);
    uint32_t *stack = malloc(sizeof(uint32_t) * (DEPTH_MAX + 1)), *left = malloc(sizeof(uint32_t) * (DEPTH_MAX + 1));
    char **fpath = calloc(h.nfiles ? h.nfiles : 1, sizeof *fpath);
    int rc = VG_ERR;
    if (!hd || !e || !used || !dpath || !stack || !left || !fpath) { seterr(err, errlen, "ccd: out of memory"); goto done; }
    if (c->read(c->ctx, 0, hd, h.hsize) != VG_OK) { seterr(err, errlen, "ccd: its header does not read"); goto done; }
    const uint32_t ftab = 32u + 24u * h.ndirs, fend = ftab + 16u * h.nfiles;
    /* the folders in pre-order: a stack of the folders still taking folders, and how many each still takes */
    uint32_t depth = 0, placed = 0;
    for (uint32_t d = 0; d < h.ndirs; ++d) {
        const unsigned char *r = hd + 32u + 24u * d;
        const uint32_t nm = rd32(r), fa = rd32(r + 8), fe = rd32(r + 12), nf = rd32(r + 16), ns = rd32(r + 20);
        const long nl = name_len(hd, h.hsize, nm);
        if (nl < 0) { seterr(err, errlen, "ccd: a folder's name is not in the header"); goto done; }
        if (nf ? (fa < ftab || fa > fend || (fa - ftab) % 16 || nf > (fend - fa) / 16 || fe != fa + 16u * nf) : fe != fa) {
            seterr(err, errlen, "ccd: a folder's files are not entries of the file table");
            goto done;
        }
        if (ns > h.ndirs) { seterr(err, errlen, "ccd: a folder holds more folders than there are"); goto done; }
        /* its parent: the folder on top of the stack (the root has none) */
        const char *pp = "";
        if (d == 0) { if (nl != 0) { seterr(err, errlen, "ccd: the root folder has a name"); goto done; } }
        else {
            while (depth && left[depth - 1] == 0) --depth;
            if (!depth) { seterr(err, errlen, "ccd: a folder no folder holds"); goto done; }
            --left[depth - 1];
            pp = dpath[stack[depth - 1]];
        }
        const size_t pl = strlen(pp);
        dpath[d] = malloc(pl + (size_t)nl + 2);
        if (!dpath[d]) { seterr(err, errlen, "ccd: out of memory"); goto done; }
        if (d == 0) dpath[d][0] = 0;
        else if (pl) { memcpy(dpath[d], pp, pl); dpath[d][pl] = '/'; memcpy(dpath[d] + pl + 1, hd + nm, (size_t)nl); dpath[d][pl + 1 + nl] = 0; }
        else { memcpy(dpath[d], hd + nm, (size_t)nl); dpath[d][nl] = 0; }
        if (ns) {
            if (depth >= DEPTH_MAX) { seterr(err, errlen, "ccd: folders nested too deep"); goto done; }
            stack[depth] = d;
            left[depth++] = ns;
        }
        for (uint32_t k = 0; k < nf; ++k) {
            const uint32_t i = (fa - ftab) / 16 + k;
            if (used[i]) { seterr(err, errlen, "ccd: a file entry two folders take"); goto done; }
            used[i] = 1;
            ++placed;
            const unsigned char *f = hd + ftab + 16u * i;
            const uint32_t fn_at = rd32(f), off = rd32(f + 4), sz = rd32(f + 8);
            const long fl = name_len(hd, h.hsize, fn_at);
            if (fl < 0) { seterr(err, errlen, "ccd: a file's name is not in the header"); goto done; }
            if (rd32(f + 12) != sz || off > h.total || sz > h.total - off) { seterr(err, errlen, "ccd: a file's bytes are not in the stream"); goto done; }
            const size_t dl = strlen(dpath[d]);
            fpath[i] = malloc(dl + (size_t)fl + 2);
            if (!fpath[i]) { seterr(err, errlen, "ccd: out of memory"); goto done; }
            if (dl) { memcpy(fpath[i], dpath[d], dl); fpath[i][dl] = '/'; memcpy(fpath[i] + dl + 1, hd + fn_at, (size_t)fl); fpath[i][dl + 1 + fl] = 0; }
            else { memcpy(fpath[i], hd + fn_at, (size_t)fl); fpath[i][fl] = 0; }
            e[i].name = (const unsigned char *)fpath[i];
            e[i].name_n = strlen(fpath[i]);
            e[i].at = sz ? off : 0;
            e[i].n = sz;
        }
    }
    while (depth && left[depth - 1] == 0) --depth;
    if (depth || placed != h.nfiles) { seterr(err, errlen, "ccd: the folders do not take every file and folder they name"); goto done; }
    rc = vgarc_emit(e, h.nfiles, 0, VG_IN_CONTENT, "ccd", fn, user, err, errlen);
done:
    if (dpath) for (uint32_t d = 0; d < h.ndirs; ++d) free(dpath[d]);
    if (fpath) for (uint32_t i = 0; i < h.nfiles; ++i) free(fpath[i]);
    free(dpath);
    free(fpath);
    free(stack);
    free(left);
    free(used);
    free(e);
    free(hd);
    return rc;
}

static int count_member(void *user, const vg_member *m) { (void)m; ++*(uint64_t *)user; return VG_OK; }

static int ccd_decode_v(const vg_reader *c, int ver, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    ccdhead h;
    uint64_t nm = 0;
    if (ccd_list(c, count_member, &nm, err, errlen) != VG_OK || !head(c, &h)) return VG_ERR;
    vgpv_patch p;
    memset(&p, 0, sizeof p);
    p.at = h.hsize;
    p.n = 1;
    p.was[0] = 0x15;
    p.now[0] = 0x90;   /* RefPack's own head for 4-byte sizes and no compressed size */
    vgpv_view v;
    if (vgpv_init(&v, c, &p, 1) != 0) { seterr(err, errlen, "ccd: its stream's head does not read"); return VG_ERR; }
    vgsc_build *b = vgsc_begin(&v.r, content, record, "ccd");
    if (!b || (ver >= 2 ? vgsc_exact(b) : vgsc_model(b)) != VG_OK) { vgsc_free(b); seterr(err, errlen, "ccd: out of memory"); return VG_ERR; }
    int rc = vgsc_raw(b, 0, h.hsize, err, errlen);
    if (rc == VG_OK) rc = vgsc_refpack(b, h.hsize, c->size - h.hsize, h.total, err, errlen);
    if (rc == VG_OK) rc = vgsc_end(b, ver >= 2 ? MAGIC_SEGS2 : MAGIC_SEGS, NULL, err, errlen);
    vgsc_free(b);
    if (rc == VG_OK && vgpv_put(record, ver >= 2 ? MAGIC2 : MAGIC, &p, 1) != VG_OK) { seterr(err, errlen, "ccd: a writer failed"); rc = VG_ERR; }
    return rc;
}
static int ccd_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ccd_decode_v(c, 1, content, record, err, errlen); }
static int ccd2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return ccd_decode_v(c, 2, content, record, err, errlen); }

static uint64_t segs_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC_SEGS, "ccd", err, errlen);
}
static void *segs_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC_SEGS, "ccd", err, errlen);
}
static const vgpv_inner INNER = { segs_size, segs_open, vgsc_read, vgsc_close };
static uint64_t segs2_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC_SEGS2, "ccd", err, errlen);
}
static void *segs2_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC_SEGS2, "ccd", err, errlen);
}
static const vgpv_inner INNER2 = { segs2_size, segs2_open, vgsc_read, vgsc_close };
static uint64_t ccd2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgpv_encoded_size(&INNER2, MAGIC2, "ccd", content, record, err, errlen);
}
static void *ccd2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgpv_encoder_open(&INNER2, MAGIC2, "ccd", content, record, err, errlen);
}

static uint64_t ccd_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgpv_encoded_size(&INNER, MAGIC, "ccd", content, record, err, errlen);
}
static void *ccd_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgpv_encoder_open(&INNER, MAGIC, "ccd", content, record, err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t ccd_record_kept(const vg_reader *record);
static uint64_t ccd2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_ccd = {
    VG_PLUGIN_ABI,
    "CCD",
    1,
    "EA UK link file (.ccd, \"FKNL\": Harry Potter: Quidditch World Cup): one RefPack stream of its files, kept as its opcodes",
    ccd_recognise,
    ccd_list,
    ccd_decode,
    ccd_encoded_size,
    ccd_encoder_open,
    vgpv_encode,
    vgpv_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ccd_record_kept
};

const vg_plugin vg_plugin_ccd2 = {
    VG_PLUGIN_ABI,
    "CCD",
    2,
    "EA UK link file (.ccd, \"FKNL\": Harry Potter: Quidditch World Cup): one RefPack stream of its files, made again exactly by EA's RefPack encoder (else refused); record CCD/2",
    ccd_recognise,
    ccd_list,
    ccd2_decode,
    ccd2_encoded_size,
    ccd2_encoder_open,
    vgpv_encode,
    vgpv_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ccd2_record_kept
};

/* ---- record_kept (vgplugin.h): the head patch is layout; the inner record is segs.h's (its RefPack ops or model body
 * kept) ---- */
static uint64_t ccd_inner_kept(const vg_reader *inner) { return vgsc_record_kept(inner, MAGIC_SEGS); }
static uint64_t ccd_record_kept(const vg_reader *record) { return vgpv_record_kept(MAGIC, record, ccd_inner_kept); }
static uint64_t ccd2_inner_kept(const vg_reader *inner) { return vgsc_record_kept(inner, MAGIC_SEGS2); }
static uint64_t ccd2_record_kept(const vg_reader *record) { return vgpv_record_kept(MAGIC2, record, ccd2_inner_kept); }
