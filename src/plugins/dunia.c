/* dunia.c - the DUNIA format plugin, versions 1 and 2 (vgplugin.h): Far Cry 2's "big files", a .dat of files whose index is the
 * .fat beside it (Data_Win32/common.dat, patch.dat, sound*.dat, shadersobj.dat, worlds/worlds*.dat, the DLC's .dat).
 * Segments, record and listing: segrec.h.
 *
 * SIDE INPUT 1: the .fat of the same name.
 *
 * THE INDEX (little-endian): "FAT2" (46 41 54 32 as a 32-bit word), the version (5), a flags word (0x301, 0 for
 * sound.fat), the entry count N; N entries of 16 bytes (sorted by name hash): the name's 32-bit hash; a word: the decoded
 * size in its upper 30 bits and the scheme in its low 2 (0 stored, 1 LZO1X); a word: the stored size in its low 30 bits
 * and bits 0 and 1 of the offset in its top 2; a word: the offset's bits 2 to 33. Then a 32-bit 0. The files' names are
 * not in the archive (only their hashes).
 *
 * THE DATA. Each file's stored bytes at its offset: as they are (scheme 0; its decoded size 0 or the stored one), or one
 * LZO1X stream to exactly its stored size (scheme 1, decoding to its decoded size). In every real one the files lie back
 * to back from 0 to the end; a gap would be kept raw.
 *
 * RECORD LAYOUT DUNIA/1 (segrec.h, trailer magic VGDUNIA1). SEGMENTS: a stored file SR_STORED; an LZO1X file of kind
 * LZO1XM (its record the LZ model's body, lzmodel.h) when the model makes the stream and is smaller than its ops, else
 * kind LZO1X (its ops, lztok.h); a stream no generator makes again SR_KEEP; gaps RAW. The .fat is never in the record.
 * CONTENT: the files' decoded bytes in the .dat's order. MEMBERS: every file, named by its hash as 8 lowercase hex digits,
 * at its decoded bytes. Arguments are 0. No compressor is vendored (LZO is GPL).
 *
 * Recognised: never by its bytes alone (arc-recognise, 12-22: the .dat has no header, its first file is stored or LZO1X,
 * so "any file of one byte or more" took every file every probe saw, 175,000 items of the census among them); the
 * converter offers it the files named *.dat with a *.fat of the same name beside them (GOWPAK's and WOLFVGA's way). A
 * listing needs the .fat: refused unless it is a version 5 FAT2 whose files lie inside the .dat without overlapping and
 * the last ends at the .dat's end; what it lists and decodes is unchanged, so the version stays. Schemes 2 and 3 (another codec in later
 * Dunia games) are refused: none is in Far Cry 2.
 *
 * VERSION 2 (arc-ubixbox, 12-24): every archive version 1 takes, listed and decoded exactly as version 1 (the same
 * content and record), and the big files of Far Cry Instincts (Xbox), the Dunia engine's forerunner: common.dat,
 * DVDsound.dat (the sound banks), HDsound.dat, farcryed.dat, lua.dat, weaponpack.dat, liveupdate.dat and every
 * levels/<level>/<level>.dat, each with its .fat. Their index is "DAT2" (44 41 54 32), the entry count N, then N entries
 * of 12 bytes (sorted by name hash): the file's offset in the .dat, its size, its name's 32-bit hash; nothing after them.
 * Every file is stored (in every real one the files lie back to back from 0 to the end, no gap). It writes record
 * layout DUNIA/1 (the stored files are SR_STORED segments), so the DUNIA/1 capability closes its records; members are
 * named by hash as version 1's.
 *
 * VERSION 3 (arc-lzoexact, 12-28; the no fallback ruling): every archive version 2 takes, with no fallback. Far Cry 2's
 * LZO1X files were made by LZO 1.08's lzo1x_1 (found with LZO's releases run as black boxes, lzo1x1.h), which lzo1x1.c
 * makes again exactly: an LZO1X file is the coded kind L1 with NO record bytes (its stream is lzo1x1_compress of its
 * decoded bytes). Version 2's exact paths are all kept: stored files (SR_STORED), gaps (RAW), Far Cry Instincts' DAT2
 * index. Version 2's model, ops and kept streams are gone: an LZO1X file lzo1x_1 does not make exactly, or one with
 * bytes after its stream's end, REFUSES the archive (a gap, never kept bytes). RECORD LAYOUT DUNIA/3 (segrec.h, trailer
 * magic VGDUNIA3): segments SR_RAW, SR_STORED and L1 (3, arg 0, r_n 0); its encoder refuses a record holding an SR_KEEP
 * segment. Versions 1 and 2 are unchanged and keep reading their own records (DUNIA/1); version 3 reads only DUNIA/3.
 */
#include "lzmodel.h"
#include "lzo1x1.h"
#include "lztok.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { K_LZO1X = SR_CODED, K_LZO1XM = SR_CODED + 1 };
#define FAT_MAX (64u << 20)

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct dent { uint64_t off, cs, us, content_at; uint32_t hash, idx; unsigned scheme; } dent;
typedef struct darc { dent *e; size_t ne; uint64_t content; } darc;

static void dfree(darc *a) { free(a->e); memset(a, 0, sizeof *a); }

static int by_off(const void *x, const void *y)
{
    const dent *a = x, *b = y;
    if (a->off != b->off) return a->off < b->off ? -1 : 1;
    return a->idx < b->idx ? -1 : a->idx > b->idx;   /* (empty files may share an offset: the index's order) */
}

/* reads the .fat; the entries sorted by offset, their content places set; refuses overlaps and files past the .dat */
static int dopen_dat2(darc *a, const vg_reader *c, const vg_reader *fat, char *err, size_t errlen);
static int dplace(darc *a, const vg_reader *c, char *err, size_t errlen);

static int dopen(darc *a, const vg_reader *c, const vg_reader *fat, int version, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[16];
    if (version >= 2 && fat->size >= 8 && sr_rd(fat, 0, h, 4) == VG_OK && !memcmp(h, "DAT2", 4)) return dopen_dat2(a, c, fat, err, errlen);
    if (fat->size < 16 || fat->size > FAT_MAX || sr_rd(fat, 0, h, 16) != VG_OK || rd32(h) != 0x46415432u || rd32(h + 4) != 5) {
        sr_seterr(err, errlen, "dunia: the side input is not a version 5 .fat (\"FAT2\")"); return VG_ERR;
    }
    uint64_t n = rd32(h + 12);
    if (n > VG_MAX_MEMBERS || n > (fat->size - 16) / 16) { sr_seterr(err, errlen, "dunia: the .fat's count runs past it"); return VG_ERR; }
    unsigned char *t = malloc(n ? 16 * (size_t)n : 1);
    a->e = calloc(n ? (size_t)n : 1, sizeof *a->e);
    if (!t || !a->e) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: out of memory"); return VG_ERR; }
    if (n && sr_rd(fat, 16, t, 16 * (size_t)n) != VG_OK) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: the .fat does not read"); return VG_ERR; }
    for (size_t i = 0; i < n; ++i) {
        const unsigned char *q = t + 16 * i;
        dent *e = &a->e[i];
        uint32_t b = rd32(q + 4), cw = rd32(q + 8), d = rd32(q + 12);
        e->hash = rd32(q);
        e->idx = (uint32_t)i;
        e->scheme = b & 3;
        e->cs = cw & 0x3FFFFFFFu;
        e->off = (uint64_t)d << 2 | cw >> 30;
        e->us = e->scheme ? b >> 2 : e->cs;
        if (e->scheme == 0 && (b >> 2) != 0 && (b >> 2) != e->cs) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: stored file %08x states another decoded size", e->hash); return VG_ERR; }
        if (e->scheme > 1) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: file %08x of scheme %u (only stored and LZO1X are read)", e->hash, e->scheme); return VG_ERR; }
        if (e->off > c->size || e->cs > c->size - e->off) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: file %08x lies past the .dat's end", e->hash); return VG_ERR; }
    }
    free(t);
    a->ne = (size_t)n;
    return dplace(a, c, err, errlen);
}

/* sorts the entries by offset and sets their content places; refuses overlaps and a last file not at the .dat's end */
static int dplace(darc *a, const vg_reader *c, char *err, size_t errlen)
{
    qsort(a->e, a->ne, sizeof *a->e, by_off);
    uint64_t end = 0, cat = 0;
    for (size_t i = 0; i < a->ne; ++i) {
        dent *e = &a->e[i];
        if (e->cs && e->off < end) { sr_seterr(err, errlen, "dunia: file %08x overlaps the one before it", e->hash); dfree(a); return VG_ERR; }
        if (e->cs) end = e->off + e->cs;
        e->content_at = cat;
        cat += e->us;
    }
    if (end != c->size) { dfree(a); sr_seterr(err, errlen, "dunia: the .fat's files end at %llu, not at the .dat's end", (unsigned long long)end); return VG_ERR; }
    a->content = cat;
    return VG_OK;
}

/* Far Cry Instincts' "DAT2" index: entries (offset, size, hash), every file stored */
static int dopen_dat2(darc *a, const vg_reader *c, const vg_reader *fat, char *err, size_t errlen)
{
    unsigned char h[8];
    if (fat->size > FAT_MAX || sr_rd(fat, 0, h, 8) != VG_OK) { sr_seterr(err, errlen, "dunia: the .fat does not read"); return VG_ERR; }
    const uint64_t n = rd32(h + 4);
    if (n > VG_MAX_MEMBERS || fat->size != 8 + 12 * n) { sr_seterr(err, errlen, "dunia: the DAT2 index's %llu entries do not fill it", (unsigned long long)n); return VG_ERR; }
    unsigned char *t = malloc(n ? 12 * (size_t)n : 1);
    a->e = calloc(n ? (size_t)n : 1, sizeof *a->e);
    if (!t || !a->e) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: out of memory"); return VG_ERR; }
    if (n && sr_rd(fat, 8, t, 12 * (size_t)n) != VG_OK) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: the .fat does not read"); return VG_ERR; }
    for (size_t i = 0; i < n; ++i) {
        const unsigned char *q = t + 12 * i;
        dent *e = &a->e[i];
        e->off = rd32(q);
        e->cs = e->us = rd32(q + 4);
        e->hash = rd32(q + 8);
        e->idx = (uint32_t)i;
        e->scheme = 0;
        if (e->off > c->size || e->cs > c->size - e->off) { free(t); dfree(a); sr_seterr(err, errlen, "dunia: file %08x lies past the .dat's end", e->hash); return VG_ERR; }
    }
    free(t);
    a->ne = (size_t)n;
    return dplace(a, c, err, errlen);
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = (s->kind == K_LZO1X || s->kind == K_LZO1XM) && s->arg == 0 && s->n <= SR_MAX_SEG && s->c_n <= SR_MAX_SEG && s->r_n <= SR_MAX_SEG;
    if (!ok) sr_seterr(err, errlen, "dunia: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    char e2[160];
    if (s->kind == K_LZO1XM) {
        if (lzm_build(state, LZM_LZO1X, rec, (size_t)s->r_n, content, 0, s->c_n, out, (size_t)s->n, e2, sizeof e2)) {
            sr_seterr(err, errlen, "dunia: an LZO1X file's model does not make it (%s)", e2); return VG_ERR;
        }
    } else if (lzt_lzo1x_build(rec, (size_t)s->r_n, content, s->c_n, out, (size_t)s->n)) {
        sr_seterr(err, errlen, "dunia: an LZO1X file's ops do not make it"); return VG_ERR;
    }
    return VG_OK;
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head; (void)head_n;
    lzm_ctx *x = lzm_ctx_new();
    if (!x) sr_seterr(err, errlen, "dunia: out of memory");
    return x;
}

static void g_free(void *state) { lzm_ctx_free(state); }

static const sr_plugin SP = { "dunia", { 'V', 'G', 'D', 'U', 'N', 'I', 'A', '1' }, 2, gen, g_new, g_free, g_check };

/* DUNIA/3: kind L1, an LZO1X file as lzo1x_1 (LZO 1.08) makes it, no record bytes */
enum { K_L1 = SR_CODED };
static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind == K_L1 && s->arg == 0 && s->r_n == 0 && s->n <= SR_MAX_SEG && s->c_n <= SR_MAX_SEG;
    if (!ok) sr_seterr(err, errlen, "dunia: a segment's sizes do not fit its kind");
    return ok ? VG_OK : VG_ERR;
}
static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec;
    size_t cap = LZO1X1_BOUND(s->c_n);
    unsigned char *t = malloc(cap);
    if (!t) { sr_seterr(err, errlen, "dunia: out of memory"); return VG_ERR; }
    size_t k = lzo1x1_compress(content, (size_t)s->c_n, t, cap);
    int ok = k == s->n;
    if (ok) memcpy(out, t, k);
    free(t);
    if (!ok) { sr_seterr(err, errlen, "dunia: an LZO1X file's lzo1x_1 stream is not its size"); return VG_ERR; }
    return VG_OK;
}
static const sr_plugin SP3 = { "dunia", { 'V', 'G', 'D', 'U', 'N', 'I', 'A', '3' }, 1, gen3, NULL, NULL, g3_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int dunia_recognise(const vg_reader *c) { (void)c; return 0; }   /* (never by its bytes alone: see the top) */

static int list_v(const vg_reader *c, const vg_reader *sides, int version, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    darc a;
    if (dopen(&a, c, &sides[0], version, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "dunia: out of memory"); goto done; }
    for (size_t i = 0; i < a.ne; ++i) {
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%08x", a.e[i].hash);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, a.e[i].content_at, a.e[i].us, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    dfree(&a);
    return rc;
}

static int decode_v(const vg_reader *c, const vg_reader *sides, int version, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    darc a;
    if (dopen(&a, c, &sides[0], version, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nsto = 0, nx = 0, nxm = 0, nkeep = 0, maxs = 1, maxd = 1;
    for (size_t i = 0; i < a.ne; ++i)
        if (a.e[i].scheme) {
            if (a.e[i].cs > maxs) maxs = a.e[i].cs;
            if (a.e[i].us > maxd) maxd = a.e[i].us;
        }
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    mem.trust = 1;   /* each body is checked as its segment (sr_check) */
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (maxs > SR_MAX_SEG || maxd > SR_MAX_SEG) { sr_seterr(err, errlen, "dunia: an LZO1X file larger than a segment"); goto done; }
    src = malloc((size_t)maxs); dec = malloc((size_t)maxd); ops = malloc((size_t)maxs + 8);
    if (!src || !dec || !ops) { sr_seterr(err, errlen, "dunia: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.ne; ++i) {
        const dent *e = &a.e[i];
        if (!e->cs) continue;   /* (an empty file: no bytes of the .dat) */
        if (e->off > pos && sr_raw(b, c, pos, e->off - pos, err, errlen) != VG_OK) goto done;
        pos = e->off + e->cs;
        if (e->scheme == 0) {
            if (sr_stored(b, c, e->off, e->cs, err, errlen) != VG_OK) goto done;
            ++nsto;
            continue;
        }
        size_t on = 0, used = 0;
        uint64_t got = 0;
        char e2[256] = "";
        if (sr_rd(c, e->off, src, (size_t)e->cs) != VG_OK) { sr_seterr(err, errlen, "dunia: the .dat does not read"); goto done; }
        if (lzt_lzo1x_split(src, (size_t)e->cs, dec, 0, e->us, ops, &on, &got, &used, e2, sizeof e2) || got != e->us) {
            sr_seterr(err, errlen, "dunia: file %08x does not decode to its %llu bytes %s", e->hash, (unsigned long long)e->us, e2); goto done;
        }
        int r = 0;
        if (used == e->cs) {
            unsigned char *body = NULL;
            size_t nbody = 0;
            int m = lzm_make(sr_build_state(b), LZM_LZO1X, ops, on, dec, 0, e->us, &mem, &body, &nbody, e2, sizeof e2);
            if (m < 0) { sr_seterr(err, errlen, "dunia: out of memory"); goto done; }
            if (m && nbody < on) {
                r = sr_check(b, sr_build_count(b), K_LZO1XM, 0, src, e->cs, dec, e->us, body, nbody, err, errlen);
                if (r > 0 && sr_put(b, K_LZO1XM, 0, e->cs, dec, e->us, body, nbody, err, errlen) != VG_OK) r = -1;
                if (r > 0) ++nxm;
            }
            free(body);
            if (r < 0) goto done;
            if (!r) {
                r = sr_check(b, sr_build_count(b), K_LZO1X, 0, src, e->cs, dec, e->us, ops, on, err, errlen);
                if (r < 0) goto done;
                if (r && sr_put(b, K_LZO1X, 0, e->cs, dec, e->us, ops, on, err, errlen) != VG_OK) goto done;
                if (r) ++nx;
            }
        }
        if (!r) {   /* (bytes after the stream's end, or a stream no generator makes again: kept) */
            if (sr_keep(b, src, e->cs, dec, e->us, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "dunia: %llu stored files, %llu LZO1X by the model, %llu LZO1X by ops, %llu kept", (unsigned long long)nsto,
                  (unsigned long long)nxm, (unsigned long long)nx, (unsigned long long)nkeep);
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    dfree(&a);
    return rc;
}

/* version 3: stored files, gaps and lzo1x_1 streams only; anything else refuses */
static int decode3(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    darc a;
    if (dopen(&a, c, &sides[0], 2, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nsto = 0, nl1 = 0, maxs = 1, maxd = 1;
    for (size_t i = 0; i < a.ne; ++i)
        if (a.e[i].scheme) {
            if (a.e[i].cs > maxs) maxs = a.e[i].cs;
            if (a.e[i].us > maxd) maxd = a.e[i].us;
        }
    unsigned char *src = NULL, *dec = NULL, *ops = NULL;
    sr_build *b = sr_build_new(&SP3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (maxs > SR_MAX_SEG || maxd > SR_MAX_SEG) { sr_seterr(err, errlen, "dunia: an LZO1X file larger than a segment"); goto done; }
    src = malloc((size_t)maxs); dec = malloc((size_t)maxd); ops = malloc((size_t)maxs + 8);
    if (!src || !dec || !ops) { sr_seterr(err, errlen, "dunia: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < a.ne; ++i) {
        const dent *e = &a.e[i];
        if (!e->cs) continue;
        if (e->off > pos && sr_raw(b, c, pos, e->off - pos, err, errlen) != VG_OK) goto done;
        pos = e->off + e->cs;
        if (e->scheme == 0) {
            if (sr_stored(b, c, e->off, e->cs, err, errlen) != VG_OK) goto done;
            ++nsto;
            continue;
        }
        size_t on = 0, used = 0;
        uint64_t got = 0;
        char e2[256] = "";
        if (sr_rd(c, e->off, src, (size_t)e->cs) != VG_OK) { sr_seterr(err, errlen, "dunia: the .dat does not read"); goto done; }
        if (lzt_lzo1x_split(src, (size_t)e->cs, dec, 0, e->us, ops, &on, &got, &used, e2, sizeof e2) || got != e->us) {
            sr_seterr(err, errlen, "dunia: file %08x does not decode to its %llu bytes %s", e->hash, (unsigned long long)e->us, e2); goto done;
        }
        int r = used == e->cs ? sr_check(b, sr_build_count(b), K_L1, 0, src, e->cs, dec, e->us, NULL, 0, err, errlen) : 0;
        if (r < 0) goto done;
        if (!r) {
            sr_seterr(err, errlen, "dunia: file %08x is an LZO1X stream lzo1x_1 (LZO 1.08) does not make exactly (a gap: version 3 keeps no stream)", e->hash);
            goto done;
        }
        if (sr_put(b, K_L1, 0, e->cs, dec, e->us, NULL, 0, err, errlen) != VG_OK) goto done;
        ++nl1;
    }
    if (pos < c->size && sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "dunia: %llu stored files, %llu LZO1X by lzo1x_1", (unsigned long long)nsto, (unsigned long long)nl1);
done:
    sr_build_free(b);
    free(src); free(dec); free(ops);
    dfree(&a);
    return rc;
}

static int dunia_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, sides, 1, fn, user, err, errlen); }
static int dunia_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, sides, 1, content, record, err, errlen); }
static int dunia2_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, sides, 2, fn, user, err, errlen); }
static int dunia2_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, sides, 2, content, record, err, errlen); }

static uint64_t dunia_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;   /* (the record has all the encoder reads) */
    return sr_encoded_size(&SP, content, record, err, errlen);
}

static void *dunia_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_enc_open(&SP, content, record, err, errlen);
}

static uint64_t dunia3_encoded_size(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return sr_encoded_size(&SP3, content, record, err, errlen);
}

static void *dunia3_encoder_open(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    sr_enc *e = sr_enc_open(&SP3, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "dunia: a DUNIA/3 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}
static int dunia3_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, sides, 2, fn, user, err, errlen); }

static int dunia_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void dunia_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t dunia_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_dunia = {
    VG_PLUGIN_ABI, "DUNIA", 1,
    "Far Cry 2 big file (.dat; side input 1: its .fat): stored files, LZO1X files by the LZ model or their ops",
    dunia_recognise, NULL, NULL, NULL, NULL, dunia_encode, dunia_encoder_close,
    1, dunia_list, dunia_decode, dunia_encoded_size, dunia_encoder_open,
    .record_kept = dunia_record_kept
};

const vg_plugin vg_plugin_dunia2 = {
    VG_PLUGIN_ABI, "DUNIA", 2,
    "Far Cry 2 big file (as version 1) and Far Cry Instincts' (\"DAT2\" index) (.dat; side input 1: its .fat): stored files, "
    "LZO1X files by the LZ model or their ops",
    dunia_recognise, NULL, NULL, NULL, NULL, dunia_encode, dunia_encoder_close,
    1, dunia2_list, dunia2_decode, dunia_encoded_size, dunia_encoder_open,
    .record_kept = dunia_record_kept
};

/* ---- record_kept (vgplugin.h): LZO1X keeps a file's ops, LZO1XM the model's body; SR_KEEP keeps its bytes ---- */
static uint64_t dunia_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t dunia3_record_kept(const vg_reader *record);
const vg_plugin vg_plugin_dunia3 = {
    VG_PLUGIN_ABI, "DUNIA", 3,
    "Far Cry 2 big file and Far Cry Instincts' (.dat; side input 1: its .fat): stored files, LZO1X files made exactly by "
    "lzo1x_1 (LZO 1.08, clean room); no fallback",
    dunia_recognise, NULL, NULL, NULL, NULL, dunia_encode, dunia_encoder_close,
    1, dunia3_list, decode3, dunia3_encoded_size, dunia3_encoder_open,
    .record_kept = dunia3_record_kept
};

/* ---- record_kept (arc-lzo8, 12-28): DUNIA/3's one coded kind, L1, is exact (no record bytes); SR_KEEP, which its
 * encoder refuses, would count its bytes ---- */
static uint64_t dunia3_record_kept(const vg_reader *record) { return sr_record_kept(&SP3, record, 1u << (K_L1 - SR_CODED), NULL); }
