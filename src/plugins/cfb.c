/* cfb.c - the CFB format plugin, version 1: OLE compound files (Microsoft's Compound File Binary format, versions 3
 * and 4): Windows Installer databases, patches and transforms (.msi, .msm, .msp, .mst), Office 97-2003 documents (.doc,
 * .xls, .ppt), Thumbs.db and every other "structured storage" file. Its streams are its members; a Windows Installer
 * package's cabinets (its "Data1.cab"-style streams) are members like any other, which the CAB plugin then decodes.
 *
 * THE FORMAT. A compound file is a HEADER SECTOR (512 bytes in version 3; in version 4 a 4096-byte sector whose first
 * 512 bytes are the header) and then SECTORS of S bytes (512 or 4096: the header's sector shift, 9 or 12), sector i at
 * byte (i + 1) * S. The FAT (file allocation table: one 32-bit entry per sector, the next sector of its chain, or
 * 0xFFFFFFFE "end of chain", 0xFFFFFFFF free, 0xFFFFFFFD a FAT sector, 0xFFFFFFFC a DIFAT sector) is held in sectors
 * the DIFAT names: the header's 109 entries, then a chain of DIFAT sectors (each S/4 - 1 FAT sector numbers and the next
 * DIFAT sector). The DIRECTORY is a chain of sectors of 128-byte entries: a name (UTF-16, at most 31 units), a type (1
 * storage, 2 stream, 5 root), a red-black tree's colour and its left, right and child entries (a storage's children are
 * a tree), a CLSID, state bits, times, a stream's first sector and its size. Streams of at least the header's cutoff
 * (4096) are chains of sectors; smaller ones are chains of 64-byte MINI SECTORS (the MINI FAT, a chain of sectors,
 * links them) inside the MINI STREAM, which is the root entry's stream. Version 3 sizes are their low 32 bits (old
 * writers left the high ones undefined).
 *
 * PARSE (list, decode and the encoder run the same code; the encoder from the record's META, the others from the
 * container): the header sector; the DIFAT sectors (the header's count, along their chain); the FAT sectors (the
 * header's count, in DIFAT order); the directory's chain and the mini FAT's chain, each followed through the FAT to its
 * first number that is not a sector (0xFFFFFFFA or more). Each of these META SECTORS must lie whole in the file and be
 * used once (a container whose meta sectors do not is refused). The tree: from the root (entry 0, type 5) breadth first
 * by storage: a storage's children are the entries its child's tree reaches through left and right (an entry reached
 * again, or a number past the directory, is not followed); a reached storage is a folder; a reached stream is a member
 * when its data reads: the mini stream (the root's chain, its size's sectors, whole in the file, none used before) and
 * then, in entry order, each stream: of the cutoff or more, its size's sectors through the FAT, each in the file (the
 * last one up to the stream's end) and used once; smaller (and not empty), its mini sectors through the mini FAT, each
 * inside the mini stream's size and used once. A stream whose data does not read so is BROKEN: not a member; its
 * sectors are bytes like the free ones (a FALLBACK, counted in the record). A stream of no bytes is an empty member.
 *
 * MEMBERS: every reached storage (a folder) and every member stream, paths by storage: the storage's path, '/', the
 * entry's name. A name is its UTF-16 units up to its stated length or its first NUL; in a Windows Installer file (its
 * root's CLSID is {000C10xx-0000-0000-C000-000000000046}, or a reached name starts with 0x4840) the units 0x3800-0x47FF
 * are two characters of MSI's 64 ("0-9A-Za-z._", the low six bits first), 0x4800-0x483F one, and 0x4840 (a table's
 * mark) is '!'. Then UTF-8, with a control character, '/' and '\' as %XX, a lone surrogate as %uXXXX, an empty name or
 * "." as "%2E" and ".." as "%2E%2E". Among one storage's children (entry order) a path already taken gets "~2", or "~3",
 * the first one free. Every stream is VG_IN_CONTENT.
 *
 * CONTENT: the member streams' bytes, in entry order.
 *
 * RECORD: the OTHER bytes' literals, then META (zlib), then RUNS (varints), then an 80-byte trailer. META is the header
 * sector and the meta sectors in the order the parse reads them, FAT and mini FAT sectors with each entry e below
 * 0xFFFFFFFA stored as (e - (n + 1)) mod 0xFFFFFFFA, n its number in its table (a chain's next sector is the one after:
 * 0), so that zlib keeps a table in a few bytes. The container is laid out again by the parse: each byte is the header
 * or a meta sector's (META), a member stream's (CONTENT), or OTHER: free and unused sectors, the bytes after a stream's
 * end in its last sector or mini sector, unused mini sectors, a broken stream's sectors, a final partial sector's,
 * all in container order. OTHER is stored as RUNS: pairs (literal bytes, zero bytes), the zero runs of 32 bytes or more
 * left out of the literals. TRAILER: "VGCFBRC1", the container's size, the content's size, OTHER's size, the
 * literals' size, META's size and its zlib size, the runs' size, the member streams and the broken streams (32 bits
 * each), and 8 zero bytes.
 *
 * Decode checks itself: the record is read back by the encoder (the parse again, from META alone) and the whole
 * container encoded and compared with the original.
 *
 * Bounds: at most CFB_MAX_SECTORS sectors and VG_MAX_MEMBERS directory entries; every number is checked against the
 * file before it is used; a chain ends at the first sector used before (refused or broken, as above).
 */
#include "vgplugin.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXREG 0xFFFFFFFAu
#define NOSTREAM 0xFFFFFFFFu
#define CFB_MAX_SECTORS (1u << 26)
#define ZRUN 32
#define TRAILER 80
static const unsigned char SIG[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
static const unsigned char MAGIC[8] = { 'V', 'G', 'C', 'F', 'B', 'R', 'C', '1' };

enum { OWN_FREE = 0, OWN_META = 1, OWN_MINI = 2, OWN_TMP = 3, OWN_BASE = 4 };
enum { K_DIFAT = 0, K_FAT = 1, K_DIR = 2, K_MINIFAT = 3 };
enum { SEG_META = 0, SEG_CONTENT = 1, SEG_OTHER = 2 };
enum { ST_NONE = 0, ST_REACHED = 1, ST_MEMBER = 2, ST_BROKEN = 3 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the compound file's structure --------------------------------------------------------------------------------- */

typedef struct centry {
    uint64_t size, cat;          /* cat: where its bytes begin in the content (a member stream) */
    uint32_t left, right, child, start, parent;
    uint8_t type, state;
} centry;

typedef struct seg { uint64_t at, n, src; int kind; } seg;

typedef struct cfb {
    const vg_reader *src;        /* list, decode: the container; NULL: the encoder (meta given, size from the record) */
    uint64_t size, nsec;
    uint32_t S, cutoff, wide;
    unsigned char *meta;         /* the header sector and the meta sectors, raw, in parse order */
    size_t meta_n, meta_cap;     /* meta_cap: the encoder's whole META */
    unsigned char *mkind;        /* per meta sector (decode): its kind; mord: its number in its table */
    uint64_t *mord;
    size_t nmeta, nmeta_cap;
    uint32_t *own, *idx;         /* per sector: its owner (OWN_*, or OWN_BASE + entry) and its number in its chain */
    uint32_t *fat, *mfat;
    uint64_t nfat_e, nmf_e;
    unsigned char *dirb;         /* the directory's bytes */
    size_t dir_n;
    centry *e;
    uint32_t ne;
    uint32_t *order;             /* reached entries but the root, grouped by storage (breadth first), entry order within */
    uint32_t norder;
    uint64_t ms_size, nmini;     /* the mini stream (0 sectors: none, or broken) */
    uint32_t *msec;              /* its sectors */
    uint64_t nmsec;
    uint32_t *mown, *midx;       /* per mini sector: owner entry + 1 (0: none), its number in its chain */
    uint64_t content_size;
    uint32_t nmembers, nbroken;
    int msi;
    seg *segs;
    size_t nsegs, segs_cap;
    uint64_t other_size;
} cfb;

static void cfree(cfb *c)
{
    if (c->src) free(c->meta);   /* the encoder's meta is its own */
    free(c->mkind); free(c->mord); free(c->own); free(c->idx); free(c->fat); free(c->mfat); free(c->dirb); free(c->e);
    free(c->order); free(c->msec); free(c->mown); free(c->midx); free(c->segs);
    memset(c, 0, sizeof *c);
}

/* the FAT's (and mini FAT's) entries as the record keeps them: a chain's next sector is 0 */
static void xform(unsigned char *p, uint32_t S, uint64_t ord, int inverse)
{
    const uint64_t M = MAXREG;
    for (uint32_t k = 0; k < S / 4; ++k) {
        uint32_t w = rd32(p + 4 * k);
        if (w >= MAXREG) continue;
        uint64_t d = (ord * (S / 4) + k + 1) % M;
        wr32(p + 4 * k, (uint32_t)(inverse ? ((uint64_t)w + d) % M : ((uint64_t)w + M - d) % M));
    }
}

/* A meta sector: its S bytes (raw), owned from now on. NULL (err set) when it is past the file's end or used before. */
static unsigned char *fetch(cfb *c, uint64_t sec, int kind, uint64_t ord, char *err, size_t errlen)
{
    uint32_t S = c->S;
    if (sec >= c->nsec || (sec + 2) * S > c->size) { seterr(err, errlen, "cfb: meta sector %llu is past the file's end", (unsigned long long)sec); return NULL; }
    if (c->own[sec] != OWN_FREE) { seterr(err, errlen, "cfb: sector %llu is used twice", (unsigned long long)sec); return NULL; }
    unsigned char *p;
    if (c->src) {
        if (c->meta_n + S > c->meta_cap) {
            size_t cap = c->meta_cap ? c->meta_cap * 2 : 16384;
            while (cap < c->meta_n + S) cap *= 2;
            unsigned char *q = realloc(c->meta, cap);
            if (!q) { seterr(err, errlen, "cfb: out of memory"); return NULL; }
            c->meta = q;
            c->meta_cap = cap;
        }
        if (c->nmeta == c->nmeta_cap) {
            size_t cap = c->nmeta_cap ? c->nmeta_cap * 2 : 256;
            unsigned char *k = realloc(c->mkind, cap);
            if (k) c->mkind = k;
            uint64_t *o = realloc(c->mord, cap * sizeof *o);
            if (o) c->mord = o;
            if (!k || !o) { seterr(err, errlen, "cfb: out of memory"); return NULL; }
            c->nmeta_cap = cap;
        }
        c->mkind[c->nmeta] = (unsigned char)kind;
        c->mord[c->nmeta] = ord;
        p = c->meta + c->meta_n;
        if (rd(c->src, (sec + 1) * S, p, S) != VG_OK) { seterr(err, errlen, "cfb: sector %llu does not read", (unsigned long long)sec); return NULL; }
    } else {
        if (c->meta_n + S > c->meta_cap) { seterr(err, errlen, "cfb: the record's meta sectors end early"); return NULL; }
        p = c->meta + c->meta_n;
        if (kind == K_FAT || kind == K_MINIFAT) xform(p, S, ord, 1);
    }
    c->meta_n += S;
    c->own[sec] = OWN_META;
    c->idx[sec] = (uint32_t)c->nmeta++;
    return p;
}

/* a chain of meta sectors (the directory, the mini FAT) through the FAT, appended to *out */
static int meta_chain(cfb *c, uint32_t s, int kind, uint32_t **table, uint64_t *nwords, unsigned char **bytes, size_t *nbytes,
                      char *err, size_t errlen)
{
    uint32_t S = c->S;
    for (uint64_t k = 0; s < MAXREG; ++k) {
        unsigned char *p = fetch(c, s, kind, k, err, errlen);
        if (!p) return VG_ERR;
        if (table) {
            uint32_t *t = realloc(*table, (size_t)(*nwords + S / 4) * sizeof *t);
            if (!t) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
            *table = t;
            for (uint32_t i = 0; i < S / 4; ++i) t[*nwords + i] = rd32(p + 4 * i);
            *nwords += S / 4;
        } else {
            unsigned char *b = realloc(*bytes, *nbytes + S);
            if (!b) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
            *bytes = b;
            memcpy(b + *nbytes, p, S);
            *nbytes += S;
        }
        if (s >= c->nfat_e) { seterr(err, errlen, "cfb: the FAT does not reach sector %u", s); return VG_ERR; }
        s = c->fat[s];
    }
    return VG_OK;
}

/* the mini stream: the root's chain; 0 when it does not read (every small stream is then broken) */
static int claim_ministream(cfb *c)
{
    const centry *r = &c->e[0];
    uint64_t S = c->S, need = (r->size + S - 1) / S;
    if (!r->size || need > c->nsec) return 0;
    uint32_t *ms = malloc((size_t)need * sizeof *ms);
    if (!ms) return -1;
    uint32_t s = r->start;
    uint64_t k = 0;
    for (; k < need; ++k) {
        if (s >= c->nsec || (s + 2) * S > c->size || c->own[s] != OWN_FREE) break;
        c->own[s] = OWN_TMP;
        ms[k] = s;
        if (k + 1 < need) { if (s >= c->nfat_e) { ++k; break; } s = c->fat[s]; }
    }
    if (k < need || (need && c->own[ms[need - 1]] != OWN_TMP)) {
        for (uint64_t i = 0; i < k && i < need; ++i) if (c->own[ms[i]] == OWN_TMP) c->own[ms[i]] = OWN_FREE;
        free(ms);
        return 0;
    }
    for (k = 0; k < need; ++k) { c->own[ms[k]] = OWN_MINI; c->idx[ms[k]] = (uint32_t)k; }
    c->msec = ms;
    c->nmsec = need;
    c->ms_size = r->size;
    c->nmini = (r->size + 63) / 64;
    c->mown = calloc((size_t)c->nmini, sizeof *c->mown);
    c->midx = calloc((size_t)c->nmini, sizeof *c->midx);
    return c->mown && c->midx ? 1 : -1;
}

/* a big stream's sectors; 1 claimed, 0 broken */
static int claim_big(cfb *c, uint32_t ei)
{
    centry *x = &c->e[ei];
    uint64_t S = c->S, need = (x->size + S - 1) / S;
    if (need > c->nsec) return 0;
    uint32_t s = x->start;
    uint64_t k = 0;
    int ok = 1;
    for (; k < need; ++k) {
        uint64_t len = k + 1 < need ? S : x->size - k * S;
        if (s >= c->nsec || (s + 1) * S + len > c->size || c->own[s] != OWN_FREE) { ok = 0; break; }
        c->own[s] = OWN_TMP;
        c->idx[s] = (uint32_t)k;
        if (k + 1 < need) {
            if (s >= c->nfat_e) { ++k; ok = 0; break; }
            s = c->fat[s];
        }
    }
    /* walk again: mark (claimed) or unmark (broken) the sectors taken */
    uint32_t t = x->start;
    for (uint64_t i = 0; i < k; ++i) {
        c->own[t] = ok ? OWN_BASE + ei : OWN_FREE;
        if (i + 1 < k) t = c->fat[t];
    }
    return ok;
}

/* a small stream's mini sectors; 1 claimed, 0 broken */
static int claim_small(cfb *c, uint32_t ei)
{
    centry *x = &c->e[ei];
    if (!c->nmsec) return 0;
    uint64_t need = (x->size + 63) / 64;
    if (need > c->nmini) return 0;
    uint32_t j = x->start;
    uint64_t k = 0;
    int ok = 1;
    for (; k < need; ++k) {
        uint64_t len = k + 1 < need ? 64 : x->size - k * 64;
        if (j >= c->nmini || (uint64_t)j * 64 + len > c->ms_size || c->mown[j]) { ok = 0; break; }
        c->mown[j] = NOSTREAM;
        c->midx[j] = (uint32_t)k;
        if (k + 1 < need) {
            if (j >= c->nmf_e) { ++k; ok = 0; break; }
            j = c->mfat[j];
        }
    }
    uint32_t t = x->start;
    for (uint64_t i = 0; i < k; ++i) {
        c->mown[t] = ok ? ei + 1 : 0;
        if (i + 1 < k) t = c->mfat[t];
    }
    return ok;
}

static int cmp_u32(const void *x, const void *y)
{
    uint32_t a = *(const uint32_t *)x, b = *(const uint32_t *)y;
    return a < b ? -1 : a > b;
}

static int is_msi_clsid(const unsigned char *p)
{
    static const unsigned char tail[14] = { 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    return memcmp(p + 1, tail, 14) == 0 && p[15] == 0x46;
}

/* the whole parse (see the top of this file) */
static int parse(cfb *c, char *err, size_t errlen)
{
    unsigned char h[512];
    if (c->src) {
        if (c->size < 512 || rd(c->src, 0, h, 512) != VG_OK) { seterr(err, errlen, "cfb: the header does not read"); return VG_ERR; }
    } else {
        if (c->meta_cap < 512) { seterr(err, errlen, "cfb: the record's header is short"); return VG_ERR; }
        memcpy(h, c->meta, 512);
    }
    if (memcmp(h, SIG, 8) != 0) { seterr(err, errlen, "cfb: not a compound file"); return VG_ERR; }
    uint32_t shift = rd16(h + 0x1E), mshift = rd16(h + 0x20);
    if ((shift != 9 && shift != 12) || mshift != 6) { seterr(err, errlen, "cfb: sector shift %u and mini shift %u are not a compound file's", shift, mshift); return VG_ERR; }
    uint32_t S = c->S = 1u << shift;
    c->wide = S != 512;
    if (c->size < S) { seterr(err, errlen, "cfb: the file is shorter than its header sector"); return VG_ERR; }
    c->nsec = (c->size - S + S - 1) / S;
    if (c->nsec > CFB_MAX_SECTORS) { seterr(err, errlen, "cfb: more than %u sectors", CFB_MAX_SECTORS); return VG_ERR; }
    if (c->src) {
        c->meta_cap = S > 16384 ? S : 16384;
        c->meta = malloc(c->meta_cap);
        if (!c->meta) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
        if (rd(c->src, 0, c->meta, S) != VG_OK) { seterr(err, errlen, "cfb: the header sector does not read"); return VG_ERR; }
    } else if (c->meta_cap < S) { seterr(err, errlen, "cfb: the record's header is short"); return VG_ERR; }
    c->meta_n = S;
    c->own = calloc((size_t)(c->nsec ? c->nsec : 1), sizeof *c->own);
    c->idx = calloc((size_t)(c->nsec ? c->nsec : 1), sizeof *c->idx);
    if (!c->own || !c->idx) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
    uint64_t nfat = rd32(h + 0x2C), ndif = rd32(h + 0x48);
    uint32_t dirstart = rd32(h + 0x30), mfstart = rd32(h + 0x3C), difstart = rd32(h + 0x44);
    c->cutoff = rd32(h + 0x38);
    if (nfat > c->nsec || ndif > c->nsec) { seterr(err, errlen, "cfb: the header states more FAT or DIFAT sectors than the file holds"); return VG_ERR; }
    /* the DIFAT: the FAT's sectors */
    uint32_t *fid = malloc((size_t)(nfat ? nfat : 1) * sizeof *fid);
    if (!fid) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
    uint64_t nf = 0;
    for (uint32_t i = 0; i < 109 && nf < nfat; ++i) fid[nf++] = rd32(h + 0x4C + 4 * i);
    uint32_t s = difstart;
    for (uint64_t k = 0; k < ndif; ++k) {
        unsigned char *p = fetch(c, s, K_DIFAT, k, err, errlen);
        if (!p) { free(fid); return VG_ERR; }
        for (uint32_t i = 0; i < S / 4 - 1 && nf < nfat; ++i) fid[nf++] = rd32(p + 4 * i);
        s = rd32(p + S - 4);
    }
    if (nf < nfat) { free(fid); seterr(err, errlen, "cfb: the DIFAT names %llu of %llu FAT sectors", (unsigned long long)nf, (unsigned long long)nfat); return VG_ERR; }
    c->fat = malloc((size_t)(nfat ? nfat * (S / 4) : 1) * sizeof *c->fat);
    if (!c->fat) { free(fid); seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
    for (uint64_t k = 0; k < nfat; ++k) {
        unsigned char *p = fetch(c, fid[k], K_FAT, k, err, errlen);
        if (!p) { free(fid); return VG_ERR; }
        for (uint32_t i = 0; i < S / 4; ++i) c->fat[k * (S / 4) + i] = rd32(p + 4 * i);
    }
    free(fid);
    c->nfat_e = nfat * (S / 4);
    /* the directory and the mini FAT */
    if (dirstart >= MAXREG) { seterr(err, errlen, "cfb: no directory"); return VG_ERR; }
    if (meta_chain(c, dirstart, K_DIR, NULL, NULL, &c->dirb, &c->dir_n, err, errlen) != VG_OK) return VG_ERR;
    if (meta_chain(c, mfstart, K_MINIFAT, &c->mfat, &c->nmf_e, NULL, NULL, err, errlen) != VG_OK) return VG_ERR;
    /* the entries */
    uint64_t ne = c->dir_n / 128;
    if (ne > VG_MAX_MEMBERS) { seterr(err, errlen, "cfb: more than %u directory entries", VG_MAX_MEMBERS); return VG_ERR; }
    c->ne = (uint32_t)ne;
    c->e = calloc((size_t)ne, sizeof *c->e);
    c->order = malloc((size_t)ne * sizeof *c->order);
    uint32_t *stack = malloc((size_t)ne * 3 * sizeof *stack), *queue = malloc((size_t)ne * sizeof *queue);
    if (!c->e || !c->order || !stack || !queue) { free(stack); free(queue); seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
    for (uint32_t i = 0; i < c->ne; ++i) {
        const unsigned char *d = c->dirb + 128 * (size_t)i;
        centry *x = &c->e[i];
        x->type = d[66];
        x->left = rd32(d + 68);
        x->right = rd32(d + 72);
        x->child = rd32(d + 76);
        x->start = rd32(d + 116);
        x->size = c->wide ? rd64(d + 120) : rd32(d + 120);
        x->parent = NOSTREAM;
    }
    if (c->e[0].type != 5) { free(stack); free(queue); seterr(err, errlen, "cfb: the first directory entry is not the root"); return VG_ERR; }
    c->msi = is_msi_clsid(c->dirb + 80);
    /* the tree, breadth first by storage */
    c->e[0].state = ST_REACHED;
    uint32_t qh = 0, qt = 0;
    queue[qt++] = 0;
    c->norder = 0;
    while (qh < qt) {
        uint32_t st = queue[qh++], sp = 0, first = c->norder;
        stack[sp++] = c->e[st].child;
        while (sp) {
            uint32_t i = stack[--sp];
            if (i >= c->ne || c->e[i].state != ST_NONE) continue;
            centry *x = &c->e[i];
            x->state = ST_REACHED;
            x->parent = st;
            c->order[c->norder++] = i;
            stack[sp++] = x->left;
            stack[sp++] = x->right;
            if (x->type == 1) queue[qt++] = i;
            if (x->type == 2 && x->size && rd16(c->dirb + 128 * (size_t)i) == 0x4840) c->msi = 1;
        }
        /* entry order within the storage */
        qsort(c->order + first, c->norder - first, sizeof *c->order, cmp_u32);
    }
    free(stack);
    free(queue);
    /* the mini stream, then every reached stream in entry order */
    int m = claim_ministream(c);
    if (m < 0) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
    uint64_t cat = 0;
    for (uint32_t i = 1; i < c->ne; ++i) {
        centry *x = &c->e[i];
        if (x->state != ST_REACHED || x->type != 2) continue;
        int ok = !x->size ? 1 : x->size >= c->cutoff ? claim_big(c, i) : claim_small(c, i);
        x->state = ok ? ST_MEMBER : ST_BROKEN;
        if (!ok) { c->nbroken++; continue; }
        c->nmembers++;
        x->cat = cat;
        cat += x->size;
    }
    c->content_size = cat;
    return VG_OK;
}

/* ---- the layout: the container as META, CONTENT and OTHER ranges ---------------------------------------------------- */

static int emit(cfb *c, int kind, uint64_t src, uint64_t n)
{
    if (!n) return 0;
    uint64_t at = c->nsegs ? c->segs[c->nsegs - 1].at + c->segs[c->nsegs - 1].n : 0;
    if (kind == SEG_OTHER) { src = c->other_size; c->other_size += n; }
    if (c->nsegs) {
        seg *l = &c->segs[c->nsegs - 1];
        if (l->kind == kind && l->src + l->n == src) { l->n += n; return 0; }
    }
    if (c->nsegs == c->segs_cap) {
        size_t cap = c->segs_cap ? c->segs_cap * 2 : 256;
        seg *q = realloc(c->segs, cap * sizeof *q);
        if (!q) return -1;
        c->segs = q;
        c->segs_cap = cap;
    }
    seg *x = &c->segs[c->nsegs++];
    x->at = at;
    x->n = n;
    x->src = src;
    x->kind = kind;
    return 0;
}

static int layout(cfb *c, char *err, size_t errlen)
{
    uint64_t S = c->S;
    int bad = emit(c, SEG_META, 0, S);
    for (uint64_t sec = 0; sec < c->nsec && !bad; ++sec) {
        uint64_t base = (sec + 1) * S, len = c->size - base < S ? c->size - base : S;
        uint32_t o = c->own[sec];
        if (o == OWN_META) {
            bad |= emit(c, SEG_META, S + (uint64_t)c->idx[sec] * S, len);
        } else if (o >= OWN_BASE) {
            const centry *x = &c->e[o - OWN_BASE];
            uint64_t k = c->idx[sec], avail = x->size - k * S < S ? x->size - k * S : S, n = avail < len ? avail : len;
            bad |= emit(c, SEG_CONTENT, x->cat + k * S, n);
            bad |= emit(c, SEG_OTHER, 0, len - n);
        } else if (o == OWN_MINI) {
            uint64_t per = S / 64;
            for (uint64_t t = 0; t < per && t * 64 < len && !bad; ++t) {
                uint64_t mlen = len - t * 64 < 64 ? len - t * 64 : 64, j = (uint64_t)c->idx[sec] * per + t;
                if (j < c->nmini && c->mown[j]) {
                    const centry *x = &c->e[c->mown[j] - 1];
                    uint64_t q = c->midx[j], avail = x->size - q * 64 < 64 ? x->size - q * 64 : 64, n = avail < mlen ? avail : mlen;
                    bad |= emit(c, SEG_CONTENT, x->cat + q * 64, n);
                    bad |= emit(c, SEG_OTHER, 0, mlen - n);
                } else bad |= emit(c, SEG_OTHER, 0, mlen);
            }
        } else {
            bad |= emit(c, SEG_OTHER, 0, len);
        }
    }
    if (bad) { seterr(err, errlen, "cfb: out of memory"); return VG_ERR; }
    if (!c->nsegs || c->segs[c->nsegs - 1].at + c->segs[c->nsegs - 1].n != c->size) { seterr(err, errlen, "cfb: internal error: the layout does not cover the file"); return VG_ERR; }
    return VG_OK;
}

/* ---- names ----------------------------------------------------------------------------------------------------------- */

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[(c >> 4) & 15]; o[2] = H[c & 15];
    return 3;
}

static size_t put_cp(char *o, uint32_t u)
{
    if (u < 0x20 || u == 0x7F || u == '/' || u == '\\') return put_hex(o, u);
    if (u < 0x80) { o[0] = (char)u; return 1; }
    if (u < 0x800) { o[0] = (char)(0xC0 | u >> 6); o[1] = (char)(0x80 | (u & 63)); return 2; }
    if (u < 0x10000) { o[0] = (char)(0xE0 | u >> 12); o[1] = (char)(0x80 | ((u >> 6) & 63)); o[2] = (char)(0x80 | (u & 63)); return 3; }
    o[0] = (char)(0xF0 | u >> 18); o[1] = (char)(0x80 | ((u >> 12) & 63)); o[2] = (char)(0x80 | ((u >> 6) & 63)); o[3] = (char)(0x80 | (u & 63));
    return 4;
}

static char mime(uint32_t x)
{
    if (x < 10) return (char)('0' + x);
    if (x < 36) return (char)('A' + x - 10);
    if (x < 62) return (char)('a' + x - 36);
    return x == 62 ? '.' : '_';
}

#define NAME_MAX_BYTES 400   /* 31 units, each at most two MSI characters or a "%uXXXX" (6 bytes) or 4 UTF-8 bytes */

/* an entry's name as a path part (out: NAME_MAX_BYTES); its length */
static size_t entry_name(const unsigned char *d, int msi, char *out)
{
    uint32_t nl = rd16(d + 64), units = nl >= 2 && nl <= 64 && !(nl & 1) ? nl / 2 - 1 : 32, n = 0;
    while (n < units && rd16(d + 2 * n)) ++n;
    size_t o = 0;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t u = rd16(d + 2 * i);
        if (msi && u >= 0x3800 && u < 0x4800) { out[o++] = mime((u - 0x3800) & 63); out[o++] = mime(((u - 0x3800) >> 6) & 63); }
        else if (msi && u >= 0x4800 && u < 0x4840) out[o++] = mime(u - 0x4800);
        else if (msi && u == 0x4840) out[o++] = '!';
        else if (u >= 0xD800 && u < 0xDC00 && i + 1 < n && rd16(d + 2 * i + 2) >= 0xDC00 && rd16(d + 2 * i + 2) < 0xE000) {
            uint32_t lo = rd16(d + 2 * i + 2);
            o += put_cp(out + o, 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00));
            ++i;
        } else if (u >= 0xD800 && u < 0xE000) {
            o += (size_t)snprintf(out + o, 7, "%%u%04X", (unsigned)u);
        } else o += put_cp(out + o, u);
    }
    if (o == 0 || (o == 1 && out[0] == '.')) { memcpy(out, "%2E", 3); return 3; }
    if (o == 2 && out[0] == '.' && out[1] == '.') { memcpy(out, "%2E%2E", 6); return 6; }
    return o;
}

/* a set of strings (open addressing) */
typedef struct hslot { const char *p; size_t n; uint64_t h; } hslot;
typedef struct htab { hslot *t; size_t cap, count; } htab;

static uint64_t fnv(const char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; ++i) h = (h ^ (unsigned char)p[i]) * 0x100000001b3ull;
    h ^= h >> 31; h *= 0x9e3779b97f4a7c15ull; h ^= h >> 29;
    return h;
}

static hslot *ht_find(htab *ht, const char *p, size_t n, uint64_t h)
{
    size_t i = (size_t)h & (ht->cap - 1);
    while (ht->t[i].p && !(ht->t[i].h == h && ht->t[i].n == n && memcmp(ht->t[i].p, p, n) == 0)) i = (i + 1) & (ht->cap - 1);
    return &ht->t[i];
}

/* adds p (kept by the caller); 1 added, 0 taken already, -1 out of memory */
static int ht_add(htab *ht, const char *p, size_t n)
{
    if ((ht->count + 1) * 2 > ht->cap) {
        size_t cap = ht->cap ? ht->cap * 2 : 1024;
        htab g = { calloc(cap, sizeof *ht->t), cap, ht->count };
        if (!g.t) return -1;
        for (size_t i = 0; i < ht->cap; ++i)
            if (ht->t[i].p) *ht_find(&g, ht->t[i].p, ht->t[i].n, ht->t[i].h) = ht->t[i];
        free(ht->t);
        *ht = g;
    }
    uint64_t h = fnv(p, n);
    hslot *s = ht_find(ht, p, n, h);
    if (s->p) return 0;
    s->p = p; s->n = n; s->h = h;
    ht->count++;
    return 1;
}

typedef struct item { const char *p; size_t n; uint32_t entry; } item;

static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    size_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

static int cfb_recognise(const vg_reader *r)
{
    unsigned char h[64];
    if (r->size < 512 || rd(r, 0, h, sizeof h) != VG_OK || memcmp(h, SIG, 8) != 0) return 0;
    uint32_t shift = rd16(h + 0x1E), mshift = rd16(h + 0x20);
    if ((shift != 9 && shift != 12) || mshift != 6) return 0;
    return r->size >= (1u << shift);
}

static int cfb_list(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    cfb c;
    memset(&c, 0, sizeof c);
    c.src = container;
    c.size = container->size;
    int rc = VG_ERR;
    char **path = NULL;
    size_t *plen = NULL;
    item *it = NULL;
    htab taken = { 0 };
    char name[NAME_MAX_BYTES], *pbuf = malloc(VG_MAX_PATH + 1);
    if (!pbuf) { seterr(err, errlen, "cfb: out of memory"); goto done; }
    if (parse(&c, err, errlen) != VG_OK) goto done;
    path = calloc((size_t)c.ne, sizeof *path);
    plen = calloc((size_t)c.ne, sizeof *plen);
    it = calloc((size_t)c.norder + 1, sizeof *it);
    if (!path || !plen || !it) { seterr(err, errlen, "cfb: out of memory"); goto done; }
    size_t ni = 0;
    /* by storage (order is grouped by storage, parents before children): originals first, then the taken ones */
    for (uint32_t g = 0; g < c.norder;) {
        uint32_t parent = c.e[c.order[g]].parent, end = g;
        while (end < c.norder && c.e[c.order[end]].parent == parent) ++end;
        for (int pass = 0; pass < 2; ++pass)
            for (uint32_t k = g; k < end; ++k) {
                uint32_t i = c.order[k];
                const centry *x = &c.e[i];
                if (x->type != 1 && x->state != ST_MEMBER) continue;
                if (pass == 1 && path[i]) continue;
                size_t nn = entry_name(c.dirb + 128 * (size_t)i, c.msi, name), pn = parent ? plen[parent] + 1 : 0;
                if (parent && !path[parent]) continue;   /* (a storage always has its path) */
                if (pn + nn + 12 > VG_MAX_PATH) { seterr(err, errlen, "cfb: entry %u's path is longer than %u bytes", i, VG_MAX_PATH); goto done; }
                char *p = malloc(pn + nn + 13);
                if (!p) { seterr(err, errlen, "cfb: out of memory"); goto done; }
                if (parent) { memcpy(p, path[parent], plen[parent]); p[plen[parent]] = '/'; }
                memcpy(p + pn, name, nn);
                size_t n = pn + nn;
                int r = pass == 0 ? ht_add(&taken, p, n) : 0;
                for (uint32_t sfx = 2; pass == 1 && r == 0; ++sfx) {
                    n = pn + nn + (size_t)snprintf(p + pn + nn, 12, "~%u", sfx);
                    r = ht_add(&taken, p, n);
                }
                if (r < 0) { free(p); seterr(err, errlen, "cfb: out of memory"); goto done; }
                if (r == 0) { free(p); continue; }   /* pass 0: taken; pass 1 names it */
                p[n] = 0;
                path[i] = p;
                plen[i] = n;
                it[ni].p = p; it[ni].n = n; it[ni].entry = i; ++ni;
            }
        g = end;
    }
    qsort(it, ni, sizeof *it, cmp_item);
    for (size_t i = 0; i < ni; ++i) {
        const centry *x = &c.e[it[i].entry];
        vg_member mm;
        vg_extent ex;
        memset(&mm, 0, sizeof mm);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        mm.path = pbuf;
        if (x->type == 1) mm.kind = VG_DIR;
        else {
            mm.kind = VG_FILE;
            mm.where = VG_IN_CONTENT;
            mm.size = x->size;
            if (x->size) { ex.at = x->cat; ex.n = x->size; mm.nextents = 1; mm.extents = &ex; }
        }
        int r = fn(user, &mm);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "cfb: listing stopped by its caller"); goto done; }
    }
    rc = VG_OK;
done:
    if (path) for (uint32_t i = 0; i < c.ne; ++i) free(path[i]);
    free(path);
    free(plen);
    free(it);
    free(taken.t);
    free(pbuf);
    cfree(&c);
    return rc;
}

/* ---- the encoder ----------------------------------------------------------------------------------------------------- */

typedef struct run { uint64_t other_at, lit_at, lit_n, zero_n; } run;

typedef struct cenc {
    cfb c;
    const vg_reader *content, *record;
    unsigned char *meta;
    run *runs;
    size_t nruns;
} cenc;

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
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

typedef struct trailer { uint64_t size, content, other, lit, meta, metaz, runs; uint32_t members, broken; } trailer;

static int read_trailer(const vg_reader *record, trailer *t, char *err, size_t errlen)
{
    unsigned char b[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, b, TRAILER) != VG_OK || memcmp(b, MAGIC, 8) != 0) {
        seterr(err, errlen, "cfb: the record is not a CFB 1 record"); return VG_ERR;
    }
    t->size = rd64(b + 8); t->content = rd64(b + 16); t->other = rd64(b + 24); t->lit = rd64(b + 32);
    t->meta = rd64(b + 40); t->metaz = rd64(b + 48); t->runs = rd64(b + 56); t->members = rd32(b + 64); t->broken = rd32(b + 68);
    if (t->lit > record->size || t->metaz > record->size || t->runs > record->size ||
        t->lit + t->metaz + t->runs + TRAILER != record->size || rd64(b + 72) != 0) {
        seterr(err, errlen, "cfb: the record's parts do not add up to its size"); return VG_ERR;
    }
    if (t->meta > t->size || t->other > t->size || t->lit > t->other || t->content > t->size) {
        seterr(err, errlen, "cfb: the record's sizes do not fit the file's"); return VG_ERR;
    }
    return VG_OK;
}

static uint64_t cfb_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    trailer t;
    if (read_trailer(record, &t, err, errlen) != VG_OK) return UINT64_MAX;
    if (t.content != content->size) { seterr(err, errlen, "cfb: the content is not the size its record says"); return UINT64_MAX; }
    return t.size;
}

static void cfb_encoder_close(void *h)
{
    cenc *e = h;
    if (!e) return;
    cfree(&e->c);
    free(e->meta);
    free(e->runs);
    free(e);
}

static void *cfb_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    trailer t;
    if (read_trailer(record, &t, err, errlen) != VG_OK) return NULL;
    if (t.content != content->size) { seterr(err, errlen, "cfb: the content is not the size its record says"); return NULL; }
    cenc *e = calloc(1, sizeof *e);
    unsigned char *z = NULL, *rb = NULL;
    if (!e) { seterr(err, errlen, "cfb: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    z = malloc((size_t)(t.metaz ? t.metaz : 1));
    e->meta = malloc((size_t)(t.meta ? t.meta : 1));
    rb = malloc((size_t)(t.runs ? t.runs : 1));
    if (!z || !e->meta || !rb) { seterr(err, errlen, "cfb: out of memory"); goto fail; }
    uLongf mn = (uLongf)t.meta;
    if (rd(record, t.lit, z, (size_t)t.metaz) != VG_OK || uncompress(e->meta, &mn, z, (uLong)t.metaz) != Z_OK || mn != t.meta) {
        seterr(err, errlen, "cfb: the record's meta sectors do not inflate"); goto fail;
    }
    free(z);
    z = NULL;
    /* the parse again, from META */
    cfb *c = &e->c;
    c->src = NULL;
    c->size = t.size;
    c->meta = e->meta;
    c->meta_cap = (size_t)t.meta;
    if (parse(c, err, errlen) != VG_OK) goto fail;
    if (c->meta_n != t.meta) { seterr(err, errlen, "cfb: the record holds more meta sectors than the file reads"); goto fail; }
    if (c->content_size != t.content || c->nmembers != t.members || c->nbroken != t.broken) { seterr(err, errlen, "cfb: the record's streams are not the ones its file has"); goto fail; }
    if (layout(c, err, errlen) != VG_OK) goto fail;
    if (c->other_size != t.other) { seterr(err, errlen, "cfb: the record's other bytes are not the ones its file has"); goto fail; }
    /* the runs */
    if (rd(record, t.lit + t.metaz, rb, (size_t)t.runs) != VG_OK) { seterr(err, errlen, "cfb: the record's runs do not read"); goto fail; }
    size_t i = 0, cap = 0;
    uint64_t oat = 0, lat = 0;
    while (i < t.runs) {
        uint64_t l, zn;
        if (iv(rb, (size_t)t.runs, &i, &l) || iv(rb, (size_t)t.runs, &i, &zn) || l > t.other - oat || zn > t.other - oat - l) {
            seterr(err, errlen, "cfb: the record's runs do not read"); goto fail;
        }
        if (e->nruns == cap) {
            cap = cap ? cap * 2 : 64;
            run *q = realloc(e->runs, cap * sizeof *q);
            if (!q) { seterr(err, errlen, "cfb: out of memory"); goto fail; }
            e->runs = q;
        }
        run *r = &e->runs[e->nruns++];
        r->other_at = oat; r->lit_at = lat; r->lit_n = l; r->zero_n = zn;
        oat += l + zn;
        lat += l;
    }
    if (oat != t.other || lat != t.lit) { seterr(err, errlen, "cfb: the record's runs do not cover its other bytes"); goto fail; }
    free(rb);
    return e;
fail:
    free(z);
    free(rb);
    cfb_encoder_close(e);
    return NULL;
}

static int other_read(cenc *e, uint64_t x, unsigned char *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        size_t lo = 0, hi = e->nruns;
        while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (e->runs[mid].other_at <= x) lo = mid; else hi = mid; }
        if (lo >= e->nruns) { seterr(err, errlen, "cfb: the other bytes end early"); return VG_ERR; }
        const run *r = &e->runs[lo];
        uint64_t off = x - r->other_at, k;
        if (off < r->lit_n) {
            k = r->lit_n - off < n ? r->lit_n - off : n;
            if (rd(e->record, r->lit_at + off, o, (size_t)k) != VG_OK) { seterr(err, errlen, "cfb: the record does not read"); return VG_ERR; }
        } else if (off < r->lit_n + r->zero_n) {
            k = r->lit_n + r->zero_n - off < n ? r->lit_n + r->zero_n - off : n;
            memset(o, 0, (size_t)k);
        } else { seterr(err, errlen, "cfb: the other bytes end early"); return VG_ERR; }
        o += k; x += k; n -= (size_t)k;
    }
    return VG_OK;
}

static int cfb_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    cenc *e = h;
    const cfb *c = &e->c;
    unsigned char *o = buf;
    if (at > c->size || n > c->size - at) { seterr(err, errlen, "cfb: read past the file's end"); return VG_ERR; }
    size_t lo = 0, hi = c->nsegs;
    while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (c->segs[mid].at <= at) lo = mid; else hi = mid; }
    while (n) {
        const seg *s = &c->segs[lo];
        uint64_t off = at - s->at, k = s->n - off < n ? s->n - off : n;
        if (s->kind == SEG_META) memcpy(o, e->meta + s->src + off, (size_t)k);
        else if (s->kind == SEG_CONTENT) {
            if (rd(e->content, s->src + off, o, (size_t)k) != VG_OK) { seterr(err, errlen, "cfb: the content does not read"); return VG_ERR; }
        } else if (other_read(e, s->src + off, o, (size_t)k, err, errlen) != VG_OK) return VG_ERR;
        o += k; at += k; n -= (size_t)k;
        ++lo;
    }
    return VG_OK;
}

/* ---- decode ---------------------------------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom) return;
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
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

/* ranges of the container, read and written in as few reads as they allow */
typedef struct rangew { const vg_reader *src; vg_writer *w; uint64_t at, n; unsigned char *buf; size_t bufn; int bad; } rangew;
static void rw_flush(rangew *r)
{
    while (r->n && !r->bad) {
        size_t k = r->n < r->bufn ? (size_t)r->n : r->bufn;
        if (rd(r->src, r->at, r->buf, k) != VG_OK || r->w->write(r->w->ctx, r->buf, k) != VG_OK) r->bad = 1;
        r->at += k;
        r->n -= k;
    }
}
static void rw_add(rangew *r, uint64_t at, uint64_t n)
{
    if (r->n && r->at + r->n == at) { r->n += n; return; }
    rw_flush(r);
    r->at = at;
    r->n = n;
}

/* a map of pieces: [key, key + n) is [val, val + n) of the container (the content's and the literals' places), or
 * zeros (val ZEROS: a short zero run kept as literals, which may span OTHER ranges far apart in the container) */
#define ZEROS UINT64_MAX
typedef struct piece { uint64_t key, val, n; } piece;
typedef struct pmap { piece *p; size_t n, cap; int oom; } pmap;
static void pm_add(pmap *m, uint64_t key, uint64_t val, uint64_t n)
{
    if (!n || m->oom) return;
    if (m->n) {
        piece *l = &m->p[m->n - 1];
        if (l->key + l->n == key && (l->val == ZEROS ? val == ZEROS : val != ZEROS && l->val + l->n == val)) { l->n += n; return; }
    }
    if (m->n == m->cap) {
        size_t cap = m->cap ? m->cap * 2 : 256;
        piece *q = realloc(m->p, cap * sizeof *q);
        if (!q) { m->oom = 1; return; }
        m->p = q;
        m->cap = cap;
    }
    piece x = { key, val, n };
    m->p[m->n++] = x;
}
static int cmp_piece(const void *x, const void *y)
{
    const piece *a = x, *b = y;
    return a->key < b->key ? -1 : a->key > b->key;
}

/* the check's readers: the content and the record's literals read from the container through the pieces */
typedef struct vread { const vg_reader *src; const pmap *m; uint64_t size; const unsigned char *tail; uint64_t tail_at; } vread;
static int vread_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const vread *v = ctx;
    unsigned char *o = buf;
    while (n) {
        if (v->tail && at >= v->tail_at) { memcpy(o, v->tail + (at - v->tail_at), n); return VG_OK; }
        size_t lo = 0, hi = v->m->n;
        while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (v->m->p[mid].key <= at) lo = mid; else hi = mid; }
        if (lo >= v->m->n) return VG_ERR;
        const piece *p = &v->m->p[lo];
        if (at < p->key || at - p->key >= p->n) return VG_ERR;
        uint64_t k = p->n - (at - p->key) < n ? p->n - (at - p->key) : n;
        if (v->tail && at + k > v->tail_at) k = v->tail_at - at;
        if (p->val == ZEROS) memset(o, 0, (size_t)k);
        else if (rd(v->src, p->val + (at - p->key), o, (size_t)k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

typedef struct counted { vg_writer *w; uint64_t n; } counted;
static int counted_write(void *ctx, const void *b, size_t n)
{
    counted *c = ctx;
    if (c->w->write(c->w->ctx, b, n) != VG_OK) return VG_ERR;
    c->n += n;
    return VG_OK;
}

static int cfb_decode(const vg_reader *container, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    cfb c;
    memset(&c, 0, sizeof c);
    c.src = container;
    c.size = container->size;
    int rc = VG_ERR;
    counted cc = { content_out, 0 }, rcn = { record_out, 0 };
    vg_writer content = { &cc, counted_write }, record = { &rcn, counted_write };
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *ob = malloc(bufn), *mz = NULL, *mt = NULL;
    vbuf runs = { 0 }, tail = { 0 };
    pmap cmap = { 0 }, lmap = { 0 };
    void *enc = NULL;
    if (!buf || !ob) { seterr(err, errlen, "cfb: out of memory"); goto done; }
    if (parse(&c, err, errlen) != VG_OK) goto done;
    if (layout(&c, err, errlen) != VG_OK) goto done;
    /* the content: each member stream's bytes, in entry order */
    {
        rangew r = { container, &content, 0, 0, buf, bufn, 0 };
        uint64_t S = c.S, per = S / 64;
        for (uint32_t i = 1; i < c.ne && !r.bad; ++i) {
            const centry *x = &c.e[i];
            if (x->state != ST_MEMBER || !x->size) continue;
            if (x->size >= c.cutoff) {
                uint32_t s = x->start;
                for (uint64_t k = 0; k * S < x->size; ++k) {
                    uint64_t n = x->size - k * S < S ? x->size - k * S : S;
                    rw_add(&r, (s + 1) * S, n);
                    if ((k + 1) * S < x->size) s = c.fat[s];
                }
            } else {
                uint32_t j = x->start;
                for (uint64_t q = 0; q * 64 < x->size; ++q) {
                    uint64_t n = x->size - q * 64 < 64 ? x->size - q * 64 : 64;
                    rw_add(&r, ((uint64_t)c.msec[j / per] + 1) * S + (j % per) * 64, n);
                    if ((q + 1) * 64 < x->size) j = c.mfat[j];
                }
            }
        }
        rw_flush(&r);
        if (r.bad) { seterr(err, errlen, "cfb: the streams do not read or the content cannot be written"); goto done; }
    }
    if (cc.n != c.content_size) { seterr(err, errlen, "cfb: internal error: %llu content bytes written, %llu stated", (unsigned long long)cc.n, (unsigned long long)c.content_size); goto done; }
    /* the other bytes: literals to the record, zero runs of ZRUN or more as runs */
    uint64_t lit = 0, zeros = 0, runlit = 0;
    for (size_t i = 0; i < c.nsegs; ++i) {
        const seg *s = &c.segs[i];
        if (s->kind == SEG_CONTENT) { pm_add(&cmap, s->src, s->at, s->n); continue; }
        if (s->kind != SEG_OTHER) continue;
        for (uint64_t off = 0; off < s->n;) {
            size_t k = s->n - off < bufn ? (size_t)(s->n - off) : bufn;
            if (rd(container, s->at + off, buf, k) != VG_OK) { seterr(err, errlen, "cfb: the file does not read"); goto done; }
            for (size_t b = 0; b < k;) {
                if (!buf[b]) {
                    size_t e = b;
                    while (e < k && !buf[e]) ++e;
                    zeros += e - b;
                    b = e;
                    continue;
                }
                size_t e = b;
                while (e < k && buf[e]) ++e;
                if (zeros && zeros < ZRUN) {
                    /* short zeros: literals after all (they sit right before b in the container, maybe across segments) */
                    memset(ob, 0, zeros < bufn ? (size_t)zeros : bufn);
                    if (record.write(record.ctx, ob, (size_t)zeros) != VG_OK) { seterr(err, errlen, "cfb: the record cannot be written"); goto done; }
                    pm_add(&lmap, lit, ZEROS, zeros);
                    lit += zeros; runlit += zeros; zeros = 0;
                } else if (zeros) {
                    vb_v(&runs, runlit); vb_v(&runs, zeros);
                    runlit = 0; zeros = 0;
                }
                if (record.write(record.ctx, buf + b, e - b) != VG_OK) { seterr(err, errlen, "cfb: the record cannot be written"); goto done; }
                pm_add(&lmap, lit, s->at + off + b, e - b);
                lit += e - b; runlit += e - b;
                b = e;
            }
            off += k;
        }
    }
    if (zeros && zeros < ZRUN) {
        memset(ob, 0, (size_t)zeros);
        if (record.write(record.ctx, ob, (size_t)zeros) != VG_OK) { seterr(err, errlen, "cfb: the record cannot be written"); goto done; }
        pm_add(&lmap, lit, ZEROS, zeros);
        lit += zeros; runlit += zeros; zeros = 0;
    }
    if (runlit || zeros || !runs.n) { vb_v(&runs, runlit); vb_v(&runs, zeros); }
    if (runs.oom || cmap.oom || lmap.oom) { seterr(err, errlen, "cfb: out of memory"); goto done; }
    /* META, as the record keeps it */
    mt = malloc(c.meta_n ? c.meta_n : 1);
    if (!mt) { seterr(err, errlen, "cfb: out of memory"); goto done; }
    memcpy(mt, c.meta, c.meta_n);
    for (size_t k = 0; k < c.nmeta; ++k)
        if (c.mkind[k] == K_FAT || c.mkind[k] == K_MINIFAT) xform(mt + c.S + k * (size_t)c.S, c.S, c.mord[k], 0);
    uLongf zn = compressBound((uLong)c.meta_n);
    mz = malloc((size_t)zn);
    if (!mz || compress2(mz, &zn, mt, (uLong)c.meta_n, 9) != Z_OK) { seterr(err, errlen, "cfb: the meta sectors do not compress"); goto done; }
    unsigned char t[TRAILER] = { 0 };
    memcpy(t, MAGIC, 8);
    wr64(t + 8, c.size); wr64(t + 16, c.content_size); wr64(t + 24, c.other_size); wr64(t + 32, lit);
    wr64(t + 40, c.meta_n); wr64(t + 48, zn); wr64(t + 56, runs.n); wr32(t + 64, c.nmembers); wr32(t + 68, c.nbroken);
    vb_put(&tail, mz, (size_t)zn);
    vb_put(&tail, runs.p, runs.n);
    vb_put(&tail, t, TRAILER);
    if (tail.oom) { seterr(err, errlen, "cfb: out of memory"); goto done; }
    /* the check: the encoder, from this record alone (and the content as written), makes the file again */
    {
        if (cmap.n) qsort(cmap.p, cmap.n, sizeof *cmap.p, cmp_piece);
        vread vc = { container, &cmap, c.content_size, NULL, 0 }, vr = { container, &lmap, lit + tail.n, tail.p, lit };
        vg_reader cr = { &vc, c.content_size, vread_read }, rr = { &vr, lit + tail.n, vread_read };
        enc = cfb_encoder_open(&cr, &rr, err, errlen);
        if (!enc) goto done;
        for (uint64_t at = 0; at < c.size;) {
            size_t k = c.size - at < bufn ? (size_t)(c.size - at) : bufn;
            if (cfb_encode(enc, at, ob, k, err, errlen) != VG_OK) goto done;
            if (rd(container, at, buf, k) != VG_OK) { seterr(err, errlen, "cfb: the file does not read"); goto done; }
            if (memcmp(buf, ob, k) != 0) { seterr(err, errlen, "cfb: internal error: the record does not make the file again (near byte %llu)", (unsigned long long)at); goto done; }
            at += k;
        }
    }
    if (record.write(record.ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "cfb: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    if (enc) cfb_encoder_close(enc);
    free(buf); free(ob); free(mz); free(mt); free(runs.p); free(tail.p); free(cmap.p); free(lmap.p);
    cfree(&c);
    return rc;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t cfb_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_cfb = {
    VG_PLUGIN_ABI, "CFB", 1,
    "OLE compound file (CFB v3/v4: Windows Installer .msi/.msp/.mst, Office 97 documents, …): its streams as members, MSI's stream names decoded",
    cfb_recognise, cfb_list, cfb_decode, cfb_encoded_size, cfb_encoder_open, cfb_encode, cfb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cfb_record_kept
};

/* ---- record_kept (vgplugin.h): the record is META (the header and meta sectors) and the OTHER bytes (free sectors, slack
 * after streams): layout. A BROKEN stream's sectors are among the OTHER bytes too (a fallback, counted in the trailer);
 * when there is one, every literal byte of OTHER is counted as kept (an upper bound: the trailer does not size them). ---- */
static uint64_t cfb_record_kept(const vg_reader *record)
{
    char err[160];
    trailer t;
    if (read_trailer(record, &t, err, sizeof err) != VG_OK) return UINT64_MAX;
    return t.broken ? t.lit : 0;
}
