/* biff.c - the BIFF format plugins, version 1 (vgplugin.h): the BIF files of BioWare's Infinity Engine (Baldur's Gate
 * 1 and 2, Icewind Dale 1 and 2, Planescape: Torment) and of its Aurora engine (Neverwinter Nights), and Aurora's ERF
 * files. All are listed-only formats: every resource is one range of the file, so list gives VG_IN_CONTAINER extents and
 * there is no decode and no encoder.
 *
 *   BIFF     reads no side inputs: a resource is named by its place in the BIF and its type.
 *   BIFFKEY  reads one side input, the KEY file that names the BIF's resources (CHITIN.KEY of an Infinity game; the
 *            .key files of Neverwinter Nights: chitin.key, xp1.key, xp2patch.key, …): a resource is named by its
 *            resref and type. It refuses a KEY that does not name this BIF (see THE KEY).
 *
 * THE FORMAT. "BIFF", "V1  ", the number of file entries, the number of tileset entries, the offset of the file entries
 * (32-bit little-endian each). A file entry is 16 bytes: its locator, offset and size (32-bit), its type (16-bit in the
 * Infinity Engine with 2 bytes after it, 32-bit in Aurora: the same bytes, since types are below 65536). A tileset entry
 * (Infinity only) follows the file entries, 20 bytes: its locator, offset, number of tiles and tile size (32-bit), its
 * type (16-bit, 0x3EB) and 2 bytes; its data is the tiles back to back (tiles times tile size bytes). Data lies anywhere
 * in the file; whatever no entry covers is not a resource's.
 *
 * MEMBERS (BIFF): every file entry, "NNNNNN.ext": its index among the file entries (6 digits, from 0) and its type's
 * extension (the Infinity Engine's types for a BIF that has a tileset or a type from 1000 to 1100, Aurora's otherwise;
 * a type neither knows is 4 hex digits, "0x3F8" as "03F8"); every tileset entry "T" and its index (4 digits) and ".tis".
 * A resource of no bytes is an empty member. Names go through arcnames.h (VGARC_FLAT).
 *
 * THE KEY (BIFFKEY). "KEY ", "V1  ", the number of BIFs and of resources, the offsets of the BIF table and the resource
 * table (32-bit each). A BIF entry is 12 bytes: the BIF's size, its name's offset and length, 2 bytes. A resource entry
 * is 14 bytes in the Infinity Engine (its resref in 8 bytes, NUL-padded, its type in 16 bits, its locator in 32) and 22
 * in Aurora (resref in 16 bytes): the table's size tells them apart (it ends the file; when both fit, a BIF table at 64
 * or later is Aurora's, whose header is 64 bytes). A locator's top 12 bits are the BIF's index in the KEY; its low 20
 * bits are the resource's locator within the BIF (the Infinity Engine: bits 14-19 a tileset's number, 0-13 a file's).
 * The BIF the container is: among the KEY's BIFs, the one all of whose resources (one at least) the container holds (an
 * entry of the same low 20 locator bits and type), preferring one whose stated size is the container's, then the lowest
 * index. A resource is then named "resref.ext" (the resref up to its first NUL); one the KEY does not name keeps its
 * BIFF name. Two of one name: the later gets "~2", "~3", …
 *
 *   ERF      reads no side inputs: Aurora's ERF files (Neverwinter Nights 1 and 2: .erf, .hak, .mod, .nwm, .sav).
 *            "ERF ", "HAK ", "MOD ", "NWM " or "SAV ", then "V1.0" (resrefs of 16 bytes) or "V1.1" (32 bytes, Neverwinter
 *            Nights 2); then (32-bit little-endian) the number of languages, the size of the localized strings, the
 *            number of entries, the offsets of the localized strings, the KEY LIST and the RESOURCE LIST, …, to 160
 *            bytes. A key is its resref, its id (32-bit), its type and 2 bytes (16-bit); a resource its offset and size
 *            (32-bit), in key order. MEMBERS: every entry "resref.ext" (Aurora's types; the resref up to its first NUL),
 *            two of one name "~2", "~3", …, VG_IN_CONTAINER.
 *            VERSION 2 (arc-locks): a "V1.1" whose key list is followed at once by its resource list after keys of 24
 *            bytes has resrefs of 16 bytes (Neverwinter Nights 1's premium modules, their .nwm and decrypted .hak).
 *
 * Bounds: at most VG_MAX_MEMBERS entries, every entry within the file (a BIF or ERF that has one outside it is not
 * recognised: a listing never names bytes that are not there); a KEY of at most 64 MiB.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEY_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }

/* ---- resource types ------------------------------------------------------------------------------------------------- */

typedef struct rtype { uint16_t t; char ext[6]; } rtype;

static const rtype INFINITY_TYPES[] = {
    { 0x001, "bmp" }, { 0x002, "mve" }, { 0x004, "wav" }, { 0x005, "wfx" }, { 0x006, "plt" }, { 0x3E8, "bam" },
    { 0x3E9, "wed" }, { 0x3EA, "chu" }, { 0x3EB, "tis" }, { 0x3EC, "mos" }, { 0x3ED, "itm" }, { 0x3EE, "spl" },
    { 0x3EF, "bcs" }, { 0x3F0, "ids" }, { 0x3F1, "cre" }, { 0x3F2, "are" }, { 0x3F3, "dlg" }, { 0x3F4, "2da" },
    { 0x3F5, "gam" }, { 0x3F6, "sto" }, { 0x3F7, "wmp" }, { 0x3F8, "eff" }, { 0x3F9, "bs" }, { 0x3FA, "chr" },
    { 0x3FB, "vvc" }, { 0x3FC, "vef" }, { 0x3FD, "pro" }, { 0x3FE, "bio" }, { 0x3FF, "wbm" }, { 0x400, "fnt" },
    { 0x402, "gui" }, { 0x403, "sql" }, { 0x404, "pvrz" }, { 0x405, "glsl" }, { 0x406, "tot" }, { 0x407, "toh" },
    { 0x408, "menu" }, { 0x409, "lua" }, { 0x40A, "ttf" }, { 0x40B, "png" }, { 0x44C, "bah" }, { 0x802, "ini" },
    { 0x803, "src" }, { 0x804, "maze" },
};

static const rtype AURORA_TYPES[] = {
    { 1, "bmp" }, { 2, "mve" }, { 3, "tga" }, { 4, "wav" }, { 6, "plt" }, { 7, "ini" }, { 8, "bmu" }, { 9, "mpg" },
    { 10, "txt" }, { 2000, "plh" }, { 2001, "tex" }, { 2002, "mdl" }, { 2003, "thg" }, { 2005, "fnt" }, { 2007, "lua" },
    { 2008, "slt" }, { 2009, "nss" }, { 2010, "ncs" }, { 2011, "mod" }, { 2012, "are" }, { 2013, "set" },
    { 2014, "ifo" }, { 2015, "bic" }, { 2016, "wok" }, { 2017, "2da" }, { 2018, "tlk" }, { 2022, "txi" },
    { 2023, "git" }, { 2024, "bti" }, { 2025, "uti" }, { 2026, "btc" }, { 2027, "utc" }, { 2029, "dlg" },
    { 2030, "itp" }, { 2031, "btt" }, { 2032, "utt" }, { 2033, "dds" }, { 2034, "bts" }, { 2035, "uts" },
    { 2036, "ltr" }, { 2037, "gff" }, { 2038, "fac" }, { 2039, "bte" }, { 2040, "ute" }, { 2041, "btd" },
    { 2042, "utd" }, { 2043, "btp" }, { 2044, "utp" }, { 2045, "dft" }, { 2046, "gic" }, { 2047, "gui" },
    { 2048, "css" }, { 2049, "ccs" }, { 2050, "btm" }, { 2051, "utm" }, { 2052, "dwk" }, { 2053, "pwk" },
    { 2054, "btg" }, { 2055, "utg" }, { 2056, "jrl" }, { 2057, "sav" }, { 2058, "utw" }, { 2059, "4pc" },
    { 2060, "ssf" }, { 2061, "hak" }, { 2062, "nwm" }, { 2063, "bik" }, { 2064, "ndb" }, { 2065, "ptm" },
    { 2066, "ptt" }, { 2067, "bak" }, { 3000, "osc" }, { 3001, "usc" }, { 3002, "trn" }, { 3003, "utr" },
    { 3004, "uen" }, { 3005, "ult" }, { 3006, "sef" }, { 3007, "pfx" }, { 3008, "cam" }, { 3009, "lfx" },
    { 3010, "bfx" }, { 3011, "upe" }, { 3012, "ros" }, { 3013, "rst" }, { 3014, "ifx" }, { 3015, "pfb" },
    { 3016, "zip" }, { 3017, "wmp" }, { 3018, "bbx" }, { 3019, "tfx" }, { 3020, "wlk" }, { 3021, "xml" },
    { 3022, "scc" }, { 3033, "ptx" }, { 3034, "ltx" }, { 3035, "trx" }, { 4000, "mdb" }, { 4001, "mda" },
    { 4002, "spt" }, { 4003, "gr2" }, { 4004, "fxa" }, { 4005, "fxe" }, { 4007, "jpg" }, { 4008, "pwc" },
    { 9996, "ids" }, { 9997, "erf" }, { 9998, "bif" }, { 9999, "key" },
};

/* the extension of a type (into ext: room 8) */
static void type_ext(uint32_t t, int infinity, char *ext)
{
    const rtype *tab = infinity ? INFINITY_TYPES : AURORA_TYPES;
    size_t n = infinity ? sizeof INFINITY_TYPES / sizeof *INFINITY_TYPES : sizeof AURORA_TYPES / sizeof *AURORA_TYPES;
    for (size_t i = 0; i < n; ++i)
        if (tab[i].t == t) { memcpy(ext, tab[i].ext, sizeof tab[i].ext); return; }
    snprintf(ext, 8, "%04X", (unsigned)(t & 0xFFFF));
}

/* ---- the BIF ------------------------------------------------------------------------------------------------------- */

typedef struct bres { uint32_t loc, type; uint64_t at, n; int tileset; } bres;
typedef struct bif { uint32_t nfiles, ntiles; bres *r; int infinity; } bif;

static void bif_free(bif *b) { free(b->r); memset(b, 0, sizeof *b); }

/* 1: read (every entry within the file); 0: not a BIF this plugin reads (err set); -1: out of memory (err set) */
static int bif_read(const vg_reader *c, bif *b, const char *who, char *err, size_t errlen)
{
    memset(b, 0, sizeof *b);
    unsigned char h[20];
    if (c->size < 20 || c->read(c->ctx, 0, h, 20) != VG_OK || memcmp(h, "BIFFV1  ", 8) != 0) {
        seterr(err, errlen, "%s: not a BIF (\"BIFFV1  \")", who);
        return 0;
    }
    uint64_t nf = rd32(h + 8), nt = rd32(h + 12), off = rd32(h + 16);
    if (nf + nt > VG_MAX_MEMBERS || off < 20 || off > c->size || 16 * nf + 20 * nt > c->size - off) {
        seterr(err, errlen, "%s: its entries do not fit in the file", who);
        return 0;
    }
    size_t dn = (size_t)(16 * nf + 20 * nt);
    unsigned char *d = malloc(dn ? dn : 1);
    b->r = calloc((size_t)(nf + nt) ? (size_t)(nf + nt) : 1, sizeof *b->r);
    if (!d || !b->r) { free(d); bif_free(b); seterr(err, errlen, "%s: out of memory", who); return -1; }
    if (dn && c->read(c->ctx, off, d, dn) != VG_OK) { free(d); bif_free(b); seterr(err, errlen, "%s: its entries do not read", who); return 0; }
    b->nfiles = (uint32_t)nf;
    b->ntiles = (uint32_t)nt;
    b->infinity = nt > 0;
    for (uint64_t i = 0; i < nf + nt; ++i) {
        bres *r = &b->r[i];
        if (i < nf) {
            const unsigned char *e = d + 16 * i;
            r->loc = rd32(e);
            r->at = rd32(e + 4);
            r->n = rd32(e + 8);
            r->type = rd32(e + 12) & 0xFFFF;   /* Infinity: 16 bits and 2 unknown bytes; Aurora: 32 bits, below 65536 */
            if (r->type >= 1000 && r->type <= 1100) b->infinity = 1;
        } else {
            const unsigned char *e = d + 16 * nf + 20 * (i - nf);
            r->loc = rd32(e);
            r->at = rd32(e + 4);
            r->n = (uint64_t)rd32(e + 8) * rd32(e + 12);
            r->type = rd16(e + 16);
            r->tileset = 1;
        }
        if (r->n && (r->at > c->size || r->n > c->size - r->at)) {
            free(d);
            seterr(err, errlen, "%s: entry %llu (%llu bytes at %llu) lies outside the file", who, (unsigned long long)i,
                   (unsigned long long)r->n, (unsigned long long)r->at);
            bif_free(b);
            return 0;
        }
    }
    free(d);
    return 1;
}

/* the BIFF name of resource i (into out: room 32) */
static size_t bif_name(const bif *b, uint32_t i, char *out)
{
    char ext[8];
    if (i < b->nfiles) {
        type_ext(b->r[i].type, b->infinity, ext);
        return (size_t)snprintf(out, 32, "%06u.%s", i, ext);
    }
    return (size_t)snprintf(out, 32, "T%04u.tis", i - b->nfiles);
}

/* ---- the KEY ------------------------------------------------------------------------------------------------------- */

typedef struct kres { char name[17]; uint32_t type, loc; } kres;

/* The KEY's names for the BIF: names[i] (NUL-terminated, "" when the KEY does not name resource i). VG_OK, or VG_ERR
 * with err set (a KEY that does not read, or names no BIF that is this one). */
static int key_names(const vg_reader *key, const bif *b, uint64_t bif_size, char (*names)[17], char *err, size_t errlen)
{
    unsigned char h[24];
    if (key->size < 24 || key->size > KEY_MAX || key->read(key->ctx, 0, h, 24) != VG_OK || memcmp(h, "KEY V1  ", 8) != 0) {
        seterr(err, errlen, "biffkey: the side input is not a KEY (\"KEY V1  \", at most %u bytes)", KEY_MAX);
        return VG_ERR;
    }
    uint64_t nb = rd32(h + 8), nr = rd32(h + 12), bo = rd32(h + 16), ro = rd32(h + 20), size = key->size;
    int es;
    int fit14 = ro <= size && 14 * nr <= size - ro, fit22 = ro <= size && 22 * nr <= size - ro;
    if (fit14 && ro + 14 * nr == size) es = 14;
    else if (fit22 && ro + 22 * nr == size) es = 22;
    else if (fit22 && bo >= 64) es = 22;
    else if (fit14) es = 14;
    else { seterr(err, errlen, "biffkey: the KEY's resource table does not fit in it"); return VG_ERR; }
    if (bo > size || 12 * nb > size - bo || nb > 4096) { seterr(err, errlen, "biffkey: the KEY's BIF table does not fit in it"); return VG_ERR; }
    size_t n = (size_t)size;
    unsigned char *k = malloc(n);
    if (!k) { seterr(err, errlen, "biffkey: out of memory"); return VG_ERR; }
    if (key->read(key->ctx, 0, k, n) != VG_OK) { free(k); seterr(err, errlen, "biffkey: the KEY does not read"); return VG_ERR; }
    /* per BIF of the KEY: its resources, and how many of them this container holds */
    uint32_t nres = b->nfiles + b->ntiles;
    uint64_t *want = calloc((size_t)nb ? (size_t)nb : 1, sizeof *want), *got = calloc((size_t)nb ? (size_t)nb : 1, sizeof *got);
    /* the container's resources by low 20 locator bits: a sorted index */
    uint64_t *ix = malloc((nres ? nres : 1) * sizeof *ix);
    int rc = VG_ERR;
    if (!want || !got || !ix) { seterr(err, errlen, "biffkey: out of memory"); goto done; }
    for (uint32_t i = 0; i < nres; ++i) ix[i] = (uint64_t)(b->r[i].loc & 0xFFFFF) << 32 | i;
    /* a shell sort is enough here and keeps no state */
    for (uint32_t gap = nres / 2; gap > 0; gap /= 2)
        for (uint32_t i = gap; i < nres; ++i)
            for (uint32_t j = i; j >= gap && ix[j - gap] > ix[j]; j -= gap) { uint64_t t = ix[j]; ix[j] = ix[j - gap]; ix[j - gap] = t; }
    const int rl = es == 14 ? 8 : 16;
    for (int pass = 0; pass < 2; ++pass) {
        uint64_t pick = UINT64_MAX;
        if (pass == 1) {
            for (uint64_t i = 0; i < nb; ++i) {
                if (!want[i] || got[i] != want[i]) continue;
                if (pick == UINT64_MAX) pick = i;
                if (rd32(k + bo + 12 * i) == bif_size && rd32(k + bo + 12 * pick) != bif_size) pick = i;
            }
            if (pick == UINT64_MAX) { seterr(err, errlen, "biffkey: the KEY names no BIF whose resources this one holds"); goto done; }
            for (uint32_t i = 0; i < nres; ++i) names[i][0] = 0;
        }
        for (uint64_t r = 0; r < nr; ++r) {
            const unsigned char *e = k + ro + (uint64_t)es * r;
            uint32_t type = rd16(e + rl), loc = rd32(e + rl + 2), bi = loc >> 20;
            if (bi >= nb || (pass == 1 && bi != pick)) continue;
            if (pass == 0) ++want[bi];
            uint64_t key20 = loc & 0xFFFFF;
            uint32_t lo = 0, hi = nres;
            while (lo < hi) { uint32_t m = lo + (hi - lo) / 2; if ((ix[m] >> 32) < key20) lo = m + 1; else hi = m; }
            for (uint32_t j = lo; j < nres && (ix[j] >> 32) == key20; ++j) {
                uint32_t i = (uint32_t)ix[j];
                if (b->r[i].type != type) continue;
                if (pass == 0) { ++got[bi]; break; }
                if (!names[i][0]) {
                    size_t L = 0;
                    while (L < (size_t)rl && e[L]) ++L;
                    memcpy(names[i], e, L);
                    names[i][L] = 0;
                    if (!L) memcpy(names[i], "%00", 4);   /* an empty resref: never "" (that is "not named") */
                }
                break;
            }
        }
    }
    rc = VG_OK;
done:
    free(k);
    free(want);
    free(got);
    free(ix);
    return rc;
}

/* ---- the plugins --------------------------------------------------------------------------------------------------- */

static int biff_recognise(const vg_reader *c)
{
    bif b;
    int r = bif_read(c, &b, "biff", NULL, 0);
    bif_free(&b);
    return r == 1;
}

static int emit(const vg_reader *c, const vg_reader *key, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const char *who = key ? "biffkey" : "biff";
    bif b;
    if (bif_read(c, &b, who, err, errlen) != 1) return VG_ERR;
    uint32_t n = b.nfiles + b.ntiles;
    int rc = VG_ERR;
    char (*names)[17] = key ? calloc(n ? n : 1, sizeof *names) : NULL;
    char *pool = malloc((size_t)(n ? n : 1) * 40);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    if (!pool || !e || (key && !names)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    if (key && key_names(key, &b, c->size, names, err, errlen) != VG_OK) goto done;
    for (uint32_t i = 0; i < n; ++i) {
        char *p = pool + (size_t)i * 40;
        size_t L;
        if (names && names[i][0]) {
            char ext[8];
            if (b.r[i].tileset) memcpy(ext, "tis", 4);
            else type_ext(b.r[i].type, b.infinity, ext);
            L = (size_t)snprintf(p, 40, "%s.%s", names[i], ext);
        } else L = bif_name(&b, i, p);
        e[i].name = (const unsigned char *)p;
        e[i].name_n = L;
        e[i].at = b.r[i].n ? b.r[i].at : 0;
        e[i].n = b.r[i].n;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, who, fn, user, err, errlen);
done:
    free(names);
    free(pool);
    free(e);
    bif_free(&b);
    return rc;
}

static int biff_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return emit(c, NULL, fn, user, err, errlen);
}

static int biffkey_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    (void)c; (void)fn; (void)user;
    seterr(err, errlen, "biffkey: reads its KEY beside the BIF (list_sides)");
    return VG_ERR;
}

static int biffkey_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return emit(c, &sides[0], fn, user, err, errlen);
}

/* ---- ERF ---------------------------------------------------------------------------------------------------------- */

/* the ERF's key and resource lists (malloc'd into *k, *r); 1 read, 0 not one, -1 out of memory */
static int erf_read_v(const vg_reader *c, unsigned char **k, unsigned char **r, uint32_t *n, int *rl, int ver)
{
    unsigned char h[160];
    *k = *r = NULL;
    if (c->size < 160 || c->read(c->ctx, 0, h, 160) != VG_OK) return 0;
    static const char *const T[] = { "ERF ", "HAK ", "MOD ", "NWM ", "SAV " };
    int t = 0;
    for (int i = 0; i < 5; ++i) t |= memcmp(h, T[i], 4) == 0;
    if (!t || (memcmp(h + 4, "V1.0", 4) != 0 && memcmp(h + 4, "V1.1", 4) != 0)) return 0;
    *rl = h[7] == '0' ? 16 : 32;
    uint64_t cnt = rd32(h + 16), kl = rd32(h + 24), rlo = rd32(h + 28);
    /* (arc-locks, version 2) a "V1.1" whose key list ends exactly where its resource list begins after keys of 24 bytes
     * has Neverwinter Nights 1's resrefs of 16 bytes (its premium modules: their .nwm and decrypted .hak) */
    if (ver >= 2 && *rl == 32 && cnt && kl + 24 * cnt == rlo) *rl = 16;
    uint64_t ke = (uint64_t)*rl + 8;
    if (cnt > VG_MAX_MEMBERS || kl > c->size || ke * cnt > c->size - kl || rlo > c->size || 8 * cnt > c->size - rlo) return 0;
    *k = malloc(cnt ? (size_t)(ke * cnt) : 1);
    *r = malloc(cnt ? (size_t)(8 * cnt) : 1);
    if (!*k || !*r) { free(*k); free(*r); *k = *r = NULL; return -1; }
    if (cnt && (c->read(c->ctx, kl, *k, (size_t)(ke * cnt)) != VG_OK || c->read(c->ctx, rlo, *r, (size_t)(8 * cnt)) != VG_OK)) {
        free(*k); free(*r); *k = *r = NULL;
        return 0;
    }
    for (uint64_t i = 0; i < cnt; ++i) {
        uint64_t at = rd32(*r + 8 * i), sz = rd32(*r + 8 * i + 4);
        if (sz && (at > c->size || sz > c->size - at)) { free(*k); free(*r); *k = *r = NULL; return 0; }
    }
    *n = (uint32_t)cnt;
    return 1;
}

static int erf_read(const vg_reader *c, unsigned char **k, unsigned char **r, uint32_t *n, int *rl) { return erf_read_v(c, k, r, n, rl, 1); }

static int erf_recognise(const vg_reader *c)
{
    unsigned char *k, *r;
    uint32_t n;
    int rl, x = erf_read(c, &k, &r, &n, &rl);
    free(k);
    free(r);
    return x == 1;
}

static int erf_list_v(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen, int ver)
{
    unsigned char *k, *r;
    uint32_t n;
    int rl, x = erf_read_v(c, &k, &r, &n, &rl, ver);
    if (x != 1) { seterr(err, errlen, x < 0 ? "erf: out of memory" : "erf: not an Aurora ERF (V1.0 or V1.1, its lists and entries within it)"); return VG_ERR; }
    char *pool = malloc((size_t)(n ? n : 1) * 48);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!pool || !e) { seterr(err, errlen, "erf: out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *key = k + (size_t)(rl + 8) * i;
        char ext[8], *p = pool + (size_t)i * 48;
        size_t L = 0;
        while (L < (size_t)rl && key[L]) ++L;
        type_ext(rd16(key + rl + 4), 0, ext);
        memcpy(p, key, L);
        p[L] = '.';
        size_t el = strlen(ext);
        memcpy(p + L + 1, ext, el);
        e[i].name = (const unsigned char *)p;
        e[i].name_n = L + 1 + el;
        e[i].n = rd32(r + 8ull * i + 4);
        e[i].at = e[i].n ? rd32(r + 8ull * i) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "erf", fn, user, err, errlen);
done:
    free(pool);
    free(e);
    free(k);
    free(r);
    return rc;
}

static int erf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return erf_list_v(c, fn, user, err, errlen, 1); }

/* (arc-locks) ERF version 2: as version 1, and a "V1.1" with keys of 24 bytes (Neverwinter Nights 1's premium modules)
 * read with resrefs of 16 bytes (version 1 reads them as 32 and lists garbage names) */
static int erf2_recognise(const vg_reader *c)
{
    unsigned char *k, *r;
    uint32_t n;
    int rl, x = erf_read_v(c, &k, &r, &n, &rl, 2);
    free(k);
    free(r);
    return x == 1;
}
static int erf2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return erf_list_v(c, fn, user, err, errlen, 2); }

const vg_plugin vg_plugin_erf2 = {
    VG_PLUGIN_ABI,
    "ERF",
    2,
    "BioWare Aurora ERF (\"ERF \", \"HAK \", \"MOD \", \"NWM \", \"SAV \", V1.0 and V1.1; a V1.1 with 24-byte keys has 16-byte resrefs), listed",
    erf2_recognise,
    erf2_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_erf = {
    VG_PLUGIN_ABI,
    "ERF",
    1,
    "BioWare Aurora ERF (\"ERF \", \"HAK \", \"MOD \", \"NWM \", \"SAV \", V1.0 and V1.1: Neverwinter Nights 1 and 2), listed",
    erf_recognise,
    erf_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_biff = {
    VG_PLUGIN_ABI,
    "BIFF",
    1,
    "BioWare BIF (\"BIFFV1  \": Baldur's Gate, Icewind Dale, Planescape: Torment, Neverwinter Nights), resources by index",
    biff_recognise,
    biff_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_biffkey = {
    VG_PLUGIN_ABI,
    "BIFFKEY",
    1,
    "BioWare BIF (\"BIFFV1  \"), resources named by the KEY beside it (side input 1: the .key that lists this BIF)",
    biff_recognise,
    biffkey_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    1, biffkey_list_sides, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
