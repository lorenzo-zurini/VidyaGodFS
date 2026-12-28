/* src3arc.c - the arc-src3 round's listed-only format plugins (vgplugin.h): banks of sounds and bitmaps, and the whole
 * Xbox resource file inside a level, that the sources census of 12-23 found unlisted. Every member is one range of the
 * container, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record: the bytes no member
 * covers stay in the container. Every walk is deterministic and reads only headers and tables (in bounded pieces). The
 * listings never need a restart point: every member is a plain range, read where it lies.
 *
 * DPIG 1: Descent's bitmap and sound "pig" files (Descent II's ALIEN1.PIG, ALIEN2.PIG, FIRE.PIG, GROUPA.PIG, ICE.PIG,
 *   WATER.PIG; Descent's DESCENT.PIG of the 1.4 release). Little-endian, as the games' piggy.c reads them.
 *   Descent II: "PPIG", version 2, the bitmap count N, then N bitmap headers of 18 bytes (the name in 8 bytes, NUL-padded,
 *     a name of 8 having none; dflags; width; height; wh_extra, whose low 4 bits are the width's bits 8-11 and high 4
 *     bits the height's; flags; the average colour; the offset of its data from the end of the table).
 *   Descent: the offset S of the bitmap tables (the bytes from 4 to S are the game's own data tables: they stay in the
 *     container), at S the bitmap count N and the sound count M, N bitmap headers of 17 bytes (as Descent II's without
 *     wh_extra; dflags bit 128 adds 256 to the width) and M sound headers of 20 bytes (the name in 8 bytes, the length,
 *     the data length, the offset of its data from the end of the tables); the data from the end of the tables.
 *   A bitmap's data: when flags bit 8 (RLE) is set, a 32-bit size counting itself and that many bytes in all; otherwise
 *   width x height bytes. A sound's: its data length (8-bit unsigned samples, no header).
 *   MEMBERS: "bitmaps/<name>.bm", or "bitmaps/<name>.<frame>.bm" for a frame of an animation (dflags bit 64; the frame
 *   number is dflags' low 6 bits, the game's "name#frame"), and "sounds/<name>.raw"; names through arcnames.h (a name met
 *   twice gets "~2"). Recognised: either layout with 1 to 65536 entries of each kind present, every member inside the
 *   file, their data tiling the file from the end of the tables to its end exactly, no gap and no overlap (as in all 7
 *   real files).
 *
 * HWWXD 1: Homeworld's music banks (HW_Music.wxd, Cataclysm's Music4Cat.wxd): "WXD1", a 32-bit checksum, then "DATA"
 *   chunks back to back to exactly the end, each "DATA", a 32-bit size and that many bytes: one music track's stream
 *   (Relic's own encoded audio, no header of its own). MEMBERS: "<track, 3 digits>.dat" in file order (the chunk heads
 *   stay in the container). Recognised: the magic and the chunks reaching the end exactly, at least one.
 *
 * HWVCE 1: Homeworld's speech banks (HW_Comp.vce, Cataclysm's BeastSpeech.vce, SectSpeech.vce): "VCE0", a 32-bit
 *   checksum, then pairs of chunks back to back to exactly the end: "INFO", a size and that many bytes (the line's text,
 *   often empty), then "DATA", a size and that many bytes (the line's encoded speech). MEMBERS: "<line, 5 digits>.dat" for
 *   every DATA and "<line, 5 digits>.txt" for every INFO that is not empty. Recognised: the magic, INFO and DATA
 *   alternating from INFO and ending with DATA exactly at the end, at least one pair.
 *
 * CRIBKS 1: Criterion's sound banks in Black (the .bks files of levels/<level> and sound/streams): headerless sample data
 *   in 2,048-byte units. ONE SIDE INPUT, the bank's index: the .ssh file of the same name beside it (Ambience.ssh for
 *   Ambience.bks), or, for a level's Music.bks (which has no .ssh), the level's LevelDat.bin, whose last bytes are the
 *   index (found as the index of the fewest entries that ends exactly at the file's end). The index: a 32-byte head (8 bytes of id, a 32-bit 0, a 32-bit 5, a 32-bit 0x4000, a byte 1, the channel count,
 *   the 16-bit entry count E, the 32-bit head size 32, a 32-bit 0) and E entries of 8 bytes (16-bit: the sound's start
 *   and length in 2,048-byte units, its sample rate, 0). MEMBERS: "<entry, 4 digits>.snd" at start x 2048, length x 2048
 *   bytes (a sound's last unit carries its own padding). Refused unless the index's sounds tile the bank exactly: the
 *   first at 0, each starting where the one before ends, the last ending at the bank's end (so the wrong .ssh is refused).
 *   Recognised: never by the bank's bytes alone (they have no mark): the converter offers it by name with its .ssh.
 *
 * COCXBD 2: Call of Cthulhu: Dark Corners of the Earth's level resources, both layouts in Resources/Xbox:
 *   PC (the .pc.xbd files): exactly as COCXBD 1 (smallarc.c): texture records from 0, each a 16-bit index (0, 1, 2, ...),
 *     the format (4 ASCII bytes), the 16-bit width and height, a 32-bit size and that many bytes, a whole DDS file;
 *     the level data after the last record stays. Members "<index, 3 digits>.dds".
 *   Xbox (the other .xbd files): "KNHC" (CHNK reversed), version 1, the chunk count C (1 to 64), then C chunks back to
 *     back to exactly the end, each a reversed four-character tag ("LSER" for RESL, "LNYD" DYNL, "LGNL" LNGL, "RAHC" CHAR,
 *     "SBOD" DOBS, "SYHP" PHYS, "LTOI" IOTL; common.xbd's "CSER" RESC, "CNYD", "RDHS", "SMRA", "CGNL"), a 32-bit size
 *     and that many bytes. The first RESL or RESC chunk holds the level's textures as one whole Xbox packed resource file ("XPR0", its total size T, its header size H, the resource headers,
 *     the data: T bytes in all, T and H multiples of 2,048), found by its signature inside the chunk (padding of 0xCD
 *     before it). MEMBERS: "<n, 2 digits>.xpr" for every such file inside that chunk, in order (one in each real level); the rest
 *     of the level (its geometry, objects, physics, strings) stays in the container, as ruling 3 of 12-22 has it.
 *   Recognised: either layout (the PC layout's first record at 0; the Xbox layout's chunks reaching the end exactly:
 *   recognise reads the chunk heads only, list scans the resource chunk).
 *
 * EASHPI 1: Electronic Arts' "SHPI" image files (.fsh: FIFA 2005's GUI images and stadium texture sets, SimCity 4's
 *   textures inside its DBPF files). Little-endian: "SHPI", the file's size, the entry count N, a 4-byte directory id
 *   ("G358", "G359"), N entries of a 4-byte name and the offset of its image; then (most files) "Buy ERTS" up to the
 *   first image; then the images, each a 16-byte head (a code byte: the pixel format; the 24-bit offset of its next block
 *   from its start, 0 for none: palettes, names and other blocks chained behind it; its width and height; its centre and
 *   position) and its pixels, its chained blocks after it. A stadium's set holds its textures by name (tp00, skcd, scor,
 *   seat, ...), shared between sets, as EATPK's texture packs hold theirs. MEMBERS: every image by its name (the 4 bytes,
 *   trailing spaces and NULs cut; an empty name "<index, 4 digits>"; a name met twice gets "~2"), from its offset to the
 *   next image's (in offset order) or the file's end: its head, pixels and chained blocks. Recognised: "SHPI", the size
 *   as the file's, 1 to 65536 entries, the table inside the file, every image after the table and at least 16 bytes long,
 *   no two images at one offset, every chained block inside its member.
 *
 * PIKBUN 1: Pikmin's (GameCube) texture bundles (dataDir/screen/<language>_tex/screen.bun, on the disc and in the Open
 *   Nectar data): big-endian, the record count N, then N records back to back to exactly the end, each a 32-bit type
 *   (1 in every real one), the file's size S, the name's length L, the name in L bytes (a path, NUL-padded:
 *   "screen/eng_tex/0p.bti"; a name that fills its length has no NUL), then S bytes: the whole file (a BTI texture).
 *   MEMBERS: the names as paths (a name met twice gets "~2"). Recognised: 1 to 65,536 records, every type under 256,
 *   every name field 1 to 256 bytes and not empty, the walk ending at the file's end exactly.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S3_TABLE_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static unsigned le16(const unsigned char *p) { return (unsigned)(p[0] | p[1] << 8); }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    if (at > c->size || n > c->size - at) return VG_ERR;
    return n ? c->read(c->ctx, at, buf, n) : VG_OK;
}

/* reads [at, at + n) into a malloc'd buffer, or NULL */
static unsigned char *grab(const vg_reader *c, uint64_t at, uint64_t n)
{
    if (at > c->size || n > c->size - at || n > S3_TABLE_MAX) return NULL;
    unsigned char *p = malloc(n ? (size_t)n : 1);
    if (p && n && c->read(c->ctx, at, p, (size_t)n) != VG_OK) { free(p); return NULL; }
    return p;
}

/* ---- a listing being built: entries and their names in one arena ---------------------------------------------------- */

typedef struct ents {
    vgarc_entry *e;
    size_t n, cap;
    unsigned char *names;
    size_t names_n, names_cap;
    size_t *name_at;            /* (the arena moves: names are placed when the listing is done) */
    int oom;
} ents;

static void ents_free(ents *l) { free(l->e); free(l->names); free(l->name_at); memset(l, 0, sizeof *l); }

static int ents_add(ents *l, const void *name, size_t name_n, uint64_t at, uint64_t n)
{
    if (l->oom || l->n >= VG_MAX_MEMBERS) return -1;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        vgarc_entry *e = realloc(l->e, cap * sizeof *e);
        size_t *na = e ? realloc(l->name_at, cap * sizeof *na) : NULL;
        if (!e || !na) { if (e) l->e = e; l->oom = 1; return -1; }
        l->e = e;
        l->name_at = na;
        l->cap = cap;
    }
    if (l->names_n + name_n > l->names_cap) {
        size_t cap = l->names_cap ? l->names_cap * 2 : 4096;
        while (cap < l->names_n + name_n) cap *= 2;
        unsigned char *q = realloc(l->names, cap);
        if (!q) { l->oom = 1; return -1; }
        l->names = q;
        l->names_cap = cap;
    }
    memcpy(l->names + l->names_n, name, name_n);
    memset(&l->e[l->n], 0, sizeof l->e[l->n]);
    l->name_at[l->n] = l->names_n;
    l->e[l->n].name_n = name_n;
    l->e[l->n].at = n ? at : 0;
    l->e[l->n].n = n;
    l->e[l->n].kind = VG_FILE;
    l->names_n += name_n;
    l->n++;
    return 0;
}

static int ents_emit(ents *l, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    for (size_t i = 0; i < l->n; ++i) l->e[i].name = l->names + l->name_at[i];
    return vgarc_emit(l->e, l->n, 0, VG_IN_CONTAINER, who, fn, user, err, errlen);
}

typedef int (*walk_fn)(const vg_reader *c, ents *l);   /* 1: this format's (l filled), 0: not */

static int recognise_with(walk_fn w, const vg_reader *c)
{
    ents l;
    memset(&l, 0, sizeof l);
    int ok = w(c, &l);
    ents_free(&l);
    return ok;
}

static int list_with(walk_fn w, const char *who, const char *what, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents l;
    memset(&l, 0, sizeof l);
    int rc = VG_ERR;
    if (!w(c, &l)) seterr(err, errlen, "%s: not %s", who, what);
    else rc = ents_emit(&l, who, fn, user, err, errlen);
    ents_free(&l);
    return rc;
}

/* 1 when the members tile [start, end) exactly: sorted by place, the first at start, each where the one before ends, the
 * last ending at end, no gap and no overlap (members of no bytes aside) */
typedef struct rng { uint64_t at, n; } rng;
static int cmp_rng(const void *a, const void *b)
{
    const rng *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : x->n < y->n ? -1 : x->n > y->n;
}
static int tiles(const ents *l, uint64_t start, uint64_t end)
{
    rng *r = malloc((l->n ? l->n : 1) * sizeof *r);
    if (!r) return 0;
    size_t k = 0;
    for (size_t i = 0; i < l->n; ++i) if (l->e[i].n) { r[k].at = l->e[i].at; r[k].n = l->e[i].n; ++k; }
    qsort(r, k, sizeof *r, cmp_rng);
    uint64_t pos = start;
    int ok = k > 0;
    for (size_t i = 0; i < k && ok; ++i) {
        if (r[i].at != pos) ok = 0;
        pos = r[i].at + r[i].n;
    }
    free(r);
    return ok && pos == end;
}

/* ---- DPIG --------------------------------------------------------------------------------------------------------- */

#define PIG_MAX 65536u

static int pig_name(const unsigned char *r, const char *dir, int frame, const char *ext, char *out)
{
    size_t k = 0;
    while (k < 8 && r[k]) ++k;
    int n = (int)strlen(dir);
    memcpy(out, dir, (size_t)n);
    memcpy(out + n, r, k);
    n += (int)k;
    if (frame >= 0) n += snprintf(out + n, 8, ".%d", frame);
    n += snprintf(out + n, 8, "%s", ext);
    return n;
}

static int dpig_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12];
    if (rd(c, 0, h, 12) != VG_OK) return 0;
    int d2 = !memcmp(h, "PPIG", 4);
    uint64_t tab;
    uint32_t nb, ns = 0;
    const unsigned esz = d2 ? 18 : 17;
    if (d2) {
        if (le32(h + 4) != 2) return 0;
        nb = le32(h + 8);
        tab = 12;
    } else {
        const uint64_t s = le32(h);
        unsigned char q[8];
        if (s < 4 || rd(c, s, q, 8) != VG_OK) return 0;
        nb = le32(q);
        ns = le32(q + 4);
        tab = s + 8;
    }
    if (nb > PIG_MAX || ns > PIG_MAX || nb + ns == 0) return 0;
    const uint64_t tn = (uint64_t)nb * esz + (uint64_t)ns * 20;
    unsigned char *t = grab(c, tab, tn);
    if (!t) return 0;
    const uint64_t base = tab + tn;
    int ok = 1;
    for (uint32_t i = 0; i < nb && ok; ++i) {
        const unsigned char *r = t + (size_t)i * esz;
        const unsigned dfl = r[8];
        uint64_t w = r[9], hh = r[10];
        unsigned flags;
        uint64_t off;
        if (d2) { w += (uint64_t)(r[11] & 15) << 8; hh += (uint64_t)(r[11] & 0xF0) << 4; flags = r[12]; off = le32(r + 14); }
        else { if (dfl & 128) w += 256; flags = r[11]; off = le32(r + 13); }
        uint64_t n = w * hh;
        if (off > c->size - base) { ok = 0; break; }
        if (flags & 8) {
            unsigned char z[4];
            if (rd(c, base + off, z, 4) != VG_OK) { ok = 0; break; }
            n = le32(z);
            if (n < 4) { ok = 0; break; }
        }
        if (n > c->size - base - off) { ok = 0; break; }
        char nm[40];
        int k = pig_name(r, "bitmaps/", (dfl & 64) ? (int)(dfl & 63) : -1, ".bm", nm);
        if (ents_add(l, nm, (size_t)k, base + off, n)) ok = 0;
    }
    for (uint32_t i = 0; i < ns && ok; ++i) {
        const unsigned char *r = t + (size_t)nb * esz + (size_t)i * 20;
        const uint64_t n = le32(r + 12), off = le32(r + 16);
        if (off > c->size - base || n > c->size - base - off) { ok = 0; break; }
        char nm[40];
        int k = pig_name(r, "sounds/", -1, ".raw", nm);
        if (ents_add(l, nm, (size_t)k, base + off, n)) ok = 0;
    }
    free(t);
    return ok && tiles(l, base, c->size);
}

/* ---- HWWXD, HWVCE ------------------------------------------------------------------------------------------------- */

static int wxd_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (rd(c, 0, h, 8) != VG_OK || memcmp(h, "WXD1", 4) != 0) return 0;
    uint64_t pos = 8;
    while (pos < c->size) {
        if (rd(c, pos, h, 8) != VG_OK || memcmp(h, "DATA", 4) != 0) return 0;
        const uint64_t n = le32(h + 4);
        if (n > c->size - pos - 8) return 0;
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%03zu.dat", l->n);
        if (ents_add(l, nm, (size_t)k, pos + 8, n)) return 0;
        pos += 8 + n;
    }
    return l->n > 0;
}

static int vce_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (rd(c, 0, h, 8) != VG_OK || memcmp(h, "VCE0", 4) != 0) return 0;
    uint64_t pos = 8;
    size_t line = 0;
    while (pos < c->size) {
        if (rd(c, pos, h, 8) != VG_OK || memcmp(h, "INFO", 4) != 0) return 0;
        const uint64_t ni = le32(h + 4);
        if (ni > c->size - pos - 8) return 0;
        const uint64_t at_i = pos + 8;
        pos = at_i + ni;
        if (rd(c, pos, h, 8) != VG_OK || memcmp(h, "DATA", 4) != 0) return 0;
        const uint64_t nd = le32(h + 4);
        if (nd > c->size - pos - 8) return 0;
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%05zu.dat", line);
        if (ents_add(l, nm, (size_t)k, pos + 8, nd)) return 0;
        if (ni) {
            k = snprintf(nm, sizeof nm, "%05zu.txt", line);
            if (ents_add(l, nm, (size_t)k, at_i, ni)) return 0;
        }
        pos += 8 + nd;
        ++line;
    }
    return line > 0;
}

/* ---- CRIBKS ------------------------------------------------------------------------------------------------------- */

#define BKS_UNIT 2048u
#define BKS_HEAD 32u

/* the index's place in the side input: the whole side (a .ssh), else an index ending exactly at the side's end (a
 * level's LevelDat.bin carries its Music.bks index last), the fewest entries first; 1 when found */
static int bks_index(const vg_reader *ssh, uint64_t *at, unsigned *ne)
{
    unsigned char h[BKS_HEAD];
    if (rd(ssh, 0, h, BKS_HEAD) == VG_OK && le32(h + 8) == 0 && le32(h + 12) == 5 && le32(h + 24) == BKS_HEAD && le16(h + 22)
        && ssh->size == BKS_HEAD + (uint64_t)le16(h + 22) * 8) {
        *at = 0;
        *ne = le16(h + 22);
        return 1;
    }
    const uint64_t tail_max = BKS_HEAD + 8ull * 65535;
    const uint64_t tn = ssh->size < tail_max ? ssh->size : tail_max;
    if (tn < BKS_HEAD + 8) return 0;
    unsigned char *t = grab(ssh, ssh->size - tn, tn);
    if (!t) return 0;
    int found = 0;
    for (unsigned e = 1; e <= 65535 && BKS_HEAD + 8ull * e <= tn && !found; ++e) {
        const unsigned char *q = t + (tn - BKS_HEAD - 8ull * e);
        if (le32(q + 8) == 0 && le32(q + 12) == 5 && le32(q + 24) == BKS_HEAD && le16(q + 22) == e) {
            *at = ssh->size - BKS_HEAD - 8ull * e;
            *ne = e;
            found = 1;
        }
    }
    free(t);
    return found;
}

static int bks_walk(const vg_reader *c, const vg_reader *ssh, ents *l, char *err, size_t errlen)
{
    uint64_t ia;
    unsigned ne;
    if (!bks_index(ssh, &ia, &ne)) {
        seterr(err, errlen, "cribks: the side input is not a Black .ssh index, nor ends with one");
        return 0;
    }
    unsigned char *t = grab(ssh, ia + BKS_HEAD, (uint64_t)ne * 8);
    if (!t) { seterr(err, errlen, "cribks: the index does not read"); return 0; }
    uint64_t pos = 0;
    int ok = 1;
    for (unsigned i = 0; i < ne && ok; ++i) {
        const unsigned char *r = t + (size_t)i * 8;
        const uint64_t at = (uint64_t)le16(r) * BKS_UNIT, n = (uint64_t)le16(r + 2) * BKS_UNIT;
        if (at != pos || n == 0 || n > c->size - at) {
            seterr(err, errlen, "cribks: sound %u of the index (at %llu, %llu bytes) does not follow the one before inside the bank",
                   i, (unsigned long long)at, (unsigned long long)n);
            ok = 0;
            break;
        }
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%04u.snd", i);
        if (ents_add(l, nm, (size_t)k, at, n)) { seterr(err, errlen, "cribks: out of memory"); ok = 0; }
        pos = at + n;
    }
    free(t);
    if (ok && pos != c->size) {
        seterr(err, errlen, "cribks: the index's sounds end at %llu, the bank at %llu", (unsigned long long)pos, (unsigned long long)c->size);
        ok = 0;
    }
    return ok;
}

static int cribks_recognise(const vg_reader *c) { (void)c; return 0; }   /* (never by the bank's bytes alone: see the top) */

static int cribks_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents l;
    memset(&l, 0, sizeof l);
    int rc = VG_ERR;
    if (bks_walk(c, &sides[0], &l, err, errlen)) rc = ents_emit(&l, "cribks", fn, user, err, errlen);
    ents_free(&l);
    return rc;
}

/* ---- COCXBD 2 ----------------------------------------------------------------------------------------------------- */

static int cocpc_walk(const vg_reader *c, ents *l)
{
    uint64_t pos = 0;
    for (size_t i = 0; i < 65536; ++i) {
        unsigned char r[18];
        if (c->size - pos < 18 || c->read(c->ctx, pos, r, 18) != VG_OK) break;
        uint64_t sz = le32(r + 10);
        int fmt_ok = 1;
        for (int k = 2; k < 6; ++k) if (!((r[k] >= '0' && r[k] <= '9') || (r[k] >= 'A' && r[k] <= 'Z'))) fmt_ok = 0;
        if ((size_t)(r[0] | r[1] << 8) != i || !fmt_ok || memcmp(r + 14, "DDS ", 4) != 0 || sz < 4 || sz > c->size - pos - 14) break;
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%03zu.dds", i);
        if (ents_add(l, nm, (size_t)k, pos + 14, sz)) return 0;
        pos += 14 + sz;
    }
    return l->n > 0;
}

#define XBD_MAX_CHUNKS 64u
#define XBD_SCAN (1u << 20)

/* every whole "XPR0" file inside [at, at + n) of c, in order */
static int xpr_scan(const vg_reader *c, uint64_t at, uint64_t n, ents *l)
{
    unsigned char *b = malloc(XBD_SCAN + 12);
    if (!b) return 0;
    const uint64_t end = at + n;
    uint64_t p = at;
    int ok = 1;
    while (ok && p + 12 <= end) {
        size_t got = (size_t)(end - p < XBD_SCAN + 12 ? end - p : XBD_SCAN + 12);
        if (rd(c, p, b, got) != VG_OK) { ok = 0; break; }
        uint64_t next = p + (got > 11 ? got - 11 : 1);
        for (size_t i = 0; i + 12 <= got; ++i) {
            if (b[i] != 'X' || memcmp(b + i, "XPR0", 4) != 0) continue;
            const uint64_t tot = le32(b + i + 4), hs = le32(b + i + 8);
            if (tot == 0 || tot % 2048 || hs == 0 || hs % 2048 || hs > tot || tot > end - (p + i)) continue;
            char nm[16];
            int k = snprintf(nm, sizeof nm, "%02zu.xpr", l->n);
            if (ents_add(l, nm, (size_t)k, p + i, tot)) { ok = 0; break; }
            next = p + i + tot;    /* past this file: no signature inside it is another */
            break;
        }
        p = next;
    }
    free(b);
    return ok;
}

static int cocxbox_walk_scan(const vg_reader *c, ents *l, int scan)
{
    unsigned char h[12];
    if (rd(c, 0, h, 12) != VG_OK || memcmp(h, "KNHC", 4) != 0 || le32(h + 4) != 1) return 0;
    const uint32_t nc = le32(h + 8);
    if (nc == 0 || nc > XBD_MAX_CHUNKS) return 0;
    uint64_t pos = 12, resl = 0, resl_n = 0;
    int have = 0;
    for (uint32_t i = 0; i < nc; ++i) {
        unsigned char t[8];
        if (rd(c, pos, t, 8) != VG_OK) return 0;
        for (int k = 0; k < 4; ++k) if (t[k] < 'A' || t[k] > 'Z') return 0;
        const uint64_t n = le32(t + 4);
        if (n > c->size - pos - 8) return 0;
        if ((!memcmp(t, "LSER", 4) || !memcmp(t, "CSER", 4)) && !have) { resl = pos + 8; resl_n = n; have = 1; }
        pos += 8 + n;
    }
    if (pos != c->size) return 0;
    return have && scan ? xpr_scan(c, resl, resl_n, l) : 1;
}
static int cocxbox_walk(const vg_reader *c, ents *l) { return cocxbox_walk_scan(c, l, 1); }

static int cocxbd2_walk(const vg_reader *c, ents *l)
{
    unsigned char h[4];
    if (rd(c, 0, h, 4) == VG_OK && !memcmp(h, "KNHC", 4)) return cocxbox_walk(c, l);
    return cocpc_walk(c, l);
}

/* ---- EASHPI ------------------------------------------------------------------------------------------------------- */

#define SHPI_MAX 65536u

typedef struct shent { uint64_t at; uint32_t idx; } shent;
static int cmp_shent(const void *a, const void *b)
{
    const shent *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : (x->idx > y->idx) - (x->idx < y->idx);
}

static int shpi_walk(const vg_reader *c, ents *l)
{
    unsigned char h[16];
    if (rd(c, 0, h, 16) != VG_OK || memcmp(h, "SHPI", 4) != 0 || le32(h + 4) != c->size) return 0;
    const uint32_t n = le32(h + 8);
    if (n == 0 || n > SHPI_MAX) return 0;
    const uint64_t tab = 16 + (uint64_t)n * 8;
    unsigned char *t = grab(c, 16, (uint64_t)n * 8);
    shent *o = malloc((size_t)n * sizeof *o);
    int ok = t && o;
    for (uint32_t i = 0; i < n && ok; ++i) {
        o[i].at = le32(t + (size_t)i * 8 + 4);
        o[i].idx = i;
        if (o[i].at < tab || o[i].at > c->size) ok = 0;
    }
    if (ok) qsort(o, n, sizeof *o, cmp_shent);
    uint64_t *endof = ok ? malloc((size_t)n * sizeof *endof) : NULL;
    if (!endof) ok = 0;
    for (uint32_t k = 0; k < n && ok; ++k) {
        const uint64_t at = o[k].at, end = k + 1 < n ? o[k + 1].at : c->size;
        if (end < at + 16) { ok = 0; break; }
        endof[o[k].idx] = end;
        uint64_t p = at;     /* the chained blocks stay inside the member */
        for (unsigned hop = 0; hop < 4096; ++hop) {
            unsigned char b[4];
            if (rd(c, p, b, 4) != VG_OK) { ok = 0; break; }
            const uint64_t nx = (uint64_t)b[1] | (uint64_t)b[2] << 8 | (uint64_t)b[3] << 16;
            if (!nx) break;
            p += nx;
            if (p + 4 > end) { ok = 0; break; }
            if (hop == 4095) ok = 0;
        }
    }
    for (uint32_t i = 0; i < n && ok; ++i) {   /* in table order: a repeated name's "~2" goes to the later entry */
        const unsigned char *nm = t + (size_t)i * 8;
        const uint64_t at = le32(nm + 4);
        size_t len = 4;
        while (len && (nm[len - 1] == ' ' || nm[len - 1] == 0)) --len;
        char buf[16];
        if (len == 0) len = (size_t)snprintf(buf, sizeof buf, "%04u", i);
        else memcpy(buf, nm, len);
        if (ents_add(l, buf, len, at, endof[i] - at)) ok = 0;
    }
    free(endof);
    free(o);
    free(t);
    return ok;
}

/* ---- PIKBUN ------------------------------------------------------------------------------------------------------- */

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int pikbun_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12 + 256];
    if (rd(c, 0, h, 4) != VG_OK) return 0;
    const uint32_t n = be32(h);
    if (n == 0 || n > 65536) return 0;
    uint64_t pos = 4;
    for (uint32_t i = 0; i < n; ++i) {
        if (rd(c, pos, h, 12) != VG_OK) return 0;
        const uint64_t sz = be32(h + 4), nl = be32(h + 8);
        if (be32(h) >= 256 || nl == 0 || nl > 256 || rd(c, pos + 12, h + 12, (size_t)nl) != VG_OK) return 0;
        size_t k = 0;
        while (k < nl && h[12 + k]) ++k;
        if (k == 0) return 0;
        const uint64_t at = pos + 12 + nl;
        if (sz > c->size - at) return 0;
        if (ents_add(l, h + 12, k, at, sz)) return 0;
        pos = at + sz;
    }
    return pos == c->size;
}

/* ---- the plugins -------------------------------------------------------------------------------------------------- */

#define LISTED(sym, NAME, VER, who, what, walk, summary)                                                                \
    static int sym##_recognise(const vg_reader *c) { return recognise_with(walk, c); }                                  \
    static int sym##_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)                     \
    { return list_with(walk, who, what, c, fn, user, err, errlen); }                                                     \
    const vg_plugin vg_plugin_##sym = { VG_PLUGIN_ABI, NAME, VER, summary, sym##_recognise, sym##_list,                   \
                                        NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };

LISTED(dpig, "DPIG", 1, "dpig", "a Descent .PIG (\"PPIG\" 2, or Descent's tables offset) whose bitmaps and sounds tile it", dpig_walk,
       "Descent and Descent II bitmap and sound files (.PIG): every bitmap and sound by its name, listed")
LISTED(hwwxd, "HWWXD", 1, "hwwxd", "a Homeworld .wxd (\"WXD1\", DATA chunks to the end)", wxd_walk,
       "Homeworld music bank (.wxd: \"WXD1\", one DATA chunk a track), listed")
LISTED(hwvce, "HWVCE", 1, "hwvce", "a Homeworld .vce (\"VCE0\", INFO and DATA chunk pairs to the end)", vce_walk,
       "Homeworld speech bank (.vce: \"VCE0\", a line's text and speech in INFO and DATA chunks), listed")
LISTED(pikbun, "PIKBUN", 1, "pikbun", "a Pikmin .bun (a count, then typed, named, sized records to the end)", pikbun_walk,
       "Pikmin (GameCube) texture bundle (.bun: named BTI files back to back), listed")
/* (COCXBD 2's recognise walks the Xbox layout's chunks without scanning RESL for its XPR0 files: list does that) */
static int cocxbd2_recognise(const vg_reader *c)
{
    unsigned char h[4];
    ents l;
    memset(&l, 0, sizeof l);
    int ok = rd(c, 0, h, 4) == VG_OK && !memcmp(h, "KNHC", 4) ? cocxbox_walk_scan(c, &l, 0) : cocpc_walk(c, &l);
    ents_free(&l);
    return ok;
}
static int cocxbd2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_with(cocxbd2_walk, "cocxbd", "a Call of Cthulhu .xbd (the PC layout's DDS records from 0, or the Xbox layout's KNHC chunks)",
                     c, fn, user, err, errlen);
}
const vg_plugin vg_plugin_cocxbd2 = { VG_PLUGIN_ABI, "COCXBD", 2,
                                      "Call of Cthulhu: Dark Corners of the Earth level resources (.pc.xbd: its DDS textures; Xbox .xbd: "
                                      "the XPR0 file in its RESL chunk); the level data stays",
                                      cocxbd2_recognise, cocxbd2_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

static int eashpi_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents l;
    memset(&l, 0, sizeof l);
    int rc = VG_ERR;
    if (!shpi_walk(c, &l)) seterr(err, errlen, "eashpi: not an EA \"SHPI\" image file whose images and their blocks fit");
    else {
        for (size_t i = 0; i < l.n; ++i) l.e[i].name = l.names + l.name_at[i];
        rc = vgarc_emit(l.e, l.n, VGARC_FLAT, VG_IN_CONTAINER, "eashpi", fn, user, err, errlen);
    }
    ents_free(&l);
    return rc;
}
static int eashpi_recognise(const vg_reader *c) { return recognise_with(shpi_walk, c); }
const vg_plugin vg_plugin_eashpi = { VG_PLUGIN_ABI, "EASHPI", 1,
                                     "Electronic Arts \"SHPI\" image file (.fsh): every image, with its chained blocks, by its name, listed",
                                     eashpi_recognise, eashpi_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_cribks = {
    VG_PLUGIN_ABI,
    "CRIBKS",
    1,
    "Criterion sound bank of Black (.bks) with one side input, its index (the .ssh of the same name): every sound by its "
    "entry, listed",
    cribks_recognise,
    NULL, NULL, NULL, NULL, NULL, NULL,
    1, cribks_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
