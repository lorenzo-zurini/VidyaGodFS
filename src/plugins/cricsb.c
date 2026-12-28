/* cricsb.c - the CRICSB format plugin, version 1 (vgplugin.h): CRI Middleware's cue sheet binaries (.csb), the sound
 * banks of Sonic Unleashed (its Hedgehog .ar archives hold nine, 33.5 MB). A listed-only format: every sound is one range
 * of the bank, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side
 * inputs. (The census had judged them plain engine data; the plain audit of 12-22 found the ADX files inside.)
 *
 * THE FORMAT: CRI's "@UTF" tables, nested. A table (big-endian): "@UTF", its size S (the bytes after this word), then
 * from offset 8: a 16-bit version, the rows' offset (16-bit), the strings' offset, the data's offset, the table's name
 * (an offset into the strings), the number of columns (16-bit), the row width (16-bit) and the number of rows (32-bit),
 * all offsets from byte 8; then the columns: a flags byte (high nibble the storage: 1 none, 3 a constant kept in the
 * column table, 5 a value per row; low nibble the type: 0/1 8-bit, 2/3 16-bit, 4/5 32-bit, 6/7 64-bit, 8 float,
 * 9 double, A a string (a 32-bit offset into the strings), B data (a 32-bit offset into the data area and a 32-bit size))
 * and the column's name (a 32-bit string offset), then the constant if the storage says so; then the rows, each the
 * per-row values in column order. A CSB's top table is "TBLCSB" (rows: name, ttype, utf: each row's data another
 * table: TBLCUE, TBLSYN, SOUND_ELEMENT, ...); the SOUND_ELEMENT rows' "data" are the sounds, whole ADX files.
 *
 * MEMBERS: every data value that is not itself a table and is not empty, at any depth (at most 8 tables deep), named
 * "<table>/<row>/<column>.<ext>": the table's name, the row's "name" string when the table has a string column "name"
 * (else the row's index), the column's name, and ".adx" (80 00 ...), ".hca" ("HCA" 0), ".wav" (RIFF WAVE: the SWLPCM
 * tables' PCM sounds) or ".bin". The tables
 * themselves (their headers, rows and strings) stay in the container.
 *
 * Recognised: a top table "@UTF" at 0 named "TBLCSB" whose tables and data all lie inside the file. Bounds: 8 levels,
 * 4,096 columns a table, 2^20 rows, VG_MAX_MEMBERS sounds.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CSB_DEPTH 8
#define CSB_MAXCOL 4096u
#define CSB_MAXROW (1u << 20)
#define CSB_NAME 256u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "cricsb: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t be16(const unsigned char *p) { return (uint32_t)p[0] << 8 | p[1]; }
static uint32_t be32(const unsigned char *p) { return be16(p) << 16 | be16(p + 2); }

typedef struct ent { char *name; uint64_t at, n; } ent;
typedef struct walker { const vg_reader *c; ent *e; size_t n, cap; char *err; size_t errlen; int oom; } walker;

static int add(walker *w, const char *name, uint64_t at, uint64_t n)
{
    if (w->n >= VG_MAX_MEMBERS) { seterr(w->err, w->errlen, "more than %u sounds", VG_MAX_MEMBERS); return -1; }
    if (w->n == w->cap) {
        size_t cap = w->cap ? 2 * w->cap : 64;
        ent *q = realloc(w->e, cap * sizeof *q);
        if (!q) { w->oom = 1; return -1; }
        w->e = q; w->cap = cap;
    }
    w->e[w->n].name = strdup(name);
    if (!w->e[w->n].name) { w->oom = 1; return -1; }
    w->e[w->n].at = at; w->e[w->n].n = n;
    w->n++;
    return 0;
}

/* a NUL-terminated string at `at` (inside [lo, hi)), at most CSB_NAME - 1 bytes, path-safe ('\0' ends it) */
static int str_at(const unsigned char *t, uint64_t tn, uint64_t at, char *out)
{
    size_t k = 0;
    if (at >= tn) return -1;
    while (at + k < tn && t[at + k] && k < CSB_NAME - 1) { out[k] = (char)t[at + k]; ++k; }
    out[k] = 0;
    return 0;
}

static const unsigned csize[16] = { 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 4, 8, 0, 0, 0, 0 };

/* one table at `base` (in the file): its data values; 0, or -1 (why in err) */
static int table(walker *w, uint64_t base, int depth, const char *path)
{
    const vg_reader *c = w->c;
    unsigned char h[32];
    if (depth > CSB_DEPTH) { seterr(w->err, w->errlen, "tables nested deeper than %d", CSB_DEPTH); return -1; }
    if (base > c->size || c->size - base < 32 || c->read(c->ctx, base, h, 32) != VG_OK || memcmp(h, "@UTF", 4) != 0) {
        seterr(w->err, w->errlen, "no @UTF table at %llu", (unsigned long long)base); return -1;
    }
    const uint64_t tn = 8ull + be32(h + 4);
    if (tn < 32 || tn > c->size - base) { seterr(w->err, w->errlen, "the table at %llu runs past the file's end", (unsigned long long)base); return -1; }
    unsigned char *t = malloc((size_t)tn);
    if (!t) { w->oom = 1; return -1; }
    int rc = -1;
    char *names = NULL;
    if (c->read(c->ctx, base, t, (size_t)tn) != VG_OK) { seterr(w->err, w->errlen, "the table at %llu does not read", (unsigned long long)base); goto done; }
    const uint64_t rows_at = 8ull + be16(t + 10), strs = 8ull + be32(t + 12), data = 8ull + be32(t + 16);
    const uint32_t name_off = be32(t + 20), ncol = be16(t + 24), width = be16(t + 26), nrow = be32(t + 28);
    if (ncol > CSB_MAXCOL || nrow > CSB_MAXROW || rows_at > tn || strs > tn || data > tn || rows_at + (uint64_t)width * nrow > tn) {
        seterr(w->err, w->errlen, "the table at %llu has a layout that does not fit", (unsigned long long)base); goto done;
    }
    char tname[CSB_NAME];
    if (str_at(t, tn, strs + name_off, tname)) { seterr(w->err, w->errlen, "the table at %llu has no name", (unsigned long long)base); goto done; }
    if (depth == 0 && strcmp(tname, "TBLCSB") != 0) { seterr(w->err, w->errlen, "not a cue sheet (its first table is \"%s\")", tname); goto done; }
    /* the columns: their flags, names, constant positions and row offsets */
    unsigned char *fl = malloc(ncol ? ncol : 1);
    uint64_t *cpos = malloc((ncol ? ncol : 1) * sizeof *cpos), *rpos = malloc((ncol ? ncol : 1) * sizeof *rpos);
    names = malloc((size_t)(ncol ? ncol : 1) * CSB_NAME);
    if (!fl || !cpos || !rpos || !names) { free(fl); free(cpos); free(rpos); w->oom = 1; goto done; }
    uint64_t p = 32, ro = 0;
    int name_col = -1, ok = 1;
    for (uint32_t i = 0; i < ncol && ok; ++i) {
        if (p + 5 > rows_at) { ok = 0; break; }
        fl[i] = t[p];
        const unsigned st = fl[i] >> 4, ty = fl[i] & 15;
        if (str_at(t, tn, strs + be32(t + p + 1), names + (size_t)i * CSB_NAME)) { ok = 0; break; }
        p += 5;
        if (ty > 11 || (st != 1 && st != 3 && st != 5)) { ok = 0; break; }
        cpos[i] = p; rpos[i] = ro;
        if (st == 3) p += csize[ty];
        if (st == 5) ro += csize[ty];
        if (st == 5 && ty == 10 && strcmp(names + (size_t)i * CSB_NAME, "name") == 0) name_col = (int)i;
    }
    if (!ok || ro > width || p > rows_at) {
        seterr(w->err, w->errlen, "the table \"%s\" at %llu has columns that do not read", tname, (unsigned long long)base);
        free(fl); free(cpos); free(rpos); goto done;
    }
    for (uint32_t r = 0; r < nrow && rc != -2; ++r) {
        const unsigned char *row = t + rows_at + (uint64_t)width * r;
        char label[CSB_NAME];
        if (name_col < 0 || str_at(t, tn, strs + be32(row + rpos[name_col]), label) || !label[0]) snprintf(label, sizeof label, "%u", r);
        for (uint32_t i = 0; i < ncol; ++i) {
            if ((fl[i] & 15) != 11 || (fl[i] >> 4) == 1) continue;
            const unsigned char *v = (fl[i] >> 4) == 5 ? row + rpos[i] : t + cpos[i];
            const uint64_t off = be32(v), n = be32(v + 4);
            if (!n) continue;
            if (data + off > tn || n > tn - data - off) { seterr(w->err, w->errlen, "a value of \"%s\" lies outside its table", tname); rc = -2; break; }
            const uint64_t at = base + data + off;
            char sub[3 * CSB_NAME + 512];
            snprintf(sub, sizeof sub, "%s%s%s/%s/%s", path, *path ? "/" : "", tname, label, names + (size_t)i * CSB_NAME);
            if (n >= 4 && memcmp(t + data + off, "@UTF", 4) == 0) {
                if (table(w, at, depth + 1, sub) < 0) { rc = -2; break; }
                continue;
            }
            const unsigned char *b = t + data + off;
            const char *ext = n >= 6 && b[0] == 0x80 && b[1] == 0 ? ".adx" : n >= 4 && memcmp(b, "HCA\0", 4) == 0 ? ".hca"
                            : n >= 12 && memcmp(b, "RIFF", 4) == 0 && memcmp(b + 8, "WAVE", 4) == 0 ? ".wav" : ".bin";
            strncat(sub, ext, sizeof sub - strlen(sub) - 1);
            if (add(w, sub, at, n) < 0) { rc = -2; break; }
        }
    }
    free(fl); free(cpos); free(rpos);
    if (rc != -2) rc = 0;
    else rc = -1;
done:
    free(names);
    free(t);
    return rc;
}

static void free_w(walker *w)
{
    for (size_t i = 0; i < w->n; ++i) free(w->e[i].name);
    free(w->e);
}

static int csb_recognise(const vg_reader *c)
{
    walker w = { c, NULL, 0, 0, NULL, 0, 0 };
    const int r = table(&w, 0, 0, "");
    const int ok = r == 0 && w.n > 0;
    free_w(&w);
    return ok;
}

static int csb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    walker w = { c, NULL, 0, 0, err, errlen, 0 };
    int rc = VG_ERR;
    if (table(&w, 0, 0, "") < 0) { if (w.oom) seterr(err, errlen, "out of memory"); goto done; }
    if (!w.n) { seterr(err, errlen, "no sound in the cue sheet"); goto done; }
    vgarc_entry *e = calloc(w.n, sizeof *e);
    if (!e) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < w.n; ++i) { e[i].name = (const unsigned char *)w.e[i].name; e[i].name_n = strlen(w.e[i].name); e[i].at = w.e[i].at; e[i].n = w.e[i].n; }
    rc = vgarc_emit(e, w.n, 0, VG_IN_CONTAINER, "cricsb", fn, user, err, errlen);
    free(e);
done:
    free_w(&w);
    return rc;
}

const vg_plugin vg_plugin_cricsb = {
    VG_PLUGIN_ABI,
    "CRICSB",
    1,
    "CRI cue sheet binary (.csb: nested @UTF tables; the sounds, whole ADX files, in its SOUND_ELEMENT rows), listed",
    csb_recognise,
    csb_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
