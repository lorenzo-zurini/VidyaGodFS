/* eavpak.c - the EAVPAK format plugin, version 1 (vgplugin.h): EA Black Box's attribute "vault pack" (Need for Speed:
 * Most Wanted's GLOBAL/gameplay.bin, and the content of GLOBAL/gameplay.lzc, EALZC's member). A listed-only format:
 * every file is one range of the pack, so list gives VG_IN_CONTAINER extents; no decode, no record, no side input.
 *
 * WHAT IT IS (arc-ubixbox, 12-24, the coordinator's question "records of one database, or whole files?"): a pack of
 * WHOLE FILES. Each entry is one compiled vault, the attribute data of one race event or one group ("10_2_1_sprint",
 * "gpcore", "race_bin_01", ...), and every vault is a pair of files the EA tools write separately, a .vlt (its "StrE"
 * and "ExpS" chunks) and a .bin (its "DepN" chunk names the two files: "10_2_1_sprint.vlt", "10_2_1_sprint.bin"). The
 * game loads the pack's vaults one by one; the modding tools unpack it into those .vlt/.bin pairs and pack them again.
 *
 * THE FORMAT (little-endian): "VPAK", the entry count N, the string table's offset S and size; N entries of 20 bytes:
 * the vault's name (an offset in the string table, NUL-terminated), the .vlt's size, the .bin's size, the .vlt's
 * offset, the .bin's offset (from the pack's start). The files follow the string table in entry order, each on a
 * 64-byte boundary (pads of zeros, kept in the pack).
 * MEMBERS: "<name>.vlt" and "<name>.bin" for every entry (arcnames.h rules: a repeated path gets "~2").
 * Recognised: "VPAK", 1 to 65,536 entries, the table and the string table inside the pack, every name a non-empty
 * NUL-terminated string inside the string table, every file after the string table, inside the pack, the files not
 * overlapping, and no more than 63 bytes between one file (in offset order) and the next, or after the last.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VP_MAX 65536u
#define VP_ALIGN 64u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "eavpak: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    if (at > c->size || n > c->size - at) return VG_ERR;
    return n ? c->read(c->ctx, at, buf, n) : VG_OK;
}

typedef struct vf { uint64_t at, n; } vf;
static int by_at(const void *a, const void *b)
{
    const vf *x = a, *y = b;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    return x->n < y->n ? -1 : x->n > y->n;
}

/* the pack's files into *E (2 an entry: .vlt, .bin), names into *strs; the entry count, or -1 with err set */
static long walk(const vg_reader *c, vgarc_entry **E, unsigned char **strs, char *err, size_t errlen)
{
    unsigned char h[16];
    *E = NULL; *strs = NULL;
    if (c->size < 16 || rd(c, 0, h, 16) != VG_OK || memcmp(h, "VPAK", 4)) { seterr(err, errlen, "not a vault pack"); return -1; }
    const uint64_t n = le32(h + 4), so = le32(h + 8), ss = le32(h + 12);
    if (n == 0 || n > VP_MAX || so < 16 + 20 * n || so > c->size || ss == 0 || ss > c->size - so) { seterr(err, errlen, "%llu entries and a string table of %llu bytes at %llu that do not fit", (unsigned long long)n, (unsigned long long)ss, (unsigned long long)so); return -1; }
    unsigned char *t = malloc((size_t)(20 * n)), *st = malloc((size_t)ss + 1);
    vgarc_entry *e = calloc((size_t)(2 * n), sizeof *e);
    vf *f = malloc((size_t)(2 * n) * sizeof *f);
    long rc = -1;
    if (!t || !st || !e || !f) { seterr(err, errlen, "out of memory"); goto done; }
    if (rd(c, 16, t, (size_t)(20 * n)) != VG_OK || rd(c, so, st, (size_t)ss) != VG_OK) { seterr(err, errlen, "the tables do not read"); goto done; }
    st[ss] = 0;
    for (uint64_t i = 0; i < n; ++i) {
        const unsigned char *q = t + 20 * i;
        const uint64_t no = le32(q), vs = le32(q + 4), bs = le32(q + 8), vo = le32(q + 12), bo = le32(q + 16);
        if (no >= ss) { seterr(err, errlen, "entry %llu's name is past the string table", (unsigned long long)i); goto done; }
        const size_t nl = strlen((const char *)st + no);
        if (nl == 0 || no + nl >= ss) { seterr(err, errlen, "entry %llu's name is empty or not ended inside the string table", (unsigned long long)i); goto done; }
        const uint64_t at[2] = { vo, bo }, sz[2] = { vs, bs };
        for (int k = 0; k < 2; ++k) {
            if (at[k] < so + ss || at[k] > c->size || sz[k] > c->size - at[k]) { seterr(err, errlen, "entry %llu's %s (%llu bytes at %llu) is not after the string table inside the pack", (unsigned long long)i, k ? ".bin" : ".vlt", (unsigned long long)sz[k], (unsigned long long)at[k]); goto done; }
            f[2 * i + k].at = at[k]; f[2 * i + k].n = sz[k];
            e[2 * i + k].name = st + no; e[2 * i + k].name_n = nl; e[2 * i + k].at = at[k]; e[2 * i + k].n = sz[k];
        }
    }
    qsort(f, (size_t)(2 * n), sizeof *f, by_at);
    uint64_t end = so + ss;
    for (uint64_t i = 0; i < 2 * n; ++i) {
        if (f[i].at < end || f[i].at - end >= VP_ALIGN) { seterr(err, errlen, "a file at %llu overlaps the one before or leaves %llu bytes after it", (unsigned long long)f[i].at, (unsigned long long)(f[i].at >= end ? f[i].at - end : 0)); goto done; }
        end = f[i].at + f[i].n;
    }
    if (c->size - end >= VP_ALIGN) { seterr(err, errlen, "%llu bytes after the last file", (unsigned long long)(c->size - end)); goto done; }
    *E = e; *strs = st; e = NULL; st = NULL;
    rc = (long)n;
done:
    free(t); free(st); free(e); free(f);
    return rc;
}

static int eavpak_recognise(const vg_reader *c)
{
    vgarc_entry *E;
    unsigned char *s;
    if (walk(c, &E, &s, NULL, 0) < 0) return 0;
    free(E); free(s);
    return 1;
}

static int eavpak_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *E;
    unsigned char *s;
    const long n = walk(c, &E, &s, err, errlen);
    if (n < 0) return VG_ERR;
    /* names: "<name>.vlt" / "<name>.bin" (the string table's names get their extension in a buffer of their own) */
    size_t tot = 0;
    for (long i = 0; i < 2 * n; ++i) tot += E[i].name_n + 5;
    char *nb = malloc(tot ? tot : 1);
    int rc = VG_ERR;
    if (!nb) { seterr(err, errlen, "out of memory"); goto done; }
    char *p = nb;
    for (long i = 0; i < 2 * n; ++i) {
        memcpy(p, E[i].name, E[i].name_n);
        memcpy(p + E[i].name_n, i % 2 ? ".bin" : ".vlt", 4);
        E[i].name = (const unsigned char *)p;
        E[i].name_n += 4;
        p += E[i].name_n + 1;
    }
    rc = vgarc_emit(E, (size_t)(2 * n), 0, VG_IN_CONTAINER, "eavpak", fn, user, err, errlen);
done:
    free(nb); free(E); free(s);
    return rc;
}

const vg_plugin vg_plugin_eavpak = {
    VG_PLUGIN_ABI,
    "EAVPAK",
    1,
    "EA attribute vault packs (\"VPAK\": Need for Speed: Most Wanted's gameplay.bin): every vault's .vlt and .bin, listed",
    eavpak_recognise,
    eavpak_list,
    NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
