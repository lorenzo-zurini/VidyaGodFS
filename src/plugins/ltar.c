/* ltar.c - the LTAR format plugin, version 1 (vgplugin.h): the .Arch00 archives of Monolith's LithTech Jupiter EX
 * engine (F.E.A.R. and its expansions Extraction Point and Perseus Mandate). It is a listed-only format: every file is
 * one range of the archive, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no
 * side inputs.
 *
 * THE FORMAT (version 3). A 48-byte head: "LTAR", the version (3), the size of the name table, the number of
 * directories and of files, 12 bytes, a 16-byte hash (32-bit little-endian each). Then the NAME TABLE (NUL-terminated
 * names, each at a 4-byte boundary), the FILE entries (32 bytes each: its name's offset in the name table (32-bit), the
 * offset of its data, its stored and its decoded size (64-bit each), its compression (32-bit)), then the DIRECTORY
 * entries (16 bytes each: its name's offset, its first subdirectory, its next sibling, its number of files). A
 * directory's name is its whole path ('\' between its parts; the root's is empty); the files belong to the directories
 * in order: the first directory's count of files are the first files, and so on.
 *
 * Only archives whose files are all stored (compression 0, stored size the decoded size) are read: F.E.A.R.'s are. An
 * archive with a compressed file (F.E.A.R. 2's) is refused (its members would not be ranges of the archive).
 *
 * MEMBERS: every file, its path its directory's name, '\', its name (arcnames.h: '\' and '/' separate folders). Two of
 * one path: the later gets "~2", "~3", … A file of no bytes is an empty member. Bytes no file covers (the head, the
 * tables) are not a file's.
 *
 * Bounds: at most VG_MAX_MEMBERS files and directories, tables within the archive and of at most 1 GiB together, every
 * name within the name table, the directories' counts adding up to exactly the files, every file within the archive
 * (refused otherwise). Recognised: "LTAR", version 3, tables that fit.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LTAR_HEAD 48u
#define LTAR_TABLES (1u << 30)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }

static int head(const vg_reader *c, uint64_t *nts, uint64_t *nd, uint64_t *nf)
{
    unsigned char h[LTAR_HEAD];
    if (c->size < LTAR_HEAD || c->read(c->ctx, 0, h, LTAR_HEAD) != VG_OK) return 0;
    if (memcmp(h, "LTAR", 4) != 0 || rd32(h + 4) != 3) return 0;
    *nts = rd32(h + 8);
    *nd = rd32(h + 12);
    *nf = rd32(h + 16);
    if (*nd > VG_MAX_MEMBERS || *nf > VG_MAX_MEMBERS) return 0;
    uint64_t t = *nts + 32 * *nf + 16 * *nd;
    return t <= LTAR_TABLES && t <= c->size - LTAR_HEAD;
}

static int ltar_recognise(const vg_reader *c)
{
    uint64_t a, b, d;
    return head(c, &a, &b, &d);
}

/* the NUL-terminated name at offset o of the name table t[0, n): its length, or -1 */
static long name_at(const unsigned char *t, uint64_t n, uint64_t o)
{
    if (o >= n) return -1;
    const unsigned char *z = memchr(t + o, 0, (size_t)(n - o));
    return z ? (long)(z - (t + o)) : -1;
}

static int ltar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t nts, nd, nf;
    if (!head(c, &nts, &nd, &nf)) { seterr(err, errlen, "ltar: not a LithTech archive (\"LTAR\", version 3, tables within it)"); return VG_ERR; }
    size_t tn = (size_t)(nts + 32 * nf + 16 * nd);
    unsigned char *t = malloc(tn ? tn : 1);
    vgarc_entry *e = calloc(nf ? (size_t)nf : 1, sizeof *e);
    char *pool = NULL;
    int rc = VG_ERR;
    if (!t || !e) { seterr(err, errlen, "ltar: out of memory"); goto done; }
    if (tn && c->read(c->ctx, LTAR_HEAD, t, tn) != VG_OK) { seterr(err, errlen, "ltar: its tables do not read"); goto done; }
    const unsigned char *names = t, *files = t + nts, *dirs = t + nts + 32 * nf;
    /* the paths' room: every file's directory name, '\' and its name */
    uint64_t room = 0, fi = 0;
    for (uint64_t d = 0; d < nd; ++d) {
        const unsigned char *x = dirs + 16 * d;
        uint64_t cnt = rd32(x + 12);
        long dl = name_at(names, nts, rd32(x));
        if (dl < 0) { seterr(err, errlen, "ltar: directory %llu's name lies outside the name table", (unsigned long long)d); goto done; }
        if (cnt > nf - fi) { seterr(err, errlen, "ltar: the directories hold more files than the archive"); goto done; }
        for (uint64_t k = 0; k < cnt; ++k, ++fi) {
            long fl = name_at(names, nts, rd32(files + 32 * fi));
            if (fl < 0) { seterr(err, errlen, "ltar: file %llu's name lies outside the name table", (unsigned long long)fi); goto done; }
            room += (uint64_t)dl + 1 + (uint64_t)fl;
        }
    }
    if (fi != nf) { seterr(err, errlen, "ltar: the directories hold %llu of its %llu files", (unsigned long long)fi, (unsigned long long)nf); goto done; }
    pool = malloc(room ? (size_t)room : 1);
    if (!pool) { seterr(err, errlen, "ltar: out of memory"); goto done; }
    uint64_t o = 0;
    fi = 0;
    for (uint64_t d = 0; d < nd; ++d) {
        const unsigned char *x = dirs + 16 * d;
        uint64_t cnt = rd32(x + 12);
        const unsigned char *dn = names + rd32(x);
        size_t dl = strlen((const char *)dn);
        for (uint64_t k = 0; k < cnt; ++k, ++fi) {
            const unsigned char *f = files + 32 * fi;
            const unsigned char *fnm = names + rd32(f);
            size_t fl = strlen((const char *)fnm);
            uint64_t at = rd64(f + 4), n = rd64(f + 12), dec = rd64(f + 20);
            uint32_t comp = rd32(f + 28);
            if (comp != 0 || n != dec) {
                seterr(err, errlen, "ltar: file %llu is compressed (compression %u, %llu bytes of %llu): not read here",
                       (unsigned long long)fi, comp, (unsigned long long)n, (unsigned long long)dec);
                goto done;
            }
            if (n && (at > c->size || n > c->size - at)) {
                seterr(err, errlen, "ltar: file %llu (%llu bytes at %llu) lies outside the archive", (unsigned long long)fi,
                       (unsigned long long)n, (unsigned long long)at);
                goto done;
            }
            e[fi].name = (const unsigned char *)pool + o;
            memcpy(pool + o, dn, dl);
            pool[o + dl] = '\\';
            memcpy(pool + o + dl + 1, fnm, fl);
            e[fi].name_n = dl + 1 + fl;
            o += dl + 1 + fl;
            e[fi].at = n ? at : 0;
            e[fi].n = n;
        }
    }
    rc = vgarc_emit(e, (size_t)nf, 0, VG_IN_CONTAINER, "ltar", fn, user, err, errlen);
done:
    free(t);
    free(e);
    free(pool);
    return rc;
}

const vg_plugin vg_plugin_ltar = {
    VG_PLUGIN_ABI,
    "LTAR",
    1,
    "LithTech Jupiter EX archive (\"LTAR\" version 3, stored files: F.E.A.R. and its expansions' .Arch00)",
    ltar_recognise,
    ltar_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
