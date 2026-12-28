/* opck.c - the OPCK format plugin, version 1 (vgplugin.h): the packs of Eukaryot's Oxygen engine (Sonic 3 A.I.R.:
 * data/enginedata.bin, data/gamedata.bin, the remastered soundtrack's audioremaster.bin). Listed only: every file is
 * one range of the pack, stored as it is. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as read from the three real packs: "OPCK", a version (3), 4 bytes (01 02 02 24, or
 * 00 26 11 22: kept), the directory's length and the number of files (32-bit each); the DIRECTORY from byte 20: per file
 * its path's length (16-bit), the path ('/' between folders), its offset and its length (32-bit each); the files follow
 * the directory.
 * MEMBERS: every file under its path. Recognised: "OPCK", version 3, a directory that holds exactly its files' entries
 * and every file inside the pack.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "opck"
#define OPCK_DIR_MAX (64u << 20)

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
static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int parse(const vg_reader *c, vgarc_entry **out, size_t *nout, unsigned char **dir, char *err, size_t errlen)
{
    unsigned char h[20];
    if (c->size < 20 || rd(c, 0, h, 20) != VG_OK || memcmp(h, "OPCK", 4) != 0 || le32(h + 4) != 3) {
        seterr(err, errlen, WHO ": not an Oxygen pack (\"OPCK\", version 3)");
        return VG_ERR;
    }
    const uint32_t dl = le32(h + 12), n = le32(h + 16);
    if (dl > OPCK_DIR_MAX || dl > c->size - 20 || (uint64_t)n * 10 > dl) { seterr(err, errlen, WHO ": a directory that does not fit"); return VG_ERR; }
    unsigned char *d = malloc(dl ? dl : 1);
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!d || !e) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, 20, d, dl) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    size_t i = 0;
    for (uint32_t k = 0; k < n; ++k) {
        if (dl - i < 2 || dl - i - 2 < le16(d + i) + 8u) { seterr(err, errlen, WHO ": the directory ends inside an entry"); goto done; }
        const uint32_t l = le16(d + i);
        const uint64_t o = le32(d + i + 2 + l), s = le32(d + i + 6 + l);
        if (o > c->size || s > c->size - o || (s && o < 20ull + dl)) { seterr(err, errlen, WHO ": file %u lies outside the data", k); goto done; }
        e[k].name = d + i + 2;
        e[k].name_n = l;
        e[k].at = s ? o : 0;
        e[k].n = s;
        i += 10 + (size_t)l;
    }
    if (i != dl) { seterr(err, errlen, WHO ": %zu bytes after the directory's last entry", dl - i); goto done; }
    *out = e;
    *nout = n;
    *dir = d;
    e = NULL;
    d = NULL;
    rc = VG_OK;
done:
    free(d);
    free(e);
    return rc;
}

static int op_recognise(const vg_reader *c)
{
    vgarc_entry *e;
    size_t n;
    unsigned char *d;
    if (parse(c, &e, &n, &d, NULL, 0) != VG_OK) return 0;
    free(e);
    free(d);
    return 1;
}
static int op_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e;
    size_t n;
    unsigned char *d;
    if (parse(c, &e, &n, &d, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(e);
    free(d);
    return rc;
}

const vg_plugin vg_plugin_opck = {
    VG_PLUGIN_ABI, "OPCK", 1,
    "Oxygen engine pack (\"OPCK\" 3: Sonic 3 A.I.R. enginedata.bin, gamedata.bin, audioremaster.bin): stored files, each a range",
    op_recognise, op_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
