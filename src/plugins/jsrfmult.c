/* jsrfmult.c - the JSRFMULT format plugin, version 1 (vgplugin.h): Jet Set Radio Future's resource bundles (Xbox; the
 * 958 .bin and .dat files under Media that begin "MULT": characters, stages, events, effects, the title). A listed-only
 * format: every resource is one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode, no
 * encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the 958 real files): a tree of NODES. A node is a 16-byte head (its tag, "MULT" or
 * "NORM", its count of entries, two zero words) followed by that many ENTRIES chained one after another: the first at 16,
 * each 16 bytes (start, next, size, flag; start and next counted from the node's head). An entry with flag 0 holds an item
 * at start, which is the entry's own place + 16, of `size` bytes, padded with zeros to next (a multiple of 16); the item
 * is a node itself when it begins "MULT" or "NORM", else a RESOURCE (a model "MDLB", a texture, a table of texture
 * references, event data...). An entry with flag 1 is an empty slot: size 0, start and next both its place + 16. The last
 * entry's next is the node's size: the top node (a "MULT" at 0) ends exactly at the file's end. Real files nest 3 deep
 * ("MULT" inside "NORM" too); 16,842 resources, 315.9 MB of the 316.9 MB.
 *
 * MEMBERS: every resource, by its entries' numbers down the tree, four digits each, a node's being a folder:
 * "0001/0003.mdlb" for a model (an item beginning "MDLB"), ".bin" for any other. Empty slots and the heads stay in the
 * file.
 *
 * Recognised: "MULT" and two zero words at 0, and the whole tree as described (every entry inside its node, every item
 * inside its entry's span, every flag 0 or 1, the chain ending at the node's size), read through a 64 KiB window in fixed
 * memory. Bounds: 2^20 entries, 16 levels.
 */
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "jsrfmult"
#define JM_MAX_ENTRIES (1u << 20)
#define JM_MAX_DEPTH 16

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, WHO ": ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct jm {
    recwin w;
    uint32_t entries;
    /* list only */
    vg_member_fn fn; void *user; int rc;
    char path[JM_MAX_DEPTH * 5 + 8];
} jm;

static int is_node(const unsigned char *h) { return !memcmp(h, "MULT", 4) || !memcmp(h, "NORM", 4); }

/* the node at `base` of `size` bytes: 1 when it reads as described (and, listing, every resource was given) */
static int node(jm *J, uint64_t base, uint64_t size, int depth, size_t plen)
{
    if (depth >= JM_MAX_DEPTH || size < 16) return 0;
    const unsigned char *h = recwin_at(&J->w, base, 16);
    if (!h || !is_node(h) || le32(h + 8) || le32(h + 12)) return 0;
    const uint32_t cnt = le32(h + 4);
    uint64_t q = 16;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (++J->entries > JM_MAX_ENTRIES || q > size || size - q < 16) return 0;
        const unsigned char *e = recwin_at(&J->w, base + q, 16);
        if (!e) return 0;
        const uint64_t s = le32(e), nx = le32(e + 4), n = le32(e + 8), fl = le32(e + 12);
        if (fl == 1) {
            if (n != 0 || s != q + 16 || nx != q + 16) return 0;
        } else if (fl == 0) {
            if (s != q + 16 || n > size - s || nx < s + n || nx > size) return 0;
            const unsigned char *t = n >= 4 ? recwin_at(&J->w, base + s, 4) : NULL;
            const int sub = t && is_node(t);
            const int mdlb = t && !memcmp(t, "MDLB", 4);
            const size_t k = plen + (size_t)snprintf(J->path + plen, sizeof J->path - plen, "%s%04u", plen ? "/" : "", i);
            if (sub) {
                if (!node(J, base + s, n, depth + 1, k)) return 0;
            } else if (J->fn && J->rc == VG_OK) {
                snprintf(J->path + k, sizeof J->path - k, mdlb ? ".mdlb" : ".bin");
                vg_extent x = { base + s, n };
                vg_member m = { J->path, n, VG_FILE, VG_IN_CONTAINER, NULL, n ? 1 : 0, &x };
                J->rc = J->fn(J->user, &m);
            }
            J->path[plen] = 0;
        } else
            return 0;
        q = nx;
    }
    return q == size;
}

/* folders first, in path order: the walk gives "0000", "0000/0000.bin", ... "0001.bin": a folder's members follow it, and
 * entry numbers rise, so the walk's order is path order once each folder is given before its members */
typedef struct lsink { vg_member_fn fn; void *user; char last[JM_MAX_DEPTH * 5 + 8]; } lsink;
static int with_folders(void *u, const vg_member *m)
{
    lsink *L = u;
    /* give every folder of m->path that is not a folder of the previous member's path */
    const char *p = m->path;
    for (const char *s = strchr(p, '/'); s; s = strchr(s + 1, '/')) {
        const size_t k = (size_t)(s - p);
        if (!strncmp(L->last, p, k) && (L->last[k] == '/' )) continue;
        char f[sizeof L->last];
        memcpy(f, p, k); f[k] = 0;
        vg_member d = { f, 0, VG_DIR, VG_IN_CONTAINER, NULL, 0, NULL };
        int r = L->fn(L->user, &d);
        if (r != VG_OK) return r;
    }
    snprintf(L->last, sizeof L->last, "%s", p);
    return L->fn(L->user, m);
}

static int walk(const vg_reader *c, vg_member_fn fn, void *user, int *rc)
{
    jm *J = calloc(1, sizeof *J);
    if (!J) return -1;
    if (recwin_open(&J->w, c, RECWIN_DEFAULT)) { free(J); return -1; }
    lsink L;
    memset(&L, 0, sizeof L);
    L.fn = fn; L.user = user;
    J->fn = fn ? with_folders : NULL;
    J->user = &L;
    J->rc = VG_OK;
    const int ok = c->size >= 16 && c->size <= 0xFFFFFFFFu && node(J, 0, c->size, 0, 0)
                   && !memcmp(recwin_at(&J->w, 0, 4), "MULT", 4);
    if (rc) *rc = J->rc;
    recwin_close(&J->w);
    free(J);
    return ok;
}

static int jm_recognise(const vg_reader *c) { return walk(c, NULL, NULL, NULL) == 1; }

static int jm_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    /* the walk gives members as it checks; a file that turns out wrong half-way has been given part of its members, so
     * check first, then give them */
    const int ok = walk(c, NULL, NULL, NULL);
    if (ok < 0) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (!ok) { seterr(err, errlen, "not a Jet Set Radio Future bundle (a \"MULT\" tree of entries ending at the file's end)"); return VG_ERR; }
    int rc = VG_OK;
    if (walk(c, fn, user, &rc) < 0) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    if (rc == VG_STOP) return VG_OK;
    if (rc != VG_OK) seterr(err, errlen, "the host refused a member");
    return rc;
}

const vg_plugin vg_plugin_jsrfmult = {
    VG_PLUGIN_ABI,
    "JSRFMULT",
    1,
    "Jet Set Radio Future's resource bundles (\"MULT\" trees of \"NORM\" nodes: models, textures, tables): every resource "
    "by its place in the tree, listed",
    jm_recognise,
    jm_list,
    NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
