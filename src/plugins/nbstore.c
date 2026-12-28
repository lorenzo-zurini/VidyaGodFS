/* nbstore.c - the NBSTORE format plugin, version 1 (vgplugin.h): game.pak, the store Nebula (the Super Mario Galaxy
 * PC port) imports from the Wii disc. It is a listed-only format: every file is one range of the store, so list gives
 * VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as Nebula 2.0.1 writes it (version 9). A 64-byte header: "NBSTORE\0", the version (32
 * bits, 9), the number of entries n (32 bits), where the ENTRIES begin, where the HASHES begin, where the NAMES begin and
 * their length (64 bits each), then the disc's game ID ("RMGE01"), NUL-padded to the header's end. The files' data
 * follows from byte 64, each file at a multiple of 32, zeros between; then the entries, the hashes and the names.
 *   - An ENTRY is 40 bytes: two 64-bit numbers a and b, its name (the low 32 bits of a 64-bit number: an offset into
 *     the names, a NUL-terminated name there) and its parent (the high 32 bits: its folder's entry), its flags (32 bits:
 *     bit 0, a folder), then for a folder its first child's entry (32 bits) and the number of its children (64 bits),
 *     its children being the entries after it in a run; a file has zeros there. A file's a and b are where its bytes
 *     begin and how many there are; a folder's are the first byte of the files under it and how far they reach. Entry 0
 *     is the root, a folder of no name.
 *   - A HASH is 16 bytes: the 64-bit FNV-1a of an entry's path, lower-cased, and the entry's number; sorted by hash.
 * The names are those of the disc's files, and of the files Nebula took out of the disc's archives (a folder for each
 * archive, "ObjectData/GrandStar.arc/…"); most files are Nebula's own forms of the disc's (NMDL, NCLP, NTBL, NMOV, RTSN
 * …), stored as they are.
 *
 * MEMBERS: every file, its path its folders' names and its own joined by '/' (arcnames.h reads them), VG_IN_CONTAINER
 * at its bytes, and every folder (an empty one too).
 *
 * Recognised: the header (magic and version 9), entries, hashes and names that fit in the store after the header, and
 * a root that is a folder. Listed: every folder's children inside the entries and naming it as their parent (so no
 * entry is reached twice), every entry reached from the root, every name ending inside the names, and every file's
 * bytes inside the store; otherwise the store is refused.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEAD 64u
#define ENTRY 40u
#define NB_VERSION 9u
#define NB_NAMES_MAX (64u << 20)       /* bytes of names read */
#define NB_PATHS_MAX (256u << 20)      /* bytes of all paths together */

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

typedef struct nbhead { uint32_t n; uint64_t ent_at, hash_at, names_at, names_n; } nbhead;

/* 0: the store's header and tables are where they say; else not this format */
static int head(const vg_reader *c, nbhead *h)
{
    unsigned char b[HEAD];
    if (c->size < HEAD || c->read(c->ctx, 0, b, HEAD) != VG_OK || memcmp(b, "NBSTORE\0", 8) != 0 || rd32(b + 8) != NB_VERSION) return -1;
    h->n = rd32(b + 12);
    h->ent_at = rd64(b + 16); h->hash_at = rd64(b + 24); h->names_at = rd64(b + 32); h->names_n = rd64(b + 40);
    if (h->n == 0 || h->n > VG_MAX_MEMBERS || h->names_n == 0 || h->names_n > NB_NAMES_MAX) return -1;
    if (h->ent_at < HEAD || h->ent_at > c->size || (uint64_t)ENTRY * h->n > c->size - h->ent_at) return -1;
    if (h->hash_at < HEAD || h->hash_at > c->size || 16ull * h->n > c->size - h->hash_at) return -1;
    if (h->names_at < HEAD || h->names_at > c->size || h->names_n > c->size - h->names_at) return -1;
    unsigned char r[ENTRY];
    if (c->read(c->ctx, h->ent_at, r, ENTRY) != VG_OK || !(rd32(r + 24) & 1)) return -1;
    return 0;
}

static int nbstore_recognise(const vg_reader *c)
{
    nbhead h;
    return head(c, &h) == 0;
}

static int nbstore_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    nbhead h;
    if (head(c, &h) != 0) { seterr(err, errlen, "nbstore: not a Nebula store (\"NBSTORE\", version %u, tables inside it)", NB_VERSION); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *t = malloc((size_t)ENTRY * h.n), *names = malloc((size_t)h.names_n);
    uint32_t *queue = malloc(sizeof *queue * h.n);
    uint64_t *path_at = malloc(sizeof *path_at * h.n);
    uint32_t *path_n = malloc(sizeof *path_n * h.n);
    vgarc_entry *e = calloc(h.n, sizeof *e);
    char *paths = NULL;
    size_t pcap = 0, pn = 0;
    if (!t || !names || !queue || !path_at || !path_n || !e) { seterr(err, errlen, "nbstore: out of memory"); goto done; }
    if (c->read(c->ctx, h.ent_at, t, (size_t)ENTRY * h.n) != VG_OK || c->read(c->ctx, h.names_at, names, (size_t)h.names_n) != VG_OK) {
        seterr(err, errlen, "nbstore: the store's tables do not read"); goto done;
    }
    /* from the root, folder by folder: each entry reached once, its path its parent's and its name */
    uint32_t qn = 1, ne = 0;
    queue[0] = 0; path_at[0] = 0; path_n[0] = 0;
    for (uint32_t qi = 0; qi < qn; ++qi) {
        const uint32_t i = queue[qi];
        const unsigned char *r = t + (size_t)ENTRY * i;
        const uint32_t flags = rd32(r + 24);
        if (!(flags & 1)) {
            const uint64_t at = rd64(r), n = rd64(r + 8);
            if (at > c->size || n > c->size - at) { seterr(err, errlen, "nbstore: entry %u's bytes run past the store", i); goto done; }
            e[ne].kind = VG_FILE; e[ne].at = n ? at : 0; e[ne].n = n;
            ne++;
            continue;
        }
        if (i) { e[ne].kind = VG_DIR; ne++; }
        const uint32_t first = rd32(r + 28);
        const uint64_t count = rd64(r + 32);
        if (count && (first == 0 || first > h.n || count > h.n - first)) { seterr(err, errlen, "nbstore: folder %u's children are not among the entries", i); goto done; }
        for (uint64_t k = first; k < first + count; ++k) {
            const unsigned char *q = t + (size_t)ENTRY * k;
            const uint32_t no = rd32(q + 16), parent = rd32(q + 20);
            if (parent != i) { seterr(err, errlen, "nbstore: entry %llu does not name folder %u as its parent", (unsigned long long)k, i); goto done; }
            const unsigned char *z = no < h.names_n ? memchr(names + no, 0, (size_t)(h.names_n - no)) : NULL;
            if (!z) { seterr(err, errlen, "nbstore: entry %llu's name does not end inside the names", (unsigned long long)k); goto done; }
            const size_t nl = (size_t)(z - (names + no)), need = path_n[i] + (path_n[i] ? 1 : 0) + nl;
            if (need > VG_MAX_PATH) { seterr(err, errlen, "nbstore: entry %llu's path is longer than %u bytes", (unsigned long long)k, VG_MAX_PATH); goto done; }
            if (pn + need > pcap) {
                if (pn + need > NB_PATHS_MAX) { seterr(err, errlen, "nbstore: the paths take more than %u bytes", NB_PATHS_MAX); goto done; }
                size_t nc = pcap ? pcap * 2 : (1u << 20);
                while (nc < pn + need) nc *= 2;
                char *np = realloc(paths, nc);
                if (!np) { seterr(err, errlen, "nbstore: out of memory"); goto done; }
                paths = np; pcap = nc;
            }
            char *o = paths + pn;
            if (path_n[i]) { memcpy(o, paths + path_at[i], path_n[i]); o[path_n[i]] = '/'; }
            memcpy(o + need - nl, names + no, nl);
            path_at[k] = pn; path_n[k] = (uint32_t)need;
            pn += need;
            queue[qn++] = (uint32_t)k;
        }
    }
    if (qn != h.n) { seterr(err, errlen, "nbstore: %u of the %u entries are not reached from the root", h.n - qn, h.n); goto done; }
    for (uint32_t m = 0; m < ne; ++m) { e[m].name = (const unsigned char *)paths + path_at[queue[m + 1]]; e[m].name_n = path_n[queue[m + 1]]; }
    rc = vgarc_emit(e, ne, 0, VG_IN_CONTAINER, "nbstore", fn, user, err, errlen);
done:
    free(t); free(names); free(queue); free(path_at); free(path_n); free(e); free(paths);
    return rc;
}

const vg_plugin vg_plugin_nbstore = {
    VG_PLUGIN_ABI,
    "NBSTORE",
    1,
    "Nebula (Super Mario Galaxy PC port) game.pak (\"NBSTORE\" 9): the files Nebula imports from the disc, each a range of it",
    nbstore_recognise,
    nbstore_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
