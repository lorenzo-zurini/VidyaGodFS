/* ilffres.c - the ILFFRES format plugin, version 1 (vgplugin.h): Innerloop's resource files (ILFF chunks of form "IRES":
 * Project I.G.I.'s .res, which hold its models, textures, sounds and strings). A listed-only format: every resource is one
 * range of the file (VG_IN_CONTAINER), so there is no decode and no encoder. It reads no side inputs.
 *
 * THE FORMAT (little-endian). An ILFF chunk is a 4-byte id, its data's size, its alignment, and where the next chunk
 * begins (from this chunk's start; 0: the last one); its data begins at the first multiple of the alignment from its
 * header's end (16 bytes after it). The file is one chunk "ILFF" (its size the file's, next 0) whose data is the form
 * type "IRES" and then the resource chunks, the first at the first multiple of the file's alignment after the form type:
 * NAME (the next resource's name, NUL-terminated), then BODY (a file's bytes) or CSTR (a string table); PATH (the
 * engine's search paths) and anything else are not resources.
 *
 * MEMBERS: each BODY or CSTR chunk's data, named by the NAME before it ("LOCAL:models/210_01_1.mef": '/' and '\'
 * separate folders, arcnames.h); a later resource of the same name gets "~2". A BODY or CSTR without a NAME before it is
 * "#<its chunk number>". Recognised: "ILFF" whose size is the file's and form "IRES", and a first chunk that fits.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IL_NAME_MAX 4096u
#define IL_ALIGN_MAX 4096u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t up(uint64_t v, uint32_t a) { return a > 1 ? (v + a - 1) / a * a : v; }

typedef struct chunk { unsigned char id[4]; uint64_t data, size, next; } chunk;

/* the chunk at `at`: 1 when it fits the file */
static int chunk_at(const vg_reader *c, uint64_t at, chunk *k)
{
    unsigned char h[16];
    if (at > c->size || c->size - at < 16 || c->read(c->ctx, at, h, 16) != VG_OK) return 0;
    uint32_t size = rd32(h + 4), al = rd32(h + 8), nx = rd32(h + 12);
    if (al > IL_ALIGN_MAX) return 0;
    memcpy(k->id, h, 4);
    k->data = up(at + 16, al);
    k->size = size;
    k->next = nx ? at + nx : 0;
    if (k->data > c->size || size > c->size - k->data) return 0;
    if (nx && k->next < k->data + size) return 0;   /* the next chunk begins after this one's data */
    return 1;
}

static int head(const vg_reader *c, uint64_t *first)
{
    unsigned char h[20];
    if (c->size < 36 || c->read(c->ctx, 0, h, 20) != VG_OK) return 0;
    if (memcmp(h, "ILFF", 4) != 0 || rd32(h + 4) != c->size || memcmp(h + 16, "IRES", 4) != 0) return 0;
    uint32_t al = rd32(h + 8);
    if (al > IL_ALIGN_MAX) return 0;
    *first = up(20, al);
    chunk k;
    return chunk_at(c, *first, &k);
}

static int il_recognise(const vg_reader *c)
{
    uint64_t f;
    return head(c, &f);
}

static int il_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t at;
    if (!head(c, &at)) { seterr(err, errlen, "ilffres: not an Innerloop resource file (ILFF of the file's size, IRES)"); return VG_ERR; }
    vgarc_entry *e = NULL;
    char *names = NULL;
    size_t *name_at = NULL, n = 0, cap = 0, nn = 0, ncap = 0;
    int rc = VG_ERR, have_name = 0;
    size_t cur_at = 0, cur_n = 0;
    uint64_t chunks = 0;
    for (;;) {
        chunk k;
        if (!chunk_at(c, at, &k)) { seterr(err, errlen, "ilffres: the chunk at %llu does not fit the file", (unsigned long long)at); goto done; }
        if (++chunks > 4ull * VG_MAX_MEMBERS) { seterr(err, errlen, "ilffres: too many chunks"); goto done; }
        int is_name = !memcmp(k.id, "NAME", 4), is_res = !memcmp(k.id, "BODY", 4) || !memcmp(k.id, "CSTR", 4);
        if (is_name || is_res) {
            size_t room = is_name ? (k.size < IL_NAME_MAX ? (size_t)k.size : IL_NAME_MAX) : 24;
            if (ncap - nn < room + 1) {
                ncap = (ncap + room + 1) * 2;
                char *q = realloc(names, ncap);
                if (!q) { seterr(err, errlen, "ilffres: out of memory"); goto done; }
                names = q;
            }
            if (is_name) {
                if (room && c->read(c->ctx, k.data, names + nn, room) != VG_OK) { seterr(err, errlen, "ilffres: a name does not read"); goto done; }
                const char *z = memchr(names + nn, 0, room);
                cur_at = nn; cur_n = z ? (size_t)(z - (names + nn)) : room;
                nn += cur_n;
                have_name = 1;
            } else {
                if (!have_name) { cur_at = nn; cur_n = (size_t)snprintf(names + nn, 24, "#%llu", (unsigned long long)chunks); nn += cur_n; }
                if (n >= VG_MAX_MEMBERS) { seterr(err, errlen, "ilffres: more than %u resources", VG_MAX_MEMBERS); goto done; }
                if (n == cap) {
                    cap = cap ? cap * 2 : 256;
                    vgarc_entry *q = realloc(e, cap * sizeof *q);
                    size_t *qa = realloc(name_at, cap * sizeof *qa);
                    if (q) e = q;
                    if (qa) name_at = qa;
                    if (!q || !qa) { seterr(err, errlen, "ilffres: out of memory"); goto done; }
                }
                memset(&e[n], 0, sizeof e[n]);
                name_at[n] = cur_at;
                e[n].name_n = cur_n;
                e[n].at = k.size ? k.data : 0;
                e[n].n = k.size;
                n++;
                have_name = 0;
            }
        }
        if (!k.next) break;
        at = k.next;
    }
    for (size_t i = 0; i < n; ++i) e[i].name = (const unsigned char *)names + name_at[i];
    rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "ilffres", fn, user, err, errlen);
done:
    free(e);
    free(names);
    free(name_at);
    return rc;
}

const vg_plugin vg_plugin_ilffres = {
    VG_PLUGIN_ABI,
    "ILFFRES",
    1,
    "Innerloop resource file (ILFF \"IRES\": Project I.G.I.'s .res)",
    il_recognise,
    il_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
