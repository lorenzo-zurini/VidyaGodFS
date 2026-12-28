/* h3snd.c - the H3SND and H3VID format plugins, version 1 (listed only): Heroes of Might and Magic III's sound and
 * video archives (Heroes3.snd, H3ab_ahd.snd; VIDEO.VID, H3ab_ahd.vid; the same in Heroes Chronicles). Each member is a
 * range of the archive, read in place, nothing decoded, so a sound or a video can be replaced alone. No side inputs.
 *
 * H3SND. A little-endian count, then that many entries of 48 bytes: the name in 40 bytes (NUL-terminated, some releases
 * writing its extension after the NUL), the offset and the size. Members: the name, with ".wav" added when its data is
 * RIFF and the name has no extension of its own.
 * H3VID. A little-endian count, then that many entries of 44 bytes: the name in 40 bytes ("3DOLOGO.SMK", "Birth.bik")
 * and the offset; a video runs to the next offset of any entry, the last to the archive's end.
 *
 * Neither has a magic number: recognised only when the whole table reads (1 to 65536 entries, every name printable
 * ASCII up to its NUL and not empty, every member inside the archive and after the table), and for H3VID every video
 * begins as a Smacker or Bink file ("SMK", "BIK" or "KB2"; arc-recognise, 12-22: a Resident Evil 3 .SLD passed the
 * table's checks; all 758 videos of the 7 real .vid files read do; what it lists is unchanged, so the version stays). Refused:
 * a member past the end or inside the table.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define H3_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t u32(const unsigned char *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* the name of an entry: printable ASCII up to its NUL, 1 to 39 characters (0: not a name) */
static size_t name_len(const unsigned char *e)
{
    size_t k = 0;
    while (k < 40 && e[k]) { if (e[k] < 0x20 || e[k] >= 0x7F || e[k] == '/' || e[k] == '\\') return 0; ++k; }
    return k < 40 ? k : 0;
}

/* the table of an archive of `stride`-byte entries, read whole (NULL: not one) */
static unsigned char *table(const vg_reader *c, size_t stride, uint32_t *n_out)
{
    unsigned char h[4];
    if (c->size < 4 + stride || rd(c, 0, h, 4) != VG_OK) return NULL;
    const uint32_t n = u32(h);
    if (n == 0 || n > H3_MAX || 4 + (uint64_t)n * stride > c->size) return NULL;
    unsigned char *t = malloc((size_t)n * stride);
    if (!t || rd(c, 4, t, (size_t)n * stride) != VG_OK) { free(t); return NULL; }
    const uint64_t first = 4 + (uint64_t)n * stride;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = t + (size_t)i * stride;
        const uint64_t at = u32(e + 40), sz = stride == 48 ? u32(e + 44) : 0;
        if (!name_len(e) || at < first || at > c->size || sz > c->size - at) { free(t); return NULL; }
        /* (arc-recognise, 12-22) a .vid's every video begins as a Smacker or Bink file, as all 758 of the real ones do: a
         * count and one printable name took one of Resident Evil 3's .SLD files */
        unsigned char m[3];
        if (stride == 44 && (c->size - at < 3 || rd(c, at, m, 3) != VG_OK
                             || (memcmp(m, "SMK", 3) && memcmp(m, "BIK", 3) && memcmp(m, "KB2", 3)))) { free(t); return NULL; }
    }
    *n_out = n;
    return t;
}

static int snd_recognise(const vg_reader *c) { uint32_t n; unsigned char *t = table(c, 48, &n); free(t); return t != NULL; }
static int vid_recognise(const vg_reader *c) { uint32_t n; unsigned char *t = table(c, 44, &n); free(t); return t != NULL; }

static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }

static int list(const vg_reader *c, size_t stride, const char *enc, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n = 0;
    unsigned char *t = table(c, stride, &n);
    if (!t) { seterr(err, errlen, "%s: not an archive of this kind, or a member lies past its end or in its table", enc); return VG_ERR; }
    int rc = VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    char *names = calloc(n, 48);
    uint64_t *starts = calloc(n, sizeof *starts);
    if (!e || !names || !starts) { seterr(err, errlen, "%s: out of memory", enc); goto done; }
    for (uint32_t i = 0; i < n; ++i) starts[i] = u32(t + (size_t)i * stride + 40);
    qsort(starts, n, sizeof *starts, cmp_u64);
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *x = t + (size_t)i * stride;
        const size_t k = name_len(x);
        char *nm = names + (size_t)i * 48;
        memcpy(nm, x, k); nm[k] = 0;
        const uint64_t at = u32(x + 40);
        uint64_t sz;
        if (stride == 48) {
            sz = u32(x + 44);
            unsigned char m[4] = { 0 };
            if (sz >= 4) rd(c, at, m, 4);
            if (!memchr(nm, '.', k) && !memcmp(m, "RIFF", 4)) strcat(nm, ".wav");
        } else {
            uint64_t end = c->size;
            for (uint32_t j = 0; j < n; ++j) if (starts[j] > at) { end = starts[j]; break; }
            sz = end - at;
        }
        e[i].name = (const unsigned char *)nm; e[i].name_n = strlen(nm); e[i].at = at; e[i].n = sz;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, enc, fn, user, err, errlen);
done:
    free(t); free(e); free(names); free(starts);
    return rc;
}

static int snd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list(c, 48, "h3snd", fn, user, err, errlen); }
static int vid_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list(c, 44, "h3vid", fn, user, err, errlen); }

const vg_plugin vg_plugin_h3snd = {
    VG_PLUGIN_ABI, "H3SND", 1,
    "Heroes of Might and Magic III sound archive (.snd): each sound (WAV) as a range of the archive, by its table's name",
    snd_recognise, snd_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_h3vid = {
    VG_PLUGIN_ABI, "H3VID", 1,
    "Heroes of Might and Magic III video archive (.vid): each video (Smacker, Bink) as a range of the archive, by its "
    "table's name, running to the next video",
    vid_recognise, vid_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
