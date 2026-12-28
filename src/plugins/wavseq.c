/* wavseq.c - the WAVSEQ format plugin, version 1 (vgplugin.h): RIFF WAVE files back to back with no index, as Silent
 * Hill 2's PC data/sound/sddata.bin holds its 417 sound effects (17.2 MB; the game finds them by tables of its own). A
 * listed-only format: every sound is one range of the file, so list gives VG_IN_CONTAINER extents and there is no
 * decode, no encoder and no record. It reads no side inputs. (The preflight took the file for one RIFF file.)
 *
 * THE FORMAT (read from the real file): RIFF WAVE files, each its own size (8 + the RIFF size field), each followed by
 * the same number G of bytes (2 in sddata.bin: zeros mostly; kept in the container), from byte 0 to the file's end.
 *
 * MEMBERS: "<number>.wav", the sound's place in the file from 0, all in one width (four digits at least).
 *
 * Recognised: G of 0 to 3 for which the walk from byte 0 meets "RIFF" and "WAVE" at every file's start and ends
 * exactly at the file's end (the last file followed by its G bytes, or by none), with at least two files (one RIFF file
 * is a plain WAVE file) and at most 1,000,000; the smallest such G.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WS_MAX 1000000u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "wavseq: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* walks with gap g: the number of files (0: not this gap); fn given: each file reported */
static uint32_t walk(const vg_reader *c, unsigned g, int w, vg_member_fn fn, void *user, int *stopped)
{
    uint64_t at = 0;
    uint32_t n = 0;
    unsigned char h[12];
    while (at < c->size) {
        if (c->size - at < 12 || c->read(c->ctx, at, h, 12) != VG_OK || memcmp(h, "RIFF", 4) != 0 || memcmp(h + 8, "WAVE", 4) != 0) return 0;
        const uint64_t len = 8ull + rd32(h + 4);
        if (len > c->size - at || n == WS_MAX) return 0;
        if (fn) {
            char nm[32];
            snprintf(nm, sizeof nm, "%0*u.wav", w > 10 ? 10 : w, n);
            vg_extent x = { at, len };
            vg_member m = { nm, len, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
            const int r = fn(user, &m);
            if (r != VG_OK) { *stopped = r; return n + 1; }
        }
        ++n;
        at += len;
        if (at == c->size) break;
        if (c->size - at < g) return 0;
        at += g;
    }
    return n >= 2 ? n : 0;
}

static int gap_of(const vg_reader *c, uint32_t *n)
{
    for (unsigned g = 0; g < 4; ++g) if ((*n = walk(c, g, 4, NULL, NULL, NULL))) return (int)g;
    return -1;
}

static int ws_recognise(const vg_reader *c) { uint32_t n; return gap_of(c, &n) >= 0; }

static int ws_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t n;
    const int g = gap_of(c, &n);
    if (g < 0) { seterr(err, errlen, "not RIFF WAVE files back to back from byte 0 to the end (each followed by 0 to 3 bytes)"); return VG_ERR; }
    int w = 4, stopped = VG_OK;
    for (uint32_t k = n - 1; k >= 10000; k /= 10) ++w;
    (void)walk(c, (unsigned)g, w, fn, user, &stopped);   /* (numbered in order, all of one width: the path order is the file order) */
    if (stopped == VG_ERR) { seterr(err, errlen, "the listing was refused"); return VG_ERR; }
    return VG_OK;
}

const vg_plugin vg_plugin_wavseq = {
    VG_PLUGIN_ABI, "WAVSEQ", 1,
    "RIFF WAVE files back to back with no index, each followed by the same 0 to 3 bytes (Silent Hill 2's sddata.bin); "
    "listed",
    ws_recognise, ws_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
