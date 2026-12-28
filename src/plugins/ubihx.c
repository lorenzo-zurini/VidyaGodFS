/* ubihx.c - the UBIHX format plugin, version 1 (vgplugin.h): Ubisoft's Hx sound resource files (Rayman 3's .hxc,
 * XIII's .hxc: the "Hx" serialised objects of its sound engine). It is a listed-only format: every object is one range
 * of the file, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder (no record: the file is its
 * own content). It reads no side inputs.
 *
 * THE FORMAT (little-endian). The index's offset (32-bit), then the objects back to back, then at that offset the
 * index: "INDX", a version (1 or 2), the number of objects, then per object: its class name's length and the name
 * ("CEventResData", "CPCWavResData", "CPCWaveFileIdObj", "CRandomResData", "CProgramResData", ...), its id (two
 * 32-bit words), its data's offset and size, a 32-bit 0, the number of objects it links to and their ids (8 bytes
 * each), the number of its languages and per language 16 bytes (a language code, a word, an object id). The index ends
 * at the file's end. An object's data is the object serialised (its class name and id again, then its fields: a
 * CPCWaveFileIdObj holds its wave, a RIFF WAVE or the name of a stream file, plain as the game reads it).
 *
 * MEMBERS: every object of data, named "<class>/<id1 8 hex digits>-<id2 8 hex digits>" (the class's objects in one
 * folder), at its data; a wave object (CPCWaveFileIdObj) whose RIFF lies whole inside it is listed as that RIFF, named
 * "<class>/<ids>.wav" (its few bytes of object header before the RIFF, and any after it, are no member's). Recognised: the index found where the first word points, every entry read, the index ending
 * at the file's end and every object inside [4, the index). (arc-recmem, 12-23: recognise walks the index through a
 * 64 KiB window, never reading it whole.)
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INDEX_MAX (256u << 20)
#define CLASS_MAX 255u

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

typedef struct hobj { uint32_t name_at, name_n, id1, id2; uint64_t at, n; } hobj;

/* the index read: objects into *o (malloc'd), its bytes into *idx (the names point into it). 0, or -1 with why */
static int read_index(const vg_reader *c, unsigned char **idx, hobj **o, size_t *no, const char **why)
{
    *idx = NULL; *o = NULL; *no = 0;
    unsigned char h[4];
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) { *why = "too small"; return -1; }
    uint64_t io = rd32(h);
    if (io < 4 || io > c->size - 12 || c->size - io > INDEX_MAX) { *why = "the index offset is past the file"; return -1; }
    size_t n = (size_t)(c->size - io);
    unsigned char *x = malloc(n);
    if (!x) { *why = "out of memory"; return -1; }
    if (c->read(c->ctx, io, x, n) != VG_OK) { free(x); *why = "the index does not read"; return -1; }
    uint32_t ver = rd32(x + 4), cnt = rd32(x + 8);
    if (memcmp(x, "INDX", 4) || (ver != 1 && ver != 2) || cnt > VG_MAX_MEMBERS || cnt > n / 40) { free(x); *why = "no INDX index where the first word points"; return -1; }
    hobj *ob = calloc(cnt ? cnt : 1, sizeof *ob);
    if (!ob) { free(x); *why = "out of memory"; return -1; }
    size_t p = 12;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (n - p < 4) goto bad;
        uint32_t L = rd32(x + p);
        if (L == 0 || L > CLASS_MAX || n - p - 4 < (size_t)L + 28) goto bad;
        hobj *e = &ob[i];
        e->name_at = (uint32_t)(p + 4);
        e->name_n = L;
        for (uint32_t k = 0; k < L; ++k) if (x[p + 4 + k] < 0x21 || x[p + 4 + k] > 0x7E || x[p + 4 + k] == '/' || x[p + 4 + k] == '\\') goto bad;
        p += 4 + L;
        e->id1 = rd32(x + p); e->id2 = rd32(x + p + 4);
        e->at = rd32(x + p + 8); e->n = rd32(x + p + 12);
        uint32_t zero = rd32(x + p + 16), links = rd32(x + p + 20);
        p += 24;
        if (zero != 0 || links > (n - p) / 8) goto bad;
        p += 8 * (size_t)links;
        if (n - p < 4) goto bad;
        uint32_t langs = rd32(x + p);
        p += 4;
        if (langs > (n - p) / 16) goto bad;
        p += 16 * (size_t)langs;
        if (e->n && (e->at < 4 || e->at > io || e->n > io - e->at)) goto bad;
    }
    if (p != n) goto bad;
    *idx = x; *o = ob; *no = cnt;
    return 0;
bad:
    free(x); free(ob);
    *why = "the index does not read to the file's end";
    return -1;
}

/* (arc-recmem, 12-23) read_index's answer with the index walked through a window (recwin.h), not read whole: a first
 * word pointing near the start had it read almost the whole file (75 MB for one Tribes 2 file) before the "INDX" test */
static int ubihx_recognise(const vg_reader *c)
{
    unsigned char h[4];
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    const uint64_t io = rd32(h);
    if (io < 4 || io > c->size - 12 || c->size - io > INDEX_MAX) return 0;
    const uint64_t n = c->size - io;
    recwin w;
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    int ok = 0;
    const unsigned char *x = recwin_at(&w, io, 12);
    if (!x) goto done;
    const uint32_t ver = rd32(x + 4), cnt = rd32(x + 8);
    if (memcmp(x, "INDX", 4) || (ver != 1 && ver != 2) || cnt > VG_MAX_MEMBERS || cnt > n / 40) goto done;
    uint64_t p = 12;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (n - p < 4 || !(x = recwin_at(&w, io + p, 4))) goto done;
        const uint32_t L = rd32(x);
        if (L == 0 || L > CLASS_MAX || n - p - 4 < (uint64_t)L + 28 || !(x = recwin_at(&w, io + p, 4 + L + 24))) goto done;
        for (uint32_t k = 0; k < L; ++k) if (x[4 + k] < 0x21 || x[4 + k] > 0x7E || x[4 + k] == '/' || x[4 + k] == '\\') goto done;
        x += 4 + L;
        const uint64_t at = rd32(x + 8), len = rd32(x + 12);
        const uint32_t zero = rd32(x + 16), links = rd32(x + 20);
        p += 4 + L + 24;
        if (zero != 0 || links > (n - p) / 8) goto done;
        p += 8 * (uint64_t)links;
        if (n - p < 4 || !(x = recwin_at(&w, io + p, 4))) goto done;
        const uint32_t langs = rd32(x);
        p += 4;
        if (langs > (n - p) / 16) goto done;
        p += 16 * (uint64_t)langs;
        if (len && (at < 4 || at > io || len > io - at)) goto done;
    }
    ok = p == n;
done:
    recwin_close(&w);
    return ok;
}

static int ubihx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *x;
    hobj *o;
    size_t n;
    const char *why;
    if (read_index(c, &x, &o, &n, &why)) { seterr(err, errlen, "ubihx: %s", why); return VG_ERR; }
    int rc = VG_ERR;
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    char *names = malloc(n ? n * (CLASS_MAX + 20) : 1);
    if (!e || !names) { seterr(err, errlen, "ubihx: out of memory"); goto done; }
    size_t ne = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!o[i].n) continue;
        char *nm = names + i * (CLASS_MAX + 20);
        uint64_t at = o[i].at, len = o[i].n;
        const char *ext = "";
        if (o[i].name_n == 16 && !memcmp(x + o[i].name_at, "CPCWaveFileIdObj", 16) && len > 12) {
            /* the RIFF inside: looked for in the object's first 256 bytes */
            unsigned char h[256 + 8];
            size_t k = len < sizeof h ? (size_t)len : sizeof h;
            if (c->read(c->ctx, at, h, k) != VG_OK) { seterr(err, errlen, "ubihx: the file does not read"); goto done; }
            for (size_t j = 0; j + 8 <= k; ++j)
                if (!memcmp(h + j, "RIFF", 4)) {
                    uint64_t rs = (uint64_t)rd32(h + j + 4) + 8;
                    if (rs <= len - j) { at += j; len = rs; ext = ".wav"; }
                    break;
                }
        }
        int k = snprintf(nm, CLASS_MAX + 20, "%.*s/%08x-%08x%s", (int)o[i].name_n, (const char *)(x + o[i].name_at), o[i].id1, o[i].id2, ext);
        e[ne].name = (const unsigned char *)nm;
        e[ne].name_n = (size_t)k;
        e[ne].at = at;
        e[ne].n = len;
        ++ne;
    }
    rc = vgarc_emit(e, ne, 0, VG_IN_CONTAINER, "ubihx", fn, user, err, errlen);
done:
    free(e); free(names); free(x); free(o);
    return rc;
}

/* ---- arc-codecs (12-21): Ubisoft's Hx sound resources ---- */
const vg_plugin vg_plugin_ubihx = {
    VG_PLUGIN_ABI, "UBIHX", 1,
    "Ubisoft Hx sound resources (Rayman 3, XIII .hxc: an INDX of serialised objects): every object a range of the file",
    ubihx_recognise, ubihx_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
