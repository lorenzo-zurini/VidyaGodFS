/* dmcn.c - the DMCN format plugin, version 1 (vgplugin.h): Microsoft DirectMusic containers (.con: RIFF "DMCN"), as
 * Unreal II: The Awakening ships its music (Music/*.con, 8 files, 83 MB: a script whose container holds the music's
 * waves and segments). A listed-only format: every object is one range of the file (a whole RIFF form), so list gives
 * VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (Microsoft's DirectMusic file format, as DirectX 8's documentation describes it; little-endian RIFF): RIFF
 * "DMCN": a container header (conh), its GUID, version and name, then LIST "cosl": one LIST "cobl" per OBJECT: an alias
 * (coba: the object's name in UTF-16, NUL-terminated), an object header (cobh: its class and object GUIDs) and the object
 * itself, a RIFF form: "WAVE" (a wave), "DMSG" (a segment), "DMSC" (a script), "DMST" (a style), "DMBD" (a band), "DLS "
 * (an instrument collection), "DMCN" (a container), and others. A script (DMSC) carries its own container (a RIFF DMCN
 * among its chunks) of the objects it plays.
 *
 * MEMBERS: the LEAF objects: every object of every container, reached through containers and through the containers of
 * scripts; an object that is a container is not listed itself (its objects are), and a script is not listed (its
 * objects are; its own chunks stay in the file). A member is "<alias>.<ext>" (the alias read as UTF-16, else
 * "<number>"; ext: wav, sgt, sty, bnd, dls, spt, chordmap cdm, tool dmt, graph tgr, else the form's four letters in
 * lower case, trimmed), its range the object's RIFF form, under the path of the containers that hold it when it is not in
 * the outermost one (by their container's name, UNAM, else "container<n>"). Names that repeat get "~2".
 *
 * Recognised: RIFF DMCN with its size ending at the file's end, every chunk of every container walked inside its
 * parent, at least one leaf object. Bounds: 16 levels of containers, 1,000,000 objects.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DM_DEPTH 16
#define DM_MAX 1000000u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "dmcn: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct dmo { uint64_t at, n; char *name; } dmo;
typedef struct dmw { dmo *o; size_t n, cap; unsigned containers; } dmw;

static void dmw_free(dmw *w) { for (size_t i = 0; i < w->n; ++i) free(w->o[i].name); free(w->o); memset(w, 0, sizeof *w); }

/* UTF-16 (little-endian, to its NUL) to UTF-8 ASCII-safe bytes: characters past 0x7F become '_' (aliases are ASCII
 * in every file seen); empty: 0 */
static size_t u16name(const vg_reader *c, uint64_t at, uint64_t n, char *out, size_t cap)
{
    size_t k = 0;
    unsigned char b[2];
    for (uint64_t i = 0; i + 1 < n && k + 1 < cap; i += 2) {
        if (rd(c, at + i, b, 2) != VG_OK) return 0;
        const unsigned v = b[0] | b[1] << 8;
        if (!v) break;
        out[k++] = v < 0x80 ? (char)v : '_';
    }
    out[k] = 0;
    return k;
}

static const char *ext_of(const unsigned char *f)
{
    static const struct { const char *form, *ext; } E[] = {
        { "WAVE", "wav" }, { "DMSG", "sgt" }, { "DMST", "sty" }, { "DMBD", "bnd" }, { "DLS ", "dls" }, { "DMSC", "spt" },
        { "DMPR", "cdm" }, { "DMTL", "dmt" }, { "DMTG", "tgr" }, { "DMCN", "con" },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; ++i) if (!memcmp(f, E[i].form, 4)) return E[i].ext;
    return NULL;
}

static int add(dmw *w, uint64_t at, uint64_t n, const char *prefix, const char *nm, const unsigned char *form)
{
    if (w->n == DM_MAX) return VG_ERR;
    if (w->n == w->cap) {
        size_t c = w->cap ? w->cap * 2 : 32;
        dmo *q = realloc(w->o, c * sizeof *q);
        if (!q) return VG_ERR;
        w->o = q; w->cap = c;
    }
    char ext[8];
    const char *e = ext_of(form);
    if (!e) {
        size_t k = 0;
        for (int i = 0; i < 4; ++i) if (form[i] != ' ') ext[k++] = (char)((form[i] >= 'A' && form[i] <= 'Z') ? form[i] + 32 : form[i]);
        ext[k] = 0;
        e = ext;
    }
    const size_t len = strlen(prefix) + strlen(nm) + strlen(e) + 2;
    char *s = malloc(len);
    if (!s) return VG_ERR;
    snprintf(s, len, "%s%s.%s", prefix, nm, e);
    w->o[w->n++] = (dmo){ at, n, s };
    return VG_OK;
}

static int container(const vg_reader *c, dmw *w, uint64_t at, uint64_t end, const char *prefix, int depth);

/* a script's chunks [at, end): its container (RIFF DMCN) walked, its other chunks skipped */
static int script(const vg_reader *c, dmw *w, uint64_t at, uint64_t end, const char *prefix, int depth)
{
    unsigned char h[12];
    while (at < end) {
        if (end - at < 8 || rd(c, at, h, 8) != VG_OK) return VG_ERR;
        const uint64_t n = rd32(h + 4);
        if (n > end - at - 8) return VG_ERR;
        if (!memcmp(h, "RIFF", 4)) {
            if (n < 4 || rd(c, at + 8, h + 8, 4) != VG_OK) return VG_ERR;
            if (!memcmp(h + 8, "DMCN", 4) && container(c, w, at + 12, at + 8 + n, prefix, depth + 1) != VG_OK) return VG_ERR;
        }
        at += 8 + n + (n & 1);
        if (at > end) at = end;   /* (a pad byte the parent's end leaves out) */
    }
    return VG_OK;
}

/* a container's chunks [at, end) (after "RIFF", size, "DMCN") */
static int container(const vg_reader *c, dmw *w, uint64_t at, uint64_t end, const char *prefix, int depth)
{
    if (depth > DM_DEPTH) return VG_ERR;
    ++w->containers;
    char sub[256];
    snprintf(sub, sizeof sub, "%s", prefix);
    unsigned char h[12];
    /* its name (LIST UNFO / UNAM) for the path of its objects when it is not the outermost */
    for (uint64_t p = at; p < end;) {
        if (end - p < 8 || rd(c, p, h, 8) != VG_OK) return VG_ERR;
        const uint64_t n = rd32(h + 4);
        if (n > end - p - 8) return VG_ERR;
        if (!memcmp(h, "LIST", 4) && n >= 4 && rd(c, p + 8, h + 8, 4) == VG_OK && !memcmp(h + 8, "UNFO", 4) && depth > 0) {
            for (uint64_t q = p + 12; q + 8 <= p + 8 + n;) {
                unsigned char u[8];
                if (rd(c, q, u, 8) != VG_OK) return VG_ERR;
                const uint64_t un = rd32(u + 4);
                if (un > p + 8 + n - q - 8) break;
                if (!memcmp(u, "UNAM", 4)) {
                    char nm[128];
                    if (u16name(c, q + 8, un, nm, sizeof nm)) snprintf(sub, sizeof sub, "%s%s/", prefix, nm);
                    break;
                }
                q += 8 + un + (un & 1);
            }
        }
        p += 8 + n + (n & 1);
        if (p > end) p = end;
    }
    if (depth > 0 && !strcmp(sub, prefix)) snprintf(sub, sizeof sub, "%scontainer%u/", prefix, w->containers);
    unsigned number = 0;
    while (at < end) {
        if (end - at < 8 || rd(c, at, h, 8) != VG_OK) return VG_ERR;
        const uint64_t n = rd32(h + 4);
        if (n > end - at - 8) return VG_ERR;
        if (!memcmp(h, "LIST", 4) && n >= 4 && rd(c, at + 8, h + 8, 4) == VG_OK && !memcmp(h + 8, "cosl", 4)) {
            for (uint64_t p = at + 12; p < at + 8 + n;) {   /* the objects */
                unsigned char b[12];
                const uint64_t le = at + 8 + n;
                if (le - p < 8 || rd(c, p, b, 8) != VG_OK) return VG_ERR;
                const uint64_t bn = rd32(b + 4);
                if (bn > le - p - 8) return VG_ERR;
                if (!memcmp(b, "LIST", 4) && bn >= 4 && rd(c, p + 8, b + 8, 4) == VG_OK && !memcmp(b + 8, "cobl", 4)) {
                    char alias[128] = "";
                    uint64_t oat = 0, on = 0;
                    unsigned char form[4] = { 0 };
                    for (uint64_t q = p + 12; q < p + 8 + bn;) {
                        unsigned char u[12];
                        if (p + 8 + bn - q < 8 || rd(c, q, u, 8) != VG_OK) return VG_ERR;
                        const uint64_t un = rd32(u + 4);
                        if (un > p + 8 + bn - q - 8) return VG_ERR;
                        if (!memcmp(u, "coba", 4)) u16name(c, q + 8, un, alias, sizeof alias);
                        else if (!memcmp(u, "RIFF", 4) && un >= 4 && rd(c, q + 8, form, 4) == VG_OK) { oat = q; on = 8 + un; }
                        q += 8 + un + (un & 1);
                        if (q > p + 8 + bn) q = p + 8 + bn;
                    }
                    if (on) {
                        char num[16];
                        const char *nm = alias[0] ? alias : (snprintf(num, sizeof num, "%u", number), num);
                        if (!memcmp(form, "DMCN", 4)) { if (container(c, w, oat + 12, oat + on, sub, depth + 1) != VG_OK) return VG_ERR; }
                        else if (!memcmp(form, "DMSC", 4)) { char s2[256]; snprintf(s2, sizeof s2, "%s%s/", sub, nm); if (script(c, w, oat + 12, oat + on, s2, depth) != VG_OK) return VG_ERR; }
                        else if (add(w, oat, on, sub, nm, form) != VG_OK) return VG_ERR;
                    }
                    ++number;
                }
                p += 8 + bn + (bn & 1);
                if (p > le) p = le;
            }
        }
        at += 8 + n + (n & 1);
        if (at > end) at = end;
    }
    return VG_OK;
}

static int open_dm(const vg_reader *c, dmw *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    unsigned char h[12];
    if (c->size < 12 || rd(c, 0, h, 12) != VG_OK || memcmp(h, "RIFF", 4) != 0 || memcmp(h + 8, "DMCN", 4) != 0 || 8ull + rd32(h + 4) != c->size) {
        seterr(err, errlen, "not a RIFF DMCN whose size ends at the file's end");
        return VG_ERR;
    }
    if (container(c, w, 12, c->size, "", 0) != VG_OK || !w->n) { dmw_free(w); seterr(err, errlen, "its chunks do not walk, or it holds no object"); return VG_ERR; }
    return VG_OK;
}

static int dm_recognise(const vg_reader *c)
{
    dmw w;
    if (open_dm(c, &w, NULL, 0) != VG_OK) return 0;
    dmw_free(&w);
    return 1;
}

static int dm_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dmw w;
    if (open_dm(c, &w, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(w.n, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < w.n; ++i) {
        e[i].name = (const unsigned char *)w.o[i].name; e[i].name_n = strlen(w.o[i].name);
        e[i].at = w.o[i].at; e[i].n = w.o[i].n;
    }
    rc = vgarc_emit(e, w.n, 0, VG_IN_CONTAINER, "dmcn", fn, user, err, errlen);
done:
    free(e);
    dmw_free(&w);
    return rc;
}

const vg_plugin vg_plugin_dmcn = {
    VG_PLUGIN_ABI, "DMCN", 1,
    "Microsoft DirectMusic container (.con: RIFF DMCN; Unreal II's music): every wave, segment and other object, through "
    "nested containers and scripts' containers, by its alias; listed",
    dm_recognise, dm_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
