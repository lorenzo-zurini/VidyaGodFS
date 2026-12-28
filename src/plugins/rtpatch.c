/* rtpatch.c - the RTPATCH format plugin, version 1 (vgplugin.h): Pocket Soft's RTPatch patch files (.rtp: Battlefield
 * 2142's PATCH.RTP and patch_1_05 ... patch_1_40, Rise of Nations - Thrones & Patriots' Patch/patch.rtp, Halo 2 Project
 * Cartographer's h2v.rtp, MechWarrior 4's MW4.RTP and MW4X.RTP). A listed-only format: every patch's data is one range of
 * the file, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side
 * inputs. The patch data (Pocket Soft's compressed binary differences, and the compressed bytes of files a patch adds)
 * stays as it is: each is a member, the headers stay in the container.
 *
 * THE FORMAT (little-endian; read from the 10 real files of three versions, with bwrsandman's rtptool (MIT) SPEC.md for
 * the older 2.09 layout as a guide: its record fields and entry layout hold here, its header does not):
 *
 * HEADER: "K*", the version (602: MechWarrior 4; 700: Battlefield 2142, Rise of Nations; 900: Halo 2), flags (16 bits),
 * when flags bit 15 a 32-bit word X (its bit 16: EXTRA mode, entries carry a time stamp and a long name; its low 3 bits
 * zero), the default option word (16 bits), two 32-bit words, two 16-bit words, the command word C (16 bits), when C bit 2
 * a 32-bit word. Then by version:
 *   602: a 32-bit word; when C bit 4 the registry checks: a zero byte, their count K, a 16-bit word, and K items (the byte
 *        4, the key and the value's name, the byte 2, the value: each string a length byte, the same length again, the
 *        bytes: "SOFTWARE\Microsoft\...\MechWarrior Vengeance", "Version", "4.0b").
 *   700, 900: when C bit 4 a 16-bit word that is 0 (no registry checks: Halo 2's); a 32-bit word; the RECORD COUNT (16
 *        bits); a 16-bit word; a 32-bit word.
 * When flags bit 9: the folder table, a 16-bit count and that many strings. A string is a length byte (0xFF: a 16-bit
 * length follows) counting its NUL, then its bytes and the NUL (length 0: empty).
 *
 * RECORDS, back to back, each a 16-bit head H whose top 4 bits are its type, until the type-1 head that ends the file
 * (exactly at its end; for 700 and 900 the records counted are the header's count):
 *   - when H bit 1 the record's option word (16 bits; else the default); when H bit 11 a 16-bit word; when H bit 2 the
 *     file's name (a string, '\' between folders: "mods\bf2142\Menu_server.zip"); when the option word has bit 6 or 7 a
 *     number (the VLI below) and, in EXTRA mode, a second; when H bit 7 a number; when H bit 8 a 16-bit word; when H bit 9
 *     two strings; for type 5 the body's size B (32 bits) and its patch count N (16 bits); then 10 bytes.
 *   - type 4, a CHANGED file: a 16-bit word, the number S of old entries and D of new ones (VLIs), a 32-bit word, the
 *     data's size L (32 bits), S + D entries, the L bytes of patch data.
 *   - type 2, an ADDED file: D (a VLI), a 32-bit word, L, D entries, the L bytes (the new file compressed).
 *   - type 3, a DELETED file: S (a VLI) and S entries; no data.
 *   - type 5, a file patched over several versions (MechWarrior 4, Halo 2): B bytes holding N patches back to back, each
 *     a 16-bit kind (0x2C4 changed, 0x2C2 added), then for 0x2C4 a 16-bit word, for the first patch only S (a VLI), then D
 *     (a VLI), a 32-bit word, L, then for 0x2C4 the first patch's S entries or, for a later one, the 10-byte check of the
 *     version before it (the patch before it made that version), D entries, and the L bytes; the patches fill B exactly.
 * An ENTRY is 24 bytes (an 8.3 name NUL-terminated within 13 bytes, a 32-bit size at 16), a 10-byte check and, in EXTRA
 * mode, 8 bytes of times and the long name (a string). A NUMBER (VLI) is a byte whose bit 7 is a sign and whose run of 1
 * bits from bit 6 down counts the little-endian bytes that follow (rtptool's reading).
 * Every patch's data that has 2 bytes or more begins B5 9C (the RTPatch codec's mark).
 *
 * MEMBERS: the patch data, named by the record's file name with '\' as folders: "<name>.diff" for a changed file's,
 * "<name>.new" for an added file's; in a type-5 record of more than one patch, "<name>.<k>.diff" or "<name>.<k>.new"
 * (k from 1, in the file's order). A record without a name is "record<index>". Duplicates take "~2" (arcnames.h).
 *
 * Recognised: the header as described for one of the three versions, and the records' walk ending exactly at the end, by
 * the count where the header has one (it reads the heads only, through a 128 KiB window; fixed memory). Versions other
 * than 602, 700 and 900 are not read (their header layout is not known here). Bounds: 2^20 records, 2^16 entries a list.
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "rtpatch"
#define RT_MAX_RECS (1u << 20)
#define RT_MAX_ENTRIES 65536u
#define RT_WIN (128u << 10)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, WHO ": ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

/* a cursor over the window; any short read sets bad and every later read gives 0 */
typedef struct cur { recwin w; uint64_t p; int bad; } cur;

static const unsigned char *take(cur *c, size_t n)
{
    if (c->bad) return NULL;
    const unsigned char *q = recwin_at(&c->w, c->p, n);
    if (!q) { c->bad = 1; return NULL; }
    c->p += n;
    return q;
}
static unsigned u8(cur *c) { const unsigned char *q = take(c, 1); return q ? q[0] : 0; }
static unsigned u16(cur *c) { const unsigned char *q = take(c, 2); return q ? (unsigned)q[0] | (unsigned)q[1] << 8 : 0; }
static uint32_t u32(cur *c)
{
    const unsigned char *q = take(c, 4);
    return q ? (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24 : 0;
}
static void skip(cur *c, uint64_t n)
{
    if (c->bad) return;
    if (n > c->w.r->size - c->p) { c->bad = 1; return; }
    c->p += n;
}
/* a number: its magnitude (the sign is read and dropped) */
static uint64_t vli(cur *c)
{
    const unsigned b = u8(c);
    unsigned k = 0;
    for (unsigned m = 0x40; m && (b & m); m >>= 1) ++k;
    uint64_t v = k ? (b & ((0x40u >> k) - 1)) : (b & 0x3F);
    const unsigned char *q = k ? take(c, k) : NULL;
    if (k && !q) return 0;
    for (unsigned i = 0; i < k; ++i) v = v << 8 | q[k - 1 - i];
    return v;
}
/* a string: where its bytes are and their count without the NUL; 0 when it does not read or lacks its NUL */
static int str(cur *c, uint64_t *at, size_t *n)
{
    size_t l = u8(c);
    if (l == 0xFF) l = u16(c);
    *at = c->p; *n = 0;
    if (!l) return !c->bad;
    const unsigned char *q = take(c, l);
    if (!q || q[l - 1] != 0) { c->bad = 1; return 0; }
    *n = l - 1;
    return 1;
}
static int entries(cur *c, uint64_t k, int extra)
{
    if (k > RT_MAX_ENTRIES) return 0;
    for (uint64_t i = 0; i < k; ++i) {
        const unsigned char *q = take(c, 34);
        if (!q || !memchr(q, 0, 13)) return 0;
        if (extra) {
            uint64_t a; size_t n;
            skip(c, 8);
            if (!str(c, &a, &n)) return 0;
        }
    }
    return !c->bad;
}

typedef struct rpay { uint64_t name_at; size_t name_n; uint32_t rec, k, of; int added; uint64_t at, n; } rpay;
typedef struct rwalk { rpay *v; size_t n, cap; int keep; uint32_t recs; } rwalk;

static int payload(cur *c, rwalk *W, uint64_t name_at, size_t name_n, uint32_t rec, uint32_t k, uint32_t of, int added, uint32_t L)
{
    if (c->bad || L > c->w.r->size - c->p) return 0;
    if (L >= 2) {
        const unsigned char *q = recwin_at(&c->w, c->p, 2);
        if (!q || q[0] != 0xB5 || q[1] != 0x9C) return 0;
    }
    if (W->keep) {
        if (W->n == W->cap) {
            size_t nc = W->cap ? W->cap * 2 : 64;
            rpay *nv = realloc(W->v, nc * sizeof *nv);
            if (!nv) return 0;
            W->v = nv; W->cap = nc;
        }
        rpay *x = &W->v[W->n++];
        x->name_at = name_at; x->name_n = name_n; x->rec = rec; x->k = k; x->of = of; x->added = added; x->at = c->p; x->n = L;
    }
    c->p += L;
    return 1;
}

/* the walk: 1 when the file is one of the three versions' and its records end exactly at its end */
static int walk(const vg_reader *r, rwalk *W, const char **why)
{
    cur c;
    memset(&c, 0, sizeof c);
    *why = "not an RTPatch file (\"K*\" and a header of version 602, 700 or 900)";
    if (recwin_open(&c.w, r, RT_WIN)) { *why = "out of memory"; return 0; }
    int ok = 0;
    const unsigned char *m = take(&c, 2);
    if (!m || m[0] != 'K' || m[1] != '*') goto done;
    const unsigned ver = u16(&c), fl = u16(&c);
    const uint32_t x = (fl & 0x8000) ? u32(&c) : 0;
    if (x & 7) goto done;
    const int extra = (x >> 16) & 1;
    const unsigned opt0 = u16(&c);
    skip(&c, 12);
    const unsigned cmd = u16(&c);
    if (cmd & 4) skip(&c, 4);
    long nrec = -1;
    if (ver == 602) {
        skip(&c, 4);
        if (cmd & 0x10) {
            if (u8(&c) != 0) goto done;
            const unsigned k = u8(&c);
            skip(&c, 2);
            for (unsigned i = 0; i < k; ++i) {
                if (u8(&c) != 4) goto done;
                for (int j = 0; j < 3; ++j) {
                    if (j == 2 && u8(&c) != 2) goto done;
                    const unsigned a = u8(&c);
                    if (u8(&c) != a) goto done;
                    skip(&c, a);
                }
            }
        }
    } else if (ver == 700 || ver == 900) {
        if ((cmd & 0x10) && u16(&c) != 0) goto done;
        skip(&c, 4);
        nrec = (long)u16(&c);
        skip(&c, 6);
    } else
        goto done;
    if (fl & 0x200) {
        const unsigned nd = u16(&c);
        for (unsigned i = 0; i < nd; ++i) {
            uint64_t a; size_t n;
            if (!str(&c, &a, &n)) goto done;
        }
    }
    if (c.bad) goto done;
    *why = "a record does not read (a field past the end, an unknown type, an entry without its 8.3 name, patch data "
           "past the end or without its B5 9C mark)";
    for (uint32_t rec = 0;; ++rec) {
        const unsigned h = u16(&c), t = h >> 12;
        if (c.bad) goto done;
        if (t == 1) break;
        if (rec >= RT_MAX_RECS || (t != 2 && t != 3 && t != 4 && t != 5)) goto done;
        const unsigned opt = (h & 2) ? u16(&c) : opt0;
        if (h & 0x800) skip(&c, 2);
        uint64_t na = 0; size_t nn = 0;
        if ((h & 4) && !str(&c, &na, &nn)) goto done;
        if (opt & 0xC0) { (void)vli(&c); if (extra) (void)vli(&c); }
        if (h & 0x80) (void)vli(&c);
        if (h & 0x100) skip(&c, 2);
        if (h & 0x200) { uint64_t a; size_t n; if (!str(&c, &a, &n) || !str(&c, &a, &n)) goto done; }
        uint32_t B = 0;
        unsigned N = 0;
        if (t == 5) { B = u32(&c); N = u16(&c); }
        skip(&c, 10);
        if (c.bad) goto done;
        if (t == 4) {
            skip(&c, 2);
            const uint64_t s = vli(&c), d = vli(&c);
            skip(&c, 4);
            const uint32_t L = u32(&c);
            if (s > RT_MAX_ENTRIES || !entries(&c, s, extra) || !entries(&c, d, extra) || !payload(&c, W, na, nn, rec, 0, 1, 0, L)) goto done;
        } else if (t == 2) {
            const uint64_t d = vli(&c);
            skip(&c, 4);
            const uint32_t L = u32(&c);
            if (!entries(&c, d, extra) || !payload(&c, W, na, nn, rec, 0, 1, 1, L)) goto done;
        } else if (t == 3) {
            if (!entries(&c, vli(&c), extra)) goto done;
        } else {
            if (B > r->size - c.p) goto done;
            const uint64_t end = c.p + B;
            for (unsigned i = 0; i < N; ++i) {
                const unsigned kind = u16(&c);
                if (kind != 0x2C4 && kind != 0x2C2) goto done;
                uint64_t s = 0;
                if (kind == 0x2C4) { skip(&c, 2); if (i == 0) s = vli(&c); }
                const uint64_t d = vli(&c);
                skip(&c, 4);
                const uint32_t L = u32(&c);
                if (kind == 0x2C4 && i == 0) { if (!entries(&c, s, extra)) goto done; }
                else if (kind == 0x2C4) skip(&c, 10);
                if (!entries(&c, d, extra) || !payload(&c, W, na, nn, rec, i, N, kind == 0x2C2, L) || c.p > end) goto done;
            }
            if (c.p != end) goto done;
        }
        W->recs = rec + 1;
    }
    if (c.p != r->size) { *why = "the end record is not at the file's end"; goto done; }
    if (nrec >= 0 && (uint32_t)nrec != W->recs) { *why = "the records are not as many as the header counts"; goto done; }
    ok = 1;
done:
    recwin_close(&c.w);
    return ok;
}

static int rtp_recognise(const vg_reader *c)
{
    rwalk W;
    memset(&W, 0, sizeof W);
    const char *why;
    return c->size >= 32 && walk(c, &W, &why);
}

static int rtp_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rwalk W;
    memset(&W, 0, sizeof W);
    W.keep = 1;
    const char *why;
    if (!walk(c, &W, &why)) { seterr(err, errlen, "%s", why); free(W.v); return VG_ERR; }
    int rc = VG_ERR;
    vgarc_entry *e = calloc(W.n ? W.n : 1, sizeof *e);
    unsigned char **names = calloc(W.n ? W.n : 1, sizeof *names);
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < W.n; ++i) {
        const rpay *x = &W.v[i];
        unsigned char *nm = malloc(x->name_n + 40);
        if (!nm) { seterr(err, errlen, "out of memory"); goto done; }
        names[i] = nm;
        size_t k = 0;
        if (x->name_n) {
            if (c->read(c->ctx, x->name_at, nm, x->name_n) != VG_OK) { seterr(err, errlen, "a name does not read"); goto done; }
            k = x->name_n;
        } else
            k = (size_t)snprintf((char *)nm, 40, "record%u", x->rec);
        const char *ext = x->added ? "new" : "diff";
        if (x->of > 1) k += (size_t)snprintf((char *)nm + k, 40, ".%u.%s", x->k + 1, ext);
        else k += (size_t)snprintf((char *)nm + k, 40, ".%s", ext);
        e[i].name = nm; e[i].name_n = k; e[i].at = x->at; e[i].n = x->n; e[i].kind = VG_FILE;
    }
    rc = vgarc_emit(e, W.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
done:
    if (names) for (size_t i = 0; i < W.n; ++i) free(names[i]);
    free(names);
    free(e);
    free(W.v);
    return rc;
}

const vg_plugin vg_plugin_rtpatch = {
    VG_PLUGIN_ABI,
    "RTPATCH",
    1,
    "Pocket Soft RTPatch patch files (.rtp, versions 602, 700 and 900): every file's patch data by the file's name, listed",
    rtp_recognise,
    rtp_list,
    NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
