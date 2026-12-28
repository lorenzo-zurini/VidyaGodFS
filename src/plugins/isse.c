/* isse.c - the ISSE format plugin, version 1 (vgplugin.h): InstallShield's 16-bit "Self-extracting EXE" (the window
 * says "InstallShield Self-extracting Exe"), a Windows 3.x program (NE) with the files of an InstallShield 5 setup after
 * it: the MSN Gaming Zone setups on Microsoft's game discs (ZONEA501.EXE on Age of Empires, ZONEA502.EXE and
 * ZONEA600.EXE on Age of Empires II, ZONEA660.EXE on The Conquerors). A listed-only format: the stub and every file are
 * ranges of the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record. It reads no side inputs.
 * The files are themselves containers (data1.cab, _sys1.cab, _user1.cab: InstallShield 5 volumes carrying their own
 * header, ISCAB 2; _inst32i.ex_: IS3EX), read by their own plugins.
 *
 * THE FORMAT (little-endian; read from the real files). The stub is the NE program: bytes 0 to E, E the end of its
 * image (the furthest of its segments with their relocation records, its resources and its non-resident name table).
 * From E, entries back to back to exactly the file's end, each:
 *   u32 L (1 to 259), L bytes: the file's path on the machine that made the setup, obfuscated
 *   ("e:\z6\ZoneNT\platform\zsetup\CDSetup\MICROS~1\DISKIM~1\disk1\data1.cab"), u16 its DOS date, u16 its DOS time,
 *   u32 n, then the file's n bytes as they are (stored: the extractor copies them).
 * The obfuscation: the byte at place i of the path (from 0) is c = ROR(p XOR K[i mod 8], (i + 1) mod 8), p the path's
 * byte, K = 95 6B D3 B5 49 9D 1F A0 (found from the files: their names end in the setup's own file names, and the five
 * lower-case ones give the same eight key bytes).
 *
 * MEMBERS, in bytewise path order (arcnames.h's rules): "stub.exe" (bytes 0 to E) and each file by the last part of its
 * path (what the extractor writes into its folder; a name met again gets "~2"). The entries' heads (lengths, paths,
 * dates, sizes) belong to no member.
 *
 * RECORD: none (listed only; layout ISSE/1 names this listing, which never changes within this version).
 *
 * Recognised: "MZ", an NE header, the stub's end inside the file, and from it at least one entry; every path 1 to 259
 * bytes that de-obfuscates to printable bytes (no control byte, at least one '\' or '/', not ending in one), every file
 * inside the file, the last ending exactly at the file's end. At most VG_MAX_MEMBERS files.
 */
#include "vgplugin.h"
#include "arcnames.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "isse"
#define PATH_MAX_ 259u

static const unsigned char K[8] = { 0x95, 0x6B, 0xD3, 0xB5, 0x49, 0x9D, 0x1F, 0xA0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | le16(p + 2) << 16; }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static unsigned char rol8(unsigned char x, unsigned s) { s &= 7; return s ? (unsigned char)(x << s | x >> (8 - s)) : x; }

/* the path's bytes, de-obfuscated in place */
static void unmask(unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)(rol8(p[i], (unsigned)((i + 1) & 7)) ^ K[i & 7]);
}

/* where an NE program's image ends (its segments, their relocations, its resources, its non-resident names), or 0 */
static uint64_t ne_end(const vg_reader *c)
{
    unsigned char h[64], ne[64];
    if (c->size < 0x40 || rd(c, 0, h, 64) != VG_OK || h[0] != 'M' || h[1] != 'Z') return 0;
    const uint64_t at = le32(h + 0x3C);
    if (at < 0x40 || rd(c, at, ne, 64) != VG_OK || ne[0] != 'N' || ne[1] != 'E') return 0;
    const uint32_t nseg = le16(ne + 0x1C), shift = le16(ne + 0x32);
    const uint64_t segtab = at + le16(ne + 0x22), restab = at + le16(ne + 0x24), rnames = at + le16(ne + 0x26);
    const uint64_t nonres = le32(ne + 0x2C), nonres_n = le16(ne + 0x20);
    if (shift > 16 || nseg > 4096) return 0;
    uint64_t end = at + 64;
    if (nonres && nonres + nonres_n <= c->size && nonres + nonres_n > end) end = nonres + nonres_n;
    for (uint32_t i = 0; i < nseg; ++i) {
        unsigned char s[8], r[2];
        if (rd(c, segtab + 8ull * i, s, 8) != VG_OK) return 0;
        const uint64_t off = (uint64_t)le16(s) << shift, len = le16(s + 2) ? le16(s + 2) : 0x10000u;
        if (!off) continue;                            /* (a segment with no data in the file) */
        uint64_t e = off + len;
        if (le16(s + 4) & 0x0100) {                    /* its relocation records follow it */
            if (rd(c, e, r, 2) != VG_OK) return 0;
            e += 2 + 8ull * le16(r);
        }
        if (e > end) end = e;
    }
    if (restab < rnames) {                             /* the resource table (none when it is empty) */
        unsigned char a[2];
        if (rd(c, restab, a, 2) != VG_OK) return 0;
        const uint32_t rs = le16(a);
        if (rs > 16) return 0;
        uint64_t p = restab + 2;
        for (int t = 0; t < 4096; ++t) {
            unsigned char ty[8];
            if (rd(c, p, ty, 2) != VG_OK) return 0;
            if (le16(ty) == 0) break;
            if (rd(c, p, ty, 8) != VG_OK) return 0;
            const uint32_t n = le16(ty + 2);
            p += 8;
            for (uint32_t k = 0; k < n; ++k, p += 12) {
                unsigned char re[4];
                if (rd(c, p, re, 4) != VG_OK) return 0;
                const uint64_t e = ((uint64_t)le16(re) << rs) + ((uint64_t)le16(re + 2) << rs);
                if (e > end) end = e;
            }
        }
    }
    return end <= c->size ? end : 0;
}

typedef struct ent { uint64_t at, n; size_t name_at, name_n; } ent;
typedef struct isse { uint64_t stub; ent *e; size_t ne; unsigned char *names; size_t names_n; } isse;

static void isse_free(isse *s) { free(s->e); free(s->names); memset(s, 0, sizeof *s); }

/* the entries from the stub's end to the file's end; VG_OK, else VG_ERR (not this format) */
static int isse_read(const vg_reader *c, isse *s)
{
    memset(s, 0, sizeof *s);
    s->stub = ne_end(c);
    if (!s->stub || s->stub >= c->size) return VG_ERR;
    size_t cap = 0, ncap = 0;
    uint64_t at = s->stub;
    while (at < c->size) {
        unsigned char h[4], t[8], p[PATH_MAX_];
        if (s->ne >= VG_MAX_MEMBERS || rd(c, at, h, 4) != VG_OK) goto bad;
        const uint32_t L = le32(h);
        if (L == 0 || L > PATH_MAX_ || rd(c, at + 4, p, L) != VG_OK || rd(c, at + 4 + L, t, 8) != VG_OK) goto bad;
        unmask(p, L);
        size_t last = 0;
        int sep = 0;
        for (uint32_t i = 0; i < L; ++i) {
            if (p[i] < 0x20 || p[i] == 0x7F) goto bad;
            if (p[i] == '\\' || p[i] == '/') { sep = 1; last = i + 1; }
        }
        if (!sep || last >= L) goto bad;
        const uint64_t data = at + 4 + L + 8, n = le32(t + 4);
        if (n > c->size - data) goto bad;
        if (s->ne == cap) {
            size_t nc = cap ? cap * 2 : 16;
            ent *q = realloc(s->e, nc * sizeof *q);
            if (!q) goto bad;
            s->e = q; cap = nc;
        }
        if (s->names_n + (L - last) > ncap) {
            size_t nc = ncap ? ncap * 2 : 1024;
            while (nc < s->names_n + (L - last)) nc *= 2;
            unsigned char *q = realloc(s->names, nc);
            if (!q) goto bad;
            s->names = q; ncap = nc;
        }
        memcpy(s->names + s->names_n, p + last, L - last);
        ent x = { data, n, s->names_n, L - last };
        s->e[s->ne++] = x;
        s->names_n += L - last;
        at = data + n;
    }
    if (s->ne) return VG_OK;
bad:
    isse_free(s);
    return VG_ERR;
}

static int isse_recognise(const vg_reader *c)
{
    isse s;
    if (isse_read(c, &s) != VG_OK) return 0;
    isse_free(&s);
    return 1;
}

static int isse_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    isse s;
    if (isse_read(c, &s) != VG_OK) { seterr(err, errlen, WHO ": not an InstallShield 16-bit self-extracting program (an NE stub, then its files to the end)"); return VG_ERR; }
    vgarc_entry *ve = calloc(s.ne + 1, sizeof *ve);
    if (!ve) { isse_free(&s); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    ve[0].name = (const unsigned char *)"stub.exe"; ve[0].name_n = 8; ve[0].at = 0; ve[0].n = s.stub;
    for (size_t i = 0; i < s.ne; ++i) {
        ve[i + 1].name = s.names + s.e[i].name_at;
        ve[i + 1].name_n = s.e[i].name_n;
        ve[i + 1].at = s.e[i].at;
        ve[i + 1].n = s.e[i].n;
    }
    int rc = vgarc_emit(ve, s.ne + 1, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(ve);
    isse_free(&s);
    return rc;
}

const vg_plugin vg_plugin_isse = {
    VG_PLUGIN_ABI, "ISSE", 1,
    "InstallShield 16-bit self-extracting program (MSN Gaming Zone setups: ZONEA*.EXE): the NE stub and the setup's files "
    "(data1.cab, setup.exe, _inst32i.ex_, ...; their paths de-obfuscated) as ranges of the file",
    isse_recognise, isse_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
