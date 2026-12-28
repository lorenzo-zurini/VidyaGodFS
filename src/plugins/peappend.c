/* peappend.c - the PEAPPEND format plugin, version 1 (vgplugin.h): Windows programs that carry whole files after (or,
 * for .NET, among) their sections, stored as they are. A listed-only format: the program and every file are ranges of
 * the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record. It reads no side inputs. Three
 * kinds, each read from the real files:
 *
 *   - a .NET single-file bundle (dotnet publish -p:PublishSingleFile; Morrowind's MWLathe.exe, .NET 8): the apphost has
 *     the bundle signature (32 bytes: 8B 12 02 B9 6A 61 20 38 …) with the manifest's offset (i64) in the 8 bytes before
 *     it. The manifest: u32 major (1 to 6), u32 minor, i32 the file count, the bundle's id (a string: a 7-bit varint
 *     length, then UTF-8), from major 2 on the deps.json's and runtimeconfig.json's offsets and sizes (i64 each) and u64
 *     flags; then per file i64 offset, i64 size, from major 6 on i64 compressed size (0: stored), u8 type, its path (a
 *     string). Members: each file by its path ('/' or '\' separating folders), and "apphost.exe": bytes 0 to the first
 *     file. A compressed file (deflate) is not read here: such a bundle is refused.
 *   - Unreal Engine 3's redistributable installer (UE3Redist.exe: Dishonored's): after the sections, parts back to back,
 *     each an 8-byte ASCII tag beginning "UDK" ("UDKNativ", "UDKNET35", "UDKRedis") and a file: a program (MZ: it ends
 *     where its Authenticode signature ends, else where its sections end) or a zip archive (it ends with its end of
 *     central directory record, whose offset and size put its start right after the tag); then up to 7 zero bytes and
 *     the outer program's signature, or the file's end. Members: "<tag>.exe" / "<tag>.zip" per part, "stub.exe" (bytes 0
 *     to the sections' end).
 *   - a Bink video appended after the sections (Battlefield 2's BFMC.exe): "BIK" and a version letter, its size (u32 at
 *     4, plus 8), then nothing but zero bytes (and the program's signature, when it has one) to the end. Members:
 *     "movie.bik", "stub.exe". A RIFF file in the same place, its size the same way (QuickTime's
 *     QuickTimeMusicalInstruments.qtx: a DLS sound bank): "data.dls" (form "DLS "), "data.wav" (form "WAVE") or
 *     "data.riff", and "stub.exe".
 *
 *   - PopCap's DRM wrapper (Bejeweled's WinBej.exe): after the sections "!popcapdrmprotect!", zero bytes, the wrapped
 *     program (not encrypted: it ends where its own signature ends), "!popcapdrmprotend!", up to 8 zero bytes, then the
 *     wrapper's signature or the file's end. Members: "game.exe" (the wrapped program), "stub.exe".
 *
 * RECORD: none (listed only; layout PEAPPEND/1 names this listing, which never changes within this version).
 *
 * Recognised: a PE with one of the four, every offset and size inside the file, at most VG_MAX_MEMBERS files.
 */
#include "vgplugin.h"
#include "arcnames.h"
#include "pehdr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "peappend"
#define SCAN_STEP 65536u

static const unsigned char NETSIG[32] = { 0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                                          0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t le64(const unsigned char *p) { return (uint64_t)peh_le32(p) | (uint64_t)peh_le32(p + 4) << 32; }

typedef struct pa {
    vgarc_entry *e;
    size_t n, cap;
    char *names;            /* every name, back to back (entries point into it once it is complete) */
    size_t names_n, names_cap;
    size_t *name_at;
} pa;

static void pa_free(pa *p) { free(p->e); free(p->names); free(p->name_at); memset(p, 0, sizeof *p); }

static int add(pa *p, const void *name, size_t nn, uint64_t at, uint64_t n)
{
    if (p->n >= VG_MAX_MEMBERS) return VG_ERR;
    if (p->n == p->cap) {
        size_t c = p->cap ? p->cap * 2 : 16;
        vgarc_entry *q = realloc(p->e, c * sizeof *q);
        if (!q) return VG_ERR;
        p->e = q;
        size_t *r = realloc(p->name_at, c * sizeof *r);
        if (!r) return VG_ERR;
        p->name_at = r;
        p->cap = c;
    }
    if (p->names_n + nn > p->names_cap) {
        size_t c = p->names_cap ? p->names_cap * 2 : 1024;
        while (c < p->names_n + nn) c *= 2;
        char *q = realloc(p->names, c);
        if (!q) return VG_ERR;
        p->names = q; p->names_cap = c;
    }
    memcpy(p->names + p->names_n, name, nn);
    memset(&p->e[p->n], 0, sizeof p->e[p->n]);
    p->e[p->n].name_n = nn; p->e[p->n].at = at; p->e[p->n].n = n;
    p->name_at[p->n] = p->names_n;
    p->names_n += nn;
    p->n++;
    return VG_OK;
}

static void pa_fix(pa *p) { for (size_t i = 0; i < p->n; ++i) p->e[i].name = (const unsigned char *)p->names + p->name_at[i]; }

/* ---- .NET single-file bundle ---- */

/* a bundle string at *at (a 7-bit varint length, then the bytes) into buf (room 4096): its length, or -1 */
static int bstring(const vg_reader *c, uint64_t *at, char *buf)
{
    unsigned char b[5];
    uint64_t n = 0;
    int k = 0;
    for (;; ++k) {
        if (k == 5 || peh_rd(c, *at + (uint64_t)k, b + k, 1) != VG_OK) return -1;
        n |= (uint64_t)(b[k] & 0x7f) << (7 * k);
        if (!(b[k] & 0x80)) break;
    }
    if (n == 0 || n > VG_MAX_PATH || peh_rd(c, *at + (uint64_t)k + 1, buf, (size_t)n) != VG_OK) return -1;
    *at += (uint64_t)k + 1 + n;
    return (int)n;
}

static int read_net(const vg_reader *c, const peh_info *pi, pa *p)
{
    /* the signature lies in the apphost's sections (its .data): look for it there */
    unsigned char *buf = malloc(SCAN_STEP + 64);
    if (!buf) return VG_ERR;
    uint64_t sig = 0;
    int found = 0;
    for (uint64_t at = 0; at < pi->end && !found; at += SCAN_STEP) {
        size_t k = pi->end - at < SCAN_STEP + 64 ? (size_t)(pi->end - at) : SCAN_STEP + 64;
        if (peh_rd(c, at, buf, k) != VG_OK) break;
        for (size_t i = 8; i + 32 <= k && i < SCAN_STEP + 8; ++i)
            if (buf[i] == 0x8b && memcmp(buf + i, NETSIG, 32) == 0) { sig = at + i; found = 1; break; }
    }
    if (!found || peh_rd(c, sig - 8, buf, 8) != VG_OK) { free(buf); return VG_ERR; }
    uint64_t m = le64(buf);
    free(buf);
    unsigned char h[40];
    if (m == 0 || m >= c->size || peh_rd(c, m, h, 12) != VG_OK) return VG_ERR;
    uint32_t major = peh_le32(h);
    uint64_t count = peh_le32(h + 8);
    if (major < 1 || major > 6 || count == 0 || count >= VG_MAX_MEMBERS) return VG_ERR;
    uint64_t at = m + 12;
    char *name = malloc(VG_MAX_PATH + 1);
    if (!name) return VG_ERR;
    int rc = VG_ERR;
    if (bstring(c, &at, name) < 0) goto done;
    if (major >= 2) at += 40;
    uint64_t first = UINT64_MAX;
    for (uint64_t i = 0; i < count; ++i) {
        size_t fl = major >= 6 ? 25 : 17;
        if (peh_rd(c, at, h, fl) != VG_OK) goto done;
        uint64_t off = le64(h), size = le64(h + 8), csize = major >= 6 ? le64(h + 16) : 0;
        at += fl;
        int nl = bstring(c, &at, name);
        if (nl < 0 || csize != 0 || off > c->size || size > c->size - off) goto done;
        if (add(p, name, (size_t)nl, off, size) != VG_OK) goto done;
        if (off < first) first = off;
    }
    if (first == UINT64_MAX || first > m) goto done;
    if (add(p, "apphost.exe", 11, 0, first) != VG_OK) goto done;
    rc = VG_OK;
done:
    free(name);
    return rc;
}

/* ---- Unreal Engine 3 redistributable ---- */

/* a reader of the file from `at` on */
typedef struct offr { const vg_reader *r; uint64_t at; } offr;
static int offr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    offr *o = ctx;
    return o->r->read(o->r->ctx, o->at + at, buf, n);
}

/* a program at `at`: where it ends (its signature's end, else its sections' end), inside the file */
static int pe_len(const vg_reader *c, uint64_t at, uint64_t *n)
{
    if (at >= c->size) return VG_ERR;
    offr o = { c, at };
    vg_reader r = { &o, c->size - at, offr_read };
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int rc = peh_read(&r, pi);
    if (rc == VG_OK) *n = pi->cert_n && pi->cert_at + pi->cert_n > pi->end ? pi->cert_at + pi->cert_n : pi->end;
    free(pi);
    return rc;
}

/* a zip archive starting at `at`: its end (the end of central directory record's end), the first one whose central
 * directory's offset and size put the archive's start at `at` */
static int zip_len(const vg_reader *c, uint64_t at, uint64_t *n)
{
    unsigned char *buf = malloc(SCAN_STEP + 22);
    if (!buf) return VG_ERR;
    int rc = VG_ERR;
    for (uint64_t p = at; p < c->size && rc != VG_OK; p += SCAN_STEP) {
        size_t k = c->size - p < SCAN_STEP + 22 ? (size_t)(c->size - p) : SCAN_STEP + 22;
        if (peh_rd(c, p, buf, k) != VG_OK) break;
        for (size_t i = 0; i + 22 <= k && i < SCAN_STEP; ++i) {
            if (buf[i] != 'P' || memcmp(buf + i, "PK\5\6", 4) != 0) continue;
            uint64_t e = p + i, cs = peh_le32(buf + i + 12), co = peh_le32(buf + i + 16), cl = peh_le16(buf + i + 20);
            if (cs + co <= e - at && e - cs - co == at && e + 22 + cl <= c->size) { *n = e + 22 + cl - at; rc = VG_OK; break; }
        }
    }
    free(buf);
    return rc;
}

static int read_ue3(const vg_reader *c, const peh_info *pi, pa *p)
{
    uint64_t at = pi->end, end = pi->cert_n && pi->cert_at >= pi->end ? pi->cert_at : c->size;
    unsigned char t[10];
    int parts = 0;
    while (at < end) {
        if (end - at < 8 + 64 || peh_rd(c, at, t, 10) != VG_OK) break;
        if (memcmp(t, "UDK", 3) != 0) break;
        for (int i = 3; i < 8; ++i) if (t[i] < 0x21 || t[i] > 0x7e || t[i] == '/' || t[i] == '\\') return VG_ERR;
        uint64_t n;
        char nm[16];
        memcpy(nm, t, 8);
        if (t[8] == 'M' && t[9] == 'Z') { if (pe_len(c, at + 8, &n) != VG_OK) return VG_ERR; memcpy(nm + 8, ".exe", 4); }
        else if (t[8] == 'P' && t[9] == 'K') { if (zip_len(c, at + 8, &n) != VG_OK) return VG_ERR; memcpy(nm + 8, ".zip", 4); }
        else return VG_ERR;
        if (n > end - at - 8 || add(p, nm, 12, at + 8, n) != VG_OK) return VG_ERR;
        at += 8 + n;
        ++parts;
    }
    if (!parts || at > end || end - at > 7) return VG_ERR;
    unsigned char z[8] = { 0 }, q[8];
    if (end - at && (peh_rd(c, at, q, (size_t)(end - at)) != VG_OK || memcmp(q, z, (size_t)(end - at)) != 0)) return VG_ERR;
    return add(p, "stub.exe", 8, 0, pi->end);
}

/* ---- PopCap's DRM wrapper ---- */

static int read_popcap(const vg_reader *c, const peh_info *pi, pa *p)
{
    static const char M1[] = "!popcapdrmprotect!", M2[] = "!popcapdrmprotend!";
    unsigned char b[1024];
    uint64_t at = pi->end, end = pi->cert_n && pi->cert_at >= pi->end ? pi->cert_at : c->size;
    if (end - at < sizeof b || peh_rd(c, at, b, sizeof b) != VG_OK || memcmp(b, M1, 18) != 0) return VG_ERR;
    size_t z = 18;
    while (z < sizeof b && b[z] == 0) ++z;                                 /* zeros, then the program */
    if (z + 2 > sizeof b || b[z] != 'M' || b[z + 1] != 'Z') return VG_ERR;
    uint64_t n;
    if (pe_len(c, at + z, &n) != VG_OK || n > end - at - z || end - at - z - n < 18) return VG_ERR;
    uint64_t q = at + z + n;
    unsigned char t[18 + 8] = { 0 };
    size_t tn = end - q < sizeof t ? (size_t)(end - q) : sizeof t;
    if (end - q > sizeof t || peh_rd(c, q, t, tn) != VG_OK || memcmp(t, M2, 18) != 0) return VG_ERR;
    for (size_t i = 18; i < tn; ++i) if (t[i]) return VG_ERR;
    if (add(p, "game.exe", 8, at + z, n) != VG_OK) return VG_ERR;
    return add(p, "stub.exe", 8, 0, pi->end);
}

/* ---- a Bink video or a RIFF file after the sections ---- */

static int read_bink(const vg_reader *c, const peh_info *pi, pa *p)
{
    unsigned char h[12];
    if (c->size - pi->end < 64 || peh_rd(c, pi->end, h, 12) != VG_OK) return VG_ERR;
    const char *name = NULL;
    if (memcmp(h, "BIK", 3) == 0 && h[3] >= 'a' && h[3] <= 'z') name = "movie.bik";
    else if (memcmp(h, "RIFF", 4) == 0)
        name = memcmp(h + 8, "DLS ", 4) == 0 ? "data.dls" : memcmp(h + 8, "WAVE", 4) == 0 ? "data.wav" : "data.riff";
    if (!name) return VG_ERR;
    uint64_t n = (uint64_t)peh_le32(h + 4) + 8, at = pi->end + n;
    uint64_t end = pi->cert_n && pi->cert_at >= at ? pi->cert_at : c->size;
    if (n > c->size - pi->end || at > end) return VG_ERR;
    unsigned char *b = malloc(SCAN_STEP);
    if (!b) return VG_ERR;
    for (uint64_t q = at; q < end; q += SCAN_STEP) {                       /* nothing but zeros up to the end */
        size_t k = end - q < SCAN_STEP ? (size_t)(end - q) : SCAN_STEP;
        if (peh_rd(c, q, b, k) != VG_OK) { free(b); return VG_ERR; }
        for (size_t i = 0; i < k; ++i) if (b[i]) { free(b); return VG_ERR; }
    }
    free(b);
    if (add(p, name, strlen(name), pi->end, n) != VG_OK) return VG_ERR;
    return add(p, "stub.exe", 8, 0, pi->end);
}

/* ---- (version 2) a program in an RT_RCDATA resource, to the end of its section (AMD's amdcpusetup.exe: a small stub,
 * "SIGNSTUB.EXE", whose resource 101 begins a whole program that runs on to the resource section's end; the resource's
 * own size field says 32) ---- */

static uint64_t rva_file(const peh_info *pi, uint32_t rva, const peh_section **in)
{
    for (uint32_t i = 0; i < pi->nsec; ++i) {
        const peh_section *q = &pi->sec[i];
        if (rva >= q->va && rva - q->va < q->raw_n) { *in = q; return (uint64_t)q->raw_at + (rva - q->va); }
    }
    return UINT64_MAX;
}

/* version 3's members found so far (a program sized by its resource: its own sections end inside the resource) */
typedef struct rcfound { uint64_t at, n; char name[72]; } rcfound;

/* a resource directory entry's name (a UTF-16 string at base + offset) as a file name, or its id */
static void rc_name(const vg_reader *c, uint64_t base, uint32_t ent, char *out, size_t cap)
{
    unsigned char h[2], u[128];
    if (ent & 0x80000000u) {
        uint64_t at = base + (ent & 0x7fffffffu);
        if (peh_rd(c, at, h, 2) == VG_OK) {
            size_t n = peh_le16(h), o = 0;
            if (n && n <= 60 && peh_rd(c, at + 2, u, 2 * n) == VG_OK) {
                for (size_t i = 0; i < n && o + 1 < cap; ++i) {
                    unsigned ch = peh_le16(u + 2 * i);
                    out[o++] = (ch < 0x20 || ch >= 0x7F || ch == '/' || ch == '\\') ? '_' : (char)ch;
                }
                out[o] = 0;
                return;
            }
        }
    }
    snprintf(out, cap, "%u", (unsigned)(ent & 0xffffu));
}

static int read_rcprog_v(const vg_reader *c, const peh_info *pi, pa *p, int v3)
{
    rcfound found[16];
    size_t nfound = 0;
    unsigned char h[64], o[4];
    if (peh_rd(c, 0, h, 64) != VG_OK) return VG_ERR;
    uint64_t pe = peh_le32(h + 60);
    if (peh_rd(c, pe + 24, o, 2) != VG_OK) return VG_ERR;
    size_t dd = peh_le16(o) == 0x10b ? 96 : 112;
    unsigned char t[8];
    if (peh_rd(c, pe + 24 + dd + 16, t, 8) != VG_OK) return VG_ERR;
    uint32_t rva = peh_le32(t);
    const peh_section *rs = NULL;
    uint64_t base = rva ? rva_file(pi, rva, &rs) : UINT64_MAX;
    if (base == UINT64_MAX) return VG_ERR;
    uint64_t lim = (uint64_t)rs->raw_at + rs->raw_n;
    unsigned char d[16];
    if (peh_rd(c, base, d, 16) != VG_OK) return VG_ERR;
    uint32_t nt = peh_le16(d + 12) + peh_le16(d + 14);
    for (uint32_t i = 0; i < nt && i < 64; ++i) {
        unsigned char e[8];
        if (peh_rd(c, base + 16 + 8ull * i, e, 8) != VG_OK) return VG_ERR;
        if (peh_le32(e) != 10 || !(peh_le32(e + 4) & 0x80000000u)) continue;
        uint64_t d1 = base + (peh_le32(e + 4) & 0x7fffffffu);
        if (peh_rd(c, d1, d, 16) != VG_OK) return VG_ERR;
        uint32_t nn = peh_le16(d + 12) + peh_le16(d + 14);
        for (uint32_t k = 0; k < nn && k < 64; ++k) {
            unsigned char f[8], g[8], de[16];
            if (peh_rd(c, d1 + 16 + 8ull * k, f, 8) != VG_OK || !(peh_le32(f + 4) & 0x80000000u)) continue;
            uint64_t d2 = base + (peh_le32(f + 4) & 0x7fffffffu);
            if (peh_rd(c, d2 + 16, g, 8) != VG_OK || (peh_le32(g + 4) & 0x80000000u)) continue;
            if (peh_rd(c, base + peh_le32(g + 4), de, 16) != VG_OK) continue;
            const peh_section *q = NULL;
            uint64_t at = rva_file(pi, peh_le32(de), &q);
            unsigned char mz[2];
            if (at == UINT64_MAX || q != rs || peh_rd(c, at, mz, 2) != VG_OK || mz[0] != 'M' || mz[1] != 'Z') continue;
            uint64_t n;
            /* the program's own sections must end inside the section; it then runs to the section's end */
            offr oo = { c, at };
            vg_reader r = { &oo, lim - at, offr_read };
            peh_info *ip = malloc(sizeof *ip);
            if (!ip) return VG_ERR;
            int ok = peh_read(&r, ip) == VG_OK && ip->end < lim - at;
            const uint64_t pend = ip->end, rsz = peh_le32(de + 4);
            free(ip);
            if (!ok) continue;
            /* version 3: the resource's own size when the program's sections end inside it (Inno Setup's setup.e32:
             * HELPER_EXE_AMD64, SHFOLDERDLL); each such program a member named by its resource */
            if (v3 && rsz >= pend && rsz <= lim - at) {
                if (nfound < sizeof found / sizeof *found) {
                    unsigned char ch[2], pe4[4];
                    uint32_t lfa = 0;
                    if (peh_rd(c, at + 60, pe4, 4) == VG_OK) lfa = peh_le32(pe4);
                    int dll = lfa && peh_rd(c, at + lfa + 22, ch, 2) == VG_OK && (peh_le16(ch) & 0x2000);
                    char nm[64];
                    rc_name(c, base, peh_le32(f), nm, sizeof nm);
                    found[nfound].at = at;
                    found[nfound].n = rsz;
                    snprintf(found[nfound].name, sizeof found[nfound].name, "%s.%s", nm, dll ? "dll" : "exe");
                    nfound++;
                }
                continue;
            }
            if (nfound) continue;
            n = lim - at;
            if (add(p, "program.exe", 11, at, n) != VG_OK) return VG_ERR;
            return add(p, "stub.exe", 8, 0, at);
        }
    }
    if (!nfound) return VG_ERR;
    uint64_t first = UINT64_MAX;
    for (size_t i = 0; i < nfound; ++i) {
        for (size_t j = 0; j < nfound; ++j)    /* (two resources of one program, or overlapping ones: refused) */
            if (i != j && found[i].at < found[j].at + found[j].n && found[j].at < found[i].at + found[i].n) return VG_ERR;
        if (add(p, found[i].name, strlen(found[i].name), found[i].at, found[i].n) != VG_OK) return VG_ERR;
        if (found[i].at < first) first = found[i].at;
    }
    return add(p, "stub.exe", 8, 0, first);
}


static int read_pa_v(const vg_reader *c, pa *p, int v2)  /* v2: 1 version 2, 3 version 3 */
{
    memset(p, 0, sizeof *p);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int rc = VG_ERR;
    if (peh_read(c, pi) != VG_OK) goto done;
    if (pi->end < c->size && read_ue3(c, pi, p) == VG_OK) { rc = VG_OK; goto done; }
    pa_free(p);
    if (pi->end < c->size && read_bink(c, pi, p) == VG_OK) { rc = VG_OK; goto done; }
    pa_free(p);
    if (pi->end < c->size && read_popcap(c, pi, p) == VG_OK) { rc = VG_OK; goto done; }
    pa_free(p);
    if (read_net(c, pi, p) == VG_OK) { rc = VG_OK; goto done; }
    pa_free(p);
    if (v2 && read_rcprog_v(c, pi, p, v2 == 3) == VG_OK) { rc = VG_OK; goto done; }
    pa_free(p);
done:
    free(pi);
    if (rc == VG_OK) pa_fix(p);
    return rc;
}

static int read_pa(const vg_reader *c, pa *p) { return read_pa_v(c, p, 0); }

static int peappend_recognise(const vg_reader *c)
{
    pa p;
    if (read_pa(c, &p) != VG_OK) return 0;
    pa_free(&p);
    return 1;
}

static int peappend_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pa p;
    if (read_pa(c, &p) != VG_OK) { seterr(err, errlen, WHO ": not a program with a .NET bundle, UE3 redistributable parts, a Bink video, a RIFF file or a PopCap-wrapped program"); return VG_ERR; }
    int rc = vgarc_emit(p.e, p.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    pa_free(&p);
    return rc;
}

const vg_plugin vg_plugin_peappend = {
    VG_PLUGIN_ABI, "PEAPPEND", 1,
    "Windows program carrying whole files: a .NET single-file bundle's files, Unreal Engine 3's redistributable parts, an "
    "appended Bink video or RIFF file, the program PopCap's DRM wraps; the program and each file as ranges of the file",
    peappend_recognise, peappend_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* VERSION 2 lists as version 1, and a program in an RT_RCDATA resource that runs to the end of its section (the outer
 * stub's resource size need not say so): members "program.exe" (from the resource's data to the section's end) and
 * "stub.exe" (bytes 0 to it). Layout PEAPPEND/1 still names the listing's rules; version 2 adds only this kind. */
static int peappend2_recognise(const vg_reader *c)
{
    pa p;
    if (read_pa_v(c, &p, 1) != VG_OK) return 0;
    pa_free(&p);
    return 1;
}
static int peappend2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pa p;
    if (read_pa_v(c, &p, 1) != VG_OK) { seterr(err, errlen, WHO ": not a program carrying whole files"); return VG_ERR; }
    int rc = vgarc_emit(p.e, p.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    pa_free(&p);
    return rc;
}

const vg_plugin vg_plugin_peappend2 = {
    VG_PLUGIN_ABI, "PEAPPEND", 2,
    "Windows program carrying whole files: as version 1, and a whole program in an RCDATA resource running to its "
    "section's end (AMD's amdcpusetup.exe); the program and each file as ranges of the file",
    peappend2_recognise, peappend2_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* VERSION 3 (arc-rulings, 12-22) lists as version 2, but a program in an RT_RCDATA resource whose own sections end
 * inside the resource's stated size is that size, not the run to its section's end: every such resource is a member,
 * named by its resource name (or id) and ".exe", or ".dll" for a DLL: Inno Setup's setup.e32 gives "HELPER_EXE_AMD64.exe"
 * (6,144 bytes) and "SHFOLDERDLL.dll" (23,312) where version 2 gave one "program.exe" running on over the outer
 * program's resources; "stub.exe" is bytes 0 to the first of them. A program that runs past its resource's size (AMD's
 * amdcpusetup.exe) is listed as version 2 lists it. Layout PEAPPEND/1 still names the listing's rules. */
static int peappend3_recognise(const vg_reader *c)
{
    pa p;
    if (read_pa_v(c, &p, 3) != VG_OK) return 0;
    pa_free(&p);
    return 1;
}
static int peappend3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pa p;
    if (read_pa_v(c, &p, 3) != VG_OK) { seterr(err, errlen, WHO ": not a program carrying whole files"); return VG_ERR; }
    int rc = vgarc_emit(p.e, p.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    pa_free(&p);
    return rc;
}

const vg_plugin vg_plugin_peappend3 = {
    VG_PLUGIN_ABI, "PEAPPEND", 3,
    "Windows program carrying whole files: as version 2, and programs in RCDATA resources sized by their resource "
    "(Inno Setup's setup.e32: HELPER_EXE_AMD64, SHFOLDERDLL), named by it; the program and each file as ranges of the file",
    peappend3_recognise, peappend3_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
