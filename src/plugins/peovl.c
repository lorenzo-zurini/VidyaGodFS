/* peovl.c - the PEOVL format plugin, versions 1 to 3 (vgplugin.h): Windows programs that carry archives after their last
 * section (an OVERLAY), as self-extracting installers do. It is a listed-only format: the program and each archive are
 * ranges of the file, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder; each archive is then
 * read by its own plugin (CAB, SEVENZIP). It reads no side inputs.
 *
 * WHAT IT READS. A PE file (an "MZ" header, at e_lfanew a "PE\0\0" signature, a COFF header and an optional header of
 * the PE32 or PE32+ kind, then the section table): where its sections' raw data ends (the largest PointerToRawData plus
 * SizeOfRawData) is where its overlay begins. Two kinds of overlay are read:
 *
 *   - a WiX BURN bundle (Microsoft's Visual C++ redistributables, Paradox's launcher installer): the program has a
 *     ".wixburn" section whose raw data begins with the Burn section header (magic 0x00F14300, version 2, the bundle's
 *     GUID, the stub's size, the original checksum, signature offset and size, the format 1 (cabinets), the number of
 *     containers and each one's size). The containers lie back to back from the stub's size on, which must be where the
 *     overlay begins, and each must begin "MSCF". Container 0 is the bundle's UX container, right after the stub; the
 *     others are its attached payload containers, back to back after the ORIGINAL SIGNATURE when the header names one
 *     (Burn signs the engine with its UX container first: that signature sits at the next multiple of 8 after container
 *     0, at the offset and of the size the header gives), else right after container 0. Members: "stub.exe" (the program: bytes 0 to the stub's size) and "container0.cab",
 *     "container1.cab", … What follows the last container (Burn's signature, padding) is in no member.
 *   - a 7-ZIP self-extractor (7-Zip's 7z.sfx and 7zS.sfx modules: the Fallout High Resolution Patch): the overlay begins
 *     with a 7z signature header ("7z\xBC\xAF\x27\x1C", version 0.x, its start header's CRC-32 right), and the archive
 *     ends where its next header ends (32 bytes, then the next header's offset and size), inside the file. Members:
 *     "stub.exe" (bytes 0 to the overlay) and "archive.7z" (the archive). Bytes after the archive are in no member.
 *
 * VERSION 2 lists as version 1, and also:
 *   - a RAR SELF-EXTRACTOR (WinRAR's SFX modules: Jazz Jackrabbit 3's installer): the overlay begins with a RAR
 *     signature ("Rar!\x1A\x07\x00", or RAR 5's "Rar!\x1A\x07\x01\x00") that the RAR plugin recognises, and the
 *     archive runs to the file's end. Members: "archive.rar" (the overlay) and "stub.exe" (bytes 0 to the overlay).
 *   - a ZIP SELF-EXTRACTOR padded with zero bytes (WinZip's self-extractors, 16-bit NE or PE: the 3dfx drivers on Sub
 *     Culture's, Starsiege Tribes', Need for Speed Porsche Unleashed's and Grand Theft Auto 2's discs): any "MZ" program
 *     whose file ends with a ZIP end of central directory record (and its comment) followed by 1 to 65535 zero bytes, the
 *     ZIP plugin recognising the bytes before the padding (its stub is the archive's leading data, which ZIP keeps).
 *     Member: "archive.zip" (bytes 0 to the end record's end); the padding is in no member. (Without padding the ZIP
 *     plugin takes the file itself.)
 *
 * VERSION 3 lists as version 2, and also:
 *   - a CABINET APPENDED after the sections (WiX DTF's self-extracting managed custom actions, MakeSfxCA over SfxCA.dll:
 *     the Paradox launcher installers' Binary.GameInstallerAdditions, which carries its .NET assembly, its
 *     CustomAction.config and Microsoft.Deployment.WindowsInstaller.dll in a 71,429-byte cabinet; its stale
 *     Authenticode directory entry, left from SfxCA.dll, is not read): the overlay begins with a cabinet header
 *     ("MSCF" 0 0 0 0) whose cabinet size fits in the file and which the CAB plugin recognises. Members: "archive.cab"
 *     (the cabinet) and "stub.exe" (bytes 0 to the overlay). Bytes after the cabinet are in no member.
 *
 * Anything else is not this plugin's (recognise says 0): an overlay of another kind, a Burn header that does not read,
 * containers that do not fit the file. Members are listed in bytewise path order ("archive.7z" < "stub.exe";
 * "container0.cab" < … < "stub.exe": container names are compared as bytes, so container10.cab comes before
 * container2.cab).
 *
 * Bounds: at most 96 sections and 256 Burn containers, every offset and size checked against the file's size.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define MAX_SECTIONS 96u
#define MAX_CONTAINERS 256u
#define BURN_MAGIC 0x00F14300u

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | le16(p + 2) << 16; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

enum { K_NONE = 0, K_BURN = 1, K_7Z = 2, K_RAR = 3, K_ZIP = 4, K_CAB = 5 };   /* (K_RAR, K_ZIP: version 2; K_CAB: 3) */

typedef struct ovl {
    int kind;
    uint64_t stub;                       /* where the overlay begins: the program's bytes before it */
    uint32_t n;                          /* Burn: containers; 7z: 1 */
    uint64_t at[MAX_CONTAINERS], size[MAX_CONTAINERS];
} ovl;

/* The PE's overlay start (its sections' raw data end), and the raw data of a section named `want` (if asked). */
static int pe_layout(const vg_reader *c, uint64_t *end, const char *want, uint64_t *want_at, uint64_t *want_n)
{
    unsigned char h[64], ph[24];
    if (c->size < 512 || rd(c, 0, h, 64) || h[0] != 'M' || h[1] != 'Z') return VG_ERR;
    uint64_t pe = le32(h + 60);
    if (pe < 64 || pe > c->size - 24 || rd(c, pe, ph, 24) || memcmp(ph, "PE\0\0", 4) != 0) return VG_ERR;
    uint32_t nsec = le16(ph + 6), opt = le16(ph + 20);
    unsigned char om[2];
    if (nsec == 0 || nsec > MAX_SECTIONS || opt < 2 || rd(c, pe + 24, om, 2)) return VG_ERR;
    uint32_t magic = le16(om);
    if (magic != 0x10b && magic != 0x20b) return VG_ERR;
    uint64_t st = pe + 24 + opt, e = 0;
    if (st > c->size || (uint64_t)nsec * 40 > c->size - st) return VG_ERR;
    if (want_at) *want_at = *want_n = 0;
    for (uint32_t i = 0; i < nsec; ++i) {
        unsigned char s[40];
        if (rd(c, st + 40ull * i, s, 40)) return VG_ERR;
        uint64_t rs = le32(s + 16), ro = le32(s + 20);
        if (rs == 0) continue;
        if (ro > c->size || rs > c->size - ro) return VG_ERR;   /* a section past the file's end: not a whole program */
        if (ro + rs > e) e = ro + rs;
        if (want && memcmp(s, want, strlen(want)) == 0 && (strlen(want) == 8 || s[strlen(want)] == 0)) { *want_at = ro; *want_n = rs; }
    }
    if (e == 0) return VG_ERR;
    *end = e;
    return VG_OK;
}

static int read_burn(const vg_reader *c, uint64_t e, ovl *o)
{
    uint64_t wat, wn;
    if (pe_layout(c, &e, ".wixburn", &wat, &wn) || wn < 52) return VG_ERR;
    unsigned char w[48];
    if (rd(c, wat, w, 48)) return VG_ERR;
    uint32_t n = le32(w + 44);
    if (le32(w) != BURN_MAGIC || le32(w + 4) != 2 || le32(w + 40) != 1 || n == 0 || n > MAX_CONTAINERS || 48 + 4ull * n > wn) return VG_ERR;
    uint64_t stub = le32(w + 24);
    if (stub != e) return VG_ERR;
    unsigned char *sz = malloc(4u * n);
    if (!sz) return VG_ERR;
    if (rd(c, wat + 48, sz, 4u * n)) { free(sz); return VG_ERR; }
    /* container 0 (the UX container) at the stub's end; the engine and it were signed before the attached containers
       were added, so those follow that signature when there is one (its offset 8-byte aligned after container 0) */
    const uint64_t sig_at = le32(w + 32), sig_n = le32(w + 36);
    uint64_t at = stub;
    for (uint32_t i = 0; i < n; ++i) {
        uint64_t k = le32(sz + 4 * i);
        if (i == 1 && sig_n) {
            if (sig_at < at || sig_at - at > 7 || sig_at > c->size || sig_n > c->size - sig_at) { free(sz); return VG_ERR; }
            at = sig_at + sig_n;
        }
        unsigned char m[4];
        if (k < 36 || at > c->size || k > c->size - at || rd(c, at, m, 4) || memcmp(m, "MSCF", 4) != 0) { free(sz); return VG_ERR; }
        o->at[i] = at;
        o->size[i] = k;
        at += k;
    }
    free(sz);
    o->kind = K_BURN;
    o->stub = stub;
    o->n = n;
    return VG_OK;
}

static int read_7z(const vg_reader *c, uint64_t e, ovl *o)
{
    unsigned char h[32];
    static const unsigned char sig[6] = { '7', 'z', 0xBC, 0xAF, 0x27, 0x1C };
    if (e > c->size || c->size - e < 32 || rd(c, e, h, 32) || memcmp(h, sig, 6) != 0 || h[6] != 0) return VG_ERR;
    if ((uint32_t)crc32(0L, h + 12, 20) != le32(h + 8)) return VG_ERR;
    uint64_t off = le64(h + 12), len = le64(h + 20), room = c->size - e - 32;
    if (off > room || len > room - off || len == 0) return VG_ERR;
    o->kind = K_7Z;
    o->stub = e;
    o->n = 1;
    o->at[0] = e;
    o->size[0] = 32 + off + len;
    return VG_OK;
}

/* (version 2) bytes [base, base + size) of a container, as a container of their own */
typedef struct sub { const vg_reader *p; uint64_t base; } sub;
static int sub_read(void *ctx, uint64_t at, void *buf, size_t n) { const sub *s = ctx; return rd(s->p, s->base + at, buf, n); }
static int other_takes(const char *name, const vg_reader *c, uint64_t at, uint64_t n)
{
    sub s = { c, at };
    vg_reader r = { &s, n, sub_read };
    for (uint32_t v = 1; v < 64; ++v) {
        const vg_plugin *P = vg_plugin_find(name, v);
        if (!P) break;
        if (P->recognise && P->recognise(&r)) return 1;
    }
    return 0;
}

static int read_rar(const vg_reader *c, uint64_t e, ovl *o)
{
    unsigned char h[8];
    if (e > c->size || c->size - e < 20 || rd(c, e, h, 8) || memcmp(h, "Rar!\x1A\x07", 6) != 0 || (h[6] != 0 && !(h[6] == 1 && h[7] == 0))) return VG_ERR;
    if (!other_takes("RAR", c, e, c->size - e)) return VG_ERR;
    o->kind = K_RAR;
    o->stub = e;
    o->n = 1;
    o->at[0] = e;
    o->size[0] = c->size - e;
    return VG_OK;
}

static int read_zipsfx(const vg_reader *c, ovl *o)
{
    unsigned char h[2];
    if (c->size < 64 || rd(c, 0, h, 2) || h[0] != 'M' || h[1] != 'Z') return VG_ERR;
    /* the last end record whose comment is followed by zero bytes only, at least one */
    const uint64_t tail = c->size < 22 + 65535 + 65535 ? c->size : 22 + 65535 + 65535;
    unsigned char *b = malloc((size_t)tail);
    if (!b || rd(c, c->size - tail, b, (size_t)tail)) { free(b); return VG_ERR; }
    uint64_t z = tail;   /* b[z, tail) is all zero */
    while (z > 0 && b[z - 1] == 0) --z;
    int found = 0;
    uint64_t end = 0;
    for (uint64_t i = tail - 22 + 1; i-- > 0 && !found;) {
        if (b[i] != 'P' || b[i + 1] != 'K' || b[i + 2] != 5 || b[i + 3] != 6) continue;
        const uint64_t ce = i + 22 + le16(b + i + 20);
        if (ce < tail && ce >= z) { found = 1; end = c->size - tail + ce; }
    }
    free(b);
    if (!found || !other_takes("ZIP", c, 0, end)) return VG_ERR;
    o->kind = K_ZIP;
    o->stub = 0;
    o->n = 1;
    o->at[0] = 0;
    o->size[0] = end;
    return VG_OK;
}

/* (version 3) a cabinet right after the sections */
static int read_cab(const vg_reader *c, uint64_t e, ovl *o)
{
    unsigned char h[12];
    if (e > c->size || c->size - e < 36 || rd(c, e, h, 12) || memcmp(h, "MSCF\0\0\0\0", 8) != 0) return VG_ERR;
    const uint64_t n = le32(h + 8);
    if (n < 36 || n > c->size - e || !other_takes("CAB", c, e, n)) return VG_ERR;
    o->kind = K_CAB;
    o->stub = e;
    o->n = 1;
    o->at[0] = e;
    o->size[0] = n;
    return VG_OK;
}

static int read_ovl(const vg_reader *c, ovl *o, int v)
{
    const int v2 = v >= 2;
    uint64_t e;
    memset(o, 0, sizeof *o);
    if (pe_layout(c, &e, NULL, NULL, NULL) || e >= c->size) return v2 && read_zipsfx(c, o) == VG_OK ? VG_OK : VG_ERR;
    if (read_burn(c, e, o) == VG_OK) return VG_OK;
    if (read_7z(c, e, o) == VG_OK) return VG_OK;
    if (v2 && read_rar(c, e, o) == VG_OK) return VG_OK;
    if (v2 && read_zipsfx(c, o) == VG_OK) return VG_OK;
    if (v >= 3 && read_cab(c, e, o) == VG_OK) return VG_OK;
    return VG_ERR;
}

static int recognise_v(const vg_reader *c, int v2)
{
    ovl *o = malloc(sizeof *o);
    if (!o) return 0;
    int r = read_ovl(c, o, v2) == VG_OK;
    free(o);
    return r;
}
static int peovl_recognise(const vg_reader *c) { return recognise_v(c, 0); }
static int peovl_recognise2(const vg_reader *c) { return recognise_v(c, 2); }
static int peovl_recognise3(const vg_reader *c) { return recognise_v(c, 3); }

static int emit(vg_member_fn fn, void *user, const char *path, uint64_t at, uint64_t n)
{
    vg_extent x = { at, n };
    vg_member m = { path, n, VG_FILE, VG_IN_CONTAINER, NULL, n ? 1 : 0, &x };
    return fn(user, &m);
}

static int list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ovl *o = malloc(sizeof *o);
    if (!o) { seterr(err, errlen, "peovl: out of memory"); return VG_ERR; }
    if (read_ovl(c, o, v2) != VG_OK) { free(o); seterr(err, errlen, "peovl: not a Windows program with a Burn bundle or a 7z archive after its sections"); return VG_ERR; }
    int r = VG_OK;
    if (o->kind == K_7Z || o->kind == K_RAR || o->kind == K_CAB) {
        r = emit(fn, user, o->kind == K_7Z ? "archive.7z" : o->kind == K_RAR ? "archive.rar" : "archive.cab", o->at[0], o->size[0]);
        if (r == VG_OK) r = emit(fn, user, "stub.exe", 0, o->stub);
    } else if (o->kind == K_ZIP) {
        r = emit(fn, user, "archive.zip", o->at[0], o->size[0]);
    } else {
        /* bytewise order of "container<i>.cab": by the decimal digits as text */
        uint32_t *ord = malloc(sizeof *ord * o->n);
        char (*nm)[32] = malloc(sizeof *nm * o->n);
        if (!ord || !nm) { free(ord); free(nm); free(o); seterr(err, errlen, "peovl: out of memory"); return VG_ERR; }
        for (uint32_t i = 0; i < o->n; ++i) { ord[i] = i; snprintf(nm[i], sizeof nm[i], "container%u.cab", i); }
        for (uint32_t i = 1; i < o->n; ++i)
            for (uint32_t j = i; j > 0 && strcmp(nm[ord[j - 1]], nm[ord[j]]) > 0; --j) { uint32_t t = ord[j]; ord[j] = ord[j - 1]; ord[j - 1] = t; }
        for (uint32_t i = 0; i < o->n && r == VG_OK; ++i) r = emit(fn, user, nm[ord[i]], o->at[ord[i]], o->size[ord[i]]);
        if (r == VG_OK) r = emit(fn, user, "stub.exe", 0, o->stub);
        free(ord);
        free(nm);
    }
    free(o);
    return r == VG_STOP ? VG_OK : r;
}

static int peovl_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 0, fn, user, err, errlen); }
static int peovl_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 2, fn, user, err, errlen); }
static int peovl_list3(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 3, fn, user, err, errlen); }

const vg_plugin vg_plugin_peovl = {
    VG_PLUGIN_ABI, "PEOVL", 1,
    "Windows program with archives after its sections: a WiX Burn bundle's cabinet containers, a 7-Zip self-extractor's "
    "7z archive; the program and each archive as ranges of the file",
    peovl_recognise, peovl_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_peovl2 = {
    VG_PLUGIN_ABI, "PEOVL", 2,
    "Windows program with archives after its sections, as version 1, and a WinRAR self-extractor's RAR archive and a "
    "zero-padded ZIP self-extractor's archive (WinZip's, NE or PE); the program and each archive as ranges of the file",
    peovl_recognise2, peovl_list2, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_peovl3 = {
    VG_PLUGIN_ABI, "PEOVL", 3,
    "Windows program with archives after its sections, as version 2, and a cabinet appended after the sections (WiX "
    "DTF's self-extracting custom actions); the program and each archive as ranges of the file",
    peovl_recognise3, peovl_list3, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
