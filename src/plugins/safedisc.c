/* safedisc.c - the SAFEDISC format plugin, version 1 (vgplugin.h): retail Windows programs protected by Macrovision's
 * SafeDisc (versions 1.x to 2.x, "BoG_ *90.0&!!" with a version of 1 or 2, the sections stxt774 and stxt371). It is a
 * LISTED-ONLY format, like PEOVL: the program's sections and the SafeDisc payload after them (the OVERLAY) are ranges
 * of the file, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder. The bytes in no member (the
 * MZ/PE headers, the section table, any padding between sections) are kept by the converter, so the file rebuilds bit
 * for bit from the members and those gaps. It reads no side inputs.
 *
 * WHY A SPLIT AND NOT A DECODE. SafeDisc encrypts the original program's sections and its payload with a key the loader
 * derives at run time by authenticating the ORIGINAL DISC (its weak-sector signature, read by secdrv.sys); no key is
 * shipped in the game's own files, and the installed files and a plain bin/cue disc image do not carry it. So the
 * encrypted sections (stxt774, stxt371) and the overlay cannot be decrypted to their plaintext members here, and are
 * kept as opaque member ranges (their encrypted bytes stored by CID). The plain sections (.text, .rdata, .data,
 * .reloc, …) are already loose bytes and become members directly; identical sections across builds (for example the
 * fixed SafeDisc data section, byte-identical across different 2.80 binaries) then dedupe by CID. The point of this
 * plugin is members by CID, not removing the protection: encode is NULL because the file is rebuilt from ranges.
 *
 * WHAT IT READS. A PE file (an "MZ" header, at e_lfanew a "PE\0\0" signature, a COFF header and a PE32 or PE32+ optional
 * header, then the section table). Recognise requires a section named exactly "stxt774" OR one named exactly "stxt371"
 * (names no ordinary program uses) and a non-empty overlay. SafeDisc 2 executables carry both sections; SafeDisc 1.x
 * ones and the C-Dilla loader DLL (CDAC21BA.DLL) carry only stxt371; a few SafeDisc 2 executables (Need for Speed Most
 * Wanted) carry no plaintext "BoG_ *90.0&!!" string, so the section name, not the signature, is the mark. Sections may
 * not overlap on disk.
 *
 * MEMBERS. One per non-empty section, named "NN_<name>" (NN the 2-digit section index, <name> the section's name with
 * every byte outside [A-Za-z0-9._-] turned to '_', empty -> "sec"); its one extent is [PointerToRawData,
 * +SizeOfRawData). Then "overlay", one extent [end of the last section's raw data, end of file). Listed in bytewise
 * path order: "00_…" < "01_…" < … < "overlay" (the index prefix orders the sections; 'o' sorts after any digit).
 *
 * RECORD. None of this plugin's own: as a listed-only (ranges) format it writes no decode/encode record. The record is
 * the converter's generic one (the file's size, each member's extent, and the gap bytes in no member). No record
 * layout versioning is needed; a later version that lists differently is a new version beside this one.
 *
 * Bounds: at most 96 sections; every offset and size checked against the file's size.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SD_MAX_SECTIONS 96u

static uint32_t sd_le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t sd_le32(const unsigned char *p) { return sd_le16(p) | sd_le16(p + 2) << 16; }

static void sd_seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int sd_rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct sd_sec {
    char name[9];     /* the 8-byte section name, NUL-terminated */
    uint64_t at, n;   /* PointerToRawData, SizeOfRawData (n>0 only; empty sections are dropped) */
} sd_sec;

typedef struct sd_pe {
    uint32_t nsec;            /* non-empty sections kept */
    sd_sec sec[SD_MAX_SECTIONS];
    uint64_t overlay;         /* where the overlay begins (end of the last section's raw data) */
    int has774, has371;
} sd_pe;

/* Parse the PE and its sections. VG_OK when it is a well-formed PE with a non-empty overlay and no overlapping sections;
 * VG_ERR otherwise. Does not require the SafeDisc marks (recognise checks has774/has371). */
static int sd_layout(const vg_reader *c, sd_pe *o)
{
    unsigned char h[64], ph[24];
    memset(o, 0, sizeof *o);
    if (c->size < 512 || sd_rd(c, 0, h, 64) || h[0] != 'M' || h[1] != 'Z') return VG_ERR;
    uint64_t pe = sd_le32(h + 60);
    if (pe < 64 || pe > c->size - 24 || sd_rd(c, pe, ph, 24) || memcmp(ph, "PE\0\0", 4) != 0) return VG_ERR;
    uint32_t nsec = sd_le16(ph + 6), opt = sd_le16(ph + 20);
    unsigned char om[2];
    if (nsec == 0 || nsec > SD_MAX_SECTIONS || opt < 2 || sd_rd(c, pe + 24, om, 2)) return VG_ERR;
    uint32_t magic = sd_le16(om);
    if (magic != 0x10b && magic != 0x20b) return VG_ERR;
    uint64_t st = pe + 24 + opt, end = 0;
    if (st > c->size || (uint64_t)nsec * 40 > c->size - st) return VG_ERR;
    for (uint32_t i = 0; i < nsec; ++i) {
        unsigned char s[40];
        if (sd_rd(c, st + 40ull * i, s, 40)) return VG_ERR;
        char nm[9];
        memcpy(nm, s, 8);
        nm[8] = 0;
        if (memcmp(nm, "stxt774", 8) == 0) o->has774 = 1;
        if (memcmp(nm, "stxt371", 8) == 0) o->has371 = 1;
        uint64_t rs = sd_le32(s + 16), ro = sd_le32(s + 20);
        if (rs == 0) continue;
        if (ro > c->size || rs > c->size - ro) return VG_ERR;  /* a section past the file's end */
        sd_sec *d = &o->sec[o->nsec++];
        memcpy(d->name, nm, 9);
        d->at = ro;
        d->n = rs;
        if (ro + rs > end) end = ro + rs;
    }
    if (o->nsec == 0 || end == 0 || end >= c->size) return VG_ERR;  /* no raw sections, or no overlay */
    /* no two kept sections may overlap on disk (their member ranges must be disjoint) */
    for (uint32_t i = 0; i < o->nsec; ++i)
        for (uint32_t j = i + 1; j < o->nsec; ++j) {
            uint64_t a0 = o->sec[i].at, a1 = a0 + o->sec[i].n, b0 = o->sec[j].at, b1 = b0 + o->sec[j].n;
            if (a0 < b1 && b0 < a1) return VG_ERR;
        }
    o->overlay = end;
    return VG_OK;
}

static int sd_recognise(const vg_reader *c)
{
    sd_pe *o = malloc(sizeof *o);
    if (!o) return 0;
    int r = sd_layout(c, o) == VG_OK && (o->has774 || o->has371);
    free(o);
    return r;
}

/* "NN_<name>" into out (>=32), name's bytes outside [A-Za-z0-9._-] turned to '_', empty -> "sec" */
static void sd_memname(char *out, uint32_t idx, const char *name)
{
    char clean[9];
    size_t k = 0;
    for (size_t i = 0; i < 8 && name[i]; ++i) {
        unsigned char ch = (unsigned char)name[i];
        int ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        clean[k++] = ok ? (char)ch : '_';
    }
    clean[k] = 0;
    if (k == 0) { clean[0] = 's'; clean[1] = 'e'; clean[2] = 'c'; clean[3] = 0; }
    snprintf(out, 32, "%02u_%s", idx, clean);
}

static int sd_emit(vg_member_fn fn, void *user, const char *path, uint64_t at, uint64_t n)
{
    vg_extent x = { at, n };
    vg_member m = { path, n, VG_FILE, VG_IN_CONTAINER, NULL, n ? 1 : 0, &x };
    return fn(user, &m);
}

static int sd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sd_pe *o = malloc(sizeof *o);
    if (!o) { sd_seterr(err, errlen, "safedisc: out of memory"); return VG_ERR; }
    if (sd_layout(c, o) != VG_OK || !(o->has774 || o->has371)) {
        free(o);
        sd_seterr(err, errlen, "safedisc: not a SafeDisc program (needs an stxt774 or stxt371 section and an overlay)");
        return VG_ERR;
    }
    int r = VG_OK;
    for (uint32_t i = 0; i < o->nsec && r == VG_OK; ++i) {
        char nm[32];
        sd_memname(nm, i, o->sec[i].name);
        r = sd_emit(fn, user, nm, o->sec[i].at, o->sec[i].n);
    }
    if (r == VG_OK) r = sd_emit(fn, user, "overlay", o->overlay, c->size - o->overlay);
    free(o);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_safedisc = {
    VG_PLUGIN_ABI, "SAFEDISC", 1,
    "SafeDisc-protected Windows program (stxt774/stxt371, BoG_ *90.0&!!): its sections and the encrypted SafeDisc "
    "payload after them as ranges of the file",
    sd_recognise, sd_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
