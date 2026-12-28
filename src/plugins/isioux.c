/* isioux.c - the ISIOUX format plugin, version 1 (vgplugin.h): I-Sioux's (Youda's) game programs, a Windows player
 * with the game's project appended (Governor of Poker 2: GovernorofPoker2.exe, Gop2Wallpaper.exe). A coded format over
 * segrec.h: the content is the stub and every file the project carries, its obfuscation taken off; the record keeps the
 * project's own structure. It reads no side inputs.
 *
 * THE FORMAT (read from the files and the player's own code). After the PE's sections: 14 09 13 49 49 13 09 14, then
 * the project's objects (forms, their properties, names as u32 length and bytes XOR-ed with 0x92 + length + 0x21 i), and
 * among them the FILES it carries, each one stored as u32 1, u32 n and n bytes XOR-ed with a keystream k + n + 0x21 i
 * (i from 0, all mod 256): k is 0x7a for Flash movies (the player's loader at 0x46b776), 0x7d for the plug-in programs
 * and the music (its loader at 0x46ec40). At the end the program's icon: u32 c, u32 u, then c bytes XOR-ed with
 * 0xb8 + c + 0x21 i: a zlib stream of the u-byte icon. Then version strings to the file's end.
 * This plugin reads the files by what they are once the keystream is off: a Flash movie ("CWS" or "FWS"), a program
 * ("MZ" 90 00), an MP3 ("ID3"), the icon (a zlib header, the stream then a zlib stream); every other byte of the project
 * (its structure) is the record's, as it is.
 *
 * CONTENT: the stub (stored), then every file's bytes with the keystream off. MEMBERS: "stub.exe" and the files in the
 * project's order: "file<k>.swf", "file<k>.dll", "file<k>.mp3", "icon.ico.zlib" (the zlib stream; ZLIBWRAP then reads
 * the icon).
 * RECORD LAYOUT ISIOUX/1 (segrec.h, trailer magic "VGISIX01", no head): SR_STORED (the stub), SR_RAW (structure),
 * K_XOR (3: arg = the keystream's first byte; no record bytes) per file, SR_RAW (the rest).
 *
 * Bounds: at most 4096 files, at most 1 MiB of structure between two files (past that, the rest is structure), a file
 * at most SR_MAX_SEG bytes.
 */
#include "pehdr.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "isioux"
#define K_XOR SR_CODED
#define MAXF 4096u
#define GAP (1u << 20)

static const unsigned char MAGIC[8] = { 0x14, 0x09, 0x13, 0x49, 0x49, 0x13, 0x09, 0x14 };

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct ifile { uint64_t at, n; unsigned key; int type; } ifile;   /* type: 0 swf, 1 dll, 2 mp3, 3 icon */
typedef struct iarc { uint64_t E; ifile *f; uint32_t nf; } iarc;

static void unx(unsigned char *b, size_t n, unsigned key, size_t from)
{
    for (size_t i = 0; i < n; ++i) b[i] ^= (unsigned char)(key + 0x21u * (unsigned)(from + i));
}

/* a file whose record begins at p: VG_OK with *F */
static int file_at(const vg_reader *c, uint64_t p, ifile *F)
{
    unsigned char h[8], d[4];
    if (p + 12 > c->size || sr_rd(c, p, h, 8) != VG_OK) return VG_ERR;
    uint32_t a = le32(h), n = le32(h + 4);
    if (a == 1 && n >= 16 && n <= SR_MAX_SEG && n <= c->size - p - 8) {
        static const unsigned base[2] = { 0x7a, 0x7d };
        for (int k = 0; k < 2; ++k) {
            unsigned key = (base[k] + n) & 255;
            if (sr_rd(c, p + 8, d, 4) != VG_OK) return VG_ERR;
            unx(d, 4, key, 0);
            int t = -1;
            if (k == 0 && (memcmp(d, "CWS", 3) == 0 || memcmp(d, "FWS", 3) == 0) && d[3] <= 40) t = 0;
            if (k == 1 && memcmp(d, "MZ\x90\x00", 4) == 0) t = 1;
            if (k == 1 && memcmp(d, "ID3", 3) == 0 && d[3] >= 2 && d[3] <= 4) t = 2;
            if (t >= 0) { F->at = p + 8; F->n = n; F->key = key; F->type = t; return VG_OK; }
        }
    }
    /* the icon: u32 c, u32 u (c < u), a zlib stream */
    if (a >= 16 && a <= SR_MAX_SEG && a <= c->size - p - 8 && n > a && n <= 64u * a) {
        unsigned key = (0xb8u + a) & 255;
        if (sr_rd(c, p + 8, d, 2) != VG_OK) return VG_ERR;
        unx(d, 2, key, 0);
        if ((d[0] & 0x0f) == 8 && (d[0] >> 4) <= 7 && ((unsigned)d[0] << 8 | d[1]) % 31 == 0) { F->at = p + 8; F->n = a; F->key = key; F->type = 3; return VG_OK; }
    }
    return VG_ERR;
}

static void iarc_free(iarc *A) { free(A->f); memset(A, 0, sizeof *A); }

static int read_isioux(const vg_reader *c, iarc *A, int files)
{
    memset(A, 0, sizeof *A);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    A->E = pi->end;
    free(pi);
    unsigned char m[8];
    if (!ok || sr_rd(c, A->E, m, 8) != VG_OK || memcmp(m, MAGIC, 8) != 0) return VG_ERR;
    if (!files) return VG_OK;
    A->f = calloc(MAXF, sizeof *A->f);
    if (!A->f) return VG_ERR;
    uint64_t p = A->E + 8, from = p;
    while (p + 12 <= c->size && A->nf < MAXF && p - from <= GAP) {
        ifile F;
        if (file_at(c, p, &F) == VG_OK) { A->f[A->nf++] = F; p = F.at + F.n; from = p; continue; }
        p++;
    }
    return VG_OK;
}

/* ---- the generator ---------------------------------------------------------------------------------------------- */

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    return (void *)1;
}
static void g_free(void *s) { (void)s; }
static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_XOR || s->arg > 255 || s->r_n != 0 || s->c_n != s->n) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec; (void)err; (void)errlen;
    memcpy(out, content, (size_t)s->n);
    unx(out, (size_t)s->n, s->arg, 0);
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'I', 'S', 'I', 'X', '0', '1' }, 1, gen, g_new, g_free, g_check };

static const char *const EXT[4] = { "swf", "dll", "mp3", "ico.zlib" };

static int isioux_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    iarc A;
    if (read_isioux(c, &A, 1) != VG_OK) { iarc_free(&A); sr_seterr(err, errlen, WHO ": not an I-Sioux game"); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l || sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, A.E, err, errlen) != VG_OK) goto out;
    uint64_t cat = A.E;
    for (uint32_t i = 0; i < A.nf; ++i) {
        char nm[32];
        if (A.f[i].type == 3) snprintf(nm, sizeof nm, "icon.ico.zlib");
        else snprintf(nm, sizeof nm, "file%03u.%s", i, EXT[A.f[i].type]);
        if (sr_list_add(l, (const unsigned char *)nm, strlen(nm), cat, A.f[i].n, err, errlen) != VG_OK) goto out;
        cat += A.f[i].n;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    if (!l) sr_seterr(err, errlen, WHO ": out of memory");
    sr_list_free(l);
    iarc_free(&A);
    return rc;
}

static int isioux_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    iarc A;
    if (read_isioux(c, &A, 1) != VG_OK) { iarc_free(&A); sr_seterr(err, errlen, WHO ": not an I-Sioux game"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *buf = NULL;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto out;
    if (sr_stored(b, c, 0, A.E, err, errlen) != VG_OK) goto out;
    uint64_t p = A.E;
    for (uint32_t i = 0; i < A.nf; ++i) {
        const ifile *F = &A.f[i];
        if (F->at > p && sr_raw(b, c, p, F->at - p, err, errlen) != VG_OK) goto out;
        free(buf);
        if (!(buf = malloc((size_t)F->n)) || sr_rd(c, F->at, buf, (size_t)F->n) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory or a read"); goto out; }
        unx(buf, (size_t)F->n, F->key, 0);
        if (sr_put(b, K_XOR, F->key, F->n, buf, F->n, NULL, 0, err, errlen) != VG_OK) goto out;
        p = F->at + F->n;
    }
    if (p < c->size && sr_raw(b, c, p, c->size - p, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    free(buf);
    iarc_free(&A);
    return rc;
}

static int isioux_recognise(const vg_reader *c)
{
    iarc A;
    int ok = read_isioux(c, &A, 0) == VG_OK;
    iarc_free(&A);
    return ok;
}

static uint64_t isioux_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *isioux_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int isioux_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void isioux_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t isioux_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_isioux = {
    VG_PLUGIN_ABI, "ISIOUX", 1,
    "I-Sioux (Youda) game programs (Governor of Poker 2): the player and the files its project carries, their keystream "
    "taken off (Flash movies, plug-in programs, music, the icon's zlib stream)",
    isioux_recognise, isioux_list, isioux_decode, isioux_encoded_size, isioux_encoder_open, isioux_encode, isioux_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = isioux_record_kept
};

/* ---- record_kept (vgplugin.h): K_XOR (no record bytes) is exact; the project's structure is RAW (layout) ---- */
static uint64_t isioux_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
