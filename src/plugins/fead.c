/* fead.c - the FEAD format plugin, version 1 (vgplugin.h): NetOpSystems' FEAD Optimizer self-extractors (Adobe Reader
 * 6.0's AdbeRdr60_enu_full.exe on the Unreal Tournament 2004 and RollerCoaster Tycoon 2 discs). A coded format over
 * segrec.h. It reads no side inputs.
 *
 * THE FORMAT (read from the program UPX 1 unpacks: its file reader, VA 0x406390, and its archive reader; checked on both
 * real files). After the program's sections, a NOS ARCHIVE ("NoShrink 1.10 (c)2003 Netopsystems AG") whose every byte is
 * stored transformed: the program reads s and uses p = ror1(ror1(s) + 0xB2) (ror1: rotate a byte right by one). Once
 * undone, the archive is a 7-Zip archive with its own signature header: "NOS AG" (6 bytes), a 4-byte version field
 * (01 00 02 FF), then exactly 7-Zip's start header (the CRC-32 of the next 20 bytes, the next header's offset and size,
 * its CRC-32), the packed streams, and the next header (7-Zip's, with additional streams: LZMA and BCJ2 folders).
 * After the archive's end (the next header's end) the program keeps a trailer (its dialog settings), not transformed.
 *
 * CONTENT: the stub (the program up to its sections' end), then the archive AS A STANDARD 7z FILE: "7z\xBC\xAF\x27\x1C",
 * version 0.4, the start header and everything after it as the archive has them (the transform undone), then the
 * trailer. MEMBERS: "stub.exe", "payload.7z" (for the 7-Zip plugin; it needs additional streams and BCJ2), "trailer.bin".
 * RECORD LAYOUT FEAD/1 (segrec.h, trailer magic "VGFEAD01", no head): SR_STORED (the stub), K_NOS (3: the archive; record
 * = the 4-byte version field), SR_STORED (the trailer). The archive is made again by putting "NOS AG" and the version
 * back in place of 7-Zip's 8-byte signature and version, and applying the transform: s = rol1(rol1(p) - 0xB2).
 *
 * Recognised: a PE whose overlay, undone, begins "NOS AG" with a start header whose CRC-32 holds and an archive that ends
 * inside the file. Bounds: the archive at most SR_MAX_SEG bytes.
 */
#include "pehdr.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "fead"
#define K_NOS SR_CODED

static unsigned char ror1(unsigned char b) { return (unsigned char)(b >> 1 | b << 7); }
static unsigned char rol1(unsigned char b) { return (unsigned char)(b << 1 | b >> 7); }
static unsigned char undo(unsigned char s) { return ror1((unsigned char)(ror1(s) + 0xB2)); }
static unsigned char redo(unsigned char p) { return rol1((unsigned char)(rol1(p) - 0xB2)); }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

static const unsigned char SIG7Z[8] = { '7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4 };

typedef struct nos { uint64_t E, n; unsigned char ver[4]; } nos;

static int find_nos(const vg_reader *c, nos *N)
{
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    N->E = pi->end;
    free(pi);
    unsigned char h[34];
    if (!ok || N->E > c->size || c->size - N->E < 34 || sr_rd(c, N->E, h, 34) != VG_OK) return VG_ERR;
    for (int i = 0; i < 34; ++i) h[i] = undo(h[i]);
    if (memcmp(h, "NOS AG", 6) != 0 || (uint32_t)crc32(0L, h + 14, 20) != le32(h + 10)) return VG_ERR;
    uint64_t off = le64(h + 14), sz = le64(h + 22);
    if (off > c->size || sz > c->size || 34 + off + sz > c->size - N->E || 34 + off + sz > SR_MAX_SEG) return VG_ERR;
    N->n = 34 + off + sz;
    memcpy(N->ver, h + 6, 4);
    return VG_OK;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_NOS || s->r_n != 4 || s->n < 34 || s->c_n != s->n - 2) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (memcmp(content, SIG7Z, 8) != 0) { sr_seterr(err, errlen, WHO ": the payload is not the 7z this record made"); return VG_ERR; }
    memcpy(out, "NOS AG", 6);
    memcpy(out + 6, rec, 4);
    memcpy(out + 10, content + 8, (size_t)s->c_n - 8);
    for (uint64_t k = 0; k < s->n; ++k) out[k] = redo(out[k]);
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'F', 'E', 'A', 'D', '0', '1' }, 1, gen, NULL, NULL, g_check };

static int fead_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    nos N;
    if (find_nos(c, &N) != VG_OK) { sr_seterr(err, errlen, WHO ": not a FEAD Optimizer package (NOS AG)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    unsigned char *a = malloc((size_t)N.n), *p = malloc((size_t)N.n);
    if (!b || !a || !p) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_stored(b, c, 0, N.E, err, errlen) != VG_OK) goto out;
    if (sr_rd(c, N.E, a, (size_t)N.n) != VG_OK) { sr_seterr(err, errlen, WHO ": the archive does not read"); goto out; }
    memcpy(p, SIG7Z, 8);
    for (uint64_t k = 10; k < N.n; ++k) p[k - 2] = undo(a[k]);
    {
        int r = sr_check(b, sr_build_count(b), K_NOS, 0, a, N.n, p, N.n - 2, N.ver, 4, err, errlen);
        if (r <= 0) { if (!r) sr_seterr(err, errlen, WHO ": the archive is not made again"); goto out; }
        if (sr_put(b, K_NOS, 0, N.n, p, N.n - 2, N.ver, 4, err, errlen) != VG_OK) goto out;
    }
    if (N.E + N.n < c->size && sr_stored(b, c, N.E + N.n, c->size - N.E - N.n, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    free(a); free(p);
    return rc;
}

static int fead_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    nos N;
    if (find_nos(c, &N) != VG_OK) { sr_seterr(err, errlen, WHO ": not a FEAD Optimizer package (NOS AG)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, N.E, err, errlen);
    if (rc == VG_OK) rc = sr_list_add(l, (const unsigned char *)"payload.7z", 10, N.E, N.n - 2, err, errlen);
    if (rc == VG_OK && N.E + N.n < c->size) rc = sr_list_add(l, (const unsigned char *)"trailer.bin", 11, N.E + N.n - 2, c->size - N.E - N.n, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int fead_recognise(const vg_reader *c)
{
    nos N;
    return find_nos(c, &N) == VG_OK;
}

static uint64_t fead_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *fead_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int fead_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void fead_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t fead_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_fead = {
    VG_PLUGIN_ABI, "FEAD", 1,
    "NetOpSystems' FEAD Optimizer packages (Adobe Reader 6.0's installer): the stub, the NOS archive as the standard 7z "
    "file it is under its byte transform, and the trailer",
    fead_recognise, fead_list, fead_decode, fead_encoded_size, fead_encoder_open, fead_encode, fead_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fead_record_kept
};

/* ---- record_kept (vgplugin.h): K_NOS (its record the 4-byte version field) is exact ---- */
static uint64_t fead_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
