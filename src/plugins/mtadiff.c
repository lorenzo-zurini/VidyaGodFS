/* mtadiff.c - the MTADIFF format plugin, version 1 (vgplugin.h): Multi Theft Auto: San Andreas's MTA/data/gta_sa_diff.dat,
 * a RAR archive hidden under a repeating XOR key. It reads no side inputs.
 *
 * WHAT IT IS (worked out from the file and from what MTA 1.6's loader.dll does with it, nothing of MTA's code taken): the
 * loader reads GTA San Andreas's own audio/CONFIG/PakFiles.dat (468 bytes: nine 52-byte records, each an audio pak's
 * name, a NUL and the 0xCD bytes a debug build's heap left in its 12-byte name field, then zeros), XORs every byte i of
 * gta_sa_diff.dat with byte i mod 468 of it, checks the result's SHA-256, and opens the result as a RAR archive. That
 * archive (RAR 5, WinRAR -m5) holds the files MTA puts in place of a game's own: "0" to "3" (eax.dll, ogg.dll, vorbis.dll,
 * vorbisFile.dll by their sizes) and "data" (a gta_sa.exe of 14,383,616 bytes). PakFiles.dat is the same in every copy of
 * the game (it lists the paks the game ships), so it is a key the game ships to every copy (USER 2026-12-14); the plugin
 * knows it (KNOWN_KEYS: built from the nine names) and decode tries it.
 *
 * MEMBERS: one, "archive.rar": the archive, every byte XORed back (the RAR plugin decodes it in turn).
 *
 * RECORD (layout MTADIFF/1, stable): "VGMTAD1\0", the key's length K (32-bit little-endian, 1 to 65536), then the key's K
 * bytes: the encoder reads the key from the record alone, never from the table, so a record stays readable whatever keys
 * a later version knows. The container is exactly as long as the content.
 *
 * Recognised: at least 8 bytes, and a known key turns the first 8 into a RAR signature (RAR 5: "Rar!" 1A 07 01 00;
 * RAR 1.5 to 4: "Rar!" 1A 07 00 and any eighth byte).
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK 65536u
#define KEY_MAX 65536u
#define HEAD 12u

static const unsigned char MAGIC[8] = { 'V', 'G', 'M', 'T', 'A', 'D', '1', 0 };

/* GTA San Andreas's audio/CONFIG/PakFiles.dat: 52 bytes a pak, its name, NUL, 0xCD up to byte 12, zeros to the end */
static const char *const GTASA_PAKS[9] = { "FEET", "GENRL", "PAIN_A", "SCRIPT", "SPC_EA", "SPC_FA", "SPC_GA", "SPC_NA", "SPC_PA" };
#define GTASA_REC 52u
#define GTASA_NAME 12u
#define NKNOWN 1

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* known key k into out (room for KEY_MAX); its length */
static size_t known_key(int k, unsigned char *out)
{
    (void)k;   /* (one key so far) */
    memset(out, 0, 9 * GTASA_REC);
    for (int i = 0; i < 9; ++i) {
        unsigned char *r = out + i * GTASA_REC;
        size_t n = strlen(GTASA_PAKS[i]);
        memcpy(r, GTASA_PAKS[i], n);
        memset(r + n + 1, 0xCD, GTASA_NAME - n - 1);
    }
    return 9 * GTASA_REC;
}

static int rar_sig(const unsigned char p[8])
{
    return memcmp(p, "Rar!\x1a\x07", 6) == 0 && (p[6] == 0 || (p[6] == 1 && p[7] == 0));
}

/* the known key that opens c (its length into *kn, its bytes into key), or -1 */
static int find_key(const vg_reader *c, unsigned char *key, size_t *kn)
{
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK) return -1;
    for (int k = 0; k < NKNOWN; ++k) {
        size_t n = known_key(k, key);
        unsigned char p[8];
        for (int i = 0; i < 8; ++i) p[i] = h[i] ^ key[i % n];
        if (rar_sig(p)) { *kn = n; return k; }
    }
    return -1;
}

static int md_recognise(const vg_reader *c)
{
    unsigned char key[9 * GTASA_REC];
    size_t kn;
    return find_key(c, key, &kn) >= 0;
}

static int md_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!md_recognise(c)) { seterr(err, errlen, "mtadiff: no key it knows makes a RAR archive of it"); return VG_ERR; }
    vg_extent e = { 0, c->size };
    vg_member m = { "archive.rar", c->size, VG_FILE, VG_IN_CONTENT, NULL, 1, &e };
    int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

/* XOR bytes [at, at + n) of a stream with the key, in place */
static void xor_at(unsigned char *p, size_t n, uint64_t at, const unsigned char *key, size_t kn)
{
    size_t j = (size_t)(at % kn);
    for (size_t i = 0; i < n; ++i) {
        p[i] ^= key[j];
        if (++j == kn) j = 0;
    }
}

static int md_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char key[9 * GTASA_REC], hd[HEAD];
    size_t kn;
    if (find_key(c, key, &kn) < 0) { seterr(err, errlen, "mtadiff: no key it knows makes a RAR archive of it"); return VG_ERR; }
    unsigned char *buf = malloc(CHUNK);
    if (!buf) { seterr(err, errlen, "mtadiff: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    for (uint64_t at = 0; at < c->size;) {
        size_t k = c->size - at < CHUNK ? (size_t)(c->size - at) : CHUNK;
        if (c->read(c->ctx, at, buf, k) != VG_OK) { seterr(err, errlen, "mtadiff: the file does not read"); goto done; }
        xor_at(buf, k, at, key, kn);
        if (content->write(content->ctx, buf, k) != VG_OK) { seterr(err, errlen, "mtadiff: out of room"); goto done; }
        at += k;
    }
    memcpy(hd, MAGIC, 8);
    wr32(hd + 8, (uint32_t)kn);
    if (record->write(record->ctx, hd, HEAD) != VG_OK || record->write(record->ctx, key, kn) != VG_OK) { seterr(err, errlen, "mtadiff: out of room"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    return rc;
}

typedef struct enc {
    const vg_reader *content;
    size_t kn;
    unsigned char key[];
} enc;

/* the record's key length, or 0 */
static size_t read_head(const vg_reader *record, char *err, size_t errlen)
{
    unsigned char h[HEAD];
    if (record->size < HEAD || record->read(record->ctx, 0, h, HEAD) != VG_OK || memcmp(h, MAGIC, 8) != 0) { seterr(err, errlen, "mtadiff: not its record"); return 0; }
    uint32_t kn = rd32(h + 8);
    if (!kn || kn > KEY_MAX || record->size != HEAD + (uint64_t)kn) { seterr(err, errlen, "mtadiff: a damaged record"); return 0; }
    return kn;
}

static uint64_t md_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    if (!read_head(record, err, errlen)) return UINT64_MAX;
    return content->size;
}

static void *md_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    size_t kn = read_head(record, err, errlen);
    if (!kn) return NULL;
    enc *e = malloc(sizeof *e + kn);
    if (!e) { seterr(err, errlen, "mtadiff: out of memory"); return NULL; }
    e->content = content;
    e->kn = kn;
    if (record->read(record->ctx, HEAD, e->key, kn) != VG_OK) { seterr(err, errlen, "mtadiff: the record does not read"); free(e); return NULL; }
    return e;
}

static int md_encode(void *h, uint64_t at, void *out, size_t n, char *err, size_t errlen)
{
    enc *e = h;
    if (at > e->content->size || n > e->content->size - at) { seterr(err, errlen, "mtadiff: a read past the end"); return VG_ERR; }
    if (n && e->content->read(e->content->ctx, at, out, n) != VG_OK) { seterr(err, errlen, "mtadiff: the content does not read"); return VG_ERR; }
    xor_at(out, n, at, e->key, e->kn);
    return VG_OK;
}

static void md_encoder_close(void *h) { free(h); }

const vg_plugin vg_plugin_mtadiff = {
    VG_PLUGIN_ABI,
    "MTADIFF",
    1,
    "Multi Theft Auto's MTA/data/gta_sa_diff.dat: a RAR archive XORed with GTA San Andreas's audio/CONFIG/PakFiles.dat (the key every copy ships)",
    md_recognise,
    md_list,
    md_decode,
    md_encoded_size,
    md_encoder_open,
    md_encode,
    md_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
