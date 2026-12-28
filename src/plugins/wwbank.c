/* wwbank.c - the WWBANK format plugin, version 1 (vgplugin.h): Audiokinetic Wwise sound banks (".bnk": BioShock
 * Infinite's, Dishonored's; inside AKPK packs too). Over the shared engine (vgseg.h): every embedded sound is a stored
 * range, the rest (the bank's header, its hierarchy, strings and the padding) the record's gaps. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian). Chunks, each a 4-byte tag and its size (4), then its bytes: "BKHD" first (the bank's
 * version, its ID, …), then "DIDX" (the data index: per embedded sound its ID, its offset from the DATA chunk's bytes
 * and its size, 12 bytes each), "DATA" (the sounds, each usually 16-byte aligned), "HIRC" (the hierarchy), "STID",
 * "STMG", "ENVS", "PLAT", "INIT", … (every other chunk is the record's).
 *
 * MEMBERS: each sound of the DIDX by its ID, "<ID>.wem" (decimal, as Wwise's own tools name them; duplicates get "~2",
 * …). A bank with no DIDX lists nothing (its hierarchy only). Recognised: "BKHD" and a chunk size that fits; then the
 * chunks must walk the bank exactly (the last ending at its end) and every sound lie inside DATA.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'W', 'W', 'B', 'K', '1', 0 };
#define WHO "wwbank"
#define WW_MAX_CHUNKS 4096u

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[8];
    if (c->size < 16 || rd(c, 0, h, 8) != VG_OK || memcmp(h, "BKHD", 4) != 0) { seterr(err, errlen, "wwbank: not a Wwise bank (BKHD)"); return VG_ERR; }
    uint64_t at = 0, didx = 0, didxn = 0, data = 0, datan = 0;
    unsigned nch = 0;
    int have_didx = 0, have_data = 0;
    while (at < c->size) {
        if (c->size - at < 8 || rd(c, at, h, 8) != VG_OK || ++nch > WW_MAX_CHUNKS) { seterr(err, errlen, "wwbank: a chunk header at %llu does not read", (unsigned long long)at); return VG_ERR; }
        uint64_t n = le32(h + 4);
        if (n > c->size - at - 8) { seterr(err, errlen, "wwbank: chunk %.4s runs past the end", (const char *)h); return VG_ERR; }
        if (memcmp(h, "DIDX", 4) == 0) { if (have_didx++) { seterr(err, errlen, "wwbank: two DIDX chunks"); return VG_ERR; } didx = at + 8; didxn = n; }
        if (memcmp(h, "DATA", 4) == 0) { if (have_data++) { seterr(err, errlen, "wwbank: two DATA chunks"); return VG_ERR; } data = at + 8; datan = n; }
        at += 8 + n;
    }
    if (have_didx && (!have_data || didxn % 12)) { seterr(err, errlen, "wwbank: a DIDX without DATA, or not of 12-byte entries"); return VG_ERR; }
    if (!have_didx) return VG_OK;
    unsigned char *ix = malloc(didxn ? (size_t)didxn : 1);
    if (!ix || rd(c, didx, ix, (size_t)didxn) != VG_OK) { free(ix); seterr(err, errlen, "wwbank: the DIDX does not read"); return VG_ERR; }
    for (uint64_t i = 0; i < didxn / 12; ++i) {
        const unsigned char *e = ix + 12 * i;
        uint64_t off = le32(e + 4), sz = le32(e + 8);
        if (off > datan || sz > datan - off) { free(ix); vgs_parse_free(P); seterr(err, errlen, "wwbank: sound %llu lies outside DATA", (unsigned long long)i); return VG_ERR; }
        char name[24];
        int nl = snprintf(name, sizeof name, "%u.wem", (unsigned)le32(e));
        vgs_add_file(P, name, (size_t)nl);
        if (sz) vgs_add_piece(P, data + off, sz, sz, VGS_STORED);
    }
    free(ix);
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, "wwbank: out of memory"); return VG_ERR; }
    return VG_OK;
}

static int wwbank_recognise(const vg_reader *c)
{
    unsigned char h[8];
    return c->size >= 16 && rd(c, 0, h, 8) == VG_OK && memcmp(h, "BKHD", 4) == 0 && le32(h + 4) <= c->size - 8 && le32(h + 4) >= 4;
}

VGS_PLUGIN_CALLS(wwbank, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_wwbank = {
    VG_PLUGIN_ABI, "WWBANK", 1,
    "Audiokinetic Wwise sound bank (.bnk, BKHD): its embedded sounds (DIDX, DATA) stored as <ID>.wem",
    wwbank_recognise, wwbank_list, wwbank_decode, wwbank_encoded_size, wwbank_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wwbank_record_kept
};
