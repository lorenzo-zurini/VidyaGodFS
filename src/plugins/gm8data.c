/* gm8data.c - the GM8DATA format plugin, version 1 (vgplugin.h): the game data of a Game Maker 8.1 game once its XOR is
 * off (the GMDATA plugin's "data" of an 8.1 game.gmd). Over the shared engine (vgseg.h). It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from Iron Lung's SpinNShoot.exe, Game Maker 8.1): 40 bytes of header (two u32s,
 * F7000000 and 00140067 under the masks FF00FF00 and 00FF00FF, the key, the check, a u32, three zero u32s, the settings'
 * version 800), u32 L at 36 and a zlib stream of L bytes: the game's settings (member "settings.dat"); then the DLL the
 * runner extracts: a name (u32 n, n bytes ending ".dll": "D3DX8.dll"), u32 L and a zlib stream of L bytes (member by
 * that name); then the game block to the end (member "game.gm8": GMDATA reads it, Game Maker 8.0's encryption).
 *
 * The header is the record's (a gap); the streams are VGS_ZLIB pieces (zfamily.h when zlib makes them again, else their
 * tokens), the game block a stored piece. No header states an inflated size: list inflates each stream once to count
 * its bytes (writing nothing).
 *
 * RECORD: layout GM8DATA/1, the shared engine's (vgseg.h) with the magic "VGGM8D1\0". It never changes within this
 * version.
 *
 * Recognised: the two u32s, the settings' stream inflating whole, the DLL's name and stream after it, and game data
 * after that.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'G', 'M', '8', 'D', '1', 0 };
#define WHO "gm8data"

/* the zlib stream at [at, at+n): 1 and its inflated size when it inflates whole inside n, else 0 (-1: out of memory) */
static int zcount(const vg_reader *c, uint64_t at, uint64_t n, uint64_t *dn)
{
    unsigned char *in = malloc(65536), *out = malloc(65536);
    z_stream z;
    memset(&z, 0, sizeof z);
    if (!in || !out || inflateInit(&z) != Z_OK) { free(in); free(out); return -1; }
    uint64_t pos = 0, total = 0;
    int r = Z_OK;
    while (r == Z_OK) {
        if (z.avail_in == 0) {
            if (pos >= n) break;
            size_t k = n - pos < 65536 ? (size_t)(n - pos) : 65536;
            if (rd(c, at + pos, in, k) != VG_OK) break;
            pos += k; z.next_in = in; z.avail_in = (uInt)k;
        }
        z.next_out = out; z.avail_out = 65536;
        r = inflate(&z, Z_NO_FLUSH);
        total += 65536 - z.avail_out;
        if (r == Z_BUF_ERROR && z.avail_in == 0 && pos < n) r = Z_OK;
        if (total > n * 1032 + 1024) break;
    }
    int ok = r == Z_STREAM_END;
    if (ok) *dn = total;
    inflateEnd(&z);
    free(in); free(out);
    return ok;
}

typedef struct g8 {
    uint64_t set_at, set_n, set_dn;
    char dll[256];
    uint64_t dll_at, dll_n, dll_dn;
    uint64_t game_at;
} g8;

static int read_g8(const vg_reader *c, g8 *g)
{
    unsigned char h[40], b[4 + 255];
    memset(g, 0, sizeof *g);
    if (c->size < 64 || rd(c, 0, h, 40) != VG_OK) return VG_ERR;
    if ((le32(h) & 0xFF00FF00u) != 0xF7000000u || (le32(h + 4) & 0x00FF00FFu) != 0x00140067u) return VG_ERR;
    g->set_at = 40;
    g->set_n = le32(h + 36);
    if (g->set_n < 2 || g->set_n > c->size - 40 || zcount(c, 40, g->set_n, &g->set_dn) != 1) return VG_ERR;
    uint64_t p = 40 + g->set_n;
    if (p > c->size - 8 || rd(c, p, b, 4) != VG_OK) return VG_ERR;
    uint32_t n = le32(b);
    if (n < 5 || n > 255 || n > c->size - p - 8 || rd(c, p + 4, b + 4, n + 4) != VG_OK) return VG_ERR;
    for (uint32_t i = 0; i < n; ++i) if (b[4 + i] < 0x20 || b[4 + i] >= 0x7f || b[4 + i] == '/' || b[4 + i] == '\\') return VG_ERR;
    const unsigned char *e = b + 4 + n - 4;
    if (e[0] != '.' || (e[1] | 32) != 'd' || (e[2] | 32) != 'l' || (e[3] | 32) != 'l') return VG_ERR;
    memcpy(g->dll, b + 4, n);
    g->dll[n] = 0;
    g->dll_n = le32(b + 4 + n);
    g->dll_at = p + 4 + n + 4;
    if (g->dll_n < 2 || g->dll_n > c->size - g->dll_at || zcount(c, g->dll_at, g->dll_n, &g->dll_dn) != 1) return VG_ERR;
    g->game_at = g->dll_at + g->dll_n;
    if (g->game_at >= c->size) return VG_ERR;
    if (g->set_dn > VGS_PIECE_MAX || g->dll_dn > VGS_PIECE_MAX || c->size - g->game_at > VGS_PIECE_MAX) return VG_ERR;
    return VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    g8 g;
    if (read_g8(c, &g) != VG_OK) { seterr(err, errlen, "gm8data: not Game Maker 8.1 game data with its XOR off"); return VG_ERR; }
    vgs_add_file(P, "settings.dat", 12);
    vgs_add_piece(P, g.set_at, g.set_n, g.set_dn, VGS_ZLIB);
    vgs_add_file(P, g.dll, strlen(g.dll));
    vgs_add_piece(P, g.dll_at, g.dll_n, g.dll_dn, VGS_ZLIB);
    vgs_add_file(P, "game.gm8", 8);
    vgs_add_piece(P, g.game_at, c->size - g.game_at, c->size - g.game_at, VGS_STORED);
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, "gm8data: out of memory"); return VG_ERR; }
    return VG_OK;
}

static int gm8data_recognise(const vg_reader *c)
{
    g8 g;
    return read_g8(c, &g) == VG_OK;
}

VGS_PLUGIN_CALLS(gm8data, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_gm8data = {
    VG_PLUGIN_ABI, "GM8DATA", 1,
    "Game Maker 8.1 game data (its XOR off): the settings and the DLL it carries (zlib), and the game block (game.gm8)",
    gm8data_recognise, gm8data_list, gm8data_decode, gm8data_encoded_size, gm8data_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gm8data_record_kept
};
