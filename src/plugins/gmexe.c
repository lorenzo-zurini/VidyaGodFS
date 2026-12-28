/* gmexe.c - the GMEXE format plugin, version 1 (vgplugin.h): games made with Game Maker 5, 6, 7 and 8.1 (Mark Overmars'
 * Game Maker, and YoYo Games' 8.1): the runner program with the game appended after its sections. Over the shared
 * engine (vgseg.h). It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from Hero Core's gm5 and gm7 builds and Barkley, Shut Up and Jam: Gaiden, a 6.1 game).
 * A Windows program (the runner) whose sections end at E; random filler bytes from E to the game's HEADER, which the
 * runner looks for at a fixed offset of its own (1,500,000 for 5.x, 1,600,000 for 6.x, 1,980,000 for 7.0); then:
 *
 *   5.x  u32 1230500, the game data's key (seed), u32, u32 n, n bytes of filler text, then the game data: the rest of
 *        the file, its bytes substituted (the GMDATA plugin reads it). Member "game.gmd": from the header to the end
 *        (the header is the GMDATA file's own, so it is in the member).
 *   6.x  u32 1234321, u32 600, 12 bytes, a name (u32 n, n bytes: "D3DX8.dll"), u32 L and a zlib stream of L bytes (the
 *        DLL the runner extracts), then a short tag (u32 n, n bytes: "READY") or none, u32 L and a zlib stream of L bytes:
 *        the game data, substituted inside (GMDATA). Members: the DLL by its name, "game.gmd" (the inflated stream).
 *   7.x  u32 1234321, u32 700 (or 701, 702), the game's settings, among them its icon (u32 L, a zlib stream of L bytes:
 *        member "icon.bmp" when it inflates to a bitmap, else "icon.dat"), then the DLL as in 6.x, then u32 L and a zlib
 *        stream of L bytes: the game data (member "game.gmd").
 *
 *   8.1  (Game Maker 8.1: the runner looks from 3,800,004 on) random u32s, then two u32s, the first with the bytes F7 ?? 00
 *        ?? and the second ?? 00 14 ?? read high to low (F7000000 and 00140067 under the masks FF00FF00 and 00FF00FF),
 *        then the game data to the end, XOR-ed by a stream its own words key (GMDATA reads it). Member "game.gmd": from
 *        those two u32s to the end.
 *
 * Every program has the member "runner.exe": bytes 0 to E. Everything else (the filler, the headers, the settings, what
 * follows the last stream) is the record's (a gap). The zlib streams are the engine's VGS_ZLIB pieces: the zlib family
 * (zfamily.h) when zlib makes them again, else their tokens. No header states a stream's inflated size, so list
 * inflates each stream once to count its bytes (writing nothing): the sizes list gives are the engine's to plan the
 * content.
 *
 * RECORD: layout GMEXE/1, the shared engine's (vgseg.h: the gaps, each piece's body and the index, then the 96-byte
 * trailer) with the magic "VGGMEX1\0". It never changes within this version.
 *
 * Recognised: a PE whose overlay holds, within its first 8 MiB and at an offset of the file that is a multiple of 4, the 5.x header (1230500, a filler length of at most
 * 4096 that fits) or the 6.x / 7.x one (1234321 and a version 600 to 799) and, for 6.x and 7.x, the DLL and the game
 * stream as above, each inside the file, or the 8.1 pair of u32s. A 6.x / 7.x header of version 800 or later is not this
 * plugin's (Game Maker 8.0 is not read yet).
 */
#include "vgsegplug.h"
#include "pehdr.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'G', 'M', 'E', 'X', '1', 0 };
#define WHO "gmexe"

#define GM5_MAGIC 1230500u
#define GM_MAGIC 1234321u
#define SCAN_MAX (8u << 20)          /* the header lies this close after the sections */
#define SETTINGS_MAX (1u << 20)      /* 7.x: the settings (with the icon) before the DLL's name, at most */

/* The zlib stream at [at, at+n): its inflated size (written nowhere) and whether it ends inside n. 1 ok, 0 not a whole
 * zlib stream, -1 out of memory. When head_out is given, the first bytes it inflates to (up to 4) go there. */
static int zcount(const vg_reader *c, uint64_t at, uint64_t n, uint64_t *dn, unsigned char *head_out)
{
    unsigned char *in = malloc(65536), *out = malloc(65536);
    if (!in || !out) { free(in); free(out); return -1; }
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit(&z) != Z_OK) { free(in); free(out); return -1; }
    uint64_t pos = 0, total = 0;
    int ok = 0, r = Z_OK;
    while (r != Z_STREAM_END) {
        if (z.avail_in == 0) {
            if (pos >= n) break;
            size_t k = n - pos < 65536 ? (size_t)(n - pos) : 65536;
            if (rd(c, at + pos, in, k) != VG_OK) break;
            pos += k;
            z.next_in = in;
            z.avail_in = (uInt)k;
        }
        z.next_out = out;
        z.avail_out = 65536;
        r = inflate(&z, Z_NO_FLUSH);
        size_t got = 65536 - z.avail_out;
        if (head_out && total < 4) memcpy(head_out + total, out, got < 4 - total ? got : (size_t)(4 - total));
        total += got;
        if (r != Z_OK && r != Z_STREAM_END && !(r == Z_BUF_ERROR && z.avail_in == 0)) break;
        if (total > n * 1032 + 1024) break;                         /* more than deflate can make */
    }
    if (r == Z_STREAM_END) { ok = 1; *dn = total; }
    inflateEnd(&z);
    free(in);
    free(out);
    return ok;
}

typedef struct gm {
    int ver;                              /* 5, 6, 7 or 81 (8.1) */
    uint64_t runner;                      /* E */
    uint64_t hdr;                         /* the header's offset */
    uint64_t icon_at, icon_n, icon_dn;    /* 7.x (icon_n 0: none) */
    int icon_bmp;
    char dll[256];
    uint64_t dll_at, dll_n, dll_dn;       /* 6.x, 7.x */
    uint64_t game_at, game_n, game_dn;    /* 5.x: a stored range; else a zlib stream */
} gm;

/* a u32 length L at p, a zlib header after it, the whole stream inside the file: 1 and its inflated size */
static int zat(const vg_reader *c, uint64_t p, uint64_t limit, uint64_t *at, uint64_t *n, uint64_t *dn, unsigned char *head)
{
    unsigned char b[6];
    if (p > limit || limit - p < 6 || rd(c, p, b, 6) != VG_OK) return 0;
    uint64_t L = le32(b);
    if (L < 2 || L > limit - p - 4 || b[4] != 0x78 || ((unsigned)b[4] << 8 | b[5]) % 31 != 0) return 0;
    if (zcount(c, p + 4, L, dn, head) != 1) return 0;
    *at = p + 4;
    *n = L;
    return 1;
}

/* a name (u32 n, 1..255 bytes ending ".dll", any case) at p: its length */
static int dllname(const vg_reader *c, uint64_t p, char *name)
{
    unsigned char b[4 + 255];
    if (p > c->size || c->size - p < 8 || rd(c, p, b, 4) != VG_OK) return 0;
    uint32_t n = le32(b);
    if (n < 5 || n > 255 || n > c->size - p - 4 || rd(c, p + 4, b + 4, n) != VG_OK) return 0;
    for (uint32_t i = 0; i < n; ++i) if (b[4 + i] < 0x20 || b[4 + i] >= 0x7f || b[4 + i] == '/' || b[4 + i] == '\\') return 0;
    const unsigned char *e = b + 4 + n - 4;
    if (e[0] != '.' || (e[1] | 32) != 'd' || (e[2] | 32) != 'l' || (e[3] | 32) != 'l') return 0;
    memcpy(name, b + 4, n);
    name[n] = 0;
    return (int)n;
}

/* the DLL (a name, then its stream) at p, then the game stream (after an optional tag): 1 when they read */
static int dll_and_game(const vg_reader *c, uint64_t p, gm *g)
{
    int nn = dllname(c, p, g->dll);
    if (!nn) return 0;
    p += 4 + (uint64_t)nn;
    if (!zat(c, p, c->size, &g->dll_at, &g->dll_n, &g->dll_dn, NULL)) return 0;
    p = g->dll_at + g->dll_n;
    if (zat(c, p, c->size, &g->game_at, &g->game_n, &g->game_dn, NULL)) return 1;
    unsigned char b[4];
    if (p > c->size || c->size - p < 4 || rd(c, p, b, 4) != VG_OK) return 0;
    uint32_t t = le32(b);                                  /* 6.x: a short tag ("READY") before it */
    if (t == 0 || t > 64) return 0;
    return zat(c, p + 4 + t, c->size, &g->game_at, &g->game_n, &g->game_dn, NULL);
}

static int read_gm(const vg_reader *c, gm *g)
{
    memset(g, 0, sizeof *g);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int okpe = peh_read(c, pi) == VG_OK;
    uint64_t E = okpe ? pi->end : 0;
    free(pi);
    if (!okpe || E >= c->size) return VG_ERR;
    g->runner = E;
    uint64_t span = c->size - E < SCAN_MAX ? c->size - E : SCAN_MAX;
    unsigned char *buf = malloc(65536 + 16);
    if (!buf) return VG_ERR;
    int found = VG_ERR;
    for (uint64_t off = 0; off + 8 <= span && found != VG_OK; off += 65536) {
        size_t k = span - off < 65536 + 16 ? (size_t)(span - off) : 65536 + 16;
        if (rd(c, E + off, buf, k) != VG_OK) break;
        for (size_t i = 0; i + 8 <= k && i < 65536 && found != VG_OK; ++i) {
            if ((E + off + i) & 3) continue;                  /* (the runners seek round offsets) */
            uint32_t m = le32(buf + i);
            int gm81 = (m & 0xFF00FF00u) == 0xF7000000u && (le32(buf + i + 4) & 0x00FF00FFu) == 0x00140067u;
            if (m != GM5_MAGIC && m != GM_MAGIC && !gm81) continue;
            uint64_t h = E + off + i;
            gm t = *g;
            t.hdr = h;
            unsigned char b[16];
            if (h > c->size - 64 || rd(c, h, b, 16) != VG_OK) continue;
            if (gm81) {
                t.ver = 81;
                t.game_at = h;
                t.game_n = t.game_dn = c->size - h;
            } else if (m == GM5_MAGIC) {
                uint64_t n = le32(b + 12);
                if (n > 4096 || n > c->size - h - 16) continue;
                t.ver = 5;
                t.game_at = h;
                t.game_n = t.game_dn = c->size - h;
            } else {
                uint32_t v = le32(b + 4);
                if (v == 600) {
                    if (!dll_and_game(c, h + 20, &t)) continue;
                    t.ver = 6;
                } else if (v >= 700 && v < 800) {
                    /* the DLL's name after the settings; the icon's stream the last zlib stream before it */
                    uint64_t lim = c->size - h < SETTINGS_MAX ? c->size - h : SETTINGS_MAX, p;
                    int ok = 0;
                    for (p = h + 8; p + 8 < h + lim; ++p)
                        if (dll_and_game(c, p, &t)) { ok = 1; break; }
                    if (!ok) continue;
                    for (uint64_t q = h + 8; q + 6 <= p; ++q) {
                        uint64_t a, n, dn;
                        unsigned char hd[4] = { 0 };
                        if (zat(c, q, p, &a, &n, &dn, hd) && a + n <= p) {
                            t.icon_at = a; t.icon_n = n; t.icon_dn = dn; t.icon_bmp = hd[0] == 'B' && hd[1] == 'M';
                            q = a + n - 1;
                        }
                    }
                    t.ver = 7;
                } else continue;
            }
            *g = t;
            found = VG_OK;
        }
    }
    free(buf);
    return found;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    gm g;
    if (read_gm(c, &g) != VG_OK) { seterr(err, errlen, "gmexe: not a Game Maker 5, 6 or 7 game"); return VG_ERR; }
    if (g.runner > VGS_PIECE_MAX || g.game_dn > VGS_PIECE_MAX || g.dll_dn > VGS_PIECE_MAX) {
        seterr(err, errlen, "gmexe: a part larger than %llu bytes", (unsigned long long)VGS_PIECE_MAX);
        return VG_ERR;
    }
    vgs_add_file(P, "runner.exe", 10);
    vgs_add_piece(P, 0, g.runner, g.runner, VGS_STORED);
    if (g.icon_n) {
        vgs_add_file(P, g.icon_bmp ? "icon.bmp" : "icon.dat", 8);
        vgs_add_piece(P, g.icon_at, g.icon_n, g.icon_dn, VGS_ZLIB);
    }
    if (g.dll_n) {
        vgs_add_file(P, g.dll, strlen(g.dll));
        vgs_add_piece(P, g.dll_at, g.dll_n, g.dll_dn, VGS_ZLIB);
    }
    vgs_add_file(P, "game.gmd", 8);
    vgs_add_piece(P, g.game_at, g.game_n, g.game_dn, g.ver == 5 || g.ver == 81 ? VGS_STORED : VGS_ZLIB);
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, "gmexe: out of memory"); return VG_ERR; }
    return VG_OK;
}

static int gmexe_recognise(const vg_reader *c)
{
    gm g;
    return read_gm(c, &g) == VG_OK;
}

VGS_PLUGIN_CALLS(gmexe, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_gmexe = {
    VG_PLUGIN_ABI, "GMEXE", 1,
    "Game Maker 5, 6, 7 and 8.1 games: the runner, the DLL and icon it carries (zlib), and the game data (game.gmd: "
    "inflated, still substituted; the GMDATA plugin reads it)",
    gmexe_recognise, gmexe_list, gmexe_decode, gmexe_encoded_size, gmexe_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gmexe_record_kept
};
