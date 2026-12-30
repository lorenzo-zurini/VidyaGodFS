/* wise.c - the WISE format plugin, version 1 (vgplugin.h): Wise Installation System self-extractors (the "WiseMain"
 * stub: GameSpy Arcade's installers, GLSetup, Homeworld 2's uninstaller), a Windows program with the installer's files
 * after its sections. Over the shared engine (vgseg.h). It reads no side inputs.
 *
 * THE FORMAT (read from the real files; the header's fields are not interpreted). Where the stub's sections end (E): a
 * header (a few dozen u32s, then a font size byte and three NUL-terminated texts: the font, the installer's title, the
 * "Initializing Wise Installation Wizard..." line), then files back to back to the file's end, each a raw deflate stream,
 * sometimes one zero byte after it (after a stream of stored blocks), then the CRC-32 of the file's bytes. The first file
 * is the wizard's bitmap, the next ones the installer's script and its DLL, then the files it installs; their names are
 * in the script (not read here).
 *
 * MEMBERS: "stub.exe" (bytes 0 to E), then every file by its place, "0000" to "9999" (more: five digits and on), with an
 * extension from its first bytes (".exe" MZ, ".cab" MSCF, ".zip", ".gif", ".jpg", ".png", ".htm" "<html", ".dib" a
 * bitmap's 40-byte info header, else ".bin"). The header is the record's (a gap); each file's range (the stream, the zero
 * byte, the CRC) is a VGS_DEFLATE piece: the zlib family (zfamily.h) when zlib makes the stream again, else its tokens;
 * the bytes after the stream are kept as they are. No header states a file's size: list inflates every stream once to
 * count its bytes (writing nothing but the first few).
 *
 * RECORD: layout WISE/1, the shared engine's (vgseg.h) with the magic "VGWISE1\0". It never changes within this version.
 *
 * Recognised: a PE whose overlay holds, within its first 4096 bytes, a raw deflate stream followed (directly or after one
 * zero byte) by the CRC-32 of what it inflates to, and a second such file right after it (or the file's end). List and
 * decode refuse unless the files reach the file's exact end.
 */
#include "vgsegplug.h"
#include "pehdr.h"
#include "deflate.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'W', 'I', 'S', 'E', '1', 0 };
static const char MAGIC3[8] = { 'V', 'G', 'W', 'I', 'S', 'E', '3', 0 };   /* (version 3, arc-deflatezoo) */
static const char MAGIC4[8] = { 'V', 'G', 'W', 'I', 'S', 'E', '4', 0 };   /* (version 4, arc-oldzip) */
static const char MAGIC5[8] = { 'V', 'G', 'W', 'I', 'S', 'E', '5', 0 };   /* (version 5, arc-zipmakers2) */
#define WHO "wise"
#define HEADER_MAX 4096u
#define IN_BUF 65536u

typedef struct wfile { uint64_t at, used, dn; uint32_t pad; char ext[5]; } wfile;
typedef struct wz {
    uint64_t stub;
    wfile *f;
    size_t n, cap;
} wz;

/* The raw deflate stream at `at`: how many bytes it takes (*used), what it inflates to (*dn, *crc, its first bytes).
 * 1 when it ends inside the file, 0 when not, -1 out of memory. */
static int deflate_at(const vg_reader *c, uint64_t at, uint64_t *used, uint64_t *dn, uint32_t *crc, unsigned char *head)
{
    unsigned char *in = malloc(IN_BUF), *out = malloc(IN_BUF);
    z_stream z;
    memset(&z, 0, sizeof z);
    if (!in || !out || inflateInit2(&z, -15) != Z_OK) { free(in); free(out); return -1; }
    uint64_t pos = 0, total = 0;
    uint32_t cr = (uint32_t)crc32(0L, Z_NULL, 0);
    int r = Z_OK;
    while (r == Z_OK) {
        if (z.avail_in == 0) {
            if (at + pos >= c->size) break;
            /* (small reads first: most tries at a wrong offset fail within a few bytes) */
            size_t want = pos < 4096 ? 512 : IN_BUF;
            size_t k = c->size - at - pos < want ? (size_t)(c->size - at - pos) : want;
            if (rd(c, at + pos, in, k) != VG_OK) break;
            pos += k; z.next_in = in; z.avail_in = (uInt)k;
        }
        z.next_out = out; z.avail_out = IN_BUF;
        r = inflate(&z, Z_NO_FLUSH);
        size_t got = IN_BUF - z.avail_out;
        if (head && total < 4) memcpy(head + total, out, got < 4 - total ? got : (size_t)(4 - total));
        cr = (uint32_t)crc32(cr, out, (uInt)got);
        total += got;
        if (r == Z_BUF_ERROR && z.avail_in == 0) r = Z_OK;
        if (total > (pos + 1) * 1032 + 1024) break;
    }
    int ok = r == Z_STREAM_END;
    if (ok) { *used = pos - z.avail_in; *dn = total; *crc = cr; }
    inflateEnd(&z);
    free(in); free(out);
    return ok;
}

/* a file at `at`: its stream, then the CRC right after it or after one zero byte. 1 found, 0 not, -1 out of memory */
static int file_at(const vg_reader *c, uint64_t at, wfile *w)
{
    uint64_t used, dn;
    uint32_t crc;
    unsigned char head[4] = { 0 };
    int r = deflate_at(c, at, &used, &dn, &crc, head);
    if (r != 1) return r;
    for (uint32_t pad = 0; pad <= 1; ++pad) {
        unsigned char b[5];
        uint64_t q = at + used;
        if (q > c->size || c->size - q < 4 + pad || rd(c, q, b, 4 + pad) != VG_OK) return 0;
        if (pad && b[0] != 0) return 0;
        if (le32(b + pad) == crc) {
            w->at = at; w->used = used; w->dn = dn; w->pad = pad;
            const char *e = ".bin";
            if (dn >= 2 && head[0] == 'M' && head[1] == 'Z') e = ".exe";
            else if (dn >= 4 && memcmp(head, "MSCF", 4) == 0) e = ".cab";
            else if (dn >= 4 && memcmp(head, "PK\3\4", 4) == 0) e = ".zip";
            else if (dn >= 4 && memcmp(head, "GIF8", 4) == 0) e = ".gif";
            else if (dn >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF) e = ".jpg";
            else if (dn >= 4 && memcmp(head, "\x89PNG", 4) == 0) e = ".png";
            else if (dn >= 4 && (memcmp(head, "<htm", 4) == 0 || memcmp(head, "<HTM", 4) == 0)) e = ".htm";
            else if (dn >= 40 && head[0] == 40 && head[1] == 0 && head[2] == 0 && head[3] == 0) e = ".dib";
            memcpy(w->ext, e, 5);
            return 1;
        }
    }
    return 0;
}

static void wz_free(wz *w) { free(w->f); memset(w, 0, sizeof *w); }

/* (version 2) bytes [at, size) are at most ZEROS_MAX zero bytes */
#define ZEROS_MAX 65536u
static int all_zero(const vg_reader *c, uint64_t at)
{
    if (at >= c->size || c->size - at > ZEROS_MAX) return 0;
    unsigned char b[4096];
    for (uint64_t p = at; p < c->size;) {
        size_t k = c->size - p < sizeof b ? (size_t)(c->size - p) : sizeof b;
        if (rd(c, p, b, k) != VG_OK) return 0;
        for (size_t i = 0; i < k; ++i) if (b[i]) return 0;
        p += k;
    }
    return 1;
}

static int read_wise(const vg_reader *c, wz *w, int whole, int zeros)
{
    memset(w, 0, sizeof *w);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int okpe = peh_read(c, pi) == VG_OK && pi->end < c->size;
    w->stub = okpe ? pi->end : 0;
    free(pi);
    if (!okpe) return VG_ERR;
    wfile f;
    uint64_t at = w->stub, lim = c->size - w->stub < HEADER_MAX ? c->size : w->stub + HEADER_MAX;
    int found = 0;
    for (; at < lim; ++at) {
        int r = file_at(c, at, &f);
        if (r < 0) return VG_ERR;
        if (r == 1) { found = 1; break; }
    }
    if (!found) return VG_ERR;
    for (;;) {
        if (w->n == w->cap) {
            size_t k = w->cap ? w->cap * 2 : 64;
            wfile *q = realloc(w->f, k * sizeof *q);
            if (!q) { wz_free(w); return VG_ERR; }
            w->f = q; w->cap = k;
        }
        w->f[w->n++] = f;
        at = f.at + f.used + f.pad + 4;
        if (at == c->size) return VG_OK;
        if (!whole && w->n >= 2) return VG_OK;
        if (zeros && all_zero(c, at)) return VG_OK;   /* (version 2: zero padding after the last file) */                  /* (recognise: two files are enough) */
        if (w->n >= VG_MAX_MEMBERS - 1 || file_at(c, at, &f) != 1) { wz_free(w); return VG_ERR; }
        if (f.dn > VGS_PIECE_MAX) { wz_free(w); return VG_ERR; }
    }
}

static int parse_v(const vg_reader *c, vgs_parse *P, char *err, size_t errlen, int zeros)
{
    memset(P, 0, sizeof *P);
    wz w;
    if (read_wise(c, &w, 1, zeros) != VG_OK) { seterr(err, errlen, "wise: not a Wise installer (its files do not walk to the end)"); return VG_ERR; }
    if (w.stub > VGS_PIECE_MAX) { wz_free(&w); seterr(err, errlen, "wise: a stub larger than %llu bytes", (unsigned long long)VGS_PIECE_MAX); return VG_ERR; }
    vgs_add_file(P, "stub.exe", 8);
    vgs_add_piece(P, 0, w.stub, w.stub, VGS_STORED);
    for (size_t i = 0; i < w.n; ++i) {
        char nm[32];
        int k = snprintf(nm, sizeof nm, "%04zu%s", i, w.f[i].ext);
        vgs_add_file(P, nm, (size_t)k);
        vgs_add_piece(P, w.f[i].at, w.f[i].used + w.f[i].pad + 4, w.f[i].dn, VGS_DEFLATE);
    }
    wz_free(&w);
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, "wise: out of memory"); return VG_ERR; }
    return VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen) { return parse_v(c, P, err, errlen, 0); }
static int parse2(const vg_reader *c, vgs_parse *P, char *err, size_t errlen) { return parse_v(c, P, err, errlen, 1); }

static int wise_recognise(const vg_reader *c)
{
    wz w;
    if (read_wise(c, &w, 0, 0) != VG_OK) return 0;
    wz_free(&w);
    return 1;
}

VGS_PLUGIN_CALLS(wise, parse, MAGIC, WHO, VGARC_FLAT)
VGS_PLUGIN_CALLS(wise2, parse2, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_wise = {
    VG_PLUGIN_ABI, "WISE", 1,
    "Wise Installation System self-extractor: the stub and every file it carries (deflate, each with its CRC-32), by "
    "its place",
    wise_recognise, wise_list, wise_decode, wise_encoded_size, wise_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wise_record_kept
};

/* VERSION 2 lists and decodes as version 1, and takes a Wise installer whose last file is followed by up to 64 KiB of
 * zero bytes to the file's end (AMD's amdcpusetup.exe in Dishonored carries such an installer, its outer section's
 * padding after it): the zeros are the record's (a final gap). The record layout stays WISE/1 (magic "VGWISE1\0"). */
const vg_plugin vg_plugin_wise2 = {
    VG_PLUGIN_ABI, "WISE", 2,
    "Wise Installation System self-extractor: as version 1, and zero padding after the last file",
    wise_recognise, wise2_list, wise2_decode, wise2_encoded_size, wise2_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wise2_record_kept
};

/* VERSION 3 (arc-deflatezoo, 28 December): version 2's listing and layout, no fallback: each file's deflate stream made
 * again exactly by the zlib family or by the Wise Installation System's own deflate (dizip.h: Info-ZIP's lazy deflate
 * with level 3's configuration and DEFL_UNDETERM's end; deflate.h's unit kind 7), else the installer is refused (version
 * 2 kept tokens, a model's corrections or 7-Zip's emulation). A stream that does not decode is kept as it is (damage,
 * as version 2). Record: version 2's engine with the magic "VGWISE3\0" (layout WISE/3): only version 3 closes it. */
static int wise3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed_m(c, &P, MAGIC3, WHO, 4 | (int)(VGU_X_IZIP << 8), content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}
static int wise3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return wise2_list(c, fn, user, err, errlen); }
static uint64_t wise3_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return vgs_encoded_size(MAGIC3, WHO, c, r, e, el); }
static uint64_t wise3_record_kept(const vg_reader *r) { return vgs_record_kept(MAGIC3, r); }
/* (only records that keep nothing: a WISE/3 record holding a fallback unit is not one version 3 writes) */
static void *wise3_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = vgs_record_kept(MAGIC3, r);
    if (k != 0) { snprintf(e, el, "wise: the record %s: version 3 closes no fallback", k == UINT64_MAX ? "does not read" : "keeps bytes"); return NULL; }
    return vgs_encoder_open(MAGIC3, WHO, c, r, e, el);
}

const vg_plugin vg_plugin_wise3 = {
    VG_PLUGIN_ABI, "WISE", 3,
    "Wise Installation System self-extractor: as version 2 (zero padding after the last file), every stream made again "
    "exactly by the zlib family or Wise's own deflate, or the installer refused",
    wise_recognise, wise3_list, wise3_decode, wise3_encoded_size, wise3_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wise3_record_kept
};

/* VERSION 4 (arc-oldzip, 29 December): version 3's listing and every exact path of version 3 (the zlib family, Info-ZIP's
 * settings and Wise's level-3 configuration with a zero window, damaged streams kept as they are), no fallback, and Wise's
 * deflate with its window CARRIED from file to file (deflate.h's VGU_X_WISEC, the engine's lzmodel bit 3): Wise's
 * compiler keeps Info-ZIP's window, a static array, from one file to the next, so a match at a file's end compares the
 * bytes the files before left past it. Two readings, found from Tribes 2's disc setup.exe (Wise 8's configuration: 4, 6,
 * 32, 32, lazy, DEFL_UNDETERM): mode 1, the window carried from zeros, makes its files 1 to 15; its file 0 (the wizard's
 * bitmap, ending in three zero bytes) needs bytes past its end that are not zeros, and is made when the window is the one
 * a whole first pass over the files left (mode 2: the installer's files compressed twice over, the second pass written;
 * every file is then made). Both are parameters of a unit (kind 7, body version 2, its carried field), never bytes.
 * Wise 7's configuration (32, 128, 258, 4096) with the carried window makes Rise of Nations' GSAinst.EXE (GameSpy
 * Arcade, 4,609,396 bytes: every file, where version 3 refused it and version 2 kept 35,292 bytes). Record: version 3's engine with the magic "VGWISE4\0"
 * (layout WISE/4): only version 4 closes it. */
static int wise4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed_m(c, &P, MAGIC4, WHO, 4 | 8 | (int)((VGU_X_IZIP | VGU_X_WISEC) << 8), content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}
static uint64_t wise4_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return vgs_encoded_size(MAGIC4, WHO, c, r, e, el); }
static uint64_t wise4_record_kept(const vg_reader *r) { return vgs_record_kept(MAGIC4, r); }
static void *wise4_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = vgs_record_kept(MAGIC4, r);
    if (k != 0) { snprintf(e, el, "wise: the record %s: version 4 closes no fallback", k == UINT64_MAX ? "does not read" : "keeps bytes"); return NULL; }
    return vgs_encoder_open(MAGIC4, WHO, c, r, e, el);
}

const vg_plugin vg_plugin_wise4 = {
    VG_PLUGIN_ABI, "WISE", 4,
    "Wise Installation System self-extractor: as version 3, and Wise's deflate with its window carried from file to file "
    "(from zeros, or from a whole first pass), or the installer refused",
    wise_recognise, wise3_list, wise4_decode, wise4_encoded_size, wise4_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wise4_record_kept
};

/* VERSION 5 (arc-zipmakers2, 30 December): version 4's listing and every exact path of version 4 (the zlib family,
 * Info-ZIP's settings, Wise's configurations with a zero window and with the window carried in modes 1 and 2, damaged
 * streams kept as they are), no fallback, and Wise's configurations with the window the files before left WITHOUT the
 * last 1, 2, ... 64 of them (deflate.h's VGU_X_WISEB; a unit's carried field 3 + k leaves out the last k + 1): the
 * compiler compressed a file earlier than it stored it. Found on GameSpy Arcade 2.20's installer (Unreal Gold's
 * System/gamespyinstaller220std.exe, Wise 7's configuration): its file 49 (a bitmap, the same bytes as its file 19) ends on a
 * 3-byte match whose distance is decided by one byte past the file's end in the window, 0x1a, which the window holds after
 * files 0 to 31, 32 or 33 and not after files 34 to 48 (file 34 is 661,359 bytes long and overwrites it); with the window
 * after file 33 (carried field 3 + 15) every byte is made. Record: version 4's engine with the magic "VGWISE5\0" (layout
 * WISE/5): only version 5 closes it. */
static int wise5_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse2(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed_m(c, &P, MAGIC5, WHO, 4 | 8 | (int)((VGU_X_IZIP | VGU_X_WISEC | VGU_X_WISEB) << 8), content, record,
                                 NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}
static uint64_t wise5_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return vgs_encoded_size(MAGIC5, WHO, c, r, e, el); }
static uint64_t wise5_record_kept(const vg_reader *r) { return vgs_record_kept(MAGIC5, r); }
static void *wise5_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = vgs_record_kept(MAGIC5, r);
    if (k != 0) { snprintf(e, el, "wise: the record %s: version 5 closes no fallback", k == UINT64_MAX ? "does not read" : "keeps bytes"); return NULL; }
    return vgs_encoder_open(MAGIC5, WHO, c, r, e, el);
}

const vg_plugin vg_plugin_wise5 = {
    VG_PLUGIN_ABI, "WISE", 5,
    "Wise Installation System self-extractor: as version 4, and Wise's deflate with the window the files before left "
    "without the last few (a file compressed earlier than stored), or the installer refused",
    wise_recognise, wise3_list, wise5_decode, wise5_encoded_size, wise5_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wise5_record_kept
};
