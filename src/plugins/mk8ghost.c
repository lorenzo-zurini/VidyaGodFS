/* mk8ghost.c - the MK8GHOST format plugin, version 1 (vgplugin.h): Mario Kart 8 Deluxe's time-trial ghosts (romfs
 * Ghost/Fast/fg...dat and Ghost/Slow/...dat, the staff ghosts: one replay each). Over the shared engine (vgseg.h). It reads
 * no side inputs.
 *
 * THE FORMAT (little-endian; read from the 192 real files, no published description). A ghost is a 3 KiB head (its
 * offset S, 0xC00, at 0; 0x200000 at 4; the file's size at 8; the date, the course, the player and his Mii from 12) and,
 * at S, the replay SECTION: at S + 4 its head's size H, at S + 0x34 the section's size (the file's end), at S + 0x38 the
 * replay's decoded size (H plus every stream's decoded size: the game decodes the section in place, head first), at
 * S + 0x3C a count N and at S + 0x44 a count K, then N 32-bit marks (places in the decoded replay) and K 32-bit offsets
 * from S, one per Yaz0 STREAM: the replay's input in pieces of 32 KiB decoded each (the last one shorter), each stream
 * on a 64-byte boundary, zeros after it to the next. The first offset is H: the streams follow the section's head.
 *
 * MEMBER: one file, "replay": every stream's decoded bytes back to back (the replay as the game reads it, after the
 * section's head). The head of the file, the section's head and the zeros after each stream are the record's (vgseg.h:
 * gaps and the bytes after a stream). A stream Nintendo's Switch encoder makes again (yaz0nx.h) keeps nothing but its
 * header; any other keeps the LZ model's body or its ops, as YAZ0 3 does (vgs_decode_parsed_m, model bits 1 and 2).
 *
 * RECORD: layout MK8GHOST/1, vgseg.h's record (pieces, gaps, index, trailer) with the magic "VGMK8GH1".
 *
 * SEEKING: every stream decodes from its own start (32 KiB each): a read restarts at the stream it falls in.
 *
 * VERSION 2 (arc-lzss3, 12-29; the no fallback ruling, USER 12-28): the same parse, member and listing; RECORD LAYOUT
 * MK8GHOST/2, vgseg.h's record with the magic "VGMK8GH2". Version 1's exact paths are carried (a stream Nintendo's Switch
 * encoder makes again keeps nothing but its header, yaz0nx.h; the GameCube-era family's too; the heads, the section's
 * head and the zeros after each stream are layout; a stream that does not decode stays RAW, the damage kept as shipped).
 * Its fallbacks are gone: a stream that decodes but that no Nintendo encoder here makes again REFUSES the file (vgseg's
 * lzmodel bit 5, Yaz0 exact only), where version 1 kept the LZ model's body or the ops. record_kept: 0 for its records;
 * its encoder refuses a record that keeps ops or a model's body. Why the real ghosts are refused: they were packed at
 * run time by the game's own Yaz0 encoder, not by the Switch tool; it decides as zlib's deflate_slow (lazy 128 or more,
 * position 0 matchable) until zlib's first window slide (about 7.9 KiB into each 32 KiB stream) and differently after
 * it; that behaviour was not pinned (arc-lzss3's report, ~/Storage/tmp/gen10/archives_1221/lzss3.md).
 *
 * VERSION 3 (arc-lzss3, 12-30): version 2's parse, member, listing and exact paths, plus MARIO KART 8 DELUXE'S OWN
 * RUN-TIME ENCODER (yaz0mk8.h: zlib's lazy matcher in an 8 KiB frame that slides to keep 4,096 bytes behind the place,
 * its prev table left misaligned; vgseg's lzmodel bit 6, flag 512): a stream it makes keeps nothing but its header.
 * A decodable stream no encoder here makes still refuses the file. RECORD LAYOUT MK8GHOST/3, vgseg.h's record with the
 * magic "VGMK8GH3". record_kept: 0 for its records; its encoder refuses a record that keeps ops or a model's body. The
 * encoder makes about 82% of the ghosts' streams, and 46 of the 192 staff ghosts whole; the rest are refused (the game's
 * choice in a stream's last bytes is not pinned yet, lzss3.md).
 *
 * Recognised: the size at 8 equal to the file's, a section inside the file whose size reaches the file's end, 1 to 4096
 * streams and at most 65536 marks inside the section's head, the first offset H, offsets ascending, a "Yaz0" at each,
 * the decoded size at S + 0x38 equal to H plus the streams' stated sizes.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'M', 'K', '8', 'G', 'H', '1' };
#define WHO "mk8ghost"
#define GH_MAX_STREAMS 4096u
#define GH_MAX_MARKS 65536u

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[12], s[0x48];
    if (c->size < 0x100 || rd(c, 0, h, 12) != VG_OK || le32(h + 8) != c->size) { seterr(err, errlen, WHO ": not a ghost (its size at 8 is not the file's)"); return VG_ERR; }
    const uint64_t S = le32(h);
    if (S < 12 || S > c->size - 0x48 || rd(c, S, s, 0x48) != VG_OK) { seterr(err, errlen, WHO ": the replay section is not inside the file"); return VG_ERR; }
    const uint64_t H = le32(s + 4), N = le32(s + 0x3C), K = le32(s + 0x44);
    if (le32(s + 0x34) != c->size - S) { seterr(err, errlen, WHO ": the replay section's size is not the rest of the file"); return VG_ERR; }
    if (K == 0 || K > GH_MAX_STREAMS || N > GH_MAX_MARKS || 0x48 + 4 * (N + K) > H || H > c->size - S) { seterr(err, errlen, WHO ": %llu streams and %llu marks that do not fit the section's head", (unsigned long long)K, (unsigned long long)N); return VG_ERR; }
    unsigned char *o = malloc((size_t)(4 * K));
    if (!o) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (rd(c, S + 0x48 + 4 * N, o, (size_t)(4 * K)) != VG_OK) { free(o); seterr(err, errlen, WHO ": the stream table does not read"); return VG_ERR; }
    vgs_add_file(P, "replay", 6);
    uint64_t total = H;
    for (uint64_t i = 0; i < K; ++i) {
        const uint64_t at = S + le32(o + 4 * i);
        const uint64_t end = i + 1 < K ? S + le32(o + 4 * (i + 1)) : c->size;
        unsigned char y[8];
        if ((i == 0 && at != S + H) || end <= at || end > c->size || end - at < 16 || rd(c, at, y, 8) != VG_OK || memcmp(y, "Yaz0", 4) != 0) {
            free(o); vgs_parse_free(P);
            seterr(err, errlen, WHO ": stream %llu is not a Yaz0 stream in its place", (unsigned long long)i);
            return VG_ERR;
        }
        const uint64_t dn = be32(y + 4);
        if (dn > VGS_PIECE_MAX || end - at > VGS_PIECE_MAX) { free(o); vgs_parse_free(P); seterr(err, errlen, WHO ": stream %llu is too large", (unsigned long long)i); return VG_ERR; }
        total += dn;
        vgs_add_piece(P, at, end - at, dn, VGS_YAZ0);
    }
    free(o);
    if (total != le32(s + 0x38)) { vgs_parse_free(P); seterr(err, errlen, WHO ": the streams' sizes do not add up to the replay's"); return VG_ERR; }
    if (P->oom) { vgs_parse_free(P); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    return VG_OK;
}

static int mk8ghost_recognise(const vg_reader *c)
{
    vgs_parse P;
    if (c->size < 0x100 || c->size > 0xFFFFFFFFull || parse(c, &P, NULL, 0) != VG_OK) return 0;
    vgs_parse_free(&P);
    return 1;
}

static int mk8ghost_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, VGARC_FLAT, WHO, fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int mk8ghost_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed_m(c, &P, MAGIC, WHO, 3, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

VGS_ENCODERS(mk8ghost, MAGIC, WHO)

/* ---- version 2 (arc-lzss3) ---- */
static const char MAGIC2[8] = { 'V', 'G', 'M', 'K', '8', 'G', 'H', '2' };

static int mk8ghost2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    /* lzmodel: bit 1, the Switch encoder's streams cost nothing; bit 5, every other decodable stream refuses the file */
    int rc = vgs_decode_parsed_m(c, &P, MAGIC2, WHO, 2 | 32, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static uint64_t mk8ghost2_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return vgs_encoded_size(MAGIC2, WHO, c, r, e, el); }
static uint64_t mk8ghost2_record_kept(const vg_reader *r) { return vgs_record_kept(MAGIC2, r); }
static void *mk8ghost2_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    /* (layout MK8GHOST/2 keeps no stream's ops or model: only a RAW, damaged stream may keep bytes) */
    void *x = vgs_encoder_open(MAGIC2, WHO, c, r, e, el);
    if (!x) return NULL;
    vgs_stats st;
    char why[256];
    if (vgs_record_stats(MAGIC2, r, &st, why, sizeof why) != VG_OK || st.yaz0_model || st.yaz0 != st.yaz0_nx + st.yaz0_family) {
        vgs_encoder_close(x);
        seterr(e, el, WHO ": an MK8GHOST/2 record keeps no Yaz0 stream's ops or model");
        return NULL;
    }
    return x;
}

const vg_plugin vg_plugin_mk8ghost = {
    VG_PLUGIN_ABI, "MK8GHOST", 1,
    "Mario Kart 8 Deluxe's time-trial ghosts (Ghost/Fast and Ghost/Slow .dat): the replay's Yaz0 streams decoded as one file; a stream the "
    "Switch encoder makes again costs nothing",
    mk8ghost_recognise, mk8ghost_list, mk8ghost_decode, mk8ghost_encoded_size, mk8ghost_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mk8ghost_record_kept
};

/* ---- version 3 (arc-lzss3) ---- */
static const char MAGIC3[8] = { 'V', 'G', 'M', 'K', '8', 'G', 'H', '3' };

static int mk8ghost3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    /* lzmodel: bit 1, the Switch encoder; bit 6, the game's run-time encoder; bit 5, every other decodable stream refuses */
    int rc = vgs_decode_parsed_m(c, &P, MAGIC3, WHO, 2 | 32 | 64, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static uint64_t mk8ghost3_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return vgs_encoded_size(MAGIC3, WHO, c, r, e, el); }
static uint64_t mk8ghost3_record_kept(const vg_reader *r) { return vgs_record_kept(MAGIC3, r); }
static void *mk8ghost3_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    void *x = vgs_encoder_open(MAGIC3, WHO, c, r, e, el);
    if (!x) return NULL;
    vgs_stats st;
    char why[256];
    if (vgs_record_stats(MAGIC3, r, &st, why, sizeof why) != VG_OK || st.yaz0_model || st.yaz0 != st.yaz0_nx + st.yaz0_family + st.yaz0_mk8) {
        vgs_encoder_close(x);
        seterr(e, el, WHO ": an MK8GHOST/3 record keeps no Yaz0 stream's ops or model");
        return NULL;
    }
    return x;
}

const vg_plugin vg_plugin_mk8ghost2 = {
    VG_PLUGIN_ABI, "MK8GHOST", 2,
    "Mario Kart 8 Deluxe's time-trial ghosts (Ghost/Fast and Ghost/Slow .dat): the replay's Yaz0 streams decoded as one file, each "
    "made again exactly by a Nintendo encoder or the file refused (layout MK8GHOST/2)",
    mk8ghost_recognise, mk8ghost_list, mk8ghost2_decode, mk8ghost2_encoded_size, mk8ghost2_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mk8ghost2_record_kept
};

const vg_plugin vg_plugin_mk8ghost3 = {
    VG_PLUGIN_ABI, "MK8GHOST", 3,
    "Mario Kart 8 Deluxe's time-trial ghosts (Ghost/Fast and Ghost/Slow .dat): the replay's Yaz0 streams decoded as one file, each "
    "made again exactly by the game's own run-time encoder or a Nintendo tool encoder, or the file refused (layout MK8GHOST/3)",
    mk8ghost_recognise, mk8ghost_list, mk8ghost3_decode, mk8ghost3_encoded_size, mk8ghost3_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mk8ghost3_record_kept
};
