/* deflate.h - deflate streams (RFC 1951) as CONTENT + RECORD and back, for the format plugins that hold them.
 *
 * The ZIP plugin uses it for its DEFLATED members, and the CAB plugin for its MSZIP blocks (each one's distances may reach
 * into the block before it: `history` is what they may reach, and `window` gives back the last 32 KiB for the next one),
 * so both share one decoder, record and encoder. ZIP 1 keeps a stream's token record as below; ZIP 2 and CAB keep each
 * stream as a UNIT (further down): the token record, or the zlib family's setting (zfamily.h) when zlib makes it again.
 *
 * What a stream becomes:
 *   - its inflated bytes, written to the content;
 *   - a record that holds everything else the original bits need, as bits, least significant first like deflate's own:
 *       each block's 3 header bits; a stored block's padding bits (exactly as sent) and its LEN (NLEN is always ~LEN,
 *       so it is not kept; the data is in the content); a dynamic block's header exactly as sent (HLIT, HDIST, HCLEN,
 *       the code-length code's lengths, then every code-length symbol with its extra bits, run-length codes included);
 *       then each token of a fixed or dynamic block: a 0 bit for a literal (the content holds its value, so a literal
 *       costs only that bit), or a 1 bit followed by the token's own bits as sent (its length code and extra bits, its
 *       distance code and extra bits, or the end-of-block code); and after the last block the padding bits to the byte;
 *   - checkpoints: places an encoder can start from without reading what came before. Each keeps the output bit
 *     position, the content offset, the record byte, the bits already in the output's partial byte, the block mode and,
 *     inside a dynamic block, where that block's header sits in the record (its tables are rebuilt from it). Encoding
 *     needs no history window: a match's bits are copied from the record, and the content just moves past its bytes.
 *
 * A stream's record bits run on across its checkpoints without a gap (a cursor that reads on past one must find the next
 * token there, not padding), so a checkpoint names a record bit; only a stream's end is padded to a byte.
 *
 * vgd_decode refuses a stream unless the encoder rebuilds it bit for bit: it re-encodes every run between checkpoints
 * from that run's own content and record bytes (all it keeps in memory: a few MiB at most) before it writes them out.
 */
#ifndef VG_DEFLATE_H
#define VG_DEFLATE_H

#include "vgplugin.h"

#ifdef __cplusplus
extern "C" {
#endif

enum vgd_mode {
    VGD_AT_BLOCK = 0,      /* a block's header comes next */
    VGD_IN_FIXED = 1,      /* between two tokens of a block with the fixed codes */
    VGD_IN_DYNAMIC = 2     /* between two tokens of a block with its own codes (their header: hbit) */
};

typedef struct vgd_checkpoint {
    uint64_t obit;         /* output bits from the stream's first byte */
    uint64_t cpos;         /* content bytes from the stream's first inflated byte */
    uint64_t rbit;         /* the record bit (counted from the record's start) where the bits from here on begin */
    uint64_t hbit;         /* VGD_IN_DYNAMIC: the record bit where the current block's header begins (after its 3
                              block bits); 0 otherwise */
    uint8_t mode;          /* vgd_mode */
    uint8_t final;         /* inside a block: it is the stream's last one */
    uint8_t partial;       /* the obit % 8 bits already sent in the byte at obit / 8 (low bits first) */
} vgd_checkpoint;

/* How often decode makes a checkpoint: at a block's start once this much output or content has passed since the last
 * one, and between two tokens once four times as much has. These numbers are part of what a record is: changing them
 * changes records, so they belong to a version of the plugin that uses them. */
#define VGD_CP_BITS (32768u * 8u)
#define VGD_CP_BYTES (1u << 20)

typedef int (*vgd_checkpoint_fn)(void *user, const vgd_checkpoint *cp);

/* What decode can note about a stream as it reads it: what the zlib family's search (zfamily.h) needs to know before it
 * tries a setting. Content offsets are counted from the stream's first inflated byte. */
#define VGD_SURVEY_MATCHES 8192
typedef struct vgd_match { uint32_t pos, len, dist; } vgd_match;
typedef struct vgd_survey {
    uint64_t upto;            /* in: the matches that start below this content offset are listed in m */
    vgd_match m[VGD_SURVEY_MATCHES];
    size_t nm;
    int overflow;             /* more matches below upto than m has room for */
    uint64_t nmatch;          /* every match of the stream */
    uint32_t maxdist;
    int reaches_back;         /* a match reaches before the stream's first byte, into its history */
    int dist1_only;           /* every match has distance 1 (also when there is none) */
    int any_fixed, any_dynamic, any_stored;
    uint64_t blocks;
    int first_type, first_final;
    uint64_t first_syms;      /* the first block's literals and matches (a stored block: its LEN) */
    uint64_t max_syms;        /* the most literals and matches any fixed or dynamic block has */
    uint64_t first_stored;    /* the content offset where the first stored block begins (UINT64_MAX: there is none);
                                 a stored block's tokens are not known, so matches are listed only below it */
    uint64_t first_end;       /* the content offset where the first block ends */
    uint64_t sync[2];         /* where the first two empty stored blocks that are not the last block are */
    uint64_t nsync, last_sync;
    int bad_pad;              /* a padding bit (a stored block's, or the last block's) is not zero */
    int far3;                 /* a match of length 3 reaches more than 4096 bytes back (zlib's TOO_FAR) */
    int short_match;          /* a match is 5 bytes long or shorter */
} vgd_survey;

typedef struct vgd_decode_args {
    const vg_reader *container;
    uint64_t at, n;                    /* the stream starts at byte `at` and may use up to n bytes (it may end before) */
    uint64_t max_out;                  /* refused when it inflates to more than this */
    const unsigned char *history;      /* the bytes just before the stream that its distances may reach (MSZIP), or NULL */
    size_t nhistory;
    vg_writer *content;                /* its inflated bytes */
    vg_writer *record;                 /* NULL: inflate only (no record, no checkpoints, no check) */
    uint64_t record_at;                /* record bytes already written before this stream */
    vgd_checkpoint_fn checkpoint;      /* every checkpoint (the first at the stream's start), or NULL */
    void *user;
    vgd_survey *survey;                /* NULL, or filled in as the stream is read */
    unsigned char *window;             /* NULL, or room for 32768 bytes: after the stream, the last bytes of the history
                                          and the output together (the next MSZIP block's history) */
    size_t *nwindow;                   /* how many of those there are (all 32768 once that many have passed) */
} vgd_decode_args;

typedef struct vgd_decode_result {
    uint64_t used;                     /* bytes of the container the stream took, its last padding included */
    uint64_t produced;                 /* inflated bytes */
    uint64_t record_end;               /* record_at plus the record bytes written for it */
} vgd_decode_result;

int vgd_decode(const vgd_decode_args *a, vgd_decode_result *res, char *err, size_t errlen);

/* An encoder over one stream's content and record, started at a checkpoint and read forward. */
typedef struct vgd_cursor vgd_cursor;

vgd_cursor *vgd_cursor_new(void);
void vgd_cursor_free(vgd_cursor *c);
/* Starts at cp. The stream's inflated bytes are content [content_at, content_at + content_n); its record bits lie
 * below record_end; it is refused past out_max output bytes. */
int vgd_cursor_seek(vgd_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n,
                    const vg_reader *record, uint64_t record_end, uint64_t out_max, const vgd_checkpoint *cp,
                    char *err, size_t errlen);
/* The first output byte the cursor can still give (UINT64_MAX before a seek); reading before it needs a seek. */
uint64_t vgd_cursor_from(const vgd_cursor *c);
/* Output bytes [off, off + n) of the stream, off >= vgd_cursor_from. */
int vgd_cursor_read(vgd_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen);

/* ---- UNITS: a stream and the bytes after it, as one piece of a record ---------------------------------------------
 *
 * The plugins that came after ZIP 1 (ZIP 2, CAB) keep each deflate stream as a UNIT. A unit covers a RANGE of the
 * container: a stream from its first byte, then whatever bytes the range holds after the stream's end (its TAIL: a ZIP
 * member's compressed size or an MSZIP payload may hold some), kept as they are. Its first record byte says what it is:
 *
 *   1  VGU_TOKENS  the stream's token record as above (vgd_decode, its bits from the next record byte), then the tail;
 *   2  VGU_FAMILY  the stream as zlib's deflate makes it from its content (zfamily.h: a setting, a check of this build's
 *                  zlib, the stream's sizes and a CRC-32 of every 256 KiB of it), then the tail.
 *   3  VGU_MODEL   any other stream: a model's parameters and the coded corrections to its predictions (dmodel.h: a few
 *                  per cent of the stream where its tokens took about half), then the tail.
 *   4  VGU_7Z      a stream 7-Zip's Deflate encoder made (d7z.h: its emulation and a few corrections), then the tail.
 *   5  VGU_7ZX     a stream 7-Zip's Deflate encoder made, made again EXACTLY from its content (d7zx.h): the body is
 *                  varints, D7ZX_VERSION, the four parameters (algorithm, fast bytes, passes, cycles), the stream's
 *                  content size and its own size; then the tail. Parameters only: no tokens, no corrections. Only
 *                  vgu_decode_exact_7z writes it (vgu_decode and vgu_decode_exact never do).
 *   6  VGU_GOFL    a stream Go's compress/flate made (Go 1.8 to 1.26), made again EXACTLY from its content (dgofl.h):
 *                  the body is varints, DGOFL_VERSION, the level plus 2 (0 for -2 ... 11 for 9), the stream's content
 *                  size and its own size; then the tail. Parameters only. Only vgu_decode_exact_with writes it
 *                  (arc-deflatezoo, 12-28).
 *   7  VGU_IZIP    a stream Info-ZIP's deflate made (dizip.h), made again exactly: varints DIZIP_VERSION, level, hash bits,
 *                  literal buffer bits, DEFL_UNDETERM, 16-bit first read, lazy at every level (Wise's), the content size
 *                  and the stream's size; the tail.
 *              BODY VERSION 2 (arc-oldzip, ZIP 10): varints 2, level, hash bits, literal buffer bits, DEFL_UNDETERM,
 *              16-bit first read, lazy at every level, then the configuration (good, lazy, nice, chain: dizip.h's cfg_*,
 *              all 0 for the level's row), then CARRIED (1: the window starts as the container's streams before this one
 *              left it, which the container gives the cursor as vgu_unit's izwindow; 2: the same with the streams made
 *              twice over, the window the whole first pass left carried into the second (Tribes 2's Wise installer); 0:
 *              zeros), the content size and the stream's size; the tail. Parameters only: the window is made from content
 *              the container holds.
 *              BODY VERSION 3 (arc-winrarzip, ZIP 13): version 2's fields, then the far lazy rule's lazy_far and lazy_gap
 *              (dizip.h), then the sizes.
 *   8  VGU_MSZIP   an MSZIP block Microsoft's compressor made (dizip.h, ms), made again exactly from the block before it
 *                  (its 32768 bytes of history, or none for a folder's first block): varints DIZIP_VERSION, the content
 *                  size, the stream's size; the tail. Only vgu_decode_exact_with writes kinds 7 and 8.
 *   9  VGU_MINIZ   (arc-zipmakers, 12-29) a stream miniz's tdefl made, made again EXACTLY from its content (dmz.h): the body
 *                  is varints, DMZ_VERSION, the flags (dmz.h: probes, greedy, filter, RLE, static, raw, DMZ_FAST), the
 *                  stream's content size and its own size; then the tail. Parameters only. Only vgu_decode_exact_with
 *                  (VGU_X_MZ) writes it.
 *
 * So token units and family units sit side by side in one record, and a later kind can join them. Decode tries the
 * family first when it is given a search (zfamily.h), and falls back to tokens when no setting gives the stream bit for
 * bit; then 7-Zip's emulation (d7z.h, a stream without history), then the model (dmodel.h), and tokens only when the model is not made (a stream past its limits, or one it does not
 * code smaller than tokens). Builds before kind 3 (or 4) refuse a record that has one (vgu_check). The container keeps, per
 * unit, where its record bytes are, its range's size and its stream's size (the tail is the difference), and a token
 * unit's checkpoints.
 *   10 VGU_CFZ     (arc-zipmakers2, 12-30) a stream Cloudflare's zlib fork made, made again EXACTLY from its content (zcf.h):
 *                  the body is varints VGZCF_VERSION, level, windowBits, memLevel, strategy, nocap (1: longest_match's nice
 *                  length not cut to the lookahead), carried (1: the window starts as the image the container's streams
 *                  before left, vgu_unit.izwindow; 0: zeros), the content and stream sizes; then the tail. Parameters only.
 *   11 VGU_SEGZ    (arc-winrarzip, 12-31) a stream of segments compressed apart, each by a fresh deflater ending with a sync
 *                  flush, then 03 00 (dsegz.h: DotNetZip's parallel deflate): varints DSEGZ_VERSION, the engine (zfamily.h:
 *                  4 or 5), level, memLevel, strategy, the segment size, the content and stream sizes, then each segment's
 *                  compressed size (its restart points: layout); then the tail. Parameters only.
 *   12 VGU_ZFAR    (arc-zipgame, 12-31) a stream Far Cry's level1.pak packer made (zlib 1.0's deflate with a lazy rule of its
 *                  own, zfar.h), made again EXACTLY from its content: the body is varints VGZFAR_VERSION, level, windowBits,
 *                  memLevel, cap, notrunc, farlazy, the content and stream sizes; then the tail. Parameters only.
 *   13 VGU_IZFW    (arc-zipgame, 12-31) a stream Info-ZIP's deflate made with a match distance limit of its own (dizip.h's
 *                  max_dist: Far Cry's Rebellion level1.pak, WinZip's "normal" configuration reaching up to 32768 back), made
 *                  again EXACTLY from its content, the window starting as zeros: the body is varints 1, level, hash bits,
 *                  literal buffer bits, DEFL_UNDETERM, 16-bit first read, lazy at every level, the configuration (good, lazy,
 *                  nice, chain), max_dist, the content and stream sizes; then the tail. Parameters only.
 *   15 VGU_PK25    (arc-zipgame, ZIP 14, 12-31) a stream PKZIP 2.50 for Win32 made at its normal setting in one block (dpk25.h:
 *                  EA's webhelp.jar), made again EXACTLY from its content: the body is varints VGPK25_VERSION, the setting
 *                  (0), the content and stream sizes; then the tail. Parameters only.
 * (Kind 14 is reserved for arc-winrarzip.)
 */
enum { VGU_TOKENS = 1, VGU_FAMILY = 2, VGU_MODEL = 3, VGU_7Z = 4, VGU_7ZX = 5, VGU_GOFL = 6, VGU_IZIP = 7, VGU_MSZIP = 8, VGU_MINIZ = 9,
       VGU_CFZ = 10, VGU_SEGZ = 11, VGU_ZFAR = 12, VGU_IZFW = 13, VGU_PK25 = 15 };

typedef struct vgz_search vgz_search;   /* zfamily.h */

typedef struct vgu_decode_args {
    const vg_reader *container;
    uint64_t at, n;                    /* the range: the stream from `at`, its tail up to at + n */
    uint64_t max_out;                  /* refused when the stream inflates to more than this */
    const unsigned char *history;      /* the bytes before the stream its distances may reach (MSZIP), or NULL */
    size_t nhistory;
    vg_writer *content, *record;       /* the stream's inflated bytes; the unit */
    uint64_t record_at;                /* record bytes already written before the unit */
    vgd_checkpoint_fn checkpoint;      /* a token unit's checkpoints (the first at its stream's start), or NULL */
    void *user;
    vgz_search *search;                /* the zlib family's search over one decode's streams, or NULL: tokens only */
    unsigned char *window;             /* as vgd_decode_args's */
    size_t *nwindow;
    const unsigned char *izwindow;     /* (arc-oldzip, VGU_X_WZ) Info-ZIP's window before this stream as the container's
                                          streams before it left it (dizip_window_after), DIZIP_WINDOW bytes; or NULL */
    const unsigned char *izwindow2;    /* (arc-oldzip, VGU_X_WISEC) the same window when the streams were made twice over
                                          (the first pass's window carried into the second: carried mode 2); or NULL */
    const unsigned char *const *izback; /* (arc-zipmakers2, VGU_X_WISEB) izback[k]: the mode 1 window as it was before the
                                          last k + 1 streams were carried into it (carried mode 3 + k); nizback of them */
    size_t nizback;
} vgu_decode_args;

typedef struct vgu_decode_result {
    uint64_t used;                     /* the stream's bytes (the range's other n - used are the tail) */
    uint64_t produced;                 /* inflated bytes */
    uint64_t record_end;               /* record_at plus the unit's bytes */
    int kind;                          /* VGU_TOKENS, VGU_FAMILY or VGU_MODEL */
} vgu_decode_result;

/* Decodes one unit. Refused unless its encoder gives the range back bit for bit (a token unit is checked as vgd_decode
 * checks it; a family unit is the stream zlib made again from the content, compared byte for byte). */
int vgu_decode(const vgu_decode_args *a, vgu_decode_result *res, char *err, size_t errlen);

/* EXACT ONLY (USER 2026-12-28, "no fallbacks"): decodes a unit only when an exact encoder makes its stream again from
 * its content and a setting, which today is the zlib family (a->search must be given): a family unit, as vgu_decode
 * writes it. Any other stream is refused (VG_ERR): no 7-Zip emulation with corrections, no model, no tokens. On a
 * refusal the content may already hold the stream's inflated bytes (the search's own inflate wrote them), so a caller
 * refuses its whole container. */
int vgu_decode_exact(const vgu_decode_args *a, vgu_decode_result *res, char *err, size_t errlen);

/* EXACT ONLY, with 7-Zip (arc-7zdeflate, 12-28): vgu_decode_exact's family first (a->search must be given), then
 * 7-Zip's Deflate made again exactly (d7zx.h, unit kind 5) for a stream without history. The 7-Zip settings it tries,
 * in this order, each until its first byte that is not the stream's: -mx5 (the normal parser, 32 fast bytes, one pass),
 * -mx7, -mx9, -mx1 (d7zx_level), then 7-Zip 9.20's -mx7 and -mx9 (the cycles 32); the first that makes the whole stream
 * bit for bit is the unit. Its content is
 * written once (by the family's own inflate, or by an inflate here). Any other stream is refused, as by
 * vgu_decode_exact. A unit of kind 5 is opened by vgu_check and vgu_cursor_open like any other kind; its cursor makes
 * the stream from its start and keeps copies of its encoder's state in memory to go back to (d7zx_save). */
int vgu_decode_exact_7z(const vgu_decode_args *a, vgu_decode_result *res, char *err, size_t errlen);

/* EXACT ONLY, with the exact encoders a caller names (arc-deflatezoo, 12-28): the zlib family first (a->search must be
 * given), then, for a stream without history, each encoder of `encoders` that might have made it:
 *   VGU_X_7Z  7-Zip's Deflate, exactly as vgu_decode_exact_7z tries it (unit kind 5);
 *   VGU_X_GO  Go's compress/flate (dgofl.h, unit kind 6), at levels 6, 9, 1, 5, 4, 7, 8, 3, 2, -2 and 0 in that order,
 *             each until its first byte that is not the stream's; tried only when the stream ends as Go's Close ends
 *             every stream (its last four bytes 00 00 FF FF, an empty stored block), and then before 7-Zip.
 * The first that makes the whole stream bit for bit is the unit; any other stream is refused, as by vgu_decode_exact.
 * vgu_decode_exact_with(a, VGU_X_7Z, ...) is vgu_decode_exact_7z, unit for unit. */
#define VGU_X_7Z 1u
#define VGU_X_GO 2u
#define VGU_X_IZIP 4u   /* Info-ZIP's deflate (unit kind 7), for a stream without history: its level 5 MEDIUM_MEM DEFL_UNDETERM setting before 7-Zip's, the others after */
#define VGU_X_MS 8u     /* Microsoft's MSZIP (unit kind 8) for a block with 32768 bytes of history or none; the only
                           encoder tried after the family for such a block */
#define VGU_X_MS_FIRST 16u /* with VGU_X_MS: MSZIP before the family (a CAB folder whose block before was Microsoft's;
                              the unit is the same whichever comes first, unless both make the stream) */
#define VGU_X_MS2 32u   /* (arc-deflatezoo, CAB 11) with VGU_X_MS: a block's history is up to VGU_MS_WARM_MAX blocks of its
                           folder before it (a multiple of 32768 bytes), and Microsoft's MSZIP is tried as before (the
                           stale window, one block of warm-up), then with the byte past a block's end 0x03, then 0x00, then the
                           block before's bytes at the same offsets, each with 1, 2 and 4 blocks of warm-up (dizip.h's
                           ms_past): a kind 8 unit of body version 2 */
#define VGU_MS_WARM_MAX 4u
#define VGU_X_MS3 4096u /* (arc-misc5, CAB 13) with VGU_X_MS and VGU_X_MS2: after every reading VGU_X_MS2 tries, the bytes 03 10
                           03 10 ... past a block's end (DirectX 8.1's compressor, dizip.h's DIZIP_PAST_HEAP), with 1, 2 and 4
                           blocks of warm-up, without and then with the search at exactly 3 bytes left: a kind 8 unit of body
                           version 2 whose end reading is 258. A block VGU_X_MS2 makes gets the same unit with or without it */
#define VGU_X_WZ 64u    /* (arc-oldzip, ZIP 10) WinZip's deflate: Info-ZIP's lazy deflate with WinZip's configurations, "normal"
                           (good 8, lazy 16, nice 258, chain 32) and "maximum" (32, 258, 258, 4096), DEFL_UNDETERM, 32 KiB hash
                           and literal buffer, the window a->izwindow (carried from the streams before), for a stream without
                           history: a kind 7 unit of body version 2 (below), tried after Info-ZIP's first setting and before
                           7-Zip's */
#define VGU_X_WISEC 128u /* (arc-oldzip, WISE 4) the Wise Installation System's deflate with the window carried: Info-ZIP's lazy
                           deflate at level 3's configuration (4, 6, 32, 32: Wise 8 and later) and at Wise 7's (32, 128, 258,
                           4096), DEFL_UNDETERM, the window a->izwindow (carried mode 1) and then a->izwindow2 (mode 2), for a
                           stream without history: a kind 7 unit of body version 2; tried after Info-ZIP's other settings */
#define VGU_X_WISEB 8192u /* (arc-zipmakers2, WISE 5) with VGU_X_WISEC: then Wise's configurations with the window the streams
                           before left WITHOUT the last 1, 2, ... VGU_IZ_BACK_MAX of them (a->izback): the compiler compressed
                           this file earlier than it stored it (GameSpy Arcade 2.20's installer: its file 49 was compressed after
                           its file 33); a kind 7 unit of body version 2 whose carried field is 2 + the streams left out */
#define VGU_IZ_BACK_MAX 64u
#define VGU_X_CFZ 16384u /* (arc-zipmakers2, ZIP 12) Cloudflare's zlib fork (zcf.h; java.util.zip on a JDK linked with it: fastutil
                           8.5.15's jar), for a stream without history: level 6 first, then 9, 1 to 5, 7 and 8, memLevel 8,
                           windowBits 15, the default strategy, the nice length uncut and then cut, the window a->izwindow
                           (a reused deflater's, carried from the streams before) and then zeros, each until its first byte
                           that is not the stream's: a kind 10 unit; tried after every other encoder but miniz-last */
#define VGU_X_CFZ_FIRST 32768u /* with VGU_X_CFZ: Cloudflare's tried right after the zlib family (a container whose stream before
                           was Cloudflare's) */
#define VGU_X_MZ 256u   /* (arc-zipmakers, ZIP 11) miniz's tdefl (dmz.h), for a stream without history: levels 9, 6, 10, 8, 7, 5,
                           4, 3, 2, 1 (both ways: without and with DMZ_FAST) and 0, the default strategy, each until its first
                           byte that is not the stream's: a kind 9 unit; tried after Go's and before Info-ZIP's */
#define VGU_X_IZ13C 1024u /* (arc-zipmakers, ZIP 11) Info-ZIP's deflate at level 6 with hash bits 15, an 8 KiB literal buffer
                           (lit bits 13: blocks of at most 8191 symbols), DEFL_UNDETERM and the window a->izwindow (carried
                           from the streams before, as WinZip's): Starsiege: Tribes' zips of 2008 ("made by 2.0 on FAT", flags
                           0, Windows attributes 0x20 and 0x2020); a kind 7 unit of body version 2; tried after WinZip's */
#define VGU_X_IZ6H 2048u /* (arc-misc4, HPI 2) Info-ZIP's deflate at level 6 with hash bits 15 and a 16 KiB literal buffer (lit bits 14),
                           neither DEFL_UNDETERM nor a carried window: Total Annihilation: Kingdoms' Iron Plague HPI packer (49
                           chunks of IPData.hpi and IPMissions.hpi that no other setting makes); a kind 7 unit of body
                           version 1, tried before Info-ZIP's other settings (after Go's and miniz's) */
/* (arc-zipgame, ZIP 13: bits 262144, 524288, 1048576 and 2097152 are arc-zipgame's) */
#define VGU_X_ZFAR 262144u /* Far Cry's level1.pak packer (zfar.h: zlib 1.0 at level 9, memLevel 9, a far match one byte longer
                           not taken when it reaches 1500 or more farther back): a kind 12 unit, tried after every other
                           encoder but miniz-last */
#define VGU_X_IZFW 524288u /* Info-ZIP's deflate with WinZip's "normal" configuration (8, 16, 258, 32), hash and literal bits 15,
                           DEFL_UNDETERM, the window starting as zeros and matches reaching up to 32768 back, then up to 32767
                           (Far Cry's Rebellion level1.pak): a kind 13 unit, tried after VGU_X_ZFAR */
#define VGU_X_IZ6U 1048576u /* Info-ZIP's deflate at level 6 with hash bits 15, a 16 KiB literal buffer (lit bits 14) and
                           DEFL_UNDETERM, no carried window (Far Cry's Treehouse level1.pak: hidetreehouse.bai): a kind 7 unit
                           of body version 1, tried after Info-ZIP's other settings */
#define VGU_X_MZ_LAST 512u /* with VGU_X_MZ: miniz's tried after every other encoder instead (a container whose stream before
                           was another encoder's: a refusal pays for miniz's twelve tries, a stream of the other encoder does
                           not; the unit is the same whichever comes first, unless two encoders make the stream) */
#define VGU_X_SEGZ 65536u /* (arc-winrarzip, ZIP 13) a stream of 64 KiB segments compressed apart by zlib 1.1's ports (dsegz.h:
                           DotNetZip's ParallelDeflateOutputStream; Dishonored's UDKRedis.zip), engine 5 then 4, level 9 first,
                           memLevel 8, for a stream without history whose first sync marker ends its first 65,536 content bytes:
                           a kind 11 unit; tried after Go's */
#define VGU_X_IZFAR 131072u /* (arc-winrarzip, ZIP 13) Info-ZIP's deflate with the far lazy rule (dizip.h's lazy_far 16384 and lazy_gap
                           1500), DEFL_UNDETERM and the window a->izwindow (carried from the streams before): level 9 (SWAT 4's
                           SDK, zip 2.x for Win32), then level 6 with an 8 KiB literal buffer (Starsiege: Tribes' 2008 zips,
                           Savage); a kind 7 unit of body version 3 (body version 2's fields, then lazy_far and lazy_gap before
                           the sizes); tried after Tribes' setting (VGU_X_IZ13C) */
#define VGU_X_PK25 2097152u /* (arc-zipgame, ZIP 14) PKZIP 2.50 for Win32's deflate, normal setting, one block (dpk25.h): a kind 15
                           unit; tried after every other encoder */
int vgu_decode_exact_with(const vgu_decode_args *a, unsigned encoders, vgu_decode_result *res, char *err, size_t errlen);

/* Where a unit is, for an encoder. */
typedef struct vgu_unit {
    uint64_t rec_at, rec_end;          /* the unit's record bytes */
    uint64_t content_at, content_n;    /* the stream's inflated bytes in the content */
    uint64_t hist_n;                   /* content bytes just before content_at that are its history (MSZIP), or 0 */
    uint64_t n, used;                  /* the range's bytes, and its stream's (n - used: the tail) */
    const vgd_checkpoint *cp;          /* a token unit's checkpoints (they must outlive the cursor's use of the unit), */
    size_t ncp;                        /* or NULL: the stream's start only */
    const unsigned char *izwindow;     /* (arc-oldzip) a kind 7 unit of body version 2 that is CARRIED: the window before it
                                          (DIZIP_WINDOW bytes, copied when the cursor opens); NULL otherwise */
} vgu_unit;

/* An encoder over units. It keeps a token cursor, a family cursor (zfamily.h: a deflate state, up to 16 copies of it as
 * checkpoints and a 256 KiB segment, under 8 MiB together) and the zlib checks already made. */
typedef struct vgu_cursor vgu_cursor;

vgu_cursor *vgu_cursor_new(void);
void vgu_cursor_free(vgu_cursor *c);
/* What an encoder checks when it opens, for each unit: a family unit's setting is one this build's zlib makes the same
 * bytes with (zfamily.h: its known-answer check), its fields consistent; a model unit's version, parameters and
 * segments are this build's (dmodel.h); a token unit needs nothing here. */
int vgu_check(vgu_cursor *c, const vg_reader *record, uint64_t rec_at, uint64_t rec_end, char *err, size_t errlen);
/* Starts the cursor on a unit (the readers outlive it); then any range of it reads, in any order. */
int vgu_cursor_open(vgu_cursor *c, const vg_reader *content, const vg_reader *record, const vgu_unit *u,
                    char *err, size_t errlen);
/* Bytes [off, off + n) of the open unit's range. */
int vgu_cursor_read(vgu_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen);

/* RECORD_KEPT (vgplugin.h's record_kept) of a unit: of the unit's n record bytes at rec_at, how many are kept. A
 * VGU_FAMILY unit is exact (a setting and checks: parameters only): 0, and so is a VGU_7ZX unit (7-Zip's Deflate made
 * again exactly: four parameters and two sizes), and so is a VGU_GOFL unit (Go's compress/flate: its level and two
 * sizes), and so is a VGU_MINIZ unit (miniz's tdefl: its flags and two sizes). A VGU_TOKENS, VGU_MODEL or VGU_7Z unit keeps the
 * stream's tokens, a model's corrections or 7-Zip's emulation's corrections: all n bytes (its tail, the bytes after the
 * stream, rides with it: callers that know the tail's length subtract it themselves when they want to). UINT64_MAX:
 * n is 0, the byte does not read, or it is no unit kind. (reckept.c) */
uint64_t vgu_record_kept(const vg_reader *record, uint64_t rec_at, uint64_t n);

/* (arc-oldzip) Of the unit at record [rec_at, rec_end): 0 when it takes no carried window, 1 or 2 when it is a kind 7 unit
 * of body version 2 whose window is carried in that mode (the container gives it as vgu_unit's izwindow), -1 when it
 * does not read. */
int vgu_iz_carried(const vg_reader *record, uint64_t rec_at, uint64_t rec_end);

#ifdef __cplusplus
}
#endif

#endif /* VG_DEFLATE_H */
