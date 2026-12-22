/* rar3.h - the RAR 2.9 compression codec (WinRAR 2.9 to 4.x, "UNP_VER 29"): a decoder of our own and the exact rebuild of
 * its LZ blocks from recorded encoder decisions. Any plugin can use it; rar.c does.
 *
 * DECODING. A packed stream is blocks: LZ (Huffman-coded literals and matches over a window of up to 4 MiB, tables sent as
 * code lengths, delta-coded against the previous tables) or PPM (PPMd variant H with RAR's escapes: matches, filters, the
 * end of the block or file). Either kind may define FILTERS: RAR's virtual machine programs, of which this codec runs the
 * standard ones only (E8, E8E9, Itanium, delta, RGB, audio: recognised by their code's CRC, as every RAR 2.9+ reader does),
 * over a block of the decoded window, so a file's bytes are the window with each filter's block replaced by its output. A
 * solid group's files run on from one another (window, tables, filters), each file's packed bytes a bit stream of its own.
 *
 * THE RECORD OF AN LZ UNIT (layout R3LZ/1, the record of one coded unit: rar.c keeps one per segment). The packed stream
 * is cut into UNITS: an LZ unit is a run of whole TOKENS (a literal, a match, a filter, an end of block with the tables
 * after it); a PPM block is a unit of its own, kept as it is (its bytes and its decoded bytes: the per-block fallback). An
 * LZ unit's record is what its packed bytes hold beyond its content: every token but the literals, bit for bit as the
 * encoder wrote it (main symbol, extra bits, distance symbols, filter code, tables), and before each such token the number
 * of literals before it; the literals' codes are made again from the unit's content with the tables in force. So the
 * record keeps the encoder's parse, never a byte the content gives back. A unit's record is self-contained (a unit is made
 * without any other), laid out as:
 *   "R3" and a version byte (1), then varints: flags (bit 0: tables pending, the unit begins with a table read; bit 1:
 *   tables given), the carry's bit count (0-7) then its bits (one byte, high bits first), the skip (bytes made before the
 *   unit's own and dropped: a unit that begins inside a token), the last match length, the previous low distance, the low
 *   distance repeat count; the tables (with bit 1: 404 code lengths, two to a byte, the low nibble first); the number of
 *   TRANSFORMS (each: kind, offset in the content, length, two parameters: the content's bytes made into the window's by
 *   the filter's inverse before literals are taken from them), of EXPLICIT literals (each: its ordinal among the unit's
 *   literals as a gap from the previous one, and its byte: literals the unit's content does not give, in a filter block
 *   that runs past the unit), of tokens, the literals after the last token, the tail's bit count; the runs (one varint per
 *   token); then the kept bits (tokens, then the tail), high bits first, padded with zeros to a byte.
 * The unit's packed bytes are bytes [skip, skip + n) of: the carry bits, then for each token its run of literal codes and
 * its kept bits, then the literals after the last, then the tail bits.
 *
 * Bounds: every count is checked against the record's bytes and the unit's sizes before use; a unit's content at most
 * R3_MAX_UNIT bytes.
 */
#ifndef VG_RAR3_H
#define VG_RAR3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define R3_MAX_UNIT (48u << 20)

/* the packed bytes of one file, read in order (n bytes into buf, all of them; 0: ok, -1: they do not read) */
typedef struct r3_input {
    void *ctx;
    int (*read)(void *ctx, uint8_t *buf, size_t n);
} r3_input;

enum { R3_UNIT_LZ = 0, R3_UNIT_PPM = 1 };

/* a finished unit: packed bytes [in_at, in_at + in_n) of the file's packed data; content: its out_n decoded bytes (out_at:
 * where they begin in the file); for an LZ unit its record rec[0, rec_n); for a PPM unit no record (its bytes are kept) */
typedef struct r3_unit {
    int kind;
    uint64_t in_at, in_n, out_at, out_n;
    const uint8_t *rec;
    size_t rec_n;
    const uint8_t *rec2;         /* (a PPM unit) its R3PPM/2 record: /1 with the filter transforms inside its output (none:
                                    a filter's block runs over its ends) */
    size_t rec2_n;
} r3_unit;

typedef struct r3_sink {
    void *ctx;
    int (*out)(void *ctx, const uint8_t *p, size_t n);     /* the file's decoded bytes, in order */
    int (*unit)(void *ctx, const r3_unit *u);              /* (with recording) each unit, in order, after its bytes */
} r3_sink;

typedef struct r3_stats {
    uint64_t literals, matches, tables, filters, ppm_blocks, ppm_bytes, units;
    uint64_t lit_bits, tok_bits, run_bytes, rec_bytes, xlits;   /* bits of literal codes, of kept tokens; runs' and records' bytes */
} r3_stats;

typedef struct r3_dec r3_dec;

/* a decoder over a window of `dict` bytes (a power of two, 64 KiB to 4 MiB); record: make units */
r3_dec *r3_new(uint32_t dict, int record, uint64_t unit_target);
void r3_free(r3_dec *d);
const r3_stats *r3_stats_of(const r3_dec *d);

/* decodes one file: packed_n bytes through in, unp decoded bytes to sink->out (decoding stops at the end-of-file mark or
 * when the packed bytes end; bytes past unp are not written, too few is an error). solid: it continues the group's state
 * (the first file of a group, or a non-solid file: 0). cuts[0, ncuts): packed offsets (ascending, inside the file) where a
 * unit must end (volume boundaries). 0, or -1 with err set. */
int r3_file(r3_dec *d, r3_input *in, uint64_t packed_n, uint64_t unp, int solid, const uint64_t *cuts, size_t ncuts,
            r3_sink *sink, char *err, size_t errlen);

/* an LZ unit's n packed bytes from its content (cn bytes) and its record. 0, or -1 with err set. */
int r3_build(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen);

/* THE MODEL LAYOUT (R3LZ/2): layout 1's head (version byte 2) up to the explicit literals, then varints: the dictionary,
 * the number of tokens, the kept bits' count; then the kept bits, where each token's run of literals (the run after the last token
 * too) is an adaptive Rice code: with m the runs' running mean times 8 (8 at first; after each run, m - m/8 + the run, at
 * most 2^24) and k the bit length of m/8 less one (0 for m/8 < 2), the run's high part as that many one bits and a zero, then
 * its k low bits; 24 one bits and an Elias gamma code of run + 1 for a run whose high part is 24 or more, and an explicit distance the PREDICTOR finds again is not kept: a
 * short match (two bytes, distance up to 256) keeps one bit after its symbol (1: the nearest place, 1 to 256 back, whose
 * two bytes match; 0: its distance bits follow), a long match one bit after its length bits (1: the nearest place, up to
 * the dictionary back, where at least its length matches (its length with the one or two bytes far distances add), as
 * the chains of 3-byte prefixes find it within 4096 steps; then, only when a low distance symbol is read and the
 * distance's low part equals the last one, one bit: 1 for symbol 16 (repeat), 0 for the value; 0: its distance bits
 * follow). The predictor looks over the WINDOW: the bytes before the unit (the caller gives them: up to the dictionary,
 * each earlier unit's window bytes, made by r3_window) and the unit's own window bytes. */
/* THE PARSE LAYOUT (R3LZ/3, RAR 5's): R3LZ/2 (version byte 3), each token (after its run of literals) preceded by one bit:
 * 1, a long match whose length and distance are the LONGEST match the window has at its place, nearest on ties, as the
 * chain of 3-byte prefixes finds it within 16 steps (a match's length counted as its symbol counts it, less the one or two
 * bytes far distances add; then, where the low distance could be sent either way, the choice bit as R3LZ/2's): nothing more
 * is kept, its symbol, length bits and distance bits are made again from the match found; 0, the token as R3LZ/2 keeps it. */
int r3_convert3(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint32_t dict,
                uint8_t **out, size_t *outn, char *err, size_t errlen);
/* the window bytes of a coded unit (its content with each transform undone): cn bytes into out */
int r3_window(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, char *err, size_t errlen);
/* a layout 1 unit record as layout 2, over the window pw[0, pwn) before it and the dictionary; *out malloc'd */
int r3_convert2(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint32_t dict,
                uint8_t **out, size_t *outn, char *err, size_t errlen);
/* a layout 2 or 3 unit's n packed bytes (pw: the window before it, as when it was made) */
int r3_build2(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, const uint8_t *pw, size_t pwn, uint8_t *out, size_t n,
              char *err, size_t errlen);

/* a PPM unit's n packed bytes from its content and its R3PPM/1 record (r3_unit's rec for a PPM block that starts a
 * model; rar3.c documents the layout) */
int r3_build_ppm(const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen);
/* the same over a model kept by the caller (rar3ppm.h): a block that starts a model starts it in m, one that goes on
 * goes on with m as the blocks before it left it (the caller runs them first, in order); out NULL: only the model moves.
 * Records of blocks that go on: flags without 0x20, the memory byte 0. */
typedef struct r3ppm r3ppm;
int r3_build_ppm_with(r3ppm *m, const uint8_t *rec, size_t rn, const uint8_t *content, size_t cn, uint8_t *out, size_t n, char *err, size_t errlen);

/* the standard filters (exposed for tests): the decoder's transform of data[0, n) in place (kind R3F_*, p0, p1: channels,
 * width, the R position or the file offset) and its inverse. 0, or -1 when the parameters do not fit. */
enum { R3F_E8 = 1, R3F_E8E9 = 2, R3F_ITANIUM = 3, R3F_DELTA = 4, R3F_RGB = 5, R3F_AUDIO = 6 };
int r3_filter(int kind, uint8_t *data, size_t n, uint32_t p0, uint32_t p1);
int r3_unfilter(int kind, uint8_t *data, size_t n, uint32_t p0, uint32_t p1);

#ifdef __cplusplus
}
#endif

#endif
