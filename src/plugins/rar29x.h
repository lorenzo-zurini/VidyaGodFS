/* rar29x.h - EXACT encoders for the RAR 2.9 compression format (UNP_VER 29): WinRAR's own output made again from the
 * decoded bytes and a handful of parameters, never from a kept parse. Any plugin can use it; rar.c (version 9) does.
 *
 * HOW THEY WERE FOUND. WinRAR is closed. Every rule here was found by DIFFERENTIAL TESTING against RARLAB's own programs
 * run as black boxes (the shareware "rar" for Linux, releases 3.10 to 5.00, and the console Rar.exe of WinRAR 2.90 to
 * 6.00 under Wine): small inputs built to isolate one decision were compressed by the oracle and its output tokenized by
 * our own decoder, and the real archives' streams were compared token by token with this model until they matched bit for
 * bit. No RARLAB code (unrar's source, a disassembly) was read. The rules and the experiments that showed each are written
 * where the rule is implemented (rar29x.c).
 *
 * PROFILE R29X_M1 (WinRAR 3.50 to 4.11, method -m1 "fastest", dictionary 64 KiB; one thread: -mt does not change -m1).
 * The same bytes come from RAR 3.50, 3.60-3.93 and 4.00-4.11 (Linux and Windows); 3.10-3.30 and 4.20+ differ. FIFA 12's
 * 70-volume scene release (rld-fi12.rar, one 7.3 GB ISO) was made this way.
 *
 * THE STREAM INTERFACE. r29x_new over the file's size (known in advance: the encoder's end-of-file behaviour starts 273
 * bytes before the end), then r29x_put with the file's bytes in order (any pieces), then r29x_end; the packed bytes come
 * out through the callback as blocks are finished. The encoder holds a window of 64 KiB plus one block of tokens.
 *
 * RESTART POINTS. Packed output is made a block (16,384 tokens) at a time. r29x_state gives the encoder's state at the
 * start of the next block (the previous block's code lengths, the last distances and length, the bit carry, where the
 * reads stand) and, because WinRAR's hash tables hold positions modulo 64 KiB and are never cleared (an entry written
 * long ago still counts), a snapshot of the head table at a block start S at least 64 KiB earlier with the positions
 * the hash was primed again at since: r29x_resume replays [S, P) from the snapshot and goes on exactly. The state is a
 * pure function of the file's bytes, what the encoder itself computes: a reader checks it by making the stream again.
 */
#ifndef VG_RAR29X_H
#define VG_RAR29X_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { R29X_M1 = 1 };

typedef struct r29x r29x;
typedef int (*r29x_out_fn)(void *ctx, const uint8_t *p, size_t n);   /* 0, or nonzero to stop */

#define R29X_STATE_MAX (128u << 10)    /* a state record's bytes at most */

r29x *r29x_new(int profile, uint32_t dict, uint64_t size);
void r29x_free(r29x *e);
/* the file's next n bytes; full blocks go out. 0, or -1 (more bytes than the size, out of memory, out failed) */
int r29x_put(r29x *e, const uint8_t *p, size_t n, r29x_out_fn out, void *ctx);
/* all size bytes given: the rest goes out, the end of file mark and the last byte's bits included. 0 or -1 */
int r29x_end(r29x *e, r29x_out_fn out, void *ctx);
/* bytes given so far / packed bytes out so far (whole bytes; a partial byte waits in the carry) */
uint64_t r29x_in(const r29x *e);
uint64_t r29x_outn(const r29x *e);

/* the state at the start of the block now pending (call right after a block went out: r29x_put stops after each block
 * when stop_at_blocks is set), as at most R29X_STATE_MAX bytes into st; returns its length (0: not at a block start) */
size_t r29x_state(const r29x *e, uint8_t *st);
void r29x_stop_at_blocks(r29x *e, int on);
/* r29x_put's return when it stopped after a block (stop_at_blocks): the bytes of p it used */
size_t r29x_used(const r29x *e);
/* an encoder resumed from a state record; win: the file's bytes from the state's S (r29x_state_from) to its position P
 * and three more (fewer at the file's end). NULL when the state does not read or does not replay. Output resumes with
 * the block's first byte (the carry completed, as in the original); give it the file's bytes from P on. */
r29x *r29x_resume(int profile, uint32_t dict, uint64_t size, const uint8_t *st, size_t stn, const uint8_t *win, size_t winn);
uint64_t r29x_state_from(const uint8_t *st, size_t stn);
/* the position (bytes of the file before the block) a state record names; UINT64_MAX when it does not read */
uint64_t r29x_state_pos(const uint8_t *st, size_t stn);
/* the packed offset (whole bytes before the block's first byte) a state names */
uint64_t r29x_state_out(const uint8_t *st, size_t stn);

/* (for tests) a checksum of the hash tables as they stand: a resumed encoder must hold the tables the original held */
uint32_t r29x_table_sum(const r29x *e);

/* profile and dictionary supported? (R29X_M1: 64 KiB only) */
int r29x_supported(int profile, uint32_t dict);

#ifdef __cplusplus
}
#endif

#endif
