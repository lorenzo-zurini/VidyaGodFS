/* lzmaenc.h - our LZMA encoders: exact reimplementations of the choices two reference encoders make, so that the bytes
 * they made are made again from the decoded bytes alone. Written from the LZMA format and our study of how each
 * encoder decides (its match finder, its optimal and fast parsers, its LZMA2 chunking, the input it can see); no
 * library code is inside, and none is linked.
 *
 *   SDK920  the LZMA SDK 9.20 (2010) encoder, as Inno Setup 5.x/6.x, 7-Zip 9.20 and Unity link it: its single-thread
 *           match finder (hash chain HC4, binary trees BT2/BT3/BT4) over a stream it reads into a window, or its
 *           two-thread match finder (LzFindMt: a hash stage, a binary-tree stage and the encoder's own 2- and 3-byte
 *           hashes, whose matches differ in rare places; emulated here on one thread, stage by stage); normal mode
 *           (the optimal parser) or fast mode; its LZMA2 encoder one sub-block at a time (Lzma2Step), and its one-shot
 *           LZMA encoder (whole input in memory, with or without an end mark).
 *   XZ545   liblzma 5.4.5's raw LZMA2 encoder at xz's presets 0-9 (and their extreme forms): HC3, HC4 and BT4 with
 *           depths, fast and normal modes, and its own LZMA2 chunking.
 *
 * The two share the range coder, the model and the parsers' logic; they differ in where an LZMA2 chunk ends, what is
 * reset or recomputed at a chunk's start, how much input the encoder sees ahead, two comparisons in the fast parser,
 * and the defaults that tie a match finder's depth to the fast bytes. */
#ifndef VIDYAGODFS_LZMAENC_H
#define VIDYAGODFS_LZMAENC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- SDK920: LZMA2, one sub-block at a time ------------------------------------------------------------------------ */

typedef struct Lzma2Step Lzma2Step;
/* Reads n bytes of the input at off into buf; returns how many (0: its end). */
typedef size_t (*Lzma2StepRead)(void *arg, uint64_t off, uint8_t *buf, size_t n);
/* An encoder over an input of size bytes: dictionary, lc lp pb, fast bytes, algorithm (0 fast, 1 normal), binary-tree
 * mode, hash bytes (2..4), the SDK's single-thread match finder. NULL: settings the SDK refuses, or out of memory. */
Lzma2Step *Lzma2StepNew(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes,
                        Lzma2StepRead read, void *arg, uint64_t size);
/* The same with the SDK's match finder of mfThreads threads (1, or 2: its two-thread finder, which 7-Zip and Inno Setup
 * ran with two threads per encoder; here its stages run in turn on one, and give the threaded finder's matches). */
Lzma2Step *Lzma2StepNew2(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int mfThreads,
                         Lzma2StepRead read, void *arg, uint64_t size);
/* The next sub-block's bytes (one LZMA chunk, or copy chunks), or at the end the stream's 0x00 end byte (*end = 1).
 * 0: ok; nonzero: an error (the input did not read, out of memory). *out stays valid until the next call. */
int Lzma2StepNext(Lzma2Step *s, const uint8_t **out, size_t *n, int *end);
void Lzma2StepFree(Lzma2Step *s);

/* ---- SDK920: one LZMA stream, its input whole in memory ------------------------------------------------------------ */

/* src[0, n) as LzmaEncode makes it: dictionary, lc lp pb, fast bytes, algorithm, binary-tree mode, hash bytes, an end
 * mark or not; props gets its 5 property bytes, out the stream (*outlen: its room in, its length out). 0: made; -1:
 * settings it refuses, out of memory, or no room. */
int lzma_sdk920_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt,
                       int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen);

/* ---- SDK920Z: SDK920 with a mixing table of zeros -------------------------------------------------------------------- */

/* As lzma_sdk920_encode, every decision the same code, but the hash functions mix with a table of zeros where the SDK
 * has the CRC table: the 2-byte hash is byte 1 alone, the 3-byte hash and the main one bytes 1 and 2 (byte 0 and, for
 * the main one, byte 3 do not count). Positions whose later bytes agree then share hash heads, so the finder loses
 * short matches a nearer such position overwrote. Horn of the Abyss's HotA.dll (1.8.0) made its lzip members so, at
 * normal mode, BT4, a 4 KiB dictionary, fast bytes 5 and an end mark (found by differential testing: h3lod2.c). */
int lzma_sdk920z_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt,
                        int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen);

/* ---- SDK4: one LZMA stream as the LZMA SDK 4.x priced it -------------------------------------------------------------- */

/* As lzma_sdk920_encode, every decision the same code, but the bits priced as the LZMA SDK 4.x priced them (its
 * C++ CPriceTables: 512 entries in 1/64 bits, where 9.20 has 128 in 1/16): Unity 3.x's web bundles (UnityWeb, Unity
 * 3.5's octo.unity3d of Zineth: normal mode, BT4, fb 273, the SDK's default cut 16 + fb / 2, no end mark) are made so
 * bit for bit. */
int lzma_sdk4_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt,
                     int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen);

/* ---- SDK4MAX: one LZMA stream in the LZMA SDK 4.x's max mode ------------------------------------------------------------ */

/* (arc-lzmazoo) src[0, n) as the LZMA SDK 4.x's max mode (7-Zip 3.09 to 4.20's -m0=LZMA:a=2; BT4, the SDK 4.x pricing)
 * makes it, with these settings and an end mark or not. NSIS 2.06's makensis compressed so (glidewrapper's uninstaller:
 * fb 64, an 8 MiB dictionary, an end mark). Found by differential testing against 7-Zip 4.20 (lzmaenc.c says what
 * differs from the normal mode); 34 of 41 of 7-Zip 4.20's a=2 test streams are made bit for bit, so a caller compares
 * what it makes. Returns as lzma_sdk920_encode. */
int lzma_sdk4max_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int endMark, uint8_t props[5],
                        uint8_t *out, size_t *outlen);

/* ---- 7Z230MAX: one LZMA stream in 7-Zip 2.30's max mode ------------------------------------------------------------------ */

/* (arc-lzmazoo) src[0, n) as 7-Zip 2.30 beta 24 to 28's max mode makes it (-m0=LZMA:a=2:mf=bt4b; FEAD's NoShrink payloads,
 * fast bytes 255): the SDK4MAX encoder with that release's differences (lzmaenc.c: its price table, a match or rep taken
 * at once only when longer than the fast bytes, a cut of 255, match + literal + rep0 after every length and within the
 * fast bytes, the first byte counted towards the distance prices' refresh). Found by differential testing against 7-Zip
 * 2.30 beta 28 run as a black box; FEAD's seven streams (56 MB) are made bit for bit. Returns as lzma_sdk920_encode. */
int lzma_7z230max_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int endMark, uint8_t props[5],
                         uint8_t *out, size_t *outlen);

/* ---- SDK443: one LZMA stream as the LZMA SDK 4.43 made it ------------------------------------------------------------ */

/* (arc-misc4) src[0, n) as the LZMA SDK 4.43's encoder makes it in normal mode with the BT4 finder (its lzma.exe -a1 -mfbt4,
 * and Inno Setup 5.1.8 to 5.1.13, which linked that SDK): SDK4 (the SDK 4.x's price table) with one finder rule of the
 * max modes, that the 2-byte hash's candidate alone gives a match of 2 and is not measured on to 3 or more (only the
 * 3-byte hash's gives 3). Found by differential testing against the SDK 4.43's own lzma.exe run as a black box (Wine):
 * every stream of 30 (6 inputs, fast bytes 5, 32, 64, 128 and 273, dictionaries of 1 to 32 MiB) is made bit for bit,
 * where SDK4 parts from 9 of them. Not the fast mode (a0) nor HC4, which differ in other ways. Returns as
 * lzma_sdk920_encode. */
int lzma_sdk443_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int endMark, uint8_t props[5],
                       uint8_t *out, size_t *outlen);

/* ---- SDK920 / SDK4: one LZMA stream a piece at a time ------------------------------------------------------------- */

/* The stream lzma_sdk920_encode (sdk4 0), lzma_sdk4_encode (sdk4 1), lzma_sdk4max_encode (sdk4 2), lzma_7z230max_encode
 * (sdk4 3) or lzma_sdk443_encode (sdk4 4, arc-misc4; 2 to 4: algorithm 1, BT4, hash bytes 4, one finder thread) makes of an input of `size` bytes with these
 * settings, its input read through `read` and its bytes handed out as they are made (about one piece per MiB of input):
 * the same bytes, bit for bit, with neither the input nor the stream whole in memory (the window and the finder's tables
 * only: about 12 times the dictionary). The SDK's single-thread finder. NULL: settings the SDK refuses, or out of
 * memory. */
typedef struct Lzma1Step Lzma1Step;
Lzma1Step *Lzma1StepNew(int sdk4, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int endMark,
                        Lzma2StepRead read, void *arg, uint64_t size);
/* The same with the SDK's match finder of mfThreads threads (1, or 2: its two-thread finder as Lzma2StepNew2 has it, which
 * 7-Zip 4.x and 9.x ran for LZMA too whenever it had more than one thread: binary trees, normal mode). The LZMA SDK 4.x's
 * two-thread finder gives the same matches: 7-Zip 4.x's .7z streams (SDK 4.x pricing) are made so bit for bit. */
Lzma1Step *Lzma1StepNew2(int sdk4, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int mfThreads,
                         int endMark, Lzma2StepRead read, void *arg, uint64_t size);
/* The stream's next bytes (*n of them at *out, valid until the next call; *n may be 0 while the input lasts), *end 1 once
 * every byte is out (the end mark and the coder's last bytes included). 0: ok; nonzero: the input did not read, or out
 * of memory. */
int Lzma1StepNext(Lzma1Step *s, const uint8_t **out, size_t *n, int *end);
/* the stream bytes handed out so far */
uint64_t Lzma1StepOut(const Lzma1Step *s);
/* A copy of the encoder where it is (its own memory; it reads through the same `read`), so that the stream can be taken
 * up again from there; NULL when out of memory. What it holds: Lzma1StepMemory bytes. */
Lzma1Step *Lzma1StepClone(const Lzma1Step *s);
size_t Lzma1StepMemory(const Lzma1Step *s);
void Lzma1StepFree(Lzma1Step *s);

/* ---- XZ545: raw LZMA2 at an xz preset ---------------------------------------------------------------------------------- */

#define XZ545_EXTREME 16u                 /* with a preset level 0-9: its extreme form */
typedef struct xz545_lzma2 xz545_lzma2;
/* An encoder of xz's preset (0-9, | XZ545_EXTREME). NULL: not a preset, or out of memory. */
xz545_lzma2 *xz545_lzma2_new(unsigned preset);
/* (arc-lzmazoo) the same preset with its dictionary (0: the preset's) and lc lp pb replaced, as xz's
 * --lzma2=preset=P,dict=D,lc=L,lp=P,pb=B (a dictionary of 4 KiB to 1.5 GiB, lc + lp <= 4, pb <= 4; NULL otherwise) */
xz545_lzma2 *xz545_lzma2_new2(unsigned preset, uint32_t dict, int lc, int lp, int pb);
/* the preset's dictionary size (0: not a preset) */
uint32_t xz545_preset_dict(unsigned preset);
/* Takes in[0, *inlen) (all of it, or what fits now: *inlen says) and makes out[0, *outlen) (*outlen says how much);
 * finish: no input comes after this. Returns 0 (call again), 1 (the stream has ended: every byte is out, its 0x00 end
 * byte too) or -1 (out of memory). Its bytes do not depend on how the input is cut. */
int xz545_lzma2_code(xz545_lzma2 *e, const uint8_t *in, size_t *inlen, uint8_t *out, size_t *outlen, int finish);
void xz545_lzma2_free(xz545_lzma2 *e);

#ifdef __cplusplus
}
#endif
#endif
