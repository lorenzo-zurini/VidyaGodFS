/* smallarc.c - small listed-only format plugins (vgplugin.h), each version 1: every file is one range of the
 * container, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder. None reads side inputs. Names
 * go through arcnames.h's rules (vgarc_emit); a file of no bytes is an empty member.
 *
 * BOF4DAT: Breath of Fire IV's (PC) .DAT files. A table of N entries of 16 bytes at 0, each a 32-bit offset, size, kind
 *   and attribute word (little-endian), N = the first offset / 16; the entries' data back to back from the table's end,
 *   the last ending exactly at the file's end. Members "<index, 3 digits>.<kind, 8 hex digits>". Recognised: a first
 *   offset that is a multiple of 16 (16 to 65536) and entries that chain from it to the end, every kind a type of 0 to 7
 *   in its low byte (BOF4.exe's loader switches on it) with nothing above it unless the type is 1 (its decoded size).
 *   (arc-recognise, 12-22: the chain alone took 6 GTA San Andreas RenderWare models, a clump's 16-byte head read as one
 *   entry; all 7,769 entries of the 974 real files fit. What it lists is unchanged, so the version stays.)
 *
 * ICODFIN (arc-small5-d, 12-22): the archives inside ICO's DATA.DF (its 68 .DF files once ICODF inflates them: COMMON.DF,
 *   ICON.DF, MOTION1.DF, the STG*.DF stages). Little-endian: a count N, a word (the table's end in 22 of them, another
 *   size in the rest: not needed to list), eight 0xDD bytes, N entries of 548 bytes (an id, a type, a flag, the file's
 *   size, a 532-byte name: a path up to its NUL, 0xFF after it), then the files back to back in entry order to exactly
 *   the end. Members: the paths ("sound/ICO_SE/com_amb.bd"; a path met again, as boy_blk.ico three times, gets "~2").
 *
 * JAUDIOAA (arc-small5-c, 12-22): Nintendo JAudio's .baa archives (Twilight Princess's Audiores/Z2Sound.baa). Big-endian:
 *   "AA_<", then typed parts to ">_AA": "bst ", "bstn", "bsc " (a start and an end: the sound table, its names, the
 *   sequence collection), "ws  " (an id, an offset, a word: a "WSYS" wave system whose size is its own word 4), "bnk "
 *   (a wave system id and an offset: an "IBNK" instrument bank, its size its own word 4), "bfca" (an offset: a "RARC"
 *   archive, its size its own word 4). Members: sound_table.bst, sound_names.bstn, sequences.bsc,
 *   wave_system_<id>.wsys, bank_<wave system>_<n>.bnk (n counting that system's banks in order), fx.arc.
 *
 * ELFGFX version 2 (arc-small5, 12-22): version 1's two layouts, and in the records layout two more kinds of record that
 *   eleven of Hawaiian Vacation's files and Elf Bowling 7's hold (models-*.gfx, effects.gfx, ui-gamescreen.gfx): a record
 *   whose second 256-byte field names an ALPHA image ("gfx/effects/comboblow_a.15.jpg") has, after its data, a 256-byte
 *   decimal size field and the alpha image's bytes, then the short name; a BARE record is a path and an empty field
 *   and nothing more (512 bytes: the third field is no size), anywhere before the end marker. Members: the paths and
 *   the alpha images' paths; a bare record names nothing listed. Version 1 lists every file it took exactly as before.
 *
 * C2TWT (arc-small5, 12-22): Carmageddon 2's .twt archives (the .TWT files under data, DATA.TWT). Little-endian: its size,
 *   the file count N, then N entries of a 32-bit size and a 52-byte name (NUL-terminated, the rest 0xCD); the files back
 *   to back after the table, each after another starting on a 4-byte boundary (0xCD padding), the last one padded to 4
 *   or not. Members: the names. Recognised: the size as the file's, 1 to 65536 entries, every file inside, the walk
 *   ending at the end.
 *
 * JADEBF (arc-small5, 12-22): Ubisoft's Jade engine BigFile (Beyond Good & Evil's sally_clean.bf, version 0x22, 10,005
 *   files, 2.67 GB). Little-endian: "BIG\0", the version, the file count F, the folder count D, two words, two words of
 *   -1, the table's size N (entries), the number of tables (1), a key; then the table's head: F and D again, its offset
 *   (0x44), the next table's (-1: none), its first and last entry (0, N - 1). The table at 0x44: N pairs (the file's
 *   offset, a key), N file records of 84 bytes (its size, next, previous, its folder, a time, a 64-byte name), N folder
 *   records of 84 bytes (first file, first folder, next, previous, its parent or -1, a 64-byte name). A file is a 32-bit
 *   size (its record's) and its bytes. Members: "<folders from the top>/<name>" ("ROOT/EngineDatas/..."), the bytes after
 *   the size word. Recognised: exactly that one-table layout (a chain of tables is refused), every file after the table
 *   and inside the file with its size word equal to its record's, every folder's parent a folder or -1, at most 256
 *   folders above a file.
 *
 * T17DIR (arc-small5, 12-22): Team17's DIR archives (Worms Armageddon's DATA/Gfx/Gfx*.dir, DATA/Level/<theme>/Level.dir,
 *   DATA/Custom/<theme>/Level.dir, DATA/Water/<colour>/Water.dir). Little-endian: "DIR\x1a", the archive's size, the
 *   DIRECTORY's offset; the files from byte 12, each on a 4-byte boundary; the directory to exactly the end: a 32-bit word
 *   (10 in every real one), 1,024 hash-bucket heads (offsets from the directory's start, 0 empty), then the entries, each
 *   the offset of the next in its bucket (0: the last), the file's offset and size, its name (NUL-terminated, '\'
 *   separating folders: "layer\layer.spr"), padded to 4. Members: the names, at their ranges. Recognised: the magic, the
 *   size as the file's, every bucket chain walking over entries inside the directory, each met once, every file inside
 *   [12, the directory). The buckets' hash is not checked (listing does not need it).
 *
 * ELFGFX: Elf Bowling's .gfx (Hawaiian Vacation, 7 1/7). Two layouts.
 *   records: back to back, each a 256-byte path (NUL-padded), a 256-byte field, the data's size in decimal ASCII in a
 *     256-byte field, the data, a 256-byte short name; then the 256-byte field "< THIS IS THE END OF A GFX FILE >", which
 *     ends the file. Members: the paths.
 *   index (comic.gfx): tagged values: 02 and a byte (the count), then per file a string (06, a length byte, the path)
 *     and its offset (02 and a byte, 03 and 16 bits, or 04 and 32 bits, little-endian) from the index's end; the files
 *     back to back, the last to the end, offsets ascending. Members: the paths.
 *
 * QTRCC: Qt's compiled resource files (.rcc, "qres", versions 1 to 3): the tree (nodes of 14 bytes, 22 from version 2:
 *   a name offset, flags, then a folder's child count and first child, or a file's locale and data offset; version 2 adds
 *   a 64-bit time), the names (16-bit length, a hash, UTF-16BE), the data (each a 32-bit big-endian size, then the bytes).
 *   Members: the files by their paths, at their bytes. A compressed file (flag 1 zlib, 4 zstd) refuses the file: this
 *   version lists stored files only (every real one in the library is stored).
 *
 * FUZE: Skyrim's .fuz voice files: "FUZE", version 1, the lip data's size L, the lip data, then the xWMA sound to the end.
 *   Members "data.lip" and "data.xwm".
 *
 * PFPK: MumboJumbo's .pfp packs (Luxor 5th Passage): "PFPK", the file count, then per file a length byte, its path, its
 *   offset and size (32-bit); the files stored as they are. Members: the paths.
 *
 * TTDCAT: Transport Tycoon Deluxe's SAMPLE.CAT: N pairs of 32-bit offset and size at 0 (N = the first offset / 8); at each
 *   offset a length byte, that many bytes of name, then the sound (size bytes, mostly a RIFF WAVE), the next entry right
 *   after it and the last one ending at the file's end. Members "<index, 3 digits>.wav" (the names are single digits:
 *   kept in the container).
 *
 * SDPA: Silent Hill 4's sound.pac: "SDPA", the count N, then N entries of 12 bytes (32-bit offset, size and the sound's
 *   header size, mostly 44); the sounds (RIFF WAVE files) back to back from the table's end, the last ending exactly at
 *   the file's end. Members "<index, 3 digits>.wav".
 *
 * FORGEDB: an Assassin's Creed .forge DataBlock (the FORGE plugin's member *_DataBlock, its data kept plain): a 16-bit count
 *   N, N pairs of a 32-bit object id and size, then the objects back to back to exactly the end (the first one is the
 *   block's own header object, its name). Members "<index, 4 digits>_<id, 8 hex digits>". Recognised only when every
 *   object holds at least 8 bytes (its 32-bit type and a size come first; arc-recognise, 12-22: a 10-byte WinHelp
 *   |CTXOMAP read as one empty object; the 470 objects of the 23 real blocks read are 38 bytes or more); the listing is
 *   unchanged (an empty object is still listed), so the version stays.
 *
 * arc-small2 (12-22):
 *
 * BOF4SND: a Breath of Fire IV sound bank (a BOF4DAT member of kind 3): 32 sound definitions of 24 bytes (768 bytes), 8
 *   bytes, then from byte 776 a slot table of pairs of 32-bit words (an offset from the bank's start and a loop point,
 *   FFFFFFFF for none; a pair of zeros is an empty slot) running up to the first sound; the sounds, RIFF WAVE files,
 *   back to back from there to exactly the bank's end, in slot order. Members "<slot, 3 digits>.wav". Recognised: the
 *   first used slot's offset is a multiple of 8 past the table's start, every used slot's offset is where the sound
 *   before it ends, each sound is "RIFF" <size> "WAVE" and the last one ends at the bank's end.
 *
 * ACBAO: an Assassin's Creed sound object (a FORGEDB member of type D8295DCB holding a BAO): the type (32-bit), the size of
 *   what follows the name and its NUL, the name's length L, the name ("BAO_0x<8 hex digits>"), a NUL, the object's id,
 *   the type again, the BAO's id, 32-bit 0, two bytes, the stream count N (32-bit); then N streams back to back to
 *   exactly the end, each its number (1 to N in order), the size S of the rest, a 40-byte BAO stream header (01 1B 01 00
 *   first) and S - 40 bytes of audio: an Ogg Vorbis stream, whole when the sound is short, else its first block (the rest
 *   streams from DataPC_StreamedSounds<language>.forge; dialogue objects carry five, one per language). Members
 *   "<number>.ogg" (audio starting "OggS"), else "<number>.raw", at the audio.
 *
 * T3CSC: Thief: Deadly Shadows' sound schema files (the .csc files in Content/T3/Sounds). SchemaMetafile_HardDrive.csc is the schema
 *   database (records of sound names, hashes, offsets, sizes and subtitles; no sound signature inside it) and then the
 *   sounds; SchemaMetafile_DVD1-3.csc are the sounds alone. The sounds run back to back to exactly the end: each a RIFF
 *   WAVE file ("RIFF", its size, "WAVEfmt ") or an Ogg file (its pages, one serial, from a first page to a last one),
 *   and after it, in the DVD files, its lip sync block (01, a length byte n, a name of n bytes ending in NUL, the
 *   animation data) up to the next sound (the next "RIFF....WAVEfmt ", or "OggS" starting a first page whose CRC is
 *   right) or the end. The sounds start at the file's first sound; a file starts with one, or with the schema's
 *   version words (16-bit 13 and 5). Members "<index, 5 digits>.wav" or ".ogg", and
 *   "<index>.lip" for a sound's lip block; the schema stays in the container. Recognised: the walk reaches the end
 *   exactly, with a schema before the first sound, or at least two sounds or a lip block (one lone Ogg or WAV file is
 *   not this format's).
 *
 * COCXBD: Call of Cthulhu: Dark Corners of the Earth's PC level resources (the .pc.xbd files in Resources/Xbox): texture records back
 *   to back from 0, each a 16-bit index (0, 1, 2, ... in order), the format (4 ASCII bytes, "DXT5"), the 16-bit width and
 *   height, a 32-bit size and that many bytes: a whole DDS file ("DDS "); then, from the first bytes that are not such a
 *   record, the level's own data (geometry and the rest) to the end, kept in the container. Members "<index, 3
 *   digits>.dds". Recognised: a first record at 0.
 *
 * BFSAR, BFGRP, BFWAR: Nintendo's NW4F sound files (Wii U and Switch), little- or big-endian by their byte order mark.
 *   Every one is a header (the magic, FF FE or FE FF, the header's size, a version, the file's size, the block count, then
 *   per block a 16-bit type, 2 bytes, its 32-bit offset and size) and blocks; a reference is a 16-bit type, 2 bytes and a
 *   32-bit offset from a base the block defines.
 *   BFSAR ("FSAR", a sound archive): the INFO block (type 2001) starts with 8 references (from its body, after its 8-byte
 *     head), the one of type 2106 to the file table: a count, then per file a reference (from the table) to its info,
 *     itself a reference (2 bytes 220C: inside the archive) to its location: a reference whose offset is from the FILE
 *     block's body (type 2002) and a 32-bit size; offset -1 is a file not in the archive (inside a group, or outside).
 *     Members "<file index, 4 digits>.<kind>" (bfseq, bfbnk, bfwar, bfwsd, bfgrp, bfstm, bfwav by its magic, else bin).
 *     A file that is itself an NW4F file and states a size larger than the table's (one of Switch's controller.bfsar
 *     groups is listed 4 bytes short of its own size, its last block's end) is the size it states, when that stays inside
 *     the FILE block (BFGRP's files likewise).
 *   BFGRP ("FGRP", a group): its INFO block (7800): a count, then per file a reference (from the table) to the file's
 *     id (32-bit), a reference from the FILE block's body (7801) and a size (offset -1: not embedded). Members "<file
 *     id, 4 digits>.<kind>".
 *   BFWAR ("FWAR", a wave archive): its INFO block (6800): a count, then per wave a reference from the FILE block's body
 *     (6801) and a size. Members "<index, 4 digits>.bfwav".
 *   Recognised: the magic, a byte order mark, the file's size, every block inside the file and every listed file inside
 *   its FILE block.
 *
 * RE2BIN: Resident Evil 2 (PC) offset-table files (Common/bin: espdat1.bin, espdat2.bin, itemdata.bin, roomcut.bin): a
 *   table of N 32-bit offsets at 0, N = the first offset / 4 (the table's size); 0 is an empty slot; the other offsets
 *   never go down, the first one is the table's end; a slot's data runs from its offset to the next slot's larger
 *   offset, the last one's to the end (an offset equal to the next one, or to the file's size, is an empty slot). The
 *   data are Capcom's RE2 PC LZSS streams (images and enemy data), decoded by their own codec. Members "<slot, 4
 *   digits>.bin" for the slots with data. Recognised: a table of 16 to 16384 slots (the real ones: 100 and 3584) and at
 *   least two slots with data (Interstate '76's 888-byte znbe.map, a 2-slot look-alike, is not one), the first of them
 *   one whole RE2 LZ stream (re2lz.h; arc-recognise 12-22: Breath of Fire IV's own offset tables passed the rest).
 *
 * arc-small2-b (12-22):
 *
 * DUNSND: a Far Cry 2 (Dunia) sound object, as sound_<language>.dat holds them one a file: the type 021F0010, the
 *   header's size (40), a 16-byte id, 8 zero bytes, a class word (its top byte 0x30: sound data, 0x50: streamed sound
 *   data; 0x10 and 0x20 are descriptors, no sound) and 2, then the sound to the object's end: an Ogg Vorbis file (every
 *   real one), else raw. Member "data.ogg" (the data starting "OggS"), else "data.raw".
 *
 * DUNSPK: a Far Cry 2 sound pack ("\x01KPS", every file of worlds_<language>.dat): a count N and N 32-bit ids, then
 *   entries back to back to exactly the end, each a count K, K ids, the object's size and the object (a DUNSND object
 *   of any class), then up to 3 bytes to the next multiple of 4 (the game leaves whatever was there: not zeros). Members
 *   "<entry, 4 digits>.ogg" / ".raw" at the sound of each sound data object (class 0x30 or 0x50); the descriptors, ids
 *   and headers stay in the container.
 *
 * DUNXBT: a Far Cry 2 texture (.xbt, "TBX\0", the most common file of worlds.dat and the DLC's .dat): the version (11),
 *   the header's size H (32, 80 or 100: the larger ones carry a path), the rest of the header, then a whole DDS file
 *   from H to the end (checked on 100 real ones: the DDS's own sizes end exactly there). Member "data.dds".
 *
 * arc-small3 (12-22):
 *
 * PSTRP: a PlayStation trophy file (PS3 TROPDIR/<id>/TROPHY.TRP, PS4 sce_sys/trophy/trophy00.trp): the magic DC A2 4D 00,
 *   then big-endian: the version (1 to 3), the file's size (64-bit), the entry count N, the entry size (64), a flag; the
 *   header is 64 bytes (96 from version 3: it adds a SHA-1 of the file and more, kept). Then N entries of 64 bytes: a
 *   32-byte name (NUL-padded), the 64-bit offset and size of its file, a 32-bit flag (1 or 3: an SFM file, 3 encrypted
 *   with the console's key: an ESFM, listed as it is, never decrypted) and 12 bytes. The files (TROPCONF.SFM, TROP.SFM,
 *   TROP_<language>.SFM: XML; ICON0.PNG, TROP<nnn>.PNG) follow the table, 16-byte aligned (the padding stays in the
 *   container). Members: the names. Recognised: the magic, a version of 1 to 3, the stated size the file's, entries of 64
 *   bytes, every name 1 to 31 bytes then NULs, every file inside the file after the table, none overlapping.
 *
 * BLOXXBIN: Tower Bloxx Deluxe's resource .bin (Resources/Texts/default/r1.bin), all big-endian: the file's size, the
 *   count N, N offsets of the files (from the file's start), the first one right after the table (8 + 4N), none going
 *   down; a file runs to the next one's offset, the last one's to the end. Members "<index, 3 digits>.png" (a file that
 *   starts with the PNG signature: both in the real one) or ".bin". Recognised: the stated size the file's, 1 to 65536
 *   files, the first offset the table's end, the offsets ascending and inside the file.
 *
 * XZWRAP: a head of 1 to 4095 bytes, then one .xz stream to exactly the file's end: OpenTTD's saves and its title game
 *   (baseset/opntitle.dat: "OTTX", the 32-bit savegame version, then the stream; the game's other kinds are "OTTZ", a
 *   zlib stream (ZLIBWRAP's), "OTTN" plain and "OTTD" LZO). Member "data.xz": the stream, an .xz file the XZ plugin
 *   decodes. Recognised: the first offset H from 1 on where an .xz stream header begins (the magic FD "7zXZ" 00, its
 *   flags, their CRC-32 right), the file's last 12 bytes the stream's footer (its CRC-32 right, the same flags, "YZ"),
 *   and the index the footer sizes starting with 00 after the header. (An .xz file from its first byte is XZ's.)
 *
 * AOECPN: an Age of Empires II campaign (.cpn; .cpx for The Conquerors and the Forgotten Empires mod): "1.00", the
 *   campaign's name (256 bytes), the scenario count N (32-bit), then N entries of 520 bytes (the scenario's size and
 *   offset, its name in 255 bytes, its file name in 257), then the scenarios (.scn, .scx: ZLIBWRAP decodes them). Members:
 *   the file names. Recognised: "1.00", 1 to 4096 scenarios, every file name 1 to 256 bytes, every scenario after the
 *   table and inside the file.
 *
 * arc-small3-b (12-22):
 *
 * DESCHOG: Descent's .hog: "DHF", then files back to back to exactly the end, each a 13-byte name (up to its NUL; what
 *   follows the NUL is kept), a 32-bit size and the bytes. Members: the names. Recognised: printable names of 1 to 12
 *   bytes, the walk reaching the end exactly.
 *
 * MJZ: MumboJumbo's .mjz (Chainz): "MJZ0", 0, the entry count N, a word kept; N entries of 144 bytes: a 128-byte path
 *   (NUL-padded), a kind (1 a folder: offset and sizes 0; 0 a file), the offset, the size and the size again (stored);
 *   the files after the table. Members: the files' paths.
 *
 * NHPACK: a Nova Hack pack (Luxor 3's data.nhp): "NovaHackPack", the dictionary's offset D (32-bit), "LumpDataBegin",
 *   the files, "LumpDataEnd" (ending at D), "DictionaryBegin", the count, per file a 16-bit name length, the name, the
 *   offset and the size (32-bit), then "DictionaryEnd" ending the file. Members: the names. Recognised: every marker
 *   where it belongs, every file inside the lump data.
 *
 * LHSAD: Lionhead's sound banks (Black & White: Creature Isle's .sad): "LiOnHeAd", then segments back to back to exactly
 *   the end, each a 32-byte name (NUL-padded) and a 32-bit size: LHFileSegmentBankInfo, LHAudioWaveData (the sounds,
 *   RIFF WAVE files, back to back), LHAudioBankSampleTable (a count, then 640-byte entries: a 256-byte path, then words,
 *   the fourth the sound's size and the fifth its offset in the wave data) and others (animation, list view texts:
 *   kept). Members: the sounds by their paths, the drive ("S:\") dropped, else "<index, 4 digits>.wav".
 *
 * Hostile input: every count, offset and size is checked against the file before anything is read past it; at most
 * VG_MAX_MEMBERS files, names of at most 4096 bytes, tables and trees of at most 64 MiB.
 *
 * arc-small3-d (12-22):
 *
 * EBPAK: Phase Distorter's asset pack (earthbound.ebpak: what its --import-rom makes from the EarthBound or Mother 2
 *   cartridge): "EBCDATA1", the ROM's size (32-bit, 0x300000), the count N (32-bit), the ROM's SHA-256 in 64 lowercase
 *   hex digits, then N records back to back to exactly the end, each a 32-bit ROM offset, a 32-bit size and that many
 *   bytes: the ROM's bytes at that offset, as they are (all 114 of EarthBound's pack, 2,883,542 bytes). Members
 *   "<ROM offset, 6 hex digits>.bin". Recognised: the magic, the hex digits, every record inside the ROM's size and the
 *   records reaching exactly the end.
 */
#include "arcnames.h"
#include "re2lz.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define TABLE_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint16_t be16(const unsigned char *p) { return (uint16_t)(p[0] << 8 | p[1]); }

/* ---- a listing being built: entries and their names in one arena ---------------------------------------------------- */

typedef struct ents {
    vgarc_entry *e;
    size_t n, cap;
    unsigned char *names;
    size_t names_n, names_cap;
    size_t *name_at;            /* (the arena moves: names are placed when the listing is done) */
    int oom;
} ents;

static void ents_free(ents *l) { free(l->e); free(l->names); free(l->name_at); memset(l, 0, sizeof *l); }

static int ents_add(ents *l, const void *name, size_t name_n, uint64_t at, uint64_t n)
{
    if (l->oom || l->n >= VG_MAX_MEMBERS) return -1;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        vgarc_entry *e = realloc(l->e, cap * sizeof *e);
        size_t *na = e ? realloc(l->name_at, cap * sizeof *na) : NULL;
        if (!e || !na) { if (e) l->e = e; l->oom = 1; return -1; }
        l->e = e;
        l->name_at = na;
        l->cap = cap;
    }
    if (l->names_n + name_n > l->names_cap) {
        size_t cap = l->names_cap ? l->names_cap * 2 : 4096;
        while (cap < l->names_n + name_n) cap *= 2;
        unsigned char *q = realloc(l->names, cap);
        if (!q) { l->oom = 1; return -1; }
        l->names = q;
        l->names_cap = cap;
    }
    memcpy(l->names + l->names_n, name, name_n);
    memset(&l->e[l->n], 0, sizeof l->e[l->n]);
    l->name_at[l->n] = l->names_n;
    l->e[l->n].name_n = name_n;
    l->e[l->n].at = n ? at : 0;
    l->e[l->n].n = n;
    l->e[l->n].kind = VG_FILE;
    l->names_n += name_n;
    l->n++;
    return 0;
}

static int ents_emit(ents *l, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    for (size_t i = 0; i < l->n; ++i) l->e[i].name = l->names + l->name_at[i];
    return vgarc_emit(l->e, l->n, 0, VG_IN_CONTAINER, who, fn, user, err, errlen);
}

typedef int (*walk_fn)(const vg_reader *c, ents *l);   /* 1: this format's (l filled), 0: not */

static int recognise_with(walk_fn w, const vg_reader *c)
{
    ents l;
    memset(&l, 0, sizeof l);
    int ok = w(c, &l);
    ents_free(&l);
    return ok;
}

static int list_with(walk_fn w, const char *who, const char *what, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents l;
    memset(&l, 0, sizeof l);
    int rc = VG_ERR;
    if (!w(c, &l)) seterr(err, errlen, "%s: not %s", who, what);
    else rc = ents_emit(&l, who, fn, user, err, errlen);
    ents_free(&l);
    return rc;
}

/* reads [at, at + n) into a malloc'd buffer, or NULL */
static unsigned char *grab(const vg_reader *c, uint64_t at, uint64_t n)
{
    if (at > c->size || n > c->size - at || n > TABLE_MAX) return NULL;
    unsigned char *p = malloc(n ? (size_t)n : 1);
    if (p && n && c->read(c->ctx, at, p, (size_t)n) != VG_OK) { free(p); return NULL; }
    return p;
}

/* ---- BOF4DAT ------------------------------------------------------------------------------------------------------ */

static int bof4_walk(const vg_reader *c, ents *l)
{
    unsigned char h[4];
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    uint32_t f0 = le32(h);
    if (f0 < 16 || f0 > 65536 || f0 % 16 || f0 > c->size) return 0;
    unsigned char *t = grab(c, 0, f0);
    if (!t) return 0;
    size_t n = f0 / 16;
    uint64_t pos = f0;
    int ok = 1;
    for (size_t i = 0; i < n && ok; ++i) {
        uint64_t at = le32(t + 16 * i), sz = le32(t + 16 * i + 4);
        const uint32_t kind = le32(t + 16 * i + 8);
        if (at != pos || sz > c->size - at) { ok = 0; break; }
        /* (arc-recognise, 12-22) the kind: the loader switches on its low byte, a type of 0 to 7 in every real file, and
         * only type 1 (a compressed picture) keeps a number above it (its decoded size) */
        if ((kind & 0xFF) > 7 || ((kind & 0xFF) != 1 && kind >> 8)) { ok = 0; break; }
        char nm[32];
        int k = snprintf(nm, sizeof nm, "%03zu.%08X", i, kind);
        if (ents_add(l, nm, (size_t)k, at, sz)) ok = 0;
        pos = at + sz;
    }
    free(t);
    return ok && pos == c->size;
}

/* ---- ELFGFX ------------------------------------------------------------------------------------------------------- */

static const char GFX_END[] = "< THIS IS THE END OF A GFX FILE >";

static size_t field_len(const unsigned char *f) { size_t k = 0; while (k < 256 && f[k]) ++k; return k; }

static int gfx_records(const vg_reader *c, ents *l)
{
    unsigned char f[768];
    uint64_t pos = 0;
    for (;;) {
        if (c->size - pos < 256 || c->read(c->ctx, pos, f, 256) != VG_OK) return 0;
        size_t k = field_len(f);
        if (k == sizeof GFX_END - 1 && memcmp(f, GFX_END, k) == 0) return pos + 256 == c->size && l->n > 0;
        if (k == 0 || c->size - pos < 768 || c->read(c->ctx, pos, f, 768) != VG_OK) return 0;
        size_t sk = field_len(f + 512);
        uint64_t sz = 0;
        if (sk == 0 || sk > 12) return 0;
        for (size_t i = 0; i < sk; ++i) {
            if (f[512 + i] < '0' || f[512 + i] > '9') return 0;
            sz = sz * 10 + (uint64_t)(f[512 + i] - '0');
        }
        uint64_t at = pos + 768;
        if (sz > c->size - at || c->size - at - sz < 256) return 0;
        if (ents_add(l, f, k, at, sz)) return 0;
        pos = at + sz + 256;   /* (the short name) */
    }
}

static int gfx_index(const vg_reader *c, ents *l)
{
    uint64_t dn = c->size < 1u << 20 ? c->size : 1u << 20;
    unsigned char *d = grab(c, 0, dn);
    if (!d) return 0;
    size_t p = 0, cnt;
    int ok = 0;
    uint64_t *off = NULL;
    if (dn < 2 || d[0] != 2) goto done;
    cnt = d[1];
    p = 2;
    off = malloc((cnt ? cnt : 1) * sizeof *off);
    if (!off || cnt == 0) goto done;
    for (size_t i = 0; i < cnt; ++i) {
        if (dn - p < 2 || d[p] != 6) goto done;
        size_t k = d[p + 1];
        if (k == 0 || dn - p - 2 < k) goto done;
        size_t name = p + 2;
        p += 2 + k;
        if (dn - p < 1) goto done;
        unsigned t = d[p++], w = t == 2 ? 1 : t == 3 ? 2 : t == 4 ? 4 : 0;
        if (!w || dn - p < w) goto done;
        uint64_t v = 0;
        for (unsigned b = 0; b < w; ++b) v |= (uint64_t)d[p + b] << (8 * b);
        p += w;
        off[i] = v;
        if (i && v <= off[i - 1]) goto done;
        if (ents_add(l, d + name, k, 0, 0)) goto done;
    }
    for (size_t i = 0; i < cnt; ++i) {
        uint64_t at = p + off[i], end = i + 1 < cnt ? p + off[i + 1] : c->size;
        if (at > c->size || end > c->size || end < at) goto done;
        l->e[i].at = end > at ? at : 0;
        l->e[i].n = end - at;
    }
    ok = off[0] == 0;
done:
    free(off);
    free(d);
    return ok;
}

static int gfx_walk(const vg_reader *c, ents *l)
{
    if (gfx_records(c, l)) return 1;
    ents_free(l);
    return gfx_index(c, l);
}

/* ---- QTRCC -------------------------------------------------------------------------------------------------------- */

typedef struct rcc { const vg_reader *c; unsigned char *tree, *names; uint64_t tree_n, names_n, data; unsigned node; ents *l; } rcc;

/* the name of the node at name offset o as UTF-8 into out (at most cap bytes); its length, or -1 */
static long rcc_name(const rcc *r, uint64_t o, unsigned char *out, size_t cap)
{
    if (o > r->names_n || r->names_n - o < 6) return -1;
    size_t n = be16(r->names + o), k = 0;
    if (r->names_n - o - 6 < 2 * (uint64_t)n) return -1;
    const unsigned char *s = r->names + o + 6;
    for (size_t i = 0; i < n; ++i) {
        uint32_t u = be16(s + 2 * i);
        if (u >= 0xD800 && u < 0xDC00 && i + 1 < n) {
            uint32_t lo = be16(s + 2 * i + 2);
            if (lo < 0xDC00 || lo >= 0xE000) return -1;
            u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
            ++i;
        } else if (u >= 0xD800 && u < 0xE000) return -1;
        if (cap - k < 4) return -1;
        if (u < 0x80) out[k++] = (unsigned char)u;
        else if (u < 0x800) { out[k++] = (unsigned char)(0xC0 | u >> 6); out[k++] = (unsigned char)(0x80 | (u & 63)); }
        else if (u < 0x10000) { out[k++] = (unsigned char)(0xE0 | u >> 12); out[k++] = (unsigned char)(0x80 | ((u >> 6) & 63)); out[k++] = (unsigned char)(0x80 | (u & 63)); }
        else { out[k++] = (unsigned char)(0xF0 | u >> 18); out[k++] = (unsigned char)(0x80 | ((u >> 12) & 63)); out[k++] = (unsigned char)(0x80 | ((u >> 6) & 63)); out[k++] = (unsigned char)(0x80 | (u & 63)); }
    }
    return (long)k;
}

static int rcc_node(rcc *r, uint64_t i, unsigned char *path, size_t plen, int depth)
{
    if (depth > 64 || i >= r->tree_n / r->node) return 0;
    const unsigned char *n = r->tree + i * r->node;
    uint16_t flags = be16(n + 4);
    if (flags & 2) {
        uint64_t cnt = be32(n + 6), first = be32(n + 10);
        if (cnt > r->tree_n / r->node || first > r->tree_n / r->node - cnt || (cnt && first <= i)) return 0;
        for (uint64_t k = 0; k < cnt; ++k) {
            const unsigned char *ch = r->tree + (first + k) * r->node;
            long nl = rcc_name(r, be32(ch), path + plen + 1, VG_MAX_PATH - plen - 2);
            if (nl < 0) return 0;
            path[plen] = '/';
            if (!rcc_node(r, first + k, path, plen + 1 + (size_t)nl, depth + 1)) return 0;
        }
        return 1;
    }
    if (flags & 5) return 0;   /* (zlib or zstd: not this version's) */
    uint64_t d = r->data + be32(n + 10);
    unsigned char s[4];
    if (d > r->c->size || r->c->size - d < 4 || r->c->read(r->c->ctx, d, s, 4) != VG_OK) return 0;
    uint64_t sz = be32(s);
    if (sz > r->c->size - d - 4) return 0;
    return ents_add(r->l, path + 1, plen ? plen - 1 : 0, d + 4, sz) == 0;
}

static int rcc_walk(const vg_reader *c, ents *l)
{
    unsigned char h[24];
    if (c->size < 20 || c->read(c->ctx, 0, h, c->size < 24 ? 20 : 24) != VG_OK || memcmp(h, "qres", 4) != 0) return 0;
    uint32_t ver = be32(h + 4);
    if (ver < 1 || ver > 3) return 0;
    rcc r = { c, NULL, NULL, 0, 0, be32(h + 12), ver >= 2 ? 22u : 14u, l };
    uint64_t tree = be32(h + 8), names = be32(h + 16);
    if (tree > c->size || names > c->size || r.data > c->size) return 0;
    /* the tree runs to the file's end or to the next of the three areas after it */
    uint64_t tend = c->size;
    if (r.data > tree && r.data < tend) tend = r.data;
    if (names > tree && names < tend) tend = names;
    uint64_t nend = c->size;
    if (r.data > names && r.data < nend) nend = r.data;
    if (tree > names && tree < nend) nend = tree;
    r.tree_n = tend - tree;
    r.names_n = nend - names;
    r.tree = grab(c, tree, r.tree_n);
    r.names = grab(c, names, r.names_n);
    unsigned char *path = malloc(VG_MAX_PATH);
    int ok = r.tree && r.names && path && r.tree_n >= r.node && (be16(r.tree + 4) & 2) && rcc_node(&r, 0, path, 0, 0) && l->n > 0;
    free(r.tree);
    free(r.names);
    free(path);
    return ok;
}

/* ---- FUZE --------------------------------------------------------------------------------------------------------- */

static int fuze_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12];
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "FUZE", 4) != 0 || le32(h + 4) != 1) return 0;
    uint64_t lip = le32(h + 8);
    if (lip > c->size - 12) return 0;
    return ents_add(l, "data.lip", 8, 12, lip) == 0 && ents_add(l, "data.xwm", 8, 12 + lip, c->size - 12 - lip) == 0;
}

/* ---- PFPK --------------------------------------------------------------------------------------------------------- */

static int pfpk_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "PFPK", 4) != 0) return 0;
    uint64_t n = le32(h + 4);
    if (n > VG_MAX_MEMBERS || n > (c->size - 8) / 9) return 0;
    uint64_t dn = c->size - 8 < TABLE_MAX ? c->size - 8 : TABLE_MAX;
    unsigned char *d = grab(c, 8, dn);
    if (!d) return 0;
    size_t p = 0;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        if (dn - p < 1) { ok = 0; break; }
        size_t k = d[p];
        if (dn - p - 1 < (uint64_t)k + 8) { ok = 0; break; }
        uint64_t at = le32(d + p + 1 + k), sz = le32(d + p + 5 + k);
        if (at > c->size || sz > c->size - at || ents_add(l, d + p + 1, k, at, sz)) { ok = 0; break; }
        p += 9 + k;
    }
    /* (no file inside the directory) */
    for (size_t i = 0; ok && i < l->n; ++i) if (l->e[i].n && l->e[i].at < 8 + p) ok = 0;
    free(d);
    return ok;
}

/* (arc-recmem, 12-23) pfpk_walk's answer with the directory walked through a window (recwin.h): it read as much of the
 * pack as could hold the directory (the whole pack, up to 64 MiB: 64 MiB in one read for Luxor's 70 MB pack) and kept
 * every name. The same checks; the lowest place of a file with bytes is kept for the last. */
static int pfpk_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "PFPK", 4) != 0) return 0;
    const uint64_t n = le32(h + 4);
    if (n > VG_MAX_MEMBERS || n > (c->size - 8) / 9) return 0;
    const uint64_t dn = c->size - 8 < TABLE_MAX ? c->size - 8 : TABLE_MAX;
    recwin w;
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    uint64_t p = 0, low = UINT64_MAX;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *x;
        if (dn - p < 1 || !(x = recwin_at(&w, 8 + p, 1))) { ok = 0; break; }
        const size_t k = x[0];
        if (dn - p - 1 < (uint64_t)k + 8 || !(x = recwin_at(&w, 8 + p + 1 + k, 8))) { ok = 0; break; }
        const uint64_t at = le32(x), sz = le32(x + 4);
        if (at > c->size || sz > c->size - at) { ok = 0; break; }
        if (sz && at < low) low = at;
        p += 9 + k;
    }
    recwin_close(&w);
    return ok && (low == UINT64_MAX || low >= 8 + p);   /* (no file inside the directory) */
}

/* ---- TTDCAT ------------------------------------------------------------------------------------------------------- */

static int ttdcat_walk(const vg_reader *c, ents *l)
{
    unsigned char h[4];
    if (c->size < 8 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    uint32_t f0 = le32(h);
    if (f0 < 8 || f0 % 8 || f0 > 65536 || f0 > c->size) return 0;
    unsigned char *t = grab(c, 0, f0);
    if (!t) return 0;
    size_t n = f0 / 8;
    uint64_t pos = f0;
    int ok = 1;
    for (size_t i = 0; i < n && ok; ++i) {
        uint64_t at = le32(t + 8 * i), sz = le32(t + 8 * i + 4);
        unsigned char nl;
        if (at != pos || at >= c->size || c->read(c->ctx, at, &nl, 1) != VG_OK || c->size - at - 1 < (uint64_t)nl + sz) { ok = 0; break; }
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%03zu.wav", i);
        if (ents_add(l, nm, (size_t)k, at + 1 + nl, sz)) ok = 0;
        pos = at + 1 + nl + sz;
    }
    free(t);
    return ok && pos == c->size;
}

/* ---- SDPA ------------------------------------------------------------------------------------------------------------ */

static int sdpa_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "SDPA", 4) != 0) return 0;
    uint64_t n = le32(h + 4);
    if (n == 0 || n > (c->size - 8) / 12) return 0;
    unsigned char *t = grab(c, 8, 12 * n);
    if (!t) return 0;
    uint64_t pos = 8 + 12 * n;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        uint64_t at = le32(t + 12 * i), sz = le32(t + 12 * i + 4);
        if (at != pos || sz > c->size - at) { ok = 0; break; }
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%03llu.wav", (unsigned long long)i);
        if (ents_add(l, nm, (size_t)k, at, sz)) ok = 0;
        pos = at + sz;
    }
    free(t);
    return ok && pos == c->size;
}

/* ---- FORGEDB --------------------------------------------------------------------------------------------------------- */

static int forgedb_walk(const vg_reader *c, ents *l)
{
    unsigned char h[2];
    if (c->size < 10 || c->read(c->ctx, 0, h, 2) != VG_OK) return 0;
    uint64_t n = (uint64_t)h[0] | (uint64_t)h[1] << 8;
    if (n == 0 || 2 + 8 * n > c->size) return 0;
    unsigned char *t = grab(c, 2, 8 * n);
    if (!t) return 0;
    uint64_t pos = 2 + 8 * n;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        uint64_t sz = le32(t + 8 * i + 4);
        if (sz > c->size - pos) { ok = 0; break; }
        char nm[32];
        int k = snprintf(nm, sizeof nm, "%04llu_%08X", (unsigned long long)i, le32(t + 8 * i));
        if (ents_add(l, nm, (size_t)k, pos, sz)) ok = 0;
        pos += sz;
    }
    free(t);
    return ok && pos == c->size;
}

/* ---- the plugins -------------------------------------------------------------------------------------------------- */

#define LISTED(sym, NAME, who, what, walk, summary)                                                                     \
    static int sym##_recognise(const vg_reader *c) { return recognise_with(walk, c); }                                  \
    static int sym##_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)                     \
    { return list_with(walk, who, what, c, fn, user, err, errlen); }                                                     \
    const vg_plugin vg_plugin_##sym = { VG_PLUGIN_ABI, NAME, 1, summary, sym##_recognise, sym##_list,                     \
                                        NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };

/* ---- arc-identify (12-21) ---- */
LISTED(bof4dat, "BOF4DAT", "bof4dat", "a Breath of Fire IV .DAT (a table of 16-byte entries whose data chains to the end)", bof4_walk,
       "Breath of Fire IV .DAT (a table of offset, size, kind and attributes; the data back to back)")
LISTED(elfgfx, "ELFGFX", "elfgfx", "an Elf Bowling .gfx (256-byte path, size and name fields, or a tagged index)", gfx_walk,
       "Elf Bowling .gfx archive (records of 256-byte path, size and name fields; or comic.gfx's tagged index)")
LISTED(qtrcc, "QTRCC", "qtrcc", "a Qt .rcc of stored files (\"qres\" 1 to 3)", rcc_walk,
       "Qt compiled resources (.rcc, \"qres\" versions 1 to 3), stored files")
LISTED(fuze, "FUZE", "fuze", "a Skyrim .fuz (\"FUZE\" 1, lip data, then the xWMA sound)", fuze_walk,
       "Skyrim .fuz voice file (\"FUZE\": its lip data and its xWMA sound)")
static int pfpk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{ return list_with(pfpk_walk, "pfpk", "a MumboJumbo .pfp (\"PFPK\", paths, offsets and sizes)", c, fn, user, err, errlen); }
const vg_plugin vg_plugin_pfpk = { VG_PLUGIN_ABI, "PFPK", 1, "MumboJumbo .pfp pack (\"PFPK\": Luxor 5th Passage), stored files",
                                   pfpk_recognise, pfpk_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
LISTED(ttdcat, "TTDCAT", "ttdcat", "a Transport Tycoon SAMPLE.CAT (offsets and sizes, then named sounds to the end)", ttdcat_walk,
       "Transport Tycoon Deluxe SAMPLE.CAT (offset and size pairs; a name byte, a name, the sound)")
LISTED(sdpa, "SDPA", "sdpa", "a Silent Hill 4 sound.pac (\"SDPA\", a table of 12-byte entries, the sounds back to back to the end)", sdpa_walk,
       "Silent Hill 4 sound.pac (\"SDPA\": offset, size and header size per sound; RIFF WAVE files back to back)")
/* (arc-recognise, 12-22) recognised only when every object holds at least its 8-byte head (its 32-bit type and a size);
 * listed as before, empty objects too */
static int forgedb_recognise(const vg_reader *c)
{
    ents l;
    memset(&l, 0, sizeof l);
    int ok = forgedb_walk(c, &l);
    for (size_t i = 0; ok && i < l.n; ++i) ok = l.e[i].n >= 8;
    ents_free(&l);
    return ok;
}
static int forgedb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_with(forgedb_walk, "forgedb", "an Assassin's Creed DataBlock (a count, ids and sizes, the objects back to back to the end)", c, fn, user, err, errlen);
}
const vg_plugin vg_plugin_forgedb = { VG_PLUGIN_ABI, "FORGEDB", 1,
                                      "Assassin's Creed .forge DataBlock (a 16-bit count, object ids and sizes, the objects back to back)",
                                      forgedb_recognise, forgedb_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- arc-small2 (12-22) ---- */

/* ---- BOF4SND ------------------------------------------------------------------------------------------------------ */

#define BOF4SND_SLOTS 776u

static int bof4snd_walk(const vg_reader *c, ents *l)
{
    if (c->size < BOF4SND_SLOTS + 8 + 12) return 0;
    uint64_t tn = c->size - BOF4SND_SLOTS < 8 * 4096u ? (c->size - BOF4SND_SLOTS) / 8 * 8 : 8 * 4096u;
    unsigned char *t = grab(c, BOF4SND_SLOTS, tn);
    if (!t) return 0;
    /* the table runs up to the first sound: the first used slot's offset */
    uint64_t first = 0;
    for (uint64_t i = 0; i < tn / 8 && !first; ++i) first = le32(t + 8 * i);
    size_t n = (size_t)((first - BOF4SND_SLOTS) / 8);
    uint64_t pos = first;
    int ok = first >= BOF4SND_SLOTS + 8 && (first - BOF4SND_SLOTS) % 8 == 0 && first - BOF4SND_SLOTS <= tn;
    for (size_t i = 0; i < n && ok; ++i) {
        uint64_t at = le32(t + 8 * i);
        if (at == 0) { ok = le32(t + 8 * i + 4) == 0; continue; }   /* (an empty slot) */
        unsigned char w[12];
        if (at != pos || c->size - at < 12 || c->read(c->ctx, at, w, 12) != VG_OK || memcmp(w, "RIFF", 4) != 0 ||
            memcmp(w + 8, "WAVE", 4) != 0 || le32(w + 4) < 4 || le32(w + 4) > c->size - at - 8) { ok = 0; break; }
        uint64_t sz = 8 + (uint64_t)le32(w + 4);
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%03zu.wav", i);
        if (ents_add(l, nm, (size_t)k, at, sz)) ok = 0;
        pos = at + sz;
    }
    free(t);
    return ok && l->n > 0 && pos == c->size;
}

LISTED(bof4snd, "BOF4SND", "bof4snd", "a Breath of Fire IV sound bank (a slot table at 776, then RIFF WAVE files back to back to the end)", bof4snd_walk,
       "Breath of Fire IV sound bank (a BOF4DAT member of kind 3: sound definitions, a slot table, RIFF WAVE files)")

/* ---- ACBAO -------------------------------------------------------------------------------------------------------- */

#define ACBAO_TYPE 0xD8295DCBu

static int acbao_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12 + 64 + 23];
    if (c->size < 12 + 23 || c->read(c->ctx, 0, h, 12) != VG_OK || le32(h) != ACBAO_TYPE) return 0;
    uint64_t nl = le32(h + 8);
    if (nl < 1 || nl > 64 || c->size < 12 + nl + 23 || c->read(c->ctx, 12, h + 12, (size_t)nl + 23) != VG_OK) return 0;
    const unsigned char *t = h + 12 + nl;
    if (t[0] != 0 || le32(t + 5) != ACBAO_TYPE || le32(h + 4) != c->size - 13 - nl || memcmp(h + 12, "BAO_", 4) != 0) return 0;
    uint64_t n = le32(t + 19), pos = 12 + nl + 23;
    if (n == 0 || n > 4096) return 0;
    for (uint64_t i = 0; i < n; ++i) {
        unsigned char e[16];
        if (c->size - pos < 48 || c->read(c->ctx, pos, e, 16) != VG_OK || le32(e) != i + 1 || le32(e + 8) != 0x00011B01u) return 0;
        uint64_t sz = le32(e + 4);
        if (sz < 40 || sz > c->size - pos - 8) return 0;
        uint64_t at = pos + 48, an = sz - 40;
        unsigned char m[4] = { 0 };
        if (an >= 4 && c->read(c->ctx, at, m, 4) != VG_OK) return 0;
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%llu.%s", (unsigned long long)(i + 1), memcmp(m, "OggS", 4) == 0 ? "ogg" : "raw");
        if (ents_add(l, nm, (size_t)k, at, an)) return 0;
        pos += 8 + sz;
    }
    return pos == c->size;
}

LISTED(acbao, "ACBAO", "acbao", "an Assassin's Creed sound object (\"BAO_\" name, a stream count, numbered streams to the end)", acbao_walk,
       "Assassin's Creed sound object (a FORGEDB member: a BAO header, then numbered streams of Ogg Vorbis audio, one per language)")

/* ---- T3CSC -------------------------------------------------------------------------------------------------------- */

#define CSC_CHUNK 65536u

static uint32_t ogg_crc(const unsigned char *p, size_t n)
{
    uint32_t c = 0;
    for (size_t i = 0; i < n; ++i) {
        c ^= (uint32_t)p[i] << 24;
        for (int k = 0; k < 8; ++k) c = c & 0x80000000u ? c << 1 ^ 0x04C11DB7u : c << 1;
    }
    return c;
}

/* an Ogg page at `at`: its length (header, segment table and body), or 0 when there is none there. head: its 27 bytes */
static uint64_t ogg_page(const vg_reader *c, uint64_t at, unsigned char *head)
{
    unsigned char seg[255];
    if (c->size - at < 27 || c->read(c->ctx, at, head, 27) != VG_OK || memcmp(head, "OggS", 4) != 0 || head[4] != 0) return 0;
    unsigned ns = head[26];
    if (c->size - at - 27 < ns || (ns && c->read(c->ctx, at + 27, seg, ns) != VG_OK)) return 0;
    uint64_t body = 0;
    for (unsigned i = 0; i < ns; ++i) body += seg[i];
    if (c->size - at - 27 - ns < body) return 0;
    return 27 + ns + body;
}

/* whether a first Ogg page with a right CRC starts at `at` */
static int ogg_first_page(const vg_reader *c, uint64_t at)
{
    unsigned char head[27];
    uint64_t n = ogg_page(c, at, head);
    if (!n || !(head[5] & 2)) return 0;
    unsigned char *pg = malloc((size_t)n);
    int ok = pg && c->read(c->ctx, at, pg, (size_t)n) == VG_OK;
    if (ok) {
        uint32_t want = le32(pg + 22);
        memset(pg + 22, 0, 4);
        ok = ogg_crc(pg, (size_t)n) == want;
    }
    free(pg);
    return ok;
}

static int wav_at(const vg_reader *c, uint64_t at)
{
    unsigned char h[16];
    return c->size - at >= 16 && c->read(c->ctx, at, h, 16) == VG_OK && memcmp(h, "RIFF", 4) == 0 && memcmp(h + 8, "WAVEfmt ", 8) == 0;
}

/* the next sound at or after `at` (c->size: none) */
static uint64_t csc_next_sound(const vg_reader *c, uint64_t at)
{
    unsigned char *b = malloc(CSC_CHUNK);
    uint64_t found = c->size;
    if (!b) return c->size;   /* (the walk then fails to reach the sounds' end and refuses) */
    while (at < c->size && found == c->size) {
        size_t n = c->size - at < CSC_CHUNK ? (size_t)(c->size - at) : CSC_CHUNK;
        if (c->read(c->ctx, at, b, n) != VG_OK) break;
        for (size_t i = 0; i + 4 <= n; ++i) {
            if ((b[i] == 'O' && memcmp(b + i, "OggS", 4) == 0 && ogg_first_page(c, at + i)) ||
                (b[i] == 'R' && memcmp(b + i, "RIFF", 4) == 0 && wav_at(c, at + i))) { found = at + i; break; }
        }
        if (n < 4) break;
        at += n - 3;
        if (n < CSC_CHUNK) break;
    }
    free(b);
    return found;
}

static int t3csc_walk(const vg_reader *c, ents *l)
{
    unsigned char h4[4];
    if (c->size < 16 || c->read(c->ctx, 0, h4, 4) != VG_OK) return 0;
    if (memcmp(h4, "OggS", 4) != 0 && memcmp(h4, "RIFF", 4) != 0 && memcmp(h4, "\x0D\x00\x05\x00", 4) != 0) return 0;
    uint64_t pos = csc_next_sound(c, 0);
    if (pos >= c->size) return 0;
    int schema = pos > 0, lips = 0;
    size_t i = 0;
    while (pos < c->size) {
        char nm[24];
        uint64_t at = pos, n;
        const char *ext;
        if (wav_at(c, pos)) {
            unsigned char h[8];
            if (c->read(c->ctx, pos, h, 8) != VG_OK || le32(h + 4) > c->size - pos - 8) return 0;
            n = 8 + (uint64_t)le32(h + 4);
            ext = "wav";
        } else {
            unsigned char head[27], serial[4];
            uint64_t p = pos, k;
            if (!(k = ogg_page(c, p, head)) || !(head[5] & 2)) return 0;
            memcpy(serial, head + 14, 4);
            for (;;) {
                p += k;
                if (head[5] & 4) break;
                if (!(k = ogg_page(c, p, head)) || memcmp(head + 14, serial, 4) != 0 || (head[5] & 2)) return 0;
            }
            n = p - pos;
            ext = "ogg";
        }
        int kk = snprintf(nm, sizeof nm, "%05zu.%s", i, ext);
        if (ents_add(l, nm, (size_t)kk, at, n)) return 0;
        pos += n;
        unsigned char lh[2];
        if (pos < c->size && c->read(c->ctx, pos, lh, 1) == VG_OK && lh[0] == 1) {
            /* a lip sync block: 01, a name length, the name ending in NUL, up to the next sound */
            unsigned char nmb[256];
            if (c->size - pos < 2 || c->read(c->ctx, pos, lh, 2) != VG_OK || lh[1] < 2 || c->size - pos - 2 < lh[1] ||
                c->read(c->ctx, pos + 2, nmb, lh[1]) != VG_OK || nmb[lh[1] - 1] != 0) return 0;
            uint64_t next = csc_next_sound(c, pos + 2 + lh[1]);
            kk = snprintf(nm, sizeof nm, "%05zu.lip", i);
            if (ents_add(l, nm, (size_t)kk, pos, next - pos)) return 0;
            pos = next;
            lips = 1;
        }
        if (++i > VG_MAX_MEMBERS / 2) return 0;
    }
    return pos == c->size && (schema || lips || i >= 2);
}

LISTED(t3csc, "T3CSC", "t3csc", "a Thief: Deadly Shadows .csc (a schema, then RIFF WAVE and Ogg sounds with lip blocks back to back to the end)", t3csc_walk,
       "Thief: Deadly Shadows sound schema (.csc): the sounds (RIFF WAVE, Ogg Vorbis) and their lip sync blocks after the schema")

/* ---- COCXBD ------------------------------------------------------------------------------------------------------- */

static int cocxbd_walk(const vg_reader *c, ents *l)
{
    uint64_t pos = 0;
    for (size_t i = 0; i < 65536; ++i) {
        unsigned char r[18];
        if (c->size - pos < 18 || c->read(c->ctx, pos, r, 18) != VG_OK) break;
        uint64_t sz = le32(r + 10);
        int fmt_ok = 1;
        for (int k = 2; k < 6; ++k) if (!((r[k] >= '0' && r[k] <= '9') || (r[k] >= 'A' && r[k] <= 'Z'))) fmt_ok = 0;
        if ((size_t)(r[0] | r[1] << 8) != i || !fmt_ok || memcmp(r + 14, "DDS ", 4) != 0 || sz < 4 || sz > c->size - pos - 14) break;
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%03zu.dds", i);
        if (ents_add(l, nm, (size_t)k, pos + 14, sz)) return 0;
        pos += 14 + sz;
    }
    return l->n > 0;
}

LISTED(cocxbd, "COCXBD", "cocxbd", "a Call of Cthulhu .pc.xbd (texture records with whole DDS files from 0, then the level data)", cocxbd_walk,
       "Call of Cthulhu: Dark Corners of the Earth PC level resources (.pc.xbd): its DDS textures; the level data stays")

/* ---- BFSAR, BFGRP, BFWAR ------------------------------------------------------------------------------------------ */

typedef struct nw { const vg_reader *c; int be; uint64_t at[16], n[16]; unsigned type[16], nb; } nw;

static uint32_t nw32(const nw *f, const unsigned char *p) { return f->be ? be32(p) : le32(p); }
static unsigned nw16(const nw *f, const unsigned char *p) { return f->be ? be16(p) : (unsigned)(p[0] | p[1] << 8); }

static int nw_head(nw *f, const vg_reader *c, const char *magic)
{
    unsigned char h[20 + 12 * 16];
    memset(f, 0, sizeof *f);
    f->c = c;
    if (c->size < 20 || c->read(c->ctx, 0, h, 20) != VG_OK || memcmp(h, magic, 4) != 0) return 0;
    if (h[4] == 0xFE && h[5] == 0xFF) f->be = 1;
    else if (!(h[4] == 0xFF && h[5] == 0xFE)) return 0;
    f->nb = nw16(f, h + 16);
    if (nw32(f, h + 12) != c->size || f->nb == 0 || f->nb > 16 || c->size < 20 + 12 * (uint64_t)f->nb ||
        c->read(c->ctx, 20, h + 20, 12 * f->nb) != VG_OK) return 0;
    for (unsigned i = 0; i < f->nb; ++i) {
        const unsigned char *b = h + 20 + 12 * i;
        f->type[i] = nw16(f, b);
        f->at[i] = nw32(f, b + 4);
        f->n[i] = nw32(f, b + 8);
        if (f->at[i] > c->size || f->n[i] > c->size - f->at[i] || f->n[i] < 8) return 0;
    }
    return 1;
}

/* the block of a type: its index, or -1 */
static int nw_block(const nw *f, unsigned type)
{
    for (unsigned i = 0; i < f->nb; ++i) if (f->type[i] == type) return (int)i;
    return -1;
}

/* reads n bytes at `at` inside block b (relative to the block's start): 0 when they are not all inside it */
static int nw_read(const nw *f, int b, uint64_t at, unsigned char *p, size_t n)
{
    return b >= 0 && at <= f->n[b] && n <= f->n[b] - at && f->c->read(f->c->ctx, f->at[b] + at, p, n) == VG_OK;
}

static const char *nw_kind(const vg_reader *c, uint64_t at, uint64_t n)
{
    static const char *const mag[][2] = { { "FSEQ", "bfseq" }, { "FBNK", "bfbnk" }, { "FWAR", "bfwar" }, { "FWSD", "bfwsd" },
                                          { "FGRP", "bfgrp" }, { "FSTM", "bfstm" }, { "FWAV", "bfwav" }, { "FSAR", "bfsar" } };
    unsigned char m[4];
    if (n < 4 || c->read(c->ctx, at, m, 4) != VG_OK) return "bin";
    for (size_t i = 0; i < sizeof mag / sizeof mag[0]; ++i) if (memcmp(m, mag[i][0], 4) == 0) return mag[i][1];
    return "bin";
}

/* a file at offset `off` (from the FILE block's body) of n bytes: adds it as a member named <num>.<kind>; 0: not inside */
static int nw_file(const nw *f, int fb, uint32_t off, uint32_t n, unsigned long num, ents *l)
{
    if (fb < 0 || f->n[fb] < 8 || (uint64_t)off > f->n[fb] - 8 || (uint64_t)n > f->n[fb] - 8 - off) return 0;
    uint64_t at = f->at[fb] + 8 + off, room = f->n[fb] - 8 - off;
    unsigned char h[16];
    if (n >= 16 && f->c->read(f->c->ctx, at, h, 16) == VG_OK && h[0] == 'F' && ((h[4] == 0xFF && h[5] == 0xFE) || (h[4] == 0xFE && h[5] == 0xFF))) {
        /* an NW4F file whose own size is larger than the table says (Switch's controller.bfsar states its first group 4
           bytes short): the member is the whole file, as its header states, when that is inside the FILE block */
        uint64_t own = h[4] == 0xFE ? be32(h + 12) : le32(h + 12);
        if (own > n && own <= room) n = (uint32_t)own;
    }
    char nm[32];
    int k = snprintf(nm, sizeof nm, "%04lu.%s", num, nw_kind(f->c, at, n));
    return ents_add(l, nm, (size_t)k, at, n) == 0;
}

static int bfsar_walk(const vg_reader *c, ents *l)
{
    nw f;
    if (!nw_head(&f, c, "FSAR")) return 0;
    int ib = nw_block(&f, 0x2001), fb = nw_block(&f, 0x2002);
    unsigned char r[8 * 8];
    if (ib < 0 || fb < 0 || !nw_read(&f, ib, 8, r, sizeof r)) return 0;
    int64_t tab = -1;
    for (int k = 0; k < 8; ++k) if (nw16(&f, r + 8 * k) == 0x2106) tab = 8 + (int64_t)nw32(&f, r + 8 * k + 4);
    unsigned char h[12];
    if (tab < 0 || !nw_read(&f, ib, (uint64_t)tab, h, 4)) return 0;
    uint32_t n = nw32(&f, h);
    if (n > VG_MAX_MEMBERS || (uint64_t)n * 8 > f.n[ib]) return 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (!nw_read(&f, ib, (uint64_t)tab + 4 + 8 * (uint64_t)i, h, 8)) return 0;
        uint64_t e = (uint64_t)tab + nw32(&f, h + 4);
        if (!nw_read(&f, ib, e, h, 8)) return 0;
        if (nw16(&f, h) != 0x220C) continue;            /* (a file outside the archive) */
        uint64_t loc = e + nw32(&f, h + 4);
        if (!nw_read(&f, ib, loc, h, 12)) return 0;
        uint32_t off = nw32(&f, h + 4), sz = nw32(&f, h + 8);
        if (off == 0xFFFFFFFFu || sz == 0xFFFFFFFFu) continue;   /* (in a group, not in the archive's FILE block) */
        if (!nw_file(&f, fb, off, sz, i, l)) return 0;
    }
    return 1;
}

static int bfgrp_walk(const vg_reader *c, ents *l)
{
    nw f;
    if (!nw_head(&f, c, "FGRP")) return 0;
    int ib = nw_block(&f, 0x7800), fb = nw_block(&f, 0x7801);
    unsigned char h[16];
    if (ib < 0 || fb < 0 || !nw_read(&f, ib, 8, h, 4)) return 0;
    uint32_t n = nw32(&f, h);
    if (n > VG_MAX_MEMBERS || (uint64_t)n * 8 > f.n[ib]) return 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (!nw_read(&f, ib, 12 + 8 * (uint64_t)i, h, 8)) return 0;
        uint64_t e = 8 + (uint64_t)nw32(&f, h + 4);
        if (!nw_read(&f, ib, e, h, 16)) return 0;
        uint32_t id = nw32(&f, h), off = nw32(&f, h + 8), sz = nw32(&f, h + 12);
        if (off == 0xFFFFFFFFu || sz == 0xFFFFFFFFu) continue;   /* (not embedded) */
        if (!nw_file(&f, fb, off, sz, id & 0xFFFFFFu, l)) return 0;
    }
    return 1;
}

static int bfwar_walk(const vg_reader *c, ents *l)
{
    nw f;
    if (!nw_head(&f, c, "FWAR")) return 0;
    int ib = nw_block(&f, 0x6800), fb = nw_block(&f, 0x6801);
    unsigned char h[12];
    if (ib < 0 || fb < 0 || !nw_read(&f, ib, 8, h, 4)) return 0;
    uint32_t n = nw32(&f, h);
    if (n > VG_MAX_MEMBERS || (uint64_t)n * 12 > f.n[ib]) return 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (!nw_read(&f, ib, 12 + 12 * (uint64_t)i, h, 12)) return 0;
        if (!nw_file(&f, fb, nw32(&f, h + 4), nw32(&f, h + 8), i, l)) return 0;
    }
    return 1;
}

LISTED(bfsar, "BFSAR", "bfsar", "a Nintendo sound archive (\"FSAR\": STRG, INFO and FILE blocks)", bfsar_walk,
       "Nintendo NW4F sound archive (.bfsar, Wii U and Switch): the files its INFO block places in its FILE block")
LISTED(bfgrp, "BFGRP", "bfgrp", "a Nintendo sound group (\"FGRP\": INFO and FILE blocks)", bfgrp_walk,
       "Nintendo NW4F sound group (.bfgrp, inside a .bfsar): its embedded files by id")
LISTED(bfwar, "BFWAR", "bfwar", "a Nintendo wave archive (\"FWAR\": INFO and FILE blocks)", bfwar_walk,
       "Nintendo NW4F wave archive (.bfwar): its .bfwav waves")

/* ---- RE2BIN ------------------------------------------------------------------------------------------------------- */

static int re2bin_walk(const vg_reader *c, ents *l)
{
    unsigned char h[4];
    if (c->size < 16 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    uint64_t tn = le32(h);
    if (tn < 64 || tn > 65536 || tn % 4 || tn >= c->size) return 0;
    unsigned char *t = grab(c, 0, tn);
    if (!t) return 0;
    size_t n = (size_t)(tn / 4);
    int ok = 1;
    for (size_t i = 0; i < n && ok; ++i) {
        uint64_t at = le32(t + 4 * i);
        if (!at) continue;
        if (at > c->size) { ok = 0; break; }
        uint64_t end = c->size;   /* the next slot's offset (one going down refuses the file below) */
        for (size_t k = i + 1; k < n; ++k) { uint64_t o = le32(t + 4 * k); if (o) { end = o; break; } }
        if (end > c->size || end < at) { ok = 0; break; }
        if (end == at) continue;
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%04zu.bin", i);
        if (ents_add(l, nm, (size_t)k, at, end - at)) ok = 0;
    }
    free(t);
    return ok && l->n >= 2;   /* (slot 0's offset is the table's size: the data starts right after it) */
}

/* (arc-recognise, 12-22) Recognised only when the first entry is one whole re2lz stream as well (re2lz_whole): a table
 * of rising offsets alone took 161 Breath of Fire IV data entries (their own offset tables of models and pictures). All
 * 1,905 entries of the 4 real files are whole streams. What it lists is unchanged, so the version stays. */
static int re2bin_recognise(const vg_reader *c)
{
    ents l;
    memset(&l, 0, sizeof l);
    int ok = re2bin_walk(c, &l);
    if (ok) {
        /* (arc-recmem, 12-23: re2lz_whole's answer measured through a window, the entry never read whole) */
        const uint64_t n = l.e[0].n;
        size_t dn = 0;
        ok = n >= 8 && n <= TABLE_MAX
             && re2lz_measure(c, l.e[0].at, n, n < (TABLE_MAX - 4096) / 1100 ? (size_t)n * 1100 + 4096 : TABLE_MAX, &dn) == n && dn > 0;
    }
    ents_free(&l);
    return ok;
}
static int re2bin_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_with(re2bin_walk, "re2bin", "a Resident Evil 2 PC offset-table file (32-bit offsets, the first one the table's size, ascending)", c, fn, user, err, errlen);
}
const vg_plugin vg_plugin_re2bin = { VG_PLUGIN_ABI, "RE2BIN", 1,
                                     "Resident Evil 2 (PC) offset-table file (Common/bin: espdat, itemdata, roomcut): its LZSS-compressed entries",
                                     re2bin_recognise, re2bin_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- arc-small2-b (12-22) ---- */

/* ---- DUNSND, DUNSPK ----------------------------------------------------------------------------------------------- */

/* a Dunia sound object at [at, at + n): 1 and *data (the sound's offset, 0 for a descriptor) when it is one */
static int dun_object(const vg_reader *c, uint64_t at, uint64_t n, uint64_t *data, int *ogg)
{
    unsigned char h[44];
    if (n < 40 || c->read(c->ctx, at, h, 40) != VG_OK || le32(h) != 0x10001F02u || le32(h + 4) != 40 || le32(h + 24) || le32(h + 28) ||
        le32(h + 36) != 2) return 0;
    unsigned cls = h[35];
    if (h[32] || h[33] || h[34] || (cls != 0x10 && cls != 0x20 && cls != 0x30 && cls != 0x50)) return 0;
    *data = 0;
    *ogg = 0;
    if (cls == 0x30 || cls == 0x50) {
        *data = at + 40;
        *ogg = n >= 44 && c->read(c->ctx, at + 40, h + 40, 4) == VG_OK && memcmp(h + 40, "OggS", 4) == 0;
    }
    return 1;
}

static int dunsnd_walk(const vg_reader *c, ents *l)
{
    uint64_t data;
    int ogg;
    if (!dun_object(c, 0, c->size, &data, &ogg) || !data) return 0;
    return ents_add(l, ogg ? "data.ogg" : "data.raw", 8, data, c->size - data) == 0;
}

static int dunspk_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "\x01KPS", 4) != 0) return 0;
    uint64_t n = le32(h + 4);
    if (n > (c->size - 8) / 4) return 0;
    uint64_t pos = 8 + 4 * n;
    for (size_t i = 0; pos < c->size; ++i) {
        if (c->size - pos < 4 || c->read(c->ctx, pos, h, 4) != VG_OK) return 0;
        uint64_t k = le32(h);
        if (k > (c->size - pos - 4) / 4 || c->size - pos - 4 - 4 * k < 4 || c->read(c->ctx, pos + 4 + 4 * k, h, 4) != VG_OK) return 0;
        uint64_t at = pos + 8 + 4 * k, sz = le32(h), data;
        int ogg;
        if (sz > c->size - at || !dun_object(c, at, sz, &data, &ogg)) return 0;
        if (data) {
            char nm[24];
            int m = snprintf(nm, sizeof nm, "%04zu.%s", i, ogg ? "ogg" : "raw");
            if (ents_add(l, nm, (size_t)m, data, at + sz - data)) return 0;
        }
        pos = at + sz;
        pos += (4 - pos % 4) % 4;   /* (the next entry at a multiple of 4) */
        if (pos > c->size) return 0;
    }
    return pos == c->size;
}

LISTED(dunsnd, "DUNSND", "dunsnd", "a Far Cry 2 sound object (021F0010, a 40-byte header of a sound data class, then the sound)", dunsnd_walk,
       "Far Cry 2 (Dunia) sound object: a 40-byte header, then the sound (an Ogg Vorbis file)")
LISTED(dunspk, "DUNSPK", "dunspk", "a Far Cry 2 sound pack (\"\\x01KPS\", ids, then sized sound objects to the end)", dunspk_walk,
       "Far Cry 2 (Dunia) sound pack (\"\\x01KPS\"): its sound objects' Ogg Vorbis files")

/* ---- DUNXBT ------------------------------------------------------------------------------------------------------- */

static int dunxbt_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12], m[4];
    if (c->size < 12 + 128 || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "TBX\0", 4) != 0 || le32(h + 4) != 11) return 0;
    uint64_t hs = le32(h + 8);
    if (hs > 4096 ||   /* (below 12 the DDS magic would have to be the header's own bytes) */
        hs > c->size - 128 || c->read(c->ctx, hs, m, 4) != VG_OK || memcmp(m, "DDS ", 4) != 0) return 0;
    return ents_add(l, "data.dds", 8, hs, c->size - hs) == 0;
}

LISTED(dunxbt, "DUNXBT", "dunxbt", "a Far Cry 2 texture (\"TBX\", version 11, a header, then a DDS file to the end)", dunxbt_walk,
       "Far Cry 2 (Dunia) texture (.xbt, \"TBX\"): its DDS file")

/* ---- arc-small3 (12-22) ---- */

/* ---- PSTRP -------------------------------------------------------------------------------------------------------- */

static uint64_t be64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

static int pstrp_walk(const vg_reader *c, ents *l)
{
    unsigned char h[28];
    if (c->size < 0x60 || c->read(c->ctx, 0, h, 28) != VG_OK || memcmp(h, "\xDC\xA2\x4D\x00", 4) != 0) return 0;
    const uint32_t ver = be32(h + 4), n = be32(h + 16), es = be32(h + 20);
    const uint64_t hs = ver >= 3 ? 0x60 : 0x40;
    if (ver < 1 || ver > 3 || be64(h + 8) != c->size || es != 64 || n == 0 || n > 65536 || hs + 64 * (uint64_t)n > c->size) return 0;
    unsigned char *t = grab(c, hs, 64 * (uint64_t)n);
    if (!t) return 0;
    const uint64_t end = hs + 64 * (uint64_t)n;
    uint64_t *rg = malloc(2 * sizeof *rg * n);
    int ok = rg != NULL;
    for (uint32_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = t + 64 * i;
        size_t k = 0;
        while (k < 32 && e[k]) ++k;
        const uint64_t at = be64(e + 32), sz = be64(e + 40);
        if (k == 0 || k == 32 || at < end || at > c->size || sz > c->size - at) { ok = 0; break; }
        for (size_t j = k; j < 32; ++j) if (e[j]) ok = 0;   /* (a name, then NULs) */
        rg[2 * i] = at; rg[2 * i + 1] = sz;
        if (ok && ents_add(l, e, k, at, sz)) ok = 0;
    }
    /* no two files overlapping (an insertion sort of the ranges: a few dozen in a real one) */
    for (uint32_t i = 1; i < n && ok; ++i) {
        uint64_t a = rg[2 * i], b = rg[2 * i + 1];
        uint32_t j = i;
        while (j > 0 && rg[2 * (j - 1)] > a) { rg[2 * j] = rg[2 * (j - 1)]; rg[2 * j + 1] = rg[2 * (j - 1) + 1]; --j; }
        rg[2 * j] = a; rg[2 * j + 1] = b;
    }
    for (uint32_t i = 1; i < n && ok; ++i)
        if (rg[2 * i] < rg[2 * (i - 1)] + rg[2 * (i - 1) + 1]) ok = 0;
    free(rg);
    free(t);
    return ok;
}

LISTED(pstrp, "PSTRP", "pstrp", "a PlayStation trophy file (DC A2 4D 00, versions 1 to 3, 64-byte named entries inside the file)", pstrp_walk,
       "PlayStation 3 / 4 trophy file (TROPHY.TRP, trophy00.trp: DC A2 4D 00): its named files (SFM, ESFM, PNG)")

/* ---- BLOXXBIN ----------------------------------------------------------------------------------------------------- */

static int bloxx_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 12 || c->read(c->ctx, 0, h, 8) != VG_OK || be32(h) != c->size) return 0;
    const uint64_t n = be32(h + 4);
    if (n == 0 || n > 65536 || 8 + 4 * n > c->size) return 0;
    unsigned char *t = grab(c, 8, 4 * n);
    if (!t) return 0;
    int ok = be32(t) == 8 + 4 * n;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const uint64_t at = be32(t + 4 * i), next = i + 1 < n ? be32(t + 4 * i + 4) : c->size;
        if (next < at || next > c->size) { ok = 0; break; }
        unsigned char m[8] = { 0 };
        const char *ext = "bin";
        if (next - at >= 8 && c->read(c->ctx, at, m, 8) != VG_OK) { ok = 0; break; }
        if (next - at >= 8 && memcmp(m, "\x89PNG\r\n\x1a\n", 8) == 0) ext = "png";
        char nm[24];
        int k = snprintf(nm, sizeof nm, "%03u.%s", (unsigned)i, ext);
        if (ents_add(l, nm, (size_t)k, at, next - at)) ok = 0;
    }
    free(t);
    return ok;
}

LISTED(bloxxbin, "BLOXXBIN", "bloxxbin", "a Tower Bloxx resource .bin (big-endian: the file's size, a count, offsets from the table's end, ascending)", bloxx_walk,
       "Tower Bloxx Deluxe resource .bin (big-endian size, count and offsets): its files (PNG images)")

/* ---- XZWRAP ------------------------------------------------------------------------------------------------------- */

#define XZW_SCAN 4096u

/* the head before an .xz stream that runs to the file's end: its stream header (magic, flags, their CRC-32) at H, 1 to
 * 4095, and its stream footer the file's last 12 bytes (its CRC-32, the index's size, the same flags, "YZ") */
static int xzwrap_walk(const vg_reader *c, ents *l)
{
    unsigned char h[XZW_SCAN + 12], f[12];
    if (c->size < 1 + 12 + 12 || c->read(c->ctx, c->size - 12, f, 12) != VG_OK || f[10] != 'Y' || f[11] != 'Z') return 0;
    if (crc32(0, f + 4, 6) != le32(f)) return 0;
    const size_t hn = c->size - 12 < sizeof h ? (size_t)(c->size - 12) : sizeof h;
    if (c->read(c->ctx, 0, h, hn) != VG_OK) return 0;
    for (size_t at = 1; at < XZW_SCAN && at + 12 <= hn; ++at) {
        if (memcmp(h + at, "\xFD" "7zXZ\0", 6) != 0 || h[at + 6] != 0 || h[at + 7] & 0xF0 || crc32(0, h + at + 6, 2) != le32(h + at + 8)) continue;
        if (f[8] != h[at + 6] || f[9] != h[at + 7]) return 0;
        /* the index (its size in the footer) ends at the footer, inside the stream after its header */
        const uint64_t isz = ((uint64_t)le32(f + 4) + 1) * 4;
        if (isz > c->size - 12 - at - 12) return 0;
        unsigned char ix = 0xFF;
        if (c->read(c->ctx, c->size - 12 - isz, &ix, 1) != VG_OK || ix != 0) return 0;   /* (an index starts with 00) */
        return ents_add(l, "data.xz", 7, at, c->size - at) == 0;
    }
    return 0;
}

LISTED(xzwrap, "XZWRAP", "xzwrap", "a head, then an .xz stream to the end (OpenTTD's \"OTTX\" files)", xzwrap_walk,
       "a head of up to 4095 bytes, then one .xz stream to the end (OpenTTD's \"OTTX\" saves and title game): the stream as data.xz")

/* ---- AOECPN ------------------------------------------------------------------------------------------------------- */

static int aoecpn_walk(const vg_reader *c, ents *l)
{
    unsigned char h[264];
    if (c->size < 264 || c->read(c->ctx, 0, h, 264) != VG_OK || memcmp(h, "1.00", 4) != 0) return 0;
    const uint64_t n = le32(h + 260);
    if (n == 0 || n > 4096 || 264 + 520 * n > c->size) return 0;
    unsigned char *t = grab(c, 264, 520 * n);
    if (!t) return 0;
    const uint64_t end = 264 + 520 * n;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = t + 520 * i;
        const uint64_t sz = le32(e), at = le32(e + 4);
        size_t k = 0;
        while (k < 257 && e[263 + k]) ++k;   /* the file name (the scenario's name before it stays in the container) */
        if (k == 0 || k == 257 || at < end || at > c->size || sz > c->size - at) { ok = 0; break; }
        if (ents_add(l, e + 263, k, at, sz)) ok = 0;
    }
    free(t);
    return ok;
}

LISTED(aoecpn, "AOECPN", "aoecpn", "an Age of Empires II campaign (\"1.00\", a name, a count, 520-byte entries of size, offset and names)", aoecpn_walk,
       "Age of Empires II campaign (.cpn, .cpx: \"1.00\"): its scenarios (.scn, .scx)")

/* ---- arc-small3-b (12-22) ---- */

/* ---- DESCHOG ------------------------------------------------------------------------------------------------------ */

static int deschog_walk(const vg_reader *c, ents *l)
{
    unsigned char h[17];
    if (c->size < 3 + 17 || c->read(c->ctx, 0, h, 3) != VG_OK || memcmp(h, "DHF", 3) != 0) return 0;
    uint64_t pos = 3;
    while (pos < c->size) {
        if (c->size - pos < 17 || c->read(c->ctx, pos, h, 17) != VG_OK) return 0;
        size_t k = 0;
        while (k < 13 && h[k]) {
            if (h[k] < 0x20 || h[k] > 0x7E) return 0;
            ++k;
        }
        const uint64_t sz = le32(h + 13);
        if (k == 0 || k == 13 || sz > c->size - pos - 17) return 0;
        if (ents_add(l, h, k, pos + 17, sz)) return 0;
        pos += 17 + sz;
    }
    return 1;
}

LISTED(deschog, "DESCHOG", "deschog", "a Descent .hog (\"DHF\", then 13-byte names, sizes and the files back to back to the end)", deschog_walk,
       "Descent .hog archive (\"DHF\": DESCENT.HOG, its levels, briefings and pictures), stored files")

/* ---- MJZ ---------------------------------------------------------------------------------------------------------- */

static int mjz_walk(const vg_reader *c, ents *l)
{
    unsigned char h[16];
    if (c->size < 16 || c->read(c->ctx, 0, h, 16) != VG_OK || memcmp(h, "MJZ0", 4) != 0 || le32(h + 4) != 0) return 0;
    const uint64_t n = le32(h + 8);
    if (n == 0 || n > 1000000 || 16 + 144 * n > c->size) return 0;
    unsigned char *t = grab(c, 16, 144 * n);
    if (!t) return 0;
    const uint64_t end = 16 + 144 * n;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = t + 144 * i;
        size_t k = 0;
        while (k < 128 && e[k]) ++k;
        const uint32_t kind = le32(e + 128);
        const uint64_t at = le32(e + 132), sz = le32(e + 136), sz2 = le32(e + 140);
        if (k == 0 || k == 128 || kind > 1) { ok = 0; break; }
        if (kind == 1) { if (at || sz || sz2) ok = 0; continue; }   /* (a folder: implied by the paths) */
        if (sz != sz2 || at < end || at > c->size || sz > c->size - at) { ok = 0; break; }
        if (ents_add(l, e, k, at, sz)) ok = 0;
    }
    free(t);
    return ok;
}

LISTED(mjz, "MJZ", "mjz", "a MumboJumbo .mjz (\"MJZ0\", 144-byte entries of a path, a kind, offset and sizes)", mjz_walk,
       "MumboJumbo .mjz archive (\"MJZ0\": Chainz's data.mjz), stored files")

/* ---- NHPACK ------------------------------------------------------------------------------------------------------- */

static int nhpack_walk(const vg_reader *c, ents *l)
{
    unsigned char h[29];
    if (c->size < 29 + 11 + 15 + 4 + 13 || c->read(c->ctx, 0, h, 29) != VG_OK || memcmp(h, "NovaHackPack", 12) != 0 ||
        memcmp(h + 16, "LumpDataBegin", 13) != 0) return 0;
    const uint64_t d = le32(h + 12);
    unsigned char m[30];
    if (d < 29 + 11 || d > c->size - 15 - 4 - 13 || c->read(c->ctx, d - 11, m, 30) != VG_OK || memcmp(m, "LumpDataEnd", 11) != 0 ||
        memcmp(m + 11, "DictionaryBegin", 15) != 0) return 0;
    const uint64_t n = le32(m + 26);
    unsigned char *t = grab(c, d + 19, c->size - d - 19);
    if (!t) return 0;
    const size_t tn = (size_t)(c->size - d - 19);
    size_t p = 0;
    int ok = n <= VG_MAX_MEMBERS;
    for (uint64_t i = 0; i < n && ok; ++i) {
        if (tn - p < 2) { ok = 0; break; }
        const size_t k = t[p] | (size_t)t[p + 1] << 8;
        if (k == 0 || tn - p - 2 < k + 8) { ok = 0; break; }
        const uint64_t at = le32(t + p + 2 + k), sz = le32(t + p + 6 + k);
        if (at < 29 || at > d - 11 || sz > d - 11 - at || ents_add(l, t + p + 2, k, at, sz)) { ok = 0; break; }
        p += 2 + k + 8;
    }
    if (ok && (tn - p != 13 || memcmp(t + p, "DictionaryEnd", 13) != 0)) ok = 0;
    free(t);
    return ok;
}

LISTED(nhpack, "NHPACK", "nhpack", "a Nova Hack pack (\"NovaHackPack\", the lump data, then a dictionary of names, offsets and sizes)", nhpack_walk,
       "MumboJumbo / Nova Hack .nhp pack (\"NovaHackPack\": Luxor 3's data.nhp), stored files")

/* ---- LHSAD -------------------------------------------------------------------------------------------------------- */

static int lhsad_walk(const vg_reader *c, ents *l)
{
    unsigned char h[36];
    if (c->size < 8 + 36 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "LiOnHeAd", 8) != 0) return 0;
    uint64_t wd = 0, wn = 0, t = 0, tn = 0, pos = 8;
    int nseg = 0;
    while (pos < c->size) {
        if (c->size - pos < 36 || c->read(c->ctx, pos, h, 36) != VG_OK || ++nseg > 64) return 0;
        size_t k = 0;
        while (k < 32 && h[k]) { if (h[k] < 0x20 || h[k] > 0x7E) return 0; ++k; }
        const uint64_t sz = le32(h + 32);
        if (k == 0 || k == 32 || sz > c->size - pos - 36) return 0;
        if (k == 15 && memcmp(h, "LHAudioWaveData", 15) == 0) { wd = pos + 36; wn = sz; }
        if (k == 22 && memcmp(h, "LHAudioBankSampleTable", 22) == 0) { t = pos + 36; tn = sz; }
        pos += 36 + sz;
    }
    if (!wd || !t || tn < 4) return 0;
    unsigned char *tab = grab(c, t, tn);
    if (!tab) return 0;
    const uint64_t n = le32(tab);
    int ok = n >= 1 && tn == 4 + 640 * n;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = tab + 4 + 640 * i;
        size_t k = 0;
        while (k < 256 && e[k]) ++k;
        const uint64_t sz = le32(e + 256 + 12), off = le32(e + 256 + 16);
        if (k == 256 || off > wn || sz > wn - off) { ok = 0; break; }
        /* the name: the sound's path as the tools wrote it ("S:\Black and White\..."), its drive dropped */
        size_t from = k >= 3 && e[1] == ':' && e[2] == '\\' ? 3 : 0;
        char nm[24];
        if (k > from) { if (ents_add(l, e + from, k - from, wd + off, sz)) ok = 0; }
        else { int m = snprintf(nm, sizeof nm, "%04u.wav", (unsigned)i); if (ents_add(l, nm, (size_t)m, wd + off, sz)) ok = 0; }
    }
    free(tab);
    return ok;
}

LISTED(lhsad, "LHSAD", "lhsad", "a Lionhead sound bank (\"LiOnHeAd\" segments: LHAudioWaveData and its sample table of 640-byte entries)", lhsad_walk,
       "Lionhead sound bank (Black & White .sad: \"LiOnHeAd\", named segments): its sounds by their paths")

/* ---- arc-small3-d (12-22) ---- */

/* ---- EBPAK -------------------------------------------------------------------------------------------------------- */

#define EBPAK_MAX 65536u

static int ebpak_walk(const vg_reader *c, ents *l)
{
    unsigned char h[0x50];
    if (c->size < 0x50 || c->read(c->ctx, 0, h, 0x50) != VG_OK || memcmp(h, "EBCDATA1", 8) != 0) return 0;
    const uint64_t rom = le32(h + 8), n = le32(h + 12);
    if (n == 0 || n > EBPAK_MAX) return 0;
    for (int i = 0x10; i < 0x50; ++i) if (!((h[i] >= '0' && h[i] <= '9') || (h[i] >= 'a' && h[i] <= 'f'))) return 0;
    uint64_t pos = 0x50;
    for (uint64_t i = 0; i < n; ++i) {
        unsigned char e[8];
        if (c->size - pos < 8 || c->read(c->ctx, pos, e, 8) != VG_OK) return 0;
        const uint64_t at = le32(e), sz = le32(e + 4);
        if (at > rom || sz > rom - at || sz > c->size - pos - 8) return 0;
        char nm[24];
        const int k = snprintf(nm, sizeof nm, "%06llX.bin", (unsigned long long)at);
        if (ents_add(l, nm, (size_t)k, pos + 8, sz)) return 0;
        pos += 8 + sz;
    }
    return pos == c->size;
}

LISTED(ebpak, "EBPAK", "ebpak", "a Phase Distorter asset pack (\"EBCDATA1\", the ROM's size, a count, its SHA-256 in hex, then ranges of the ROM to the end)", ebpak_walk,
       "Phase Distorter .ebpak asset pack (EarthBound, Mother 2): the ROM ranges it holds, each by its ROM offset")

/* ---- arc-small5 (12-22) ---- */

/* ---- T17DIR ------------------------------------------------------------------------------------------------------- */

#define T17_HEADS 1024u
#define T17_TABLE (4u + 4u * T17_HEADS)

static int t17dir_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12];
    if (c->size < 12 + T17_TABLE || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "DIR\x1a", 4) != 0) return 0;
    const uint64_t size = le32(h + 4), at = le32(h + 8);
    if (size != c->size || at < 12 || at > size || size - at < T17_TABLE) return 0;
    const uint64_t dn = size - at;
    unsigned char *d = grab(c, at, dn), *met = calloc((size_t)(dn / 4 + 1), 1);
    int ok = d && met;
    uint64_t seen = 0, max = (dn - T17_TABLE) / 13;
    for (uint32_t b = 0; b < T17_HEADS && ok; ++b) {
        uint64_t e = le32(d + 4 + 4 * b);
        while (e && ok) {
            /* an entry: on a 4-byte boundary past the bucket table, met once, with room for its 12 bytes and a name */
            if (e < T17_TABLE || e % 4 || e > dn - 13 || met[e / 4] || ++seen > max) { ok = 0; break; }
            met[e / 4] = 1;
            const unsigned char *p = d + e, *nm = p + 12, *z = memchr(nm, 0, (size_t)(dn - e - 12));
            const uint64_t off = le32(p + 4), sz = le32(p + 8);
            if (!z || z == nm || off < 12 || off > at || sz > at - off || ents_add(l, nm, (size_t)(z - nm), off, sz)) { ok = 0; break; }
            e = le32(p);
        }
    }
    free(d);
    free(met);
    return ok && seen > 0;
}

LISTED(t17dir, "T17DIR", "t17dir", "a Team17 DIR archive (\"DIR\\x1a\", its size, the directory's offset; the files; 1,024 hash buckets of named entries)", t17dir_walk,
       "Team17 DIR archive (Worms Armageddon's .dir: sprites, images, palettes, level graphics), stored files")

/* ---- ELFGFX 2 ----------------------------------------------------------------------------------------------------- */

/* a 256-byte field holding a decimal size (1 to 12 digits, then NULs or anything after the first NUL): its value, or -1 */
static int64_t gfx_size(const unsigned char *f)
{
    size_t k = field_len(f);
    if (k == 0 || k > 12) return -1;
    int64_t v = 0;
    for (size_t i = 0; i < k; ++i) {
        if (f[i] < '0' || f[i] > '9') return -1;
        v = v * 10 + (f[i] - '0');
    }
    return v;
}

static int gfx2_records(const vg_reader *c, ents *l)
{
    unsigned char f[768];
    uint64_t pos = 0, recs = 0;
    for (;;) {
        if (c->size - pos < 256 || c->read(c->ctx, pos, f, 256) != VG_OK) return 0;
        size_t k = field_len(f);
        if (k == sizeof GFX_END - 1 && memcmp(f, GFX_END, k) == 0) return pos + 256 == c->size && recs > 0;
        if (k == 0 || c->size - pos < 768 || c->read(c->ctx, pos, f, 768) != VG_OK) return 0;
        recs++;
        int64_t sz = gfx_size(f + 512);
        if (sz < 0) { pos += 512; continue; }                /* a bare record: a name and an empty field, no data */
        uint64_t at = pos + 768;
        if ((uint64_t)sz > c->size - at) return 0;
        if (ents_add(l, f, k, at, (uint64_t)sz)) return 0;
        at += (uint64_t)sz;
        size_t ak = field_len(f + 256);
        if (ak) {                                            /* its alpha image: a size field, the bytes */
            unsigned char g[256];
            if (c->size - at < 256 || c->read(c->ctx, at, g, 256) != VG_OK) return 0;
            int64_t s2 = gfx_size(g);
            if (s2 < 0 || (uint64_t)s2 > c->size - at - 256) return 0;
            if (ents_add(l, f + 256, ak, at + 256, (uint64_t)s2)) return 0;
            at += 256 + (uint64_t)s2;
        }
        if (c->size - at < 256) return 0;
        pos = at + 256;                                      /* (the short name) */
    }
}

static int gfx2_walk(const vg_reader *c, ents *l)
{
    if (gfx2_records(c, l)) return 1;
    ents_free(l);
    return gfx_index(c, l);
}

static int elfgfx2_recognise(const vg_reader *c) { return recognise_with(gfx2_walk, c); }
static int elfgfx2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_with(gfx2_walk, "elfgfx", "an Elf Bowling .gfx (256-byte path, alpha path, size and name fields; or a tagged index)", c, fn, user, err, errlen);
}
const vg_plugin vg_plugin_elfgfx2 = { VG_PLUGIN_ABI, "ELFGFX", 2,
    "Elf Bowling .gfx archive (records with their alpha images and bare names; or comic.gfx's tagged index)",
    elfgfx2_recognise, elfgfx2_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- C2TWT -------------------------------------------------------------------------------------------------------- */

#define TWT_MAX 65536u

static int twt_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 64 || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    const uint64_t size = le32(h), n = le32(h + 4);
    if (size != c->size || n == 0 || n > TWT_MAX || 8 + 56 * n > size) return 0;
    unsigned char *t = grab(c, 8, 56 * n);
    if (!t) return 0;
    uint64_t pos = 8 + 56 * n;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = t + 56 * i, *z = memchr(e + 4, 0, 52);
        const uint64_t sz = le32(e);
        if (!z || z == e + 4 || ents_add(l, e + 4, (size_t)(z - (e + 4)), pos, sz)) { ok = 0; break; }
        pos += sz;                                        /* (64-bit: never wraps) */
        if (i + 1 < n) pos = (pos + 3) & ~(uint64_t)3;   /* each file after another on a 4-byte boundary */
        if (pos > size) ok = 0;                           /* a file past the end */
    }
    free(t);
    return ok && (pos == size || ((pos + 3) & ~(uint64_t)3) == size);   /* the last one padded or not */
}

LISTED(c2twt, "C2TWT", "c2twt", "a Carmageddon 2 .twt (its size, a count, then 32-bit sizes and 52-byte names; the files on 4-byte boundaries)", twt_walk,
       "Carmageddon 2 .twt archive (sizes and 52-byte names; the files stored, 4-byte aligned)")

/* ---- JADEBF ------------------------------------------------------------------------------------------------------- */

#define JBF_MAX 300000u     /* entries of the table (176 bytes each: within TABLE_MAX) */
#define JBF_DEPTH 256u      /* folders above a file */

static int jadebf_walk(const vg_reader *c, ents *l)
{
    unsigned char h[0x44];
    if (c->size < 0x44 || c->read(c->ctx, 0, h, 0x44) != VG_OK || memcmp(h, "BIG\0", 4) != 0) return 0;
    const uint64_t nf = le32(h + 8), nd = le32(h + 12), max = le32(h + 0x20);
    if (le32(h + 0x24) != 1 || le32(h + 0x2C) != nf || le32(h + 0x30) != nd || le32(h + 0x34) != 0x44 ||
        le32(h + 0x38) != 0xFFFFFFFFu || le32(h + 0x3C) != 0 || (uint64_t)le32(h + 0x40) + 1 != max)
        return 0;
    if (nf == 0 || max > JBF_MAX || nf > max || nd > max || 0x44 + 176 * max > c->size) return 0;
    unsigned char *t = grab(c, 0x44, 176 * max);
    char *path = malloc(VG_MAX_PATH + 1);
    uint32_t *up = malloc(sizeof *up * JBF_DEPTH);
    int ok = t && path && up;
    const unsigned char *pairs = t, *fi = t ? t + 8 * max : NULL, *di = t ? t + 92 * max : NULL;
    const uint64_t data0 = 0x44 + 176 * max;
    for (uint64_t k = 0; k < nd && ok; ++k) {
        uint32_t par = le32(di + 84 * k + 16);
        if (par != 0xFFFFFFFFu && par >= nd) ok = 0;
    }
    for (uint64_t k = 0; k < nf && ok; ++k) {
        const uint64_t off = le32(pairs + 8 * k), sz = le32(fi + 84 * k);
        uint32_t d = le32(fi + 84 * k + 12);
        unsigned char w[4];
        if (off < data0 || off > c->size - 4 || sz > c->size - off - 4 || d >= nd ||
            c->read(c->ctx, off, w, 4) != VG_OK || le32(w) != sz) { ok = 0; break; }
        /* the path: its folders' names from the top, then its own (each up to its NUL, at most 64 bytes) */
        unsigned depth = 0;
        for (uint32_t x = d; x != 0xFFFFFFFFu; x = le32(di + 84 * (uint64_t)x + 16)) {
            if (depth == JBF_DEPTH) { ok = 0; break; }
            up[depth++] = x;
        }
        size_t pn = 0;
        for (unsigned i = depth; i-- > 0 && ok;) {
            const unsigned char *nm = di + 84 * (uint64_t)up[i] + 20, *z = memchr(nm, 0, 64);
            size_t k2 = z ? (size_t)(z - nm) : 64;
            if (pn + k2 + 1 > VG_MAX_PATH) { ok = 0; break; }
            memcpy(path + pn, nm, k2);
            pn += k2;
            path[pn++] = '/';
        }
        const unsigned char *nm = fi + 84 * k + 20, *z = memchr(nm, 0, 64);
        size_t k2 = z ? (size_t)(z - nm) : 64;
        if (!ok || k2 == 0 || pn + k2 > VG_MAX_PATH) { ok = 0; break; }
        memcpy(path + pn, nm, k2);
        pn += k2;
        if (ents_add(l, path, pn, off + 4, sz)) ok = 0;
    }
    free(t); free(path); free(up);
    return ok;
}

LISTED(jadebf, "JADEBF", "jadebf", "a Jade engine BigFile (\"BIG\\0\" with one file table: offsets and keys, file and folder records)", jadebf_walk,
       "Ubisoft Jade engine BigFile (Beyond Good & Evil's sally_clean.bf): its files by their folder paths, stored")

/* ---- arc-small5-c (12-22) ---- */

/* ---- JAUDIOAA ----------------------------------------------------------------------------------------------------- */

#define JAA_MAX 4096u

static int jaa_walk(const vg_reader *c, ents *l)
{
    unsigned char h[16];
    if (c->size < 8 || c->read(c->ctx, 0, h, 4) != VG_OK || memcmp(h, "AA_<", 4) != 0) return 0;
    uint64_t p = 4, parts = 0, nws = 0;
    uint64_t nbnk[2] = { 0, 0 };
    for (;;) {
        if (c->size - p < 4 || c->read(c->ctx, p, h, 4) != VG_OK) return 0;
        if (!memcmp(h, ">_AA", 4)) break;
        if (++parts > JAA_MAX) return 0;
        size_t hn = !memcmp(h, "ws  ", 4) ? 16 : !memcmp(h, "bfca", 4) ? 8 : 12;
        if (c->size - p < hn || c->read(c->ctx, p, h, hn) != VG_OK) return 0;
        uint64_t at, n;
        char nm[40];
        unsigned char m[8];
        if (!memcmp(h, "bst ", 4) || !memcmp(h, "bstn", 4) || !memcmp(h, "bsc ", 4)) {
            at = be32(h + 4);
            n = (uint64_t)be32(h + 8) - at;                  /* (an end before the start wraps: refused below) */
            snprintf(nm, sizeof nm, "%s.%s", !memcmp(h, "bst ", 4) ? "sound_table" : !memcmp(h, "bstn", 4) ? "sound_names" : "sequences", !memcmp(h, "bsc ", 4) ? "bsc" : !memcmp(h, "bstn", 4) ? "bstn" : "bst");
        } else if (!memcmp(h, "ws  ", 4) || !memcmp(h, "bnk ", 4) || !memcmp(h, "bfca", 4)) {
            at = be32(h + (!memcmp(h, "bfca", 4) ? 4 : 8));
            const char *want = !memcmp(h, "ws  ", 4) ? "WSYS" : !memcmp(h, "bnk ", 4) ? "IBNK" : "RARC";
            if (at > c->size - 8 || c->read(c->ctx, at, m, 8) != VG_OK || memcmp(m, want, 4)) return 0;
            n = be32(m + 4);
            if (!memcmp(h, "ws  ", 4)) snprintf(nm, sizeof nm, "wave_system_%u.wsys", (unsigned)be32(h + 4)), nws++;
            else if (!memcmp(h, "bnk ", 4)) {
                uint32_t ws = be32(h + 4);
                snprintf(nm, sizeof nm, "bank_%u_%llu.bnk", (unsigned)ws, (unsigned long long)(ws < 2 ? nbnk[ws]++ : parts));
            } else snprintf(nm, sizeof nm, "fx.arc");
        } else return 0;
        if (at > c->size || n > c->size - at || ents_add(l, nm, strlen(nm), at, n)) return 0;
        p += hn;
    }
    (void)nws;
    return parts > 0;
}

LISTED(jaudioaa, "JAUDIOAA", "jaudioaa", "a JAudio .baa (\"AA_<\", typed parts with their offsets, \">_AA\")", jaa_walk,
       "Nintendo JAudio .baa archive (Twilight Princess's Z2Sound.baa: sound tables, wave systems, banks, sequences)")

/* ---- arc-small5-d (12-22) ---- */

/* ---- ICODFIN ------------------------------------------------------------------------------------------------------ */

#define DFIN_MAX (1u << 20)
#define DFIN_ENT 548u

static int dfin_walk(const vg_reader *c, ents *l)
{
    unsigned char h[16];
    if (c->size < 16 + DFIN_ENT || c->read(c->ctx, 0, h, 16) != VG_OK) return 0;
    for (int i = 8; i < 16; ++i) if (h[i] != 0xDD) return 0;
    const uint64_t n = le32(h);
    if (n > DFIN_MAX || 16 + DFIN_ENT * n > c->size) return 0;   /* (no entries: the walk ends at 16, never the end) */
    unsigned char *t = grab(c, 16, DFIN_ENT * n);
    if (!t) return 0;
    uint64_t pos = 16 + DFIN_ENT * n;
    int ok = 1;
    for (uint64_t i = 0; i < n && ok; ++i) {
        const unsigned char *e = t + DFIN_ENT * i, *nm = e + 16, *z = memchr(nm, 0, DFIN_ENT - 16);
        const uint64_t sz = le32(e + 12);
        if (!z || z == nm || ents_add(l, nm, (size_t)(z - nm), pos, sz)) { ok = 0; break; }
        pos += sz;                                   /* (64-bit: never wraps; a file past the end fails the end check) */
    }
    free(t);
    return ok && pos == c->size;
}

LISTED(icodfin, "ICODFIN", "icodfin", "an ICO .DF archive (a count, a word, eight 0xDD bytes, 548-byte named entries, the files to the end)", dfin_walk,
       "ICO (PS2) .DF archive (the inflated files of DATA.DF: models, TIM2 textures, motions, sounds by path), stored files")
