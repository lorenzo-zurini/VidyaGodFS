// delta3.h - the gen 10 delta, version 3 (spec: ~/Storage/tmp/gen10/SPEC_DELTA3.md, to become MetaPackageFormat 26).
//
// A delta makes one node's anchor from one base's anchor and its own new bytes. <name>.vgtz, a zip of stored members:
//   RECORD.txt.zst  (canonical) how each new or changed entry is made: pieces of `new`, of the base (/path), of this
//                   node's own anchor (./path), or a container closed from entries of this node's anchor by whatever
//                   provides the capability its line names (decision 33: a delta never names a plugin)
//   NEW.zst         (canonical) the new bytes, seekable zstd, 256 KiB frames
//   WHERE.txt.zst   (derived) every entry's final pieces: bytes of a node's NEW or of a plain file; frame 0 the header,
//                   then 512 entries a frame; the files the node lists first, in path order
//   MAP.txt.zst     (derived) the node's resolved files, each the entry of the node that last wrote it; frame 0 the
//                   header, then this delta's own leaves, 16 a frame
// Text is tab-separated lines. Nothing here trusts what it reads: a delta comes from a peer, and nothing it holds may
// throw, loop or reach outside its package folder.
#ifndef VGFS_DELTA3_H
#define VGFS_DELTA3_H

#include "bytesource.h"

#include <cstdint>
#include <array>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <unordered_map>
#include <vector>

namespace delta3 {

constexpr const char *kRecord = "RECORD.txt.zst", *kNew = "NEW.zst", *kWhere = "WHERE.txt.zst", *kMap = "MAP.txt.zst";
// A delta over a file (a disc image, an archive) also holds PIECES.txt.zst (canonical): the SHA-256 of each 256 KiB piece
// of that file, in hex, a line each, kPiecesPerFrame a frame after a head frame "VGPIECES 3 / file <CID> <size>". The
// file is found in the folder by its size and known by its pieces, whatever its name; every piece a read touches is
// checked once. (That the pieces fold to the CID is the builder's proof: this library has no CID of its own.)
constexpr const char *kPieces = "PIECES.txt.zst";
constexpr uint64_t kPieceBytes = 262144, kPiecesPerFrame = 4096;
constexpr uint32_t kWhereLines = 512, kLeavesPerFrame = 16, kLeafMod = 64, kNewFrame = 262144;
constexpr uint32_t kMaxWhereFrame = 64u << 20, kMaxMapFrame = 16u << 20;   // the most a frame of a text member decompresses to
// What a reader spends, whatever a delta says: the pieces and inputs one read may go through (kMaxWork), a container's
// inputs (kMaxInputs), how deep records nest (kMaxRecordDepth: a file changed in each of that many versions) on a stack
// of kRecordStack bytes, and the located frames it keeps decoded, all deltas together (kFrameKeep).
constexpr uint64_t kMaxWork = 64u << 20, kMaxInputs = 64, kMaxRecordDepth = 100000, kRecordStack = 512ull << 20, kFrameKeep = 64ull << 20;
// The deltas a reader keeps open, and what their tables may weigh together, before the ones asked for longest ago go.
constexpr uint64_t kOpenKeep = 2048, kTableKeep = 128ull << 20;
// The parts one entry of a flattened version may be in (the worst file of Minecraft's deepest version: 25,441). A
// safety bound against a hostile delta, to raise if a real package nears it. (4 million until 26 December: Frostpunk's
// textures-s3.dat, changed in 35 versions, passed it.)
constexpr uint64_t kMaxFlatParts = 1u << 24;
constexpr uint64_t kMaxPath = 4096, kMaxEntries = 1u << 24, kMaxSources = 1u << 20, kMaxLeaves = 1u << 20, kMaxPieces = 1u << 24, kMaxText = 4ull << 30;   // (a record's text; 1 GiB until 28 December: BioShock Infinite's first version of depot 8877, 2.8 million members, is over it. 256 MiB until 25 December: Deus Ex Revision, 1.4 million members, is 290 MB. USER: raise it; a file's pieces 1 million until 26 December: Oblivion.esm is 1.17 million records)

// ---- the parts of a line
struct Piece
{
    enum Kind : uint8_t { New, Zero, Base, Own, Source, Entry } k = New;
    std::string path;            // Base, Own: the anchor path
    uint32_t n = 0;              // Source, Entry: the source's number
    uint64_t i = 0;              // Entry: the entry's number in that source's delta
    uint64_t a = 0, b = 0;       // bytes a up to b
};
struct Ref { std::string path; uint32_t n = 0; uint64_t i = 0; };   // a plugin's input: a path (record) or n:i (where)
struct Made
{
    std::vector<Piece> pieces;   // (enc empty)
    std::string enc;             // a container closed from its content, its record, its sides, by whatever provides
                                 // this capability ("<ENC>/<layout>": what the record is; decision 33)
    std::vector<Ref> args;
    uint64_t encSize = 0;        // (a record's closing line) the container's size: a reader lists it without closing it
};
struct Entry
{
    std::string path;
    bool listed = true;          // the node lists it: its size and CID are the node's
    uint64_t size = 0;
    std::string cid;             // (not listed)
    uint8_t kind = 0;            // 0 an entry made of pieces or closed; 1 a folder; 2 a link (target); 3 gone: the base
                                 // had it, the node does not
    std::string target;          // (2)
    Made m;
};

// ---- RECORD
struct Record
{
    std::string node;
    char base = 0;               // 0 none (a root), 'n' a node, 'f' a file of the package folder
    std::string baseCid;         // (named by what it is, never by a file holding it: decisions 30 and 32)
    uint64_t baseSize = 0;       // ('f')
    bool plain = false;          // the node and every node under it hold nothing but LABEL, TAKE and FILES: the records
                                 // down its chain are then the whole version (its files, folders and links)
    std::vector<std::string> roots;   // (plain) the roots its files are under, in the order they first name them
    std::unordered_map<std::string, size_t> at;   // (a reader's: each entry's place in entries, by its path)
    std::vector<Entry> entries;  // in path order
};
std::string RecordText(const Record &R);
// A record written an entry at a time (a builder's: a version of two million entries is never held as a Record): its
// head (R's entries are not read), then AppendEntry for each entry, in path order. The same bytes as RecordText.
std::string RecordHead(const Record &R);
void AppendEntry(std::string &Text, const Entry &E);
bool ParseRecord(const std::string &Text, Record &Out, std::string &Err);
// A record's head alone (its node, what it starts from, plain, roots): Text may be the record's first bytes, as long as
// they reach the empty line that ends the head. *Body: where the entries start.
bool ParseHead(const std::string &Text, Record &Out, size_t &Body, std::string &Err);

std::string EncodePieces(const std::string &FileCid, uint64_t Size, const std::vector<std::array<unsigned char, 32>> &Digests);

// ---- the zip, and the plain members (the builder's; tests)
std::string Compress(const std::string &Text);          // one frame, level 19, content size and checksum
std::string Seekable(const std::vector<std::string> &Frames);   // each compressed alone, then the seek table

// ---- reading
struct Listed
{
    std::string path, target;
    uint8_t kind = 0;
    uint64_t size = 0;
    std::string delta, node;     // (a file) the delta holding its entry, and the node that delta must be of
    uint64_t i = 0;
};
// A node's files from its delta's map. NodeCid: the node the delta must be of ("" to take it as it is).
bool List(const std::string &Delta, const std::string &NodeCid, std::vector<Listed> &Out, std::string &Err);
// Whether a delta carries a map, and of which node.
bool HasMap(const std::string &Delta, std::string *NodeCid = nullptr, bool *Plain = nullptr);
// Whether a file is a version 3 delta (a zip holding a record).
bool IsDelta(const std::string &Path);
// Whether a delta's chain is on this machine: every delta down its bases found by the node its record names, and the
// file the chain starts from, if any, beside them. (No more than that: a delta whose new bytes are missing, or that
// closes a container no plugin of this build provides, passes here and fails where it is read, with a line on stderr.)
bool Readable(const std::string &Delta, const std::string &NodeCid, std::string &Why);
bool Complete(const std::string &Delta, const std::string &NodeCid, std::string &Why);

// An address as a mount serves it (spec 25: the same rule a node's FILES follow): its root, every leading part that holds
// a %variable% (a layer is placed there; "" none), and the path below it with its escapes undone (%23 '#', %3A ':', %25
// '%'). False: an escape that is none.
bool ServedPath(const std::string &Address, std::string &Root, std::string &Rel);
// The roots of a listing, in the order its files (in path order) first name them: a map layer serves one, by number.
std::vector<std::string> Roots(const std::vector<Listed> &L);

// A reader made by std::make_shared (a mount's) is held by every source openByRecord, openFlat, openFlatAt and openListed
// give, for as long as that source is: whoever made the reader may let it go while those sources are still read (a
// mount opens each file on its first read, and the closure that opened it, the last holder of the reader, goes then).
// A reader that no shared_ptr owns (one on the stack) holds nothing of the kind, and must outlive what it gives.
class Reader : public std::enable_shared_from_this<Reader>
{
public:
    // Between reads: lets go of the deltas asked for longest ago, and of their parsed records, past kOpenKeep and
    // kTableKeep. Whoever asks for many deltas' records without reading through them (the proof) calls it per node.
    // (Everything: every delta, whatever the bounds; a test's way to be past them)
    void letGo(bool Everything = false) { std::lock_guard<std::recursive_mutex> G(mu); trim(true, Everything); }
    // What the parsed records it keeps may weigh together (kTableKeep unless said). For a reader that goes down a chain
    // of large records again and again (a proof's walk): a record of a million entries weighs more than kTableKeep
    // alone, and two of them in one chain were each parsed again at every step between them.
    void keepTables(uint64_t Bytes) { std::lock_guard<std::recursive_mutex> G(mu); tableKeep = Bytes; }
    Reader();
    ~Reader();
    // THE WALK: a path of a delta's node read through the records alone, from its delta down its bases to new bytes,
    // only the bytes asked for followed (enter-anywhere; nothing flattened, nothing kept). A source it gives reports a
    // read that fails through lastReadError.
    std::shared_ptr<ByteSource> openByRecord(const std::string &Delta, const std::string &Path, std::string &Err, const std::string &NodeCid = std::string());
    // A storage of a node among the deltas of a folder ("" with Err: none): one this reader has opened, else found by
    // opening the folder's deltas it has not seen.
    std::string storageOf(const std::string &Folder, const std::string &NodeCid, std::string &Err);
    // The file a delta starts from (its record's `base file`), found beside it and checked piece by piece as it is read.
    std::shared_ptr<ByteSource> baseFile(const std::string &Delta, std::string &Err);
    // The piece hashes a delta holds of the file it starts from, with that file's CID and size.
    bool pieces(const std::string &Delta, std::string &FileCid, uint64_t &Size, std::vector<std::array<unsigned char, 32>> &Out, std::string &Err);
    // The parsed record of a delta (the builder's proof and tools).
    std::shared_ptr<const Record> record(const std::string &Delta, std::string &Err);
    struct Opened;
    // THE MAP (decision 39): a version's files flattened at run time, in memory, before anything reads them. The
    // records down the version's chain are read once, bottom to top, each folded into one running map and let go: for
    // every path of the version's anchor, the list of where its bytes finally are (a range of some delta's new bytes,
    // zeros, a range of the file the chain starts from, or a container a plugin closes from lists of its own). A read
    // is then one bisection, at any depth. Nothing of it is stored in a delta or written anywhere. Its size follows
    // the version's fragmentation; the time to make it follows the history under the version.
    struct Flat;
    struct FlatStats { uint64_t records = 0, recordBytes = 0, textBytes = 0, paths = 0, fragments = 0, mapBytes = 0, entries = 0, pieces = 0; double chainS = 0, unzS = 0, indexS = 0, foldS = 0, commitS = 0; };
    // Wanted (may be null): for deltas of the chain, by file path, addresses whose lists are wanted AS THAT NODE HAS THEM
    // (a mount that lays a chain's nodes over one another reads each node's own files: openFlatAt), kept as the fold
    // passes each node, at no other cost.
    using FlatWanted = std::map<std::string, std::vector<std::string>>;
    std::shared_ptr<Flat> flatten(const std::string &Delta, std::string &Err, const std::string &NodeCid = std::string(), FlatStats *Stats = nullptr, const FlatWanted *Wanted = nullptr,
                                  const std::shared_ptr<Flat> &Onto = nullptr);
    // (Onto: the map of the delta's base, made before: only this delta's record is folded, onto a copy of it. What a
    // proof of a whole package uses, parents first: each node costs its own record.)
    // The K-th address wanted of that delta's node, as that node has it (nullptr with Err: the node has no such entry).
    std::shared_ptr<ByteSource> openFlatAt(const std::shared_ptr<Flat> &F, const std::string &Delta, size_t K, std::string &Err);
    // The deltas (by path) whose nodes the fold passed: the chain of the delta flattened, top first.
    std::vector<std::string> flatChain(const std::shared_ptr<Flat> &F);
    // A delta's node and the node it starts from ("" none), from its record's head alone.
    bool headOf(const std::string &Delta, std::string &Node, std::string &BaseNode, std::string &Err);
    // A path of the flattened version (nullptr with Err: the version has no such path). What it gives holds the map,
    // and the reader if a shared_ptr owns it (above); a reader on the stack must outlive it.
    std::shared_ptr<ByteSource> openFlat(const std::shared_ptr<Flat> &F, const std::string &Path, std::string &Err);
    // Only these paths kept (what the version's files are): the rest of what its chain ever made is let go.
    void flatKeep(const std::shared_ptr<Flat> &F, const std::vector<std::string> &Paths);
    // Why the last read through a source openByRecord gave failed ("" none): a walk's errors come when bytes are read.
    std::string lastReadError(ByteSource *Of = nullptr);    // (Of: a source openByRecord gave: that source's own)
    // The flattened version's files, folders and links, in path order (what a record's entries, removals, folders and
    // links add up to down the chain; files under a condition, "%WHEN<i>%/…", are not of it).
    bool flatList(const std::shared_ptr<Flat> &F, std::vector<Listed> &Out, std::string &Err);
    // A delta's record head (its node, base, plain, roots), from its first bytes alone.
    bool head(const std::string &Delta, Record &Out, std::string &Err);
    // The deltas down a delta's chain, top first, from their records' heads: false (Err) when a base has no storage
    // here, or the file the chain starts from is not beside it.
    bool chain(const std::string &Delta, const std::string &NodeCid, std::vector<std::string> &Out, std::string &Err);
    // A file of a listing List gave: read through the map of the delta it was listed from (made once, the last few kept).
    std::shared_ptr<ByteSource> openListed(const Listed &L, std::string &Err);
    // Where a path of the flattened version finally is, part by part: what `build10 delta show --map` prints.
    struct FlatPartInfo { char kind = 'z'; std::string delta, cid; uint64_t off = 0, len = 0; };   // 'z' zeros, 'n' a delta's new bytes, 'f' the file the chain starts from, 'c' a closed container
    bool flatParts(const std::shared_ptr<Flat> &F, const std::string &Path, std::vector<FlatPartInfo> &Out);
    void flatSize(const std::shared_ptr<Flat> &F, uint64_t &Paths, uint64_t &Fragments, uint64_t &Bytes);
    std::shared_ptr<ByteSource> newsOf(const std::string &Delta, std::string &Err);
    std::shared_ptr<ByteSource> fileFor(const std::string &Delta, const std::string &Cid, uint64_t Size, std::string &Err);
    // (the walk's read: bytes [Off, Off+Len) of Path at D into Buf; what a source openByRecord gives calls. That source
    // holds this reader if a shared_ptr owns it (above); a reader on the stack must outlive every source it gives.)
    bool readByRecord(const std::shared_ptr<Opened> &D, const std::string &Path, uint64_t Off, size_t Len, char *Buf, std::string &Err);
private:
    std::shared_ptr<Opened> delta(const std::string &Path, std::string &Err, const std::string &NodeCid);
    struct Folder { std::set<std::string> seen; std::map<std::string, std::vector<std::string>> byNode, byFile; };   // (byFile: the deltas holding a file's pieces)
    std::map<std::string, Folder> folders;   // (a folder's deltas seen, and the node each is a storage of)
    std::shared_ptr<ByteSource> fileOf(const std::shared_ptr<Opened> &D, const std::string &Cid, uint64_t Size, const std::string &Hint, std::string &Err);
    std::shared_ptr<Opened> owner(const std::shared_ptr<Opened> &D, const std::string &Path, std::shared_ptr<const Record> &Rec, uint64_t &Steps, std::string &Err);
    bool sizeByRecord(const std::shared_ptr<Opened> &D, const std::string &Path, uint64_t &N, std::string &Err);
    std::shared_ptr<ByteSource> closedByRecord(const std::shared_ptr<Opened> &At, size_t I, std::string &Err);
    std::shared_ptr<const Record> recordOf(const std::shared_ptr<Opened> &D, std::string &Err);
    std::string lastErr;
    std::vector<std::pair<std::string, std::shared_ptr<Flat>>> listedFlats;   // (openListed: the last maps made)
    void trim(bool Now = false, bool Everything = false);   // (Now: not only every 64th call)
    uint64_t clock = 0, reads = 0, tableKeep = kTableKeep;
    std::recursive_mutex mu;
    std::map<std::string, std::shared_ptr<Opened>> opened;
};

// The same over a reader the caller keeps (a launch asks it of every layer: one reader opens a folder's deltas once,
// a reader a layer opened them once a layer).
bool Complete(Reader &R, const std::string &Delta, const std::string &NodeCid, std::string &Why);

} // namespace delta3

#endif // VGFS_DELTA3_H
