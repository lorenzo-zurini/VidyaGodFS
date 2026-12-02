#ifndef VIDYAGODFS_ZIPLAYER_H
#define VIDYAGODFS_ZIPLAYER_H

#include "bytesource.h"

#include <string>
#include <unordered_map>
#include <set>
#include <memory>
#include <cstdint>
#include <ctime>
#include <atomic>
#include <functional>
#include <mutex>

//One file entry inside a zip layer, captured at index time.
struct ZipEntry {
    std::string name;            // normalized, no leading/trailing '/'
    uint64_t    index = 0;       // zip entry index (index-time only)
    uint64_t    size = 0;        // uncompressed size
    time_t      mtime = 0;
    bool        isDir = false;
    // A Unix symlink entry (S_IFLNK in the central-directory external attrs). Its content IS the link
    // target string, so getattr reports S_IFLNK and readlink reads `size` bytes of content.
    bool        symlink = false;
    // STORED (uncompressed, unencrypted) entries are served zero-copy: their bytes sit contiguously in the
    // archive after their local header, so reads are a direct ByteSource::pread (no decompression, no
    // materialization). Where the bytes start is read from that header when the entry is first used
    // (ZipDataOffset), not when the archive is indexed: a mount reads the central directory only — one read per
    // member was minutes on a disk that seeks, for an archive of thousands (or a delta's view of one).
    bool        stored = false;
    uint64_t    localHeader = 0;               // offset of the entry's local header within the archive stream
    mutable uint64_t dataOffset = UINT64_MAX;  // learned on first use; UINT64_MAX = not yet
    // A link's resolution (ResolveZipSymlink), learned on its first lookup: null = not yet, the marker
    // kNoZipTarget = no file inside the archive, else that file's entry.
    mutable const ZipEntry *linkTo = nullptr;
    //A file of several extents a VIEW lists (ISA 10): its bytes, read from 0 (a concatenation of slices of the content).
    //Null for an archive's member, whose bytes are the archive's at dataOffset.
    std::shared_ptr<ByteSource> own;
};

//A whole zip archive indexed for the FS lifetime, read through a ByteSource — so the archive bytes may be a
//plain file (FdByteSource) OR a binary delta over the layer below (DeltaByteSource), transparently. Only
//STORED entries are servable; they are read zero-copy via `src->pread` at ZipEntry::dataOffset. Compressed
//(DEFLATE/etc.) entries are NOT served: package layers must be `zip -0` (STORE). The app validates this
//before mounting (ContainerWrapper) and shows a re-zip dialog; this is the fallback.
struct ZipIndex {
    std::string                 archivePath;  // for diagnostics only
    std::shared_ptr<ByteSource> src;          // the archive byte stream (file or delta view)
    std::unordered_map<std::string, ZipEntry>              byName;      // files + explicit dir entries
    using Children = std::unordered_map<std::string, std::set<std::string>>;
    Children dirChildren; // parent vrel → child segment names
};

//A layer's index as the running filesystem holds it: made again from its archive's bytes when it is not in memory. A
//mount of a chain of 900 versions, each at a place of its own (a catalogue hashing every version), held 900 indexes of
//up to 28,000 members, over 5 GB: now the indexes nothing used lately go once they pass a budget, and come back when a
//lookup needs them. An index in use (a lookup's result, an open file) stays while it is held, whatever the budget; one
//used within the last moments (VGFS_INDEX_GRACE_MS, 2 s) is never dropped for another, so a mount that needs more
//indexes at once than its budget holds them all, as before, rather than making them again on every lookup.
//An index that cannot be made again (a tree's, a view's, a listing's) is kept for good.
class ZipIndexHandle
{
public:
    using Builder = std::function<std::shared_ptr<ZipIndex>()>;
    //Kept for good.
    static std::shared_ptr<ZipIndexHandle> Kept(std::shared_ptr<ZipIndex> Z);
    //Made again by Rebuild whenever it is not held: Z, made already (or null), goes to the cache, which may drop it.
    static std::shared_ptr<ZipIndexHandle> Lazy(std::shared_ptr<ZipIndex> Z, Builder Rebuild);
    ~ZipIndexHandle();
    //The index, held while the pointer is: made again if it went. Null when it no longer builds (its bytes do not read).
    std::shared_ptr<ZipIndex> Get();
    //Whether its index is in memory now (tests).
    bool Resident() const;
    size_t bytes = 0;                        // its index's estimated size (ZipIndexBytes)
    std::atomic<uint64_t> lastUse{ 0 };      // the cache's clock at its last Get (0: never asked for)
    std::atomic<int64_t> lastUseMs{ INT64_MIN / 2 };   // the steady clock then, in ms
    std::atomic<bool> inCache{ false };      // set under the cache's lock
private:
    ZipIndexHandle() = default;
    mutable std::mutex Mu;                   // one maker at a time
    std::shared_ptr<ZipIndex> Strong;        // Kept
    std::weak_ptr<ZipIndex> Weak;            // Lazy: alive while the cache or a caller holds it
    Builder Rebuild;
};
//The estimated memory of an index (its names, entries and folders as the containers hold them).
size_t ZipIndexBytes(const ZipIndex &Z);
//The budget for the indexes the process holds beyond those in use: VGFS_INDEX_CACHE_MB, else a 128th of memory between
//64 and 256 MiB. Set: tests (0: the default again).
size_t ZipIndexBudget();
void   SetZipIndexBudget(size_t Bytes);
void   SetZipIndexGraceMs(long long Ms);     // tests (negative: the default again)
size_t ZipIndexCachedBytes();               // what the cache holds now
long long DebugZipIndexBuilds();             // TEST ONLY: indexes made again after they went
long long DebugZipIndexDrops();              // TEST ONLY: indexes the cache dropped

//What a link that leads to no file inside its archive resolves to, once worked out (ZipEntry::linkTo).
extern const ZipEntry kNoZipTarget;

//Indexes every entry of the zip served by `Src` (synthesizing missing parent dirs). `Name` is used only for
//diagnostics. nullptr on failure.
std::shared_ptr<ZipIndex> BuildZipIndex(std::shared_ptr<ByteSource> Src, const std::string &Name);
//The same through libzip's own reading of the archive: what BuildZipIndex falls back to for an archive whose central
//directory its walk cannot follow.
std::shared_ptr<ZipIndex> BuildZipIndexLibzip(std::shared_ptr<ByteSource> Src, const std::string &Name);

//Per-open reader for a STORED entry — serves reads via `src->pread` (the shared ZipIndex::src, borrowed —
//NOT owned). There is no materialization (no memory buffer, no temp file).
struct ZipReader {
    bool        stored = false;
    ByteSource *src    = nullptr;  // borrowed (ZipIndex::src.get(), or the entry's own bytes): `keep` holds them
    std::shared_ptr<ZipIndex> keep;   // the index the entry is in, held while the file is open (it may go from the cache)
    uint64_t    dataOffset = 0;
    uint64_t    size = 0;
};

//Where a STORED entry's bytes start, from its local header (read once, then remembered); UINT64_MAX when the entry
//is not stored or its header does not read. Safe to call concurrently.
uint64_t ZipDataOffset(const ZipIndex &Z, const ZipEntry &E);

//Prepares Out to serve entry E. STORED → zero-copy reader. A compressed entry returns -EIO (the app blocks
//non-STORE zips up front; this guards the fallback path).
int OpenZipEntry(const std::shared_ptr<ZipIndex> &Z, const ZipEntry &E, ZipReader &Out);

//Symlink flattening: chases a symlink entry to its final NON-symlink target WITHIN the same archive
//(targets resolve against the entry's own directory, using the zip's INTERNAL names — i.e. the tree as
//authored, before any submount re-rooting; that is the namespace the links were written for). Returns the
//final entry, or nullptr when the chain leaves the archive (e.g. "-> /"), targets a directory, dangles, or
//exceeds the hop limit — callers then serve the link itself, as stored. A link either becomes its target file
//(it was authored for the archive's own tree) or stays the link it is. Worked out once per link (a prefix's links
//are looked up over and over); a link whose bytes did not read is tried again next time.
const ZipEntry *ResolveZipSymlink(ZipIndex &Z, const ZipEntry &E);

//Serves a read from an opened ZipReader. Returns bytes read (>=0) or -errno.
int ReadZipEntry(ZipReader &R, char *Buf, size_t Size, off_t Off);

#endif // VIDYAGODFS_ZIPLAYER_H
