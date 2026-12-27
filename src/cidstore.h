// cidstore.h - GEN 10 (MetaPackageFormat drafts 26, 27): files by the CID of their plain bytes, each produced by a
// RECIPE: a plain file, a member of a zip, or a line of a tree (new bytes, a range, pieces, a text patch, a container
// coded back by a plugin). The application's CID cache chooses one recipe per CID and hands the set to the mount; the
// store builds each file's bytes lazily, the first time it is read, from the recipes of the CIDs it is made of.
#ifndef VIDYAGODFS_CIDSTORE_H
#define VIDYAGODFS_CIDSTORE_H

#include "bytesource.h"
#include <nlohmann/json.hpp>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

struct ZipIndex;

namespace cidstore {

struct Piece { enum Kind : uint8_t { Src, New, Zero }; Kind kind = Src; std::string cid; uint64_t a = 0, b = 0, n = 0; };

struct Recipe {
    enum Kind : uint8_t { Plain, ZipMember, New, Range, Pieces, Patch, Coded, View, ZPatch, Join };
    Kind kind = Plain;
    uint64_t size = 0;
    std::string file;             // Plain: the file. New/Pieces/Patch/Coded: the .vgtz holding the line's members
    std::string member;           // ZipMember: the member's path. New: its add member. Patch, ZPatch: the patch. Coded: the record
    std::string src;              // ZipMember: the container's CID. Range: the source. Patch: the base. Coded: the content. View: what it views
    uint64_t a = 0, b = 0;        // Range: bytes [a, b) of src
    std::string add;              // Pieces: the add member its "new" pieces read in order ("" none)
    std::vector<Piece> pieces;    // Pieces
    std::string plugin;           // Coded: "vmdesc" (a gen 9 description, wrapped), or a native plugin's encoding (src/plugins)
    uint32_t version = 0;
    std::string description;      // Coded/vmdesc, View: the description's JSON text, or (descMember) the tree member holding it
    std::string descMember;
    std::vector<std::string> sides;   // Coded, View: its side inputs, by CID
    std::string path;             // View: the member of the view's listing it is (its bytes as the view lays them out, written ones too)
    std::vector<std::string> srcs;    // View, ZPatch: several files joined in order (a disc's tracks; a file merged from parts), else src
    std::string rec;              // Coded: its record as a file of its own, by CID (stored and patched like any file), else member
};

// One recipe from its JSON form (as the application writes it into a mount's listing):
// {"kind":"plain","size":N,"file":P} {"kind":"zipmember","size":N,"src":CID,"member":M}
// {"kind":"new","size":N,"file":T,"member":"add/…"} {"kind":"range","size":N,"src":CID,"a":A,"b":B}
// {"kind":"pieces","size":N,"file":T,"add":"add/…","pieces":[[CID,A,B]|["new",n]|["zero",n],…]}
// {"kind":"patch","size":N,"file":T,"src":CID,"member":"patch/…"}
// {"kind":"zpatch","size":N,"file":T,"src":CID | "srcs":[CID,…],"member":"patch/…"}  (one zstd frame with its base's whole bytes,
//  or several bases joined in order, as its prefix,
//  what `zstd --patch-from` writes, its frame saying the file's size: streamed to an SSD scratch file on first read, one decode per
//  store, kept in the store's bounded cache of such files by recipe)
// {"kind":"coded","size":N,"file":T,"member":"rec/…","src":CID,"plugin":"vmdesc","version":1,"description":{…} | "desc":"desc/…",
//  "sides":[CID,…]}  (desc: the tree member holding its description, read once per tree)
// {"kind":"view","size":N,"src":CID | "srcs":[CID,…],"path":P,"description":{…} | "file":T,"desc":"desc/…","sides":[CID,…]}  (a member of a VIEW
//  over src, a gen 9 description, that the view writes bytes into: the view is run once per source, side inputs and
//  description, and keeps only those members)
bool ParseRecipe(const nlohmann::json &J, Recipe &Out, std::string &Err);

class Store {
public:
    explicit Store(std::map<std::string, Recipe> Recipes) : R(std::move(Recipes)) {}
    // The bytes of a CID, made (lazily) from its recipe and those of what it is made of. nullptr (Err): no recipe, a
    // ring of recipes, a chain deeper than kMaxDepth, or a recipe whose inputs do not read. Shared: one ByteSource per CID
    // for the store's life. (Bytes are not checked against the CID here: the application's cache checks every recipe it
    // hands a mount, once, when it first chooses it.)
    static constexpr int kMaxDepth = 16384;  // (a long build history's chain, two or three levels a version on its first
                                             // read: a thousand Minecraft versions; each level a few hundred bytes of stack)
    // zpatch: streamed into an unlinked scratch file on the SSD (VIDYAGODFS_SCRATCH, else ~/.cache/vidyagodfs) and
    // mapped, never held in memory; its base at most zstd's 2 GiB window; up to kZDisk bytes of decoded files kept in all
    // (the least recently read let go first, decoded again when read again)
    static constexpr uint64_t kZPatchBaseMax = 2ull << 30, kZDisk = 32ull << 30;
    std::shared_ptr<ByteSource> get(const std::string &Cid, std::string &Err);
    // How many stored pieces a composed file reads (DECISION 27: a chain composed to its leaves; 0: not composed)
    size_t PartsOf(const std::string &Cid, std::string &Err);
    size_t recipes() const { return R.size(); }
    // What a container this store holds decoded by a native plugin is made of: the plugin and its version, its side
    // inputs' CIDs, its content and its record. False: Cid has no such recipe here (Err empty), or its parts do not read.
    bool coded(const std::string &Cid, std::string &Plugin, uint32_t &Version, std::vector<std::string> &Sides,
               std::shared_ptr<ByteSource> &Content, std::shared_ptr<ByteSource> &Record, std::string &Err);
    bool has(const std::string &Cid) { std::lock_guard<std::recursive_mutex> G(mu); return R.count(Cid) != 0; }
    // (the application's cache, checking recipes one by one) a recipe given, or taken back with what was made of it
    void put(const std::string &Cid, Recipe X) { std::lock_guard<std::recursive_mutex> G(mu); R[Cid] = std::move(X); made.erase(Cid); }
    // (a recipe found not to make its CID: forgotten)
    void drop(const std::string &Cid);
    void forget() { std::lock_guard<std::recursive_mutex> G(mu); made.clear(); zips.clear(); descs.clear(); views.clear(); zcache.reset(); }   // (its files closed; made again when asked)
    struct ZCache;                                      // the decoded zpatch files, bounded, by recipe (shared with the sources made)
private:
    std::shared_ptr<ByteSource> make(const std::string &Cid, std::string &Err);
    std::shared_ptr<ZipIndex> zip(const std::string &Path, std::shared_ptr<ByteSource> Src, std::string &Err);
    std::shared_ptr<ByteSource> member(const std::string &Tree, const std::string &Member, std::string &Err);
    bool descText(const Recipe &X, std::string &Text, std::string &Err);   // a Coded/View recipe's description
    std::shared_ptr<ByteSource> viewMember(const Recipe &X, std::string &Err);
    std::map<std::string, Recipe> R;
    std::recursive_mutex mu;
    std::map<std::string, std::shared_ptr<ByteSource>> made;
    std::set<std::string> making;                       // the CIDs being made now (a ring of recipes is refused)
    std::map<std::string, std::string> descs;           // descriptions read from trees, by "tree\0member"
    std::map<std::string, std::shared_ptr<ZipIndex>> zips;   // trees and zips opened, by path (or CID for a zip by CID)
    struct Viewed;                                      // a view run: its listing, by path, and what it viewed
    std::map<std::string, std::shared_ptr<Viewed>> views;   // by source, side inputs and description
    std::shared_ptr<ZCache> zcache;
};

} // namespace cidstore

#endif
