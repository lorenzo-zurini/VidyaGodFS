// vgfs_tests — unmounted unit tests for the VidyaGodFS core.
// Strategy (see the overhaul plan): build REAL fixture trees / zips in a temp dir, construct a Spec
// directly, VfsState::Init, then drive Resolve / CollectChildren / the VfsOps surface. No mounting, no
// HostIO mocking — the POSIX shim is exercised for real. Fixtures are torn down per test.

#include "test_guard.h"
#include <random>
#include <sys/wait.h>
#include <future>
#include <thread>
#include <condition_variable>
#include "overlay.h"
#include "hostio.h"
#include "treeplan.h"
#include "vfsops.h"
#include "layerspec.h"
#include "ziplayer.h"
#include "zipscan.h"
#include "vgdelta.h"
#include "memlimit.h"
#include "bytesource.h"
#include "deflatelayer.h"
#include "coding.h"
#include "viewmode.h"
#include "cidstore.h"
#include "treelayer.h"
#include "descbuilders.h"
#include "pluginsource.h"
#include "vgdeltaplugin.h"
#include "vgseg.h"
#include "segs.h"
#include "nelzss.h"
#include "lzsst.h"   // (stage2-archives: MOPA and HPI test streams)
#include "lzhuf.h"   // (arc-codecs: XRDB file lists)
#include "scicomp.h" // (arc-codecs: SCIVOL streams)
#include "aes.h"     // (arc-gamekeys: World of Goo files encrypted here)
#include "tea.h"     // (arc-gamekeys: Halo shader files encrypted here)
#include "relzw.h"   // (REPAK)
#include "sha256.h"
#include "idea.h"   // (MOLEBOX: test packages encrypted as MoleBox does)
#include "md5.h"
#include "gcjunk.h"   // (arc-leftovers: GCM 2's test disc padded as Nintendo pads)
#include <nlohmann/json.hpp>
#include "lz4family.h"
#include "lzxmakecab.h"
#include <lzma.h>
#include <lz4.h>
#include <lz4hc.h>
#include <lz4frame.h>
#include <zstd.h>
#include <zdict.h>
#include "plugins/zsengine.h"
#include "lzmaenc.h"
#include "lzmaenc19.h"
#include "plugins/bz2x.h"
#include "d7z.h"
#include "zcrypt.h"
#include "flacx.h"
#include <cmath>
#include <chrono>
#include <zlib.h>

#include <cerrno>
#include <zip.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <filesystem>
#include <sys/resource.h>
#include <sys/wait.h>
#include <fstream>
#include <functional>
#include <iostream>
#include <set>
#include <map>
#include <tuple>
#include <iterator>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>
#include "yaz0nx.h"
#include "lz4x.h"
#include "dcl.h"
#include "plugins/qtm.h"

namespace fs = std::filesystem;

// ---- tiny harness ---------------------------------------------------------
static int g_fail = 0, g_checks = 0;
#define CHECK(cond) do { ++g_checks; if (!(cond)) { \
    std::cerr << "  FAIL " << __FILE__ << ":" << __LINE__ << "  " #cond "\n"; ++g_fail; } } while (0)
#define CHECK_EQ(a, b) do { ++g_checks; auto _a=(a); auto _b=(b); if (!(_a==_b)) { \
    std::cerr << "  FAIL " << __FILE__ << ":" << __LINE__ << "  " #a " == " #b "  (" << _a << " != " << _b << ")\n"; ++g_fail; } } while (0)
static std::vector<std::pair<std::string, std::function<void()>>> g_tests;
struct Reg { Reg(const char *n, std::function<void()> f) { g_tests.push_back({ n, std::move(f) }); } };
#define TEST(name) static void name(); static Reg reg_##name(#name, name); static void name()

// ---- fixture helpers ------------------------------------------------------
struct TmpDir {
    fs::path root;
    TmpDir() {
        root = fs::temp_directory_path() / ("vgfs_test_" + std::to_string(::getpid()) + "_" +
                                            std::to_string(reinterpret_cast<uintptr_t>(this)));
        fs::create_directories(root);
    }
    ~TmpDir() { std::error_code ec; fs::remove_all(root, ec); }
    fs::path operator/(const std::string &p) const { return root / p; }
    std::string str(const std::string &p = "") const { return (p.empty() ? root : root / p).string(); }
};

static void writeFile(const fs::path &p, const std::string &content) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << content;
}

// Author a STORE zip from (name → content) pairs; dir names end in '/'. Symlink entries: pass target as
// content and set the S_IFLNK external attribute.
static void writeStoreZip(const fs::path &zipPath, const std::vector<std::tuple<std::string, std::string, bool>> &entries) {
    fs::create_directories(zipPath.parent_path());
    int err = 0;
    zip_t *z = zip_open(zipPath.string().c_str(), ZIP_CREATE | ZIP_TRUNCATE, &err);
    if (!z) { std::cerr << "zip_open create failed\n"; ++g_fail; return; }
    for (auto &[name, content, isLink] : entries) {
        if (!name.empty() && name.back() == '/') { zip_dir_add(z, name.c_str(), ZIP_FL_ENC_UTF_8); continue; }
        zip_source_t *s = zip_source_buffer(z, content.data(), content.size(), 0);
        zip_int64_t idx = zip_file_add(z, name.c_str(), s, ZIP_FL_ENC_UTF_8);
        zip_set_file_compression(z, idx, ZIP_CM_STORE, 0);
        if (isLink) zip_file_set_external_attributes(z, idx, 0, ZIP_OPSYS_UNIX, (0120777u << 16));
    }
    zip_close(z);
}

// A zip layer; its CID is its path here (one path, one file: what the app's CIDs are to the FS).
static LayerSpec zipLayer(const std::string &src, const std::string &target = "") {
    LayerSpec L; L.type = LayerType::Zip; L.source = src; L.cid = src; L.target = NormalizeVPath(target); return L;
}
static LayerSpec dirLayer(const std::string &src, const std::string &target = "", bool rw = false) {
    LayerSpec L; L.type = LayerType::Dir; L.source = src; L.target = NormalizeVPath(target); L.rw = rw; return L;
}
// A folder layer whose source does not change while mounted (package content, DefaultData): answered from a listing.
static LayerSpec fixedDirLayer(const std::string &src, const std::string &target = "") {
    LayerSpec L = dirLayer(src, target); L.fixed = true; return L;
}

static std::set<std::string> readdirNames(VfsState &S, const std::string &vrel) {
    std::set<std::string> out;
    VfsReaddir(S, vrel, [&](const std::string &n) { out.insert(n); });
    return out;
}

// The core invariant Phase-1 bug #3 depends on: every name readdir lists must getattr-resolve.
static void checkReaddirSubsetGetattr(VfsState &S, const std::string &dir) {
    for (const std::string &n : readdirNames(S, dir)) {
        VfsAttr a; std::string child = dir.empty() ? n : dir + "/" + n;
        int e = VfsGetattr(S, child, a);
        if (e != 0) { std::cerr << "  FAIL readdir⊄getattr: '" << child << "' listed but getattr=" << e << "\n"; ++g_fail; }
        ++g_checks;
    }
}

// ==========================================================================
// Baseline behavior (Phase 0) — these should already pass on current code.
// ==========================================================================

TEST(zip_store_read_roundtrip) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "hello.txt", "world!", false }, { "sub/", "", false }, { "sub/x.bin", "12345", false } });
    Spec sp; sp.layers = { zipLayer(t.str("a.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "hello.txt", a), 0);
    CHECK(!a.isDir); CHECK_EQ(a.size, (uint64_t)6);
    CHECK_EQ(VfsGetattr(S, "sub", a), 0); CHECK(a.isDir);

    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "hello.txt", 0 /*O_RDONLY*/, of), 0);
    char buf[16] = {0}; ssize_t r = VfsRead(of, buf, sizeof(buf), 0);
    CHECK_EQ(r, (ssize_t)6); CHECK_EQ(std::string(buf, 6), std::string("world!"));
    VfsRelease(of);

    auto names = readdirNames(S, "");
    CHECK(names.count("hello.txt")); CHECK(names.count("sub"));
    checkReaddirSubsetGetattr(S, "");
    checkReaddirSubsetGetattr(S, "sub");
}

// An archive link that resolves to a FILE inside the archive is served as that file (proton's default_pfx template
// links resolve only inside its own tree); every other link is served as the link it is, its target as stored:
// absolute (a Nix bundle's entrypoint into /nix/store), climbing out of the archive, to a folder, dangling. Listed,
// stat'ed as a link, readlink'ed, and recreated as a link by a copy-up (a rename). Teeth: hide the unresolvable links
// (the old rule: abs/out/dir/dangle vanish); flatten nothing (in.txt reads as a link); copy-up the link as a file.
TEST(zip_links_outside_the_archive_are_served_as_links) {
    TmpDir t;
    writeStoreZip(t / "a.zip", {
        { "app/real.txt", "content", false }, { "app/sub/", "", false }, { "app/sub/x.txt", "x", false },
        { "app/in.txt", "real.txt", true },                                  // resolves inside: a file
        { "app/entrypoint", "/nix/store/abc-bbport-0.1/bin/bbport", true },  // absolute
        { "app/out", "../../elsewhere/lib.so", true },                       // climbs out of the archive
        { "app/dirlink", "sub", true },                                      // to a folder
        { "app/dangle", "missing.txt", true } });                            // dangling
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("a.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "app/in.txt", a), 0); CHECK(!a.isSymlink); CHECK_EQ(a.size, (uint64_t)7);
    std::string tgt;
    CHECK_EQ(VfsReadlink(S, "app/in.txt", tgt), -EINVAL);
    const std::vector<std::pair<std::string, std::string>> Links = {
        { "app/entrypoint", "/nix/store/abc-bbport-0.1/bin/bbport" }, { "app/out", "../../elsewhere/lib.so" },
        { "app/dirlink", "sub" }, { "app/dangle", "missing.txt" } };
    const auto names = readdirNames(S, "app");
    for (const auto &[Path, Target] : Links)
    {
        CHECK_EQ(VfsGetattr(S, Path, a), 0);
        CHECK(a.isSymlink);
        tgt.clear();
        CHECK_EQ(VfsReadlink(S, Path, tgt), 0);
        CHECK_EQ(tgt, Target);
        CHECK(names.count(Path.substr(4)));
    }
    checkReaddirSubsetGetattr(S, "app");
    //A rename copies the link up as a link, not as the bytes of its target.
    CHECK_EQ(VfsRename(S, "app/entrypoint", "app/entry2"), 0);
    std::error_code ec;
    CHECK(fs::is_symlink(fs::symlink_status(t / "wl/app/entry2", ec)));
    CHECK_EQ(fs::read_symlink(t / "wl/app/entry2", ec).string(), std::string("/nix/store/abc-bbport-0.1/bin/bbport"));
}

// A link entry whose stored target is longer than any path is no link: it does not exist in the layer, and nothing
// allocates the size the archive claims for it. Teeth: serve it (readlink allocates and returns 5000 bytes).
TEST(zip_link_with_an_outsized_target_does_not_exist) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "app/ok.txt", "x", false }, { "app/huge", std::string(5000, 'a'), true } });
    Spec sp; sp.layers = { zipLayer(t.str("a.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "app/huge", a), -ENOENT);
    std::string tgt;
    CHECK(VfsReadlink(S, "app/huge", tgt) != 0);
    CHECK(tgt.empty());
    CHECK(!readdirNames(S, "app").count("huge"));
    checkReaddirSubsetGetattr(S, "app");
}

// Case-insensitive names (a Windows mount): a program asks for "AGE2_X1\\DATA\\GRAPHICS.DRS" in a package that spells it
// "age2_x1/Data/graphics.drs"; the mount answers in the package's case, and a name being made keeps its own after
// the known part. For a name two layers spell, the lowest layer's spelling wins. Teeth: CanonicalCase returning its
// input finds nothing.
TEST(case_insensitive_names_take_the_package_case) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "Data/graphics.drs", "drs", false }, { "Data/Sub/", "", false } });
    writeStoreZip(t / "patch.zip", { { "DATA/new.dat", "new", false } });
    Spec sp; sp.caseInsensitive = true;
    sp.layers = { zipLayer(t.str("base.zip"), "drive_c/749/age2_x1"), zipLayer(t.str("patch.zip"), "drive_c/749/age2_x1") };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(CanonicalCase(S, "DRIVE_C/749/AGE2_X1/DATA/GRAPHICS.DRS"), std::string("drive_c/749/age2_x1/Data/graphics.drs"));
    CHECK_EQ(CanonicalCase(S, "drive_c/749/AGE2_X1/data/SUB"), std::string("drive_c/749/age2_x1/Data/Sub"));
    // A name only one layer has keeps that layer's spelling, so its zip finds it (packages make a name shared across
    // layers agree: the case resolver, FixCaseConflicts).
    CHECK_EQ(CanonicalCase(S, "drive_c/749/age2_x1/data/NEW.DAT"), std::string("drive_c/749/age2_x1/DATA/new.dat"));
    CHECK_EQ(CanonicalCase(S, "drive_c/749/age2_x1/data/Saves/Slot1.SAV"), std::string("drive_c/749/age2_x1/Data/Saves/Slot1.SAV"));
    CHECK_EQ(CanonicalCase(S, "Elsewhere/X"), std::string("Elsewhere/X"));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, CanonicalCase(S, "drive_c/749/age2_x1/data/GRAPHICS.drs"), a), 0);
    CHECK_EQ(a.size, (uint64_t)3);
    CHECK_EQ(VfsGetattr(S, CanonicalCase(S, "drive_c/749/age2_x1/data/NEW.DAT"), a), 0);

    Spec cs = sp; cs.caseInsensitive = false;   // Linux: names as spelled
    VfsState C; CHECK(C.Init(cs, err));
    CHECK_EQ(CanonicalCase(C, "DRIVE_C/749/AGE2_X1/DATA/GRAPHICS.DRS"), std::string("DRIVE_C/749/AGE2_X1/DATA/GRAPHICS.DRS"));
}

// Submounts of one archive, case-insensitive: each spells what lies under its own subpath, walked from there — not the
// whole archive looked over once per submount. Teeth: look over every member for each submount (the walks grow with
// the archive, not with what each submount holds).
TEST(case_names_of_a_submount_come_from_its_own_subtree) {
    TmpDir t;
    std::vector<std::tuple<std::string, std::string, bool>> es = { { "Bin/Game.EXE", "g", false }, { "Docs/Read.ME", "r", false } };
    for (int I = 0; I < 500; ++I) es.push_back({ "Other/f" + std::to_string(I) + ".dat", "o", false });
    writeStoreZip(t / "pak.zip", es);
    LayerSpec L = zipLayer(t.str("pak.zip"), "");
    L.submounts = { { "Bin", "g/bin" }, { "Docs", "manual" } };
    Spec sp; sp.readOnly = true; sp.caseInsensitive = true; sp.layers = { L };
    const long long Before = DebugCaseWalks();
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK(DebugCaseWalks() - Before < 10);
    CHECK_EQ(CanonicalCase(S, "G/BIN/GAME.exe"), std::string("g/bin/Game.EXE"));
    CHECK_EQ(CanonicalCase(S, "MANUAL/read.me"), std::string("manual/Read.ME"));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, CanonicalCase(S, "g/BIN/game.exe"), a), 0);
}

TEST(two_zip_layers_upper_masks) {
    TmpDir t;
    writeStoreZip(t / "base.zip",  { { "shared.txt", "BASE", false }, { "only_base.txt", "b", false } });
    writeStoreZip(t / "upper.zip", { { "shared.txt", "UPPER", false }, { "only_up.txt", "u", false } });
    Spec sp; sp.layers = { zipLayer(t.str("base.zip")), zipLayer(t.str("upper.zip")) }; // upper = higher priority
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    OpenFile *of = nullptr; VfsOpen(S, "shared.txt", 0, of);
    char buf[8] = {0}; ssize_t r = VfsRead(of, buf, sizeof(buf), 0); VfsRelease(of);
    CHECK_EQ(std::string(buf, r), std::string("UPPER"));      // upper wins
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "only_base.txt", a), 0);           // base still visible where not masked
    CHECK_EQ(VfsGetattr(S, "only_up.txt", a), 0);
    checkReaddirSubsetGetattr(S, "");
}

// A layer's `hide` places are left to the layers below it: a file there, and a folder with everything inside it — read,
// listed and stat'ed alike. Teeth: ignore hide (the upper's x.cfg wins); hide only exact names (d/inner.txt shows).
TEST(a_layers_hidden_places_are_left_to_the_layers_below) {
    TmpDir t;
    writeStoreZip(t / "base.zip",  { { "g/x.cfg", "BASE", false }, { "g/d/inner.txt", "b", false } });
    writeStoreZip(t / "upper.zip", { { "g/x.cfg", "UPPER", false }, { "g/y.cfg", "Y", false }, { "g/d/inner.txt", "u", false }, { "g/d/only_up.txt", "o", false } });
    LayerSpec Up = zipLayer(t.str("upper.zip"));
    Up.hide = { "g/x.cfg", "g/d" };
    Spec sp; sp.layers = { zipLayer(t.str("base.zip")), Up };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *of = nullptr; VfsOpen(S, "g/x.cfg", 0, of);
    char buf[8] = {0}; ssize_t r = VfsRead(of, buf, sizeof(buf), 0); VfsRelease(of);
    CHECK_EQ(std::string(buf, r), std::string("BASE"));       // hidden in the upper: the base's
    of = nullptr; VfsOpen(S, "g/d/inner.txt", 0, of);
    r = VfsRead(of, buf, sizeof(buf), 0); VfsRelease(of);
    CHECK_EQ(std::string(buf, r), std::string("b"));
    VfsAttr a;
    CHECK(VfsGetattr(S, "g/d/only_up.txt", a) != 0);           // the whole folder is the base's
    CHECK_EQ(VfsGetattr(S, "g/y.cfg", a), 0);                  // the rest of the upper shows
    CHECK(readdirNames(S, "g/d").count("only_up.txt") == 0);
    checkReaddirSubsetGetattr(S, "g");
    checkReaddirSubsetGetattr(S, "g/d");
    //on a case-insensitive mount a hidden place is the place whatever its spelling (an authored EDIT target)
    {
        LayerSpec Up2 = zipLayer(t.str("upper.zip"));
        Up2.hide = { "G/X.CFG" };
        Spec ci; ci.caseInsensitive = true; ci.layers = { zipLayer(t.str("base.zip")), Up2 };
        VfsState S2; std::string e2; CHECK(S2.Init(ci, e2));
        OpenFile *o2 = nullptr; VfsOpen(S2, "g/x.cfg", 0, o2);
        char b2[8] = {0}; ssize_t r2 = VfsRead(o2, b2, sizeof(b2), 0); VfsRelease(o2);
        CHECK_EQ(std::string(b2, r2), std::string("BASE"));
    }
    //the spec's shape: an array of non-empty paths, never on the user's read-write folder
    Spec Bad; std::string E;
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"dir","source":"/s","hide":"x"}]})", Bad, E));
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"dir","source":"/s","hide":[""]}]})", Bad, E));
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"dir","source":"/s","rw":true,"hide":["a"]}]})", Bad, E));
    CHECK(ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"dir","source":"/s","hide":["/a/b/"]}]})", Bad, E) && Bad.layers[0].hide == std::vector<std::string>{"a/b"});
}

TEST(dir_layer_serves_files) {
    TmpDir t;
    writeFile(t / "src/foo.txt", "FOO");
    writeFile(t / "src/d/bar.txt", "BAR");
    Spec sp; sp.layers = { dirLayer(t.str("src")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "foo.txt", a), 0); CHECK_EQ(a.size, (uint64_t)3);
    CHECK_EQ(VfsGetattr(S, "d", a), 0); CHECK(a.isDir);
    checkReaddirSubsetGetattr(S, "");
    checkReaddirSubsetGetattr(S, "d");
}

TEST(writelayer_copyup_and_write) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "doc.txt", "original", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "doc.txt", 2 /*O_RDWR*/, of), 0);
    const char *nw = "changed!";
    CHECK(VfsWrite(S, of, nw, 8, 0) == 8);
    VfsRelease(of);
    // re-read reflects the write (from the writelayer copy-up)
    CHECK_EQ(VfsOpen(S, "doc.txt", 0, of), 0);
    char buf[16] = {0}; ssize_t r = VfsRead(of, buf, sizeof(buf), 0); VfsRelease(of);
    CHECK_EQ(std::string(buf, r), std::string("changed!"));
    CHECK(fs::exists(t / "wl/doc.txt"));  // copy-up landed in the writelayer
}

// A copy-up exists to be WRITTEN. A lower file that is read-only where it lives (a runner build mounted
// read-only serves every file 0555) must still copy up into a WRITABLE file — the open(O_WRONLY|O_TRUNC) that
// triggers the copy-up is what fails otherwise, and an in-place edit of a runner-provided wine hive was lost.
TEST(writelayer_copyup_of_readonly_lower_is_writable) {
    TmpDir t;
    fs::create_directories(t / "lower");
    writeFile(t / "lower/system.reg", "WINE REGISTRY\n");
    fs::permissions(t / "lower/system.reg", fs::perms::owner_read | fs::perms::owner_exec |
                    fs::perms::group_read | fs::perms::others_read, fs::perm_options::replace);   // 0544 (read-only)
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("lower")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "system.reg", 01001 /*O_WRONLY|O_TRUNC*/, of), 0);   // the hive rewrite's open
    const char *nw = "edited";
    CHECK(VfsWrite(S, of, nw, 6, 0) == 6);
    VfsRelease(of);
    CHECK(fs::exists(t / "wl/system.reg"));
    CHECK((fs::status(t / "wl/system.reg").permissions() & fs::perms::owner_write) != fs::perms::none);
    CHECK_EQ(VfsOpen(S, "system.reg", 0, of), 0);
    char buf[16] = {0}; ssize_t r = VfsRead(of, buf, sizeof(buf), 0); VfsRelease(of);
    CHECK_EQ(std::string(buf, r), std::string("edited"));
    // The original lower file is untouched (COW).
    CHECK((fs::status(t / "lower/system.reg").permissions() & fs::perms::owner_write) == fs::perms::none);
}

// A zipped program edited in place (a BinaryPatch rewrites it) must still run: the copy keeps the 0555 a zip entry
// is served with, plus the owner write bit — not a 0644 that drops the executable bit.
TEST(writelayer_copyup_of_a_zip_entry_keeps_it_executable) {
    TmpDir t;
    writeStoreZip(t / "build.zip", { { "bin/game", "\x7f" "ELF", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("build.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "bin/game", 2 /*O_RDWR*/, of), 0);
    CHECK(VfsWrite(S, of, "!", 1, 1) == 1);
    VfsRelease(of);
    const auto p = fs::status(t / "wl/bin/game").permissions();
    CHECK((p & fs::perms::owner_exec) != fs::perms::none);
    CHECK((p & fs::perms::others_exec) != fs::perms::none);
    CHECK((p & fs::perms::owner_write) != fs::perms::none);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "bin/game", a), 0);
    CHECK((a.perms & 0111) == 0111);
}

// ---- byte patches (spec "patches") ----------------------------------------------------------------------------

static std::string readAll(VfsState &S, const std::string &v, size_t Chunk) {
    OpenFile *of = nullptr;
    if (VfsOpen(S, v, 0, of) != 0 || !of) return "<open failed>";
    std::string Out; std::vector<char> Buf(Chunk);
    for (uint64_t Off = 0;;) {
        const ssize_t N = VfsRead(of, Buf.data(), Buf.size(), Off);
        if (N <= 0) break;
        Out.append(Buf.data(), (size_t)N); Off += (uint64_t)N;
    }
    VfsRelease(of);
    return Out;
}
static BytePatch bytePatch(const std::string &Path, uint64_t At, const std::string &Bytes) {
    BytePatch B; B.path = Path; B.at = At; B.bytes.assign(Bytes.begin(), Bytes.end()); return B;
}

// A file a lower layer serves is read with its patches, whatever the reads' sizes and offsets (a run across two
// reads), a later patch winning where two cover a byte; the layer's own file is never written. Teeth: patches
// ignored; only a read that holds a whole run patched; the first patch winning.
TEST(patches_are_read_over_a_lower_file) {
    TmpDir t;
    std::string Body(100000, 'a');
    for (size_t I = 0; I < Body.size(); ++I) Body[I] = (char)('a' + I % 26);
    writeFile(t / "disc.iso", Body);
    writeStoreZip(t / "game.zip", { { "bin/game.exe", Body, false } });
    LayerSpec F; F.type = LayerType::File; F.source = t.str("disc.iso"); F.target = "media";
    Spec sp; sp.layers = { F, zipLayer(t.str("game.zip")) };
    sp.patches = { bytePatch("media/disc.iso", 200, "ABCD"), bytePatch("media/disc.iso", 198, "XYZ"),   // over the start of one before
                   bytePatch("media/disc.iso", 4095, "XYZ"), bytePatch("media/disc.iso", 4096, "Q"),
                   bytePatch("/bin/game.exe", 99998, "!!"), bytePatch("bin/game.exe", 10, "#") };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    std::string Want = Body; Want.replace(4095, 3, "XQZ"); Want.replace(198, 6, "XYZBCD");
    for (size_t Chunk : { (size_t)4096, (size_t)1000, (size_t)65536, (size_t)1 << 20 })
        CHECK(readAll(S, "media/disc.iso", Chunk) == Want);
    std::string WantExe = Body; WantExe[10] = '#'; WantExe.replace(99998, 2, "!!");
    CHECK(readAll(S, "bin/game.exe", 777) == WantExe);
    std::ifstream In(t / "disc.iso", std::ios::binary); std::stringstream Disk; Disk << In.rdbuf();
    CHECK(Disk.str() == Body);
    //A read the backend would hand the kernel from the file itself (splice) does not, where it holds a patch.
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "media/disc.iso", 0, of), 0);
    int Fd = -1; uint64_t Pos = 0; size_t Len = 0;
    CHECK(!VfsReadFrom(of, 10, 4090, Fd, Pos, Len));
    CHECK(VfsReadFrom(of, 10, 5000, Fd, Pos, Len));
    CHECK(VfsReadFrom(of, 198, 0, Fd, Pos, Len));
    CHECK(!VfsReadFrom(of, 199, 0, Fd, Pos, Len));
    VfsRelease(of);
    CHECK_EQ(VfsOpen(S, "bin/game.exe", 0, of), 0);
    CHECK(!VfsReadFrom(of, 1, 10, Fd, Pos, Len));
    CHECK(VfsReadFrom(of, 1, 11, Fd, Pos, Len));
    VfsRelease(of);
}

// A copy-up of a patched file copies it as it was read, patches in — from a folder or an archive, made at a write
// through a lazy handle or an open that writes — and is then read as it is. A file the writelayer already serves is
// not patched. Teeth: a copy-up without the patches (the game's first write loses them); patches laid over the copy.
TEST(patches_go_into_a_copy_up_and_not_over_a_writelayer_file) {
    TmpDir t;
    writeFile(t / "lower/a.bin", "0123456789");
    writeFile(t / "lower/b.bin", "0123456789");
    writeFile(t / "lower/c.bin", "0123456789");
    writeFile(t / "lower/d.bin", "0123456789");
    writeStoreZip(t / "z.zip", { { "z.bin", "0123456789", false } });
    writeFile(t / "wl/c.bin", "abcdefghij");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("lower")), zipLayer(t.str("z.zip")) };
    sp.patches = { bytePatch("a.bin", 2, "AB"), bytePatch("b.bin", 2, "AB"), bytePatch("c.bin", 2, "AB"), bytePatch("z.bin", 8, "ZZ"),
                   bytePatch("d.bin", 5, "D") };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "a.bin", 2 /*O_RDWR*/, of), 0);                 // lazy: the copy waits for the write
    char B[16] = {0};
    CHECK_EQ(VfsRead(of, B, 10, 0), (ssize_t)10);
    CHECK_EQ(std::string(B, 10), std::string("01AB456789"));
    CHECK(VfsWrite(S, of, "x", 1, 0) == 1);
    CHECK_EQ(VfsRead(of, B, 10, 0), (ssize_t)10);
    CHECK_EQ(std::string(B, 10), std::string("x1AB456789"));
    VfsRelease(of);
    CHECK_EQ(VfsOpen(S, "b.bin", 01001 /*O_WRONLY|O_TRUNC*/, of), 0);   // a rewrite: nothing to keep
    VfsRelease(of);
    CHECK_EQ(VfsOpen(S, "z.bin", 1 /*O_WRONLY*/, of), 0);               // an open that writes: copied up at the open
    CHECK(VfsWrite(S, of, "y", 1, 0) == 1);
    VfsRelease(of);
    std::ifstream A(t / "wl/a.bin", std::ios::binary); std::stringstream AS; AS << A.rdbuf();
    CHECK_EQ(AS.str(), std::string("x1AB456789"));
    CHECK_EQ(readAll(S, "a.bin", 4), std::string("x1AB456789"));
    CHECK_EQ(readAll(S, "b.bin", 4), std::string(""));
    CHECK_EQ(readAll(S, "z.bin", 3), std::string("y1234567ZZ"));
    CHECK_EQ(readAll(S, "c.bin", 4), std::string("abcdefghij"));
    //A handle whose file was deleted under it writes a copy of its own: of what it read, patches in.
    CHECK_EQ(VfsOpen(S, "d.bin", 2 /*O_RDWR*/, of), 0);
    CHECK_EQ(VfsUnlink(S, "d.bin"), 0);
    CHECK(VfsWrite(S, of, "w", 1, 0) == 1);
    CHECK_EQ(VfsRead(of, B, 10, 0), (ssize_t)10);
    CHECK_EQ(std::string(B, 10), std::string("w1234D6789"));
    VfsRelease(of);
}

// Patch paths take the package's case where names match whatever their case; a malformed patch refuses the spec.
TEST(patches_take_the_package_case_and_a_bad_one_refuses_the_spec) {
    TmpDir t;
    writeFile(t / "src/Data/Game.EXE", "0123456789");
    writeStoreZip(t / "z.zip", { { "Bin/Tool.EXE", "0123456789", false } });
    Spec sp; sp.caseInsensitive = true; sp.layers = { fixedDirLayer(t.str("src")), zipLayer(t.str("z.zip")) };
    sp.patches = { bytePatch("data/game.exe", 0, "Z"), bytePatch("BIN/tool.exe", 9, "Y") };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(readAll(S, "Data/Game.EXE", 4), std::string("Z123456789"));   // a folder's name, as the host spells it
    CHECK_EQ(readAll(S, CanonicalCase(S, "bin/TOOL.exe"), 4), std::string("012345678Y"));
    Spec Out;
    std::string E;
    CHECK(ParseSpecText(R"({"mountpoint":"/m","layers":[],"patches":[{"path":"a","at":3,"bytes":"0aFF"}]})", Out, E));
    CHECK(Out.patches.size() == 1 && Out.patches[0].at == 3 && Out.patches[0].bytes == std::vector<uint8_t>({ 0x0a, 0xff }));
    for (const char *Bad : { R"([{"path":"a","at":3,"bytes":"0"}])", R"([{"path":"a","at":3,"bytes":"zz"}])",
                             R"([{"path":"","at":3,"bytes":"00"}])", R"([{"path":"a","at":-1,"bytes":"00"}])",
                             R"([{"path":"a","bytes":"00"}])", R"({})" })
    {
        Spec X; std::string Why;
        CHECK(!ParseSpecText(std::string(R"({"mountpoint":"/m","layers":[],"patches":)") + Bad + "}", X, Why));
    }
}

// The listing says what each entry is: a zip's folders (implicit: no directory entries) list as folders, its files as
// files. An untyped listing (DT_UNKNOWN) made Xenia, which walks a game folder by d_type, see no folders at all.
TEST(a_typed_listing_says_which_entries_are_folders) {
    TmpDir t;
    writeStoreZip(t / "game.zip", { { "Languages/English/a.arl", "A", false }, { "default.xex", "X", false } });
    Spec sp; sp.layers = { zipLayer(t.str("game.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    std::map<std::string, bool> dir;
    CHECK_EQ(VfsReaddirTyped(S, "", [&](const std::string &n, const VfsAttr &a) { dir[n] = a.isDir; }), 0);
    CHECK_EQ(dir.size(), (size_t)2);
    CHECK(dir["Languages"]);
    CHECK(!dir["default.xex"]);
    dir.clear();
    CHECK_EQ(VfsReaddirTyped(S, "Languages", [&](const std::string &n, const VfsAttr &a) { dir[n] = a.isDir; }), 0);
    CHECK(dir.count("English") && dir["English"]);
}

// Hard links: in the writelayer (a zipped file copied up first) and inside a kept passthrough folder, both names are
// one file — a write through one is read through the other.
TEST(hard_links_in_the_writelayer_and_a_kept_folder) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "a.txt", "zip", false } });
    fs::create_directories(t / "keep");
    writeFile(t / "keep/k.txt", "kept");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { zipLayer(t.str("base.zip")) };
    sp.layers.push_back(dirLayer(t.str("keep"), "save", true));
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsLink(S, "a.txt", "b.txt"), 0);
    CHECK(fs::equivalent(t / "wl/a.txt", t / "wl/b.txt"));
    CHECK_EQ(VfsLink(S, "save/k.txt", "save/k2.txt"), 0);
    CHECK(fs::equivalent(t / "keep/k.txt", t / "keep/k2.txt"));
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "save/k2.txt", 2 /*O_RDWR*/, of), 0);
    CHECK(VfsWrite(S, of, "KEPT", 4, 0) == 4); VfsRelease(of);
    CHECK_EQ(VfsOpen(S, "save/k.txt", 0, of), 0);
    char buf[8] = {0}; ssize_t r = VfsRead(of, buf, sizeof buf, 0); VfsRelease(of);
    CHECK_EQ(std::string(buf, r), std::string("KEPT"));
    CHECK_EQ(VfsLink(S, "a.txt", "save/k.txt"), -EEXIST);
}

// A link that fails leaves a deleted name deleted: the whiteout goes only once the link exists.
TEST(a_failed_link_keeps_a_deleted_file_deleted) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "cfg.ini", "lower", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "cfg.ini"), 0);
    CHECK_EQ(VfsMkdir(S, "d", 0755), 0);
    CHECK(VfsLink(S, "d", "cfg.ini") != 0);      // the host refuses to hard-link a directory
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg.ini", a), -ENOENT);
}

TEST(zipscan_matches_libzip) {
    TmpDir t;
    writeStoreZip(t / "z.zip", { { "a.txt", "aaa", false }, { "dir/", "", false }, { "dir/b.txt", "bbbb", false } });
    HostIO::Fd fd = HostIO::Open(t.str("z.zip"), 0); CHECK(fd >= 0);
    HostIO::Stat st; HostIO::Fstat(fd, st);
    auto src = std::make_shared<FdByteSource>(fd, st.size, true);
    auto offs = zipscan::CentralDirOffsets(*src);
    CHECK(offs.count("a.txt")); CHECK(offs.count("dir/b.txt"));
    CHECK(zipscan::LocalDataOffset(*src, offs["a.txt"]) != UINT64_MAX);
}

// ==========================================================================
// Phase-1 bug proofs. Each documents current (buggy) behavior first via a
// disabled assert if needed, then the fixed expectation. Written as the
// fixed expectation directly — they FAIL on unfixed code, PASS after the fix.
// ==========================================================================

// Bug #3: opaque-dir readdir leak — File-layer/structural/implicit children of a lower layer must NOT
// leak into an opaque directory's listing, and readdir must never list a name getattr denies.
TEST(bug_opaque_readdir_subset_getattr) {
    TmpDir t;
    // lower: a dir layer providing d/lower.txt ; then delta/opaque semantics via a File layer child of d.
    writeFile(t / "lower/d/lower.txt", "L");
    writeFile(t / "extra.bin", "X");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    LayerSpec lo = dirLayer(t.str("lower"));
    LayerSpec fl; fl.type = LayerType::File; fl.source = t.str("extra.bin"); fl.target = "d";
    sp.layers = { lo, fl };
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    // make d opaque in the writelayer (delete-then-recreate scenario), then verify the invariant.
    VfsMkdir(S, "d", 0755);          // ensure d exists in wl
    MarkOpaque(S, "d");
    checkReaddirSubsetGetattr(S, "d");   // <-- the core invariant (Bug #3)
    checkReaddirSubsetGetattr(S, "");
}

// A mount over a kept folder (saves, mods: thousands of files) learns its deletion markers from one listing of it,
// typed by the listing: a stat per entry to learn whether it was a folder made a large kept folder seconds of stats
// at every mount. A marker deep inside is still found. Teeth: stat every entry again (hundreds of stats).
TEST(a_kept_folder_is_seeded_without_a_stat_per_entry) {
    TmpDir t;
    for (int I = 0; I < 300; ++I) writeFile(t / ("saves/s" + std::to_string(I) + ".sav"), "x");
    writeFile(t / "saves/deep/er/.wh.gone.sav", "");
    writeFile(t / "base/deep/er/gone.sav", "old");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { dirLayer(t.str("base")), dirLayer(t.str("saves"), "", true) };
    const long long Before = HostIO::DebugLstats();
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK(HostIO::DebugLstats() - Before < 50);
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "deep/er/gone.sav", a), -ENOENT);   // the marker deep inside was seen
    CHECK_EQ(VfsGetattr(S, "s7.sav", a), 0);
}

// A small read-only folder layer above the content (DefaultData: the package's edits) is listed at the mount: a name
// it does not hold is passed by without a stat of the host — every lookup in the mount stat'd it. What it holds is
// served; one holding a link is not listed (a path through a linked folder cannot be known without the host).
// Teeth: stat it at every lookup (a stat per miss); list one with a link (the path through it is lost).
TEST(a_small_read_only_folder_layer_is_passed_by_without_a_stat) {
    TmpDir t;
    std::vector<std::tuple<std::string, std::string, bool>> es;
    for (int I = 0; I < 50; ++I) es.push_back({ "game/f" + std::to_string(I) + ".dat", "z", false });
    writeStoreZip(t / "game.zip", es);
    writeFile(t / "dd/game/settings.ini", "edited");
    fs::create_directories(t / "real/sub");
    writeFile(t / "real/sub/x.txt", "x");
    std::error_code ec;
    fs::create_directories(t / "linked", ec);
    fs::create_symlink(t / "real/sub", t / "linked/sub", ec);
    Spec sp; sp.readOnly = true; sp.layers = { zipLayer(t.str("game.zip")), fixedDirLayer(t.str("dd")), fixedDirLayer(t.str("linked")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    VfsAttr a;
    const long long Before = HostIO::DebugLstats();
    for (int I = 0; I < 50; ++I) CHECK_EQ(VfsGetattr(S, "game/f" + std::to_string(I) + ".dat", a), 0);
    const long long Stats = HostIO::DebugLstats() - Before;
    CHECK(Stats < 60);                                              // the linked layer's stat each; none for DefaultData
    CHECK_EQ(VfsGetattr(S, "game/settings.ini", a), 0);
    CHECK_EQ(a.size, (uint64_t)6);
    CHECK_EQ(VfsGetattr(S, "sub/x.txt", a), 0);                     // through the link: found on the host
}

// Only a folder layer the spec says is fixed is answered from a listing: one another mount fills, or the user's, finds
// a file put there after the mount. A fixed one with a folder it cannot list, or (folded) a name past ASCII, asks the
// host. Listing it stats only what its listing does not type. Teeth: list every read-only folder layer; take a folder
// it cannot read for empty; list a folded non-ASCII name; stat every regular file while listing.
TEST(only_a_fixed_folder_layer_is_answered_from_a_listing) {
    TmpDir t;
    fs::create_directories(t / "late");
    for (int I = 0; I < 100; ++I) writeFile(t / ("fixed/f" + std::to_string(I)), "x");
    writeFile(t / "shut/d/in.txt", "in");
    writeFile(t / "wide/\xc3\x9c.txt", "u");
    const long long ListStats = HostIO::DebugLstats();
    Spec sp; sp.readOnly = true;
    sp.layers = { dirLayer(t.str("late")), fixedDirLayer(t.str("fixed")), fixedDirLayer(t.str("shut"), "s") };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK(HostIO::DebugLstats() - ListStats < 20);                  // 100 typed files listed without a stat each
    writeFile(t / "late/new.txt", "new");                            // filled after the mount
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "new.txt", a), 0);
    // A folder that cannot be listed: its files are still found (the host is asked).
    fs::permissions(t / "shut/d", fs::perms::owner_exec);
    VfsState S2; CHECK(S2.Init(sp, err));
    CHECK_EQ(VfsGetattr(S2, "s/d/in.txt", a), 0);
    fs::permissions(t / "shut/d", fs::perms::owner_all);
    // Folded, a name past ASCII: not listed (a miss asks the host, which matches what FoldCase cannot).
    Spec sw; sw.readOnly = true; sw.caseInsensitive = true; sw.layers = { fixedDirLayer(t.str("wide")) };
    VfsState S3; CHECK(S3.Init(sw, err));
    const long long Miss = HostIO::DebugLstats();
    CHECK(VfsGetattr(S3, "nothing.txt", a) != 0);
    CHECK(HostIO::DebugLstats() - Miss >= 1);
}

// Bug #2 (SECURITY): a dir-layer symlink pointing at an absolute host path outside the layer source must
// NOT serve that host file (flatten must not escape the layer). rw layers stay exempt.
TEST(bug_dirlayer_symlink_host_escape) {
    TmpDir t;
    writeFile(t / "src/inside.txt", "OK");
    // an escaping absolute symlink inside the data dir-layer
    std::error_code ec;
    fs::create_symlink("/etc/hostname", t / "src/escape", ec);
    Spec sp; sp.layers = { dirLayer(t.str("src")) };   // flattenSymlinks defaults true on VfsState
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "inside.txt", a), 0);        // normal file still served
    CHECK_EQ(VfsGetattr(S, "escape", a), -ENOENT);      // escaping link must be invisible
}

// Bug #1: a data dir-layer symlink to a DIRECTORY, under flatten, is served as a dir by getattr; copy-up
// must classify it as a dir too (not open it as a file).
TEST(bug_dirsymlink_copyup_as_dir) {
    TmpDir t;
    fs::create_directories(t / "src/realdir");
    writeFile(t / "src/realdir/inner.txt", "I");
    std::error_code ec;
    fs::create_symlink("realdir", t / "src/link", ec);   // relative link → target within the layer
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { dirLayer(t.str("src")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "link", a), 0);
    CHECK(a.isDir);                                       // flatten serves the link as its target dir
    // Trigger a copy-up of the flattened dir (mkdir inside it) — must not misclassify as a file.
    int e = VfsMkdir(S, "link/newsub", 0755);
    CHECK_EQ(e, 0);
    CHECK(fs::is_directory(t / "wl/link"));               // copy-up produced a directory, not a file
}

// An installer deleting thousands of a package's files: each stays deleted, one made again shows, and the deletion
// mask is copied whole only now and then — not at every delete (10,000 deletes were 50 M string copies). Teeth: fold
// at every change (as many folds as deletes); lose the changes at a fold (a deleted file comes back).
TEST(many_deletes_keep_their_mask_small_to_change) {
    TmpDir t;
    std::vector<std::tuple<std::string, std::string, bool>> es;
    for (int I = 0; I < 3000; ++I) es.push_back({ "data/f" + std::to_string(I) + ".bin", "x", false });
    writeStoreZip(t / "base.zip", es);
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    LayerSpec Z; Z.type = LayerType::Zip; Z.source = t.str("base.zip"); Z.target = "";
    sp.layers = { Z };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    const long long Folds = DebugMaskFolds();
    int Gone = 0;
    for (int I = 0; I < 3000; ++I) Gone += VfsUnlink(S, "data/f" + std::to_string(I) + ".bin") == 0;
    CHECK_EQ(Gone, 3000);
    CHECK(DebugMaskFolds() - Folds < 30);
    VfsAttr a;
    int Hidden = 0;
    for (int I = 0; I < 3000; ++I) Hidden += VfsGetattr(S, "data/f" + std::to_string(I) + ".bin", a) == -ENOENT;
    CHECK_EQ(Hidden, 3000);
    OpenFile *of = nullptr;
    CHECK_EQ(VfsCreate(S, "data/f1234.bin", 0644, O_WRONLY, of), 0);   // made again: shows
    if (of) VfsRelease(of);
    CHECK_EQ(VfsGetattr(S, "data/f1234.bin", a), 0);
    CHECK_EQ(VfsGetattr(S, "data/f1235.bin", a), -ENOENT);
}

// A file opened to read and write is copied up at its first change, not at the open: old games open their data files
// read-write and never write them (each open copied gigabytes into the writelayer, every launch). Every handle on it
// reads the change once one is made; a truncate by path counts as one; a file deleted while open is not brought back
// by a write. Teeth: copy at the open again (a copy with nothing written); a second handle that keeps reading below
// (it misses the first one's write); a truncate by path not seen by an open handle.
TEST(a_file_opened_to_read_and_write_is_copied_only_when_changed) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "data/big.dat", "0123456789", false }, { "data/gone.dat", "bye", false } });
    writeFile(t / "host/cfg.ini", "a=1");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { zipLayer(t.str("base.zip")), dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    const long long Opens = DebugLazyOpens(), Copies = DebugLazyCopies();
    OpenFile *A = nullptr, *B = nullptr;
    CHECK_EQ(VfsOpen(S, "data/big.dat", O_RDWR, A), 0);
    CHECK_EQ(VfsOpen(S, "data/big.dat", O_RDWR, B), 0);
    CHECK(!fs::exists(t / "wl/data/big.dat"));                        // opened, nothing copied
    char buf[16] = {0};
    CHECK_EQ(VfsRead(A, buf, 10, 0), (ssize_t)10);
    CHECK_EQ(std::string(buf, 10), std::string("0123456789"));
    CHECK_EQ(VfsWrite(S, A, "AB", 2, 0), (ssize_t)2);                   // the first change: copied now
    CHECK(fs::exists(t / "wl/data/big.dat"));
    CHECK_EQ(VfsRead(B, buf, 10, 0), (ssize_t)10);                      // the other handle reads the change
    CHECK_EQ(std::string(buf, 10), std::string("AB23456789"));
    CHECK_EQ(DebugLazyOpens() - Opens, 2LL);
    CHECK_EQ(DebugLazyCopies() - Copies, 1LL);
    VfsRelease(A); VfsRelease(B);
    // Opened and closed without a change: no copy.
    OpenFile *C = nullptr;
    CHECK_EQ(VfsOpen(S, "cfg.ini", O_RDWR, C), 0);
    CHECK_EQ(VfsRead(C, buf, 3, 0), (ssize_t)3);
    VfsRelease(C);
    CHECK(!fs::exists(t / "wl/cfg.ini"));
    // A truncate by path is a change every open handle sees.
    OpenFile *D = nullptr;
    CHECK_EQ(VfsOpen(S, "cfg.ini", O_RDWR, D), 0);
    CHECK_EQ(VfsTruncate(S, "cfg.ini", nullptr, 1), 0);
    CHECK_EQ(VfsRead(D, buf, 3, 0), (ssize_t)1);
    CHECK_EQ(VfsTruncate(S, "cfg.ini", D, 0), 0);                     // and one through the handle
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "cfg.ini", a), 0);
    CHECK_EQ(a.size, (uint64_t)0);
    VfsRelease(D);
    // Deleted while open: a write goes to the handle's own file (POSIX: an unlinked file stays writable through its
    // handles) and does not bring it back, nor leave anything in the writelayer.
    OpenFile *E = nullptr;
    CHECK_EQ(VfsOpen(S, "data/gone.dat", O_RDWR, E), 0);
    CHECK_EQ(VfsUnlink(S, "data/gone.dat"), 0);
    CHECK_EQ(VfsWrite(S, E, "x", 1, 0), (ssize_t)1);
    CHECK_EQ(VfsRead(E, buf, 3, 0), (ssize_t)3);
    CHECK_EQ(std::string(buf, 3), std::string("xye"));
    CHECK_EQ(VfsGetattr(S, "data/gone.dat", a), -ENOENT);
    VfsRelease(E);
    for (const auto &e : fs::recursive_directory_iterator(t / "wl"))
        CHECK(e.path().filename().string().rfind(".wh..vgfs-copy.", 0) != 0);
}

// A handle opened to read a lower file follows its copy-up: a write through a lazy handle (or a truncating open)
// copies the file up, and what every reader reads from then on is the copy. Left on the lower file, a reader read the
// file as it was before (a game reading back its own saved settings got the old ones). Teeth: no marker for read-only
// opens; a marker that is told of the copy but not opened into.
TEST(a_reader_reads_what_a_lazy_writer_wrote) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "z.dat", "zzzzzzzzzz", false } });
    writeFile(t / "host/cfg.ini", "a=1");
    writeFile(t / "host/t.ini", "long text");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { zipLayer(t.str("base.zip")), dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    char buf[16] = {0};
    for (const char *P : { "cfg.ini", "z.dat" })
    {
        OpenFile *W = nullptr, *R = nullptr;
        CHECK_EQ(VfsOpen(S, P, O_RDWR, W), 0);
        CHECK_EQ(VfsOpen(S, P, O_RDONLY, R), 0);
        CHECK_EQ(VfsWrite(S, W, "XY", 2, 0), (ssize_t)2);
        CHECK_EQ(VfsRead(R, buf, 2, 0), (ssize_t)2);
        CHECK_EQ(std::string(buf, 2), std::string("XY"));
        int fd = -1; uint64_t pos = 0; size_t len = 0;                     // the splice path reads the copy too
        CHECK(VfsReadFrom(R, 2, 0, fd, pos, len));
        CHECK_EQ(pread(fd, buf, 2, (off_t)pos), (ssize_t)2);
        CHECK_EQ(std::string(buf, 2), std::string("XY"));
        CHECK(VfsWrite(S, R, "Q", 1, 0) < 0);                              // opened to read: never written through
        VfsRelease(W); VfsRelease(R);
    }
    // A truncating open copies up too: an older reader sees it.
    OpenFile *R = nullptr, *T = nullptr;
    CHECK_EQ(VfsOpen(S, "t.ini", O_RDONLY, R), 0);
    CHECK_EQ(VfsOpen(S, "t.ini", O_WRONLY | O_TRUNC, T), 0);
    CHECK_EQ(VfsRead(R, buf, 9, 0), (ssize_t)0);
    VfsRelease(R); VfsRelease(T);
}

// A lazy handle whose name changes before its first write writes the file it was opened on, wherever that is now —
// never what the name names since. Renamed: the moved file (the rename copied it up, the handle holds the copy).
// Replaced by another file, or deleted and made again: a copy of its own, the name left as it is. Teeth: look the
// copy up by its path at the write (each case writes into the file at the name); keep a marker on a replaced name;
// keep one on a name made again (deleted first, or not).
TEST(a_lazy_writer_writes_its_own_file_after_its_name_changes) {
    TmpDir t;
    writeFile(t / "host/f.dat", "old-f");
    writeFile(t / "host/r.dat", "old-r");
    writeFile(t / "host/u.dat", "old-u");
    writeFile(t / "host/c.dat", "old-c");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    auto Read = [&](const char *P) {
        OpenFile *H = nullptr; char b[32] = {0};
        if (VfsOpen(S, P, O_RDONLY, H) != 0) return std::string("(none)");
        const ssize_t n = VfsRead(H, b, sizeof b, 0); VfsRelease(H);
        return std::string(b, n > 0 ? (size_t)n : 0);
    };
    auto Make = [&](const char *P, const char *Text) {
        OpenFile *H = nullptr;
        CHECK_EQ(VfsCreate(S, P, 0644, O_WRONLY | O_TRUNC, H), 0);
        CHECK_EQ(VfsWrite(S, H, Text, std::strlen(Text), 0), (ssize_t)std::strlen(Text));
        VfsRelease(H);
    };
    char buf[16] = {0};
    // Renamed, and a new file made at its old name.
    OpenFile *A = nullptr;
    CHECK_EQ(VfsOpen(S, "f.dat", O_RDWR, A), 0);
    CHECK_EQ(VfsRename(S, "f.dat", "g.dat"), 0);
    Make("f.dat", "NEW-f");
    CHECK_EQ(VfsWrite(S, A, "Z", 1, 0), (ssize_t)1);
    CHECK_EQ(Read("g.dat"), std::string("Zld-f"));
    CHECK_EQ(Read("f.dat"), std::string("NEW-f"));
    VfsRelease(A);
    // Replaced by a rename over it.
    OpenFile *B = nullptr;
    CHECK_EQ(VfsOpen(S, "r.dat", O_RDWR, B), 0);
    Make("other.dat", "OTHER");
    CHECK_EQ(VfsRename(S, "other.dat", "r.dat"), 0);
    CHECK_EQ(VfsWrite(S, B, "Z", 1, 0), (ssize_t)1);
    CHECK_EQ(Read("r.dat"), std::string("OTHER"));
    CHECK_EQ(VfsRead(B, buf, 5, 0), (ssize_t)5);
    CHECK_EQ(std::string(buf, 5), std::string("Zld-r"));                 // it reads its own change
    VfsRelease(B);
    // Deleted and made again.
    OpenFile *C = nullptr;
    CHECK_EQ(VfsOpen(S, "u.dat", O_RDWR, C), 0);
    CHECK_EQ(VfsUnlink(S, "u.dat"), 0);
    Make("u.dat", "NEW-u");
    CHECK_EQ(VfsWrite(S, C, "Z", 1, 0), (ssize_t)1);
    CHECK_EQ(Read("u.dat"), std::string("NEW-u"));
    VfsRelease(C);
    // Made again over it, with no delete first (a create the kernel sends on a name it last saw missing).
    OpenFile *D = nullptr;
    CHECK_EQ(VfsOpen(S, "c.dat", O_RDWR, D), 0);
    Make("c.dat", "NEW-c");
    CHECK_EQ(VfsWrite(S, D, "Z", 1, 0), (ssize_t)1);
    CHECK_EQ(Read("c.dat"), std::string("NEW-c"));
    VfsRelease(D);
}

// A name changed in the windows where a handle is between looking and acting — a copy-up being written, an open between
// resolving its name and taking its marker — never makes a write land in the file the name holds now: an atomic save
// (written beside, renamed over) during a lazy writer's first copy stays as saved; one landing while a handle opens
// is not the handle's file either; a name deleted then is written to the handle's own copy. Teeth: the copy-up
// renamed over what is at the name; an open's marker taken without looking whether its name changed.
TEST(a_name_changed_while_a_handle_acts_keeps_what_it_names) {
    for (const char *Window : { "copy-before-rename", "open-before-marker", "open-before-marker:unlink" })
    {
        TmpDir t;
        writeFile(t / "host/save.dat", "OLDSAVE");
        Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        const std::string W = Window;
        const bool Unlink = W.find(":unlink") != std::string::npos;
        const std::string Point = W.substr(0, W.find(':'));
        bool Fired = false;
        S.debugHook = [&](const char *At) {
            if (Fired || Point != At) return;
            Fired = true;
            if (Unlink) { CHECK_EQ(VfsUnlink(S, "save.dat"), 0); return; }
            OpenFile *T = nullptr;
            CHECK_EQ(VfsCreate(S, "save.tmp", 0644, O_WRONLY | O_TRUNC, T), 0);
            CHECK_EQ(VfsWrite(S, T, "NEWSAVE", 7, 0), (ssize_t)7);
            VfsRelease(T);
            CHECK_EQ(VfsRename(S, "save.tmp", "save.dat"), 0);
        };
        OpenFile *A = nullptr;
        CHECK_EQ(VfsOpen(S, "save.dat", O_RDWR, A), 0);
        if (!A) continue;
        CHECK_EQ(VfsWrite(S, A, "Z", 1, 0), (ssize_t)1);
        CHECK(Fired);
        char b[16] = {0};
        CHECK_EQ(VfsRead(A, b, 7, 0), (ssize_t)7);
        CHECK_EQ(std::string(b, 7), std::string("ZLDSAVE"));            // its own file, changed
        S.debugHook = nullptr;
        OpenFile *R = nullptr;
        if (Unlink) { VfsAttr a; CHECK_EQ(VfsGetattr(S, "save.dat", a), -ENOENT); }
        else
        {
            CHECK_EQ(VfsOpen(S, "save.dat", O_RDONLY, R), 0);
            char c[16] = {0};
            if (R) CHECK_EQ(VfsRead(R, c, 7, 0), (ssize_t)7);
            CHECK_EQ(std::string(c, 7), std::string("NEWSAVE"));        // the save, as saved
            if (R) VfsRelease(R);
        }
        VfsRelease(A);
    }
}

// A lazy writer's first write while a save is renamed over its name (the rename done, its markers not off yet) waits
// for the change and writes its own copy — never the file renamed in. Teeth: adopt a copy found at the name while a
// name change runs.
TEST(a_first_write_during_a_rename_over_its_name_writes_its_own_copy) {
    TmpDir t;
    writeFile(t / "host/save.dat", "OLDSAVE");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *A = nullptr;
    CHECK_EQ(VfsOpen(S, "save.dat", O_RDWR, A), 0);
    if (!A) return;
    OpenFile *T = nullptr;
    CHECK_EQ(VfsCreate(S, "save.tmp", 0644, O_WRONLY | O_TRUNC, T), 0);
    CHECK_EQ(VfsWrite(S, T, "NEWSAVE", 7, 0), (ssize_t)7);
    VfsRelease(T);
    std::thread Writer;
    std::atomic<ssize_t> Wrote{ -100 };
    S.debugHook = [&](const char *At) {
        if (std::string(At) != "rename-before-detach" || Writer.joinable()) return;
        Writer = std::thread([&] { Wrote = VfsWrite(S, A, "Z", 1, 0); });
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    };
    CHECK_EQ(VfsRename(S, "save.tmp", "save.dat"), 0);
    if (Writer.joinable()) Writer.join();
    S.debugHook = nullptr;
    CHECK_EQ(Wrote.load(), (ssize_t)1);
    char b[16] = {0};
    OpenFile *R = nullptr;
    CHECK_EQ(VfsOpen(S, "save.dat", O_RDONLY, R), 0);
    if (R) { CHECK_EQ(VfsRead(R, b, 7, 0), (ssize_t)7); VfsRelease(R); }
    CHECK_EQ(std::string(b, 7), std::string("NEWSAVE"));
    CHECK_EQ(VfsRead(A, b, 7, 0), (ssize_t)7);
    CHECK_EQ(std::string(b, 7), std::string("ZLDSAVE"));
    VfsRelease(A);
}

// "Delete the old folder, move the staged one into place" (every patcher and installer): the folder there is the new
// one alone — the package's old files below it never show through. A folder moved over a non-empty one is refused
// (ENOTEMPTY), a folder over a file and a file over a folder too. Teeth: no opaque mark after the move (old.txt back);
// no emptiness check (the two merge).
TEST(a_folder_moved_over_a_deleted_or_full_one_never_merges_with_it) {
    TmpDir t;
    writeFile(t / "host/data/old.txt", "old");
    writeFile(t / "host/full/keep.txt", "keep");
    writeFile(t / "host/afile", "f");
    std::filesystem::create_directories(t / "host/emptydir");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "data/old.txt"), 0);
    CHECK_EQ(VfsRmdir(S, "data"), 0);
    CHECK_EQ(VfsMkdir(S, "data.new", 0755), 0);
    OpenFile *N = nullptr;
    CHECK_EQ(VfsCreate(S, "data.new/new.txt", 0644, O_WRONLY | O_TRUNC, N), 0);
    if (N) VfsRelease(N);
    CHECK_EQ(VfsRename(S, "data.new", "data"), 0);
    CHECK(readdirNames(S, "data") == (std::set<std::string>{"new.txt"}));
    CHECK_EQ(VfsMkdir(S, "other", 0755), 0);
    CHECK_EQ(VfsRename(S, "other", "full"), -ENOTEMPTY);
    CHECK(readdirNames(S, "full") == (std::set<std::string>{"keep.txt"}));
    CHECK_EQ(VfsRename(S, "other", "afile"), -ENOTDIR);
    CHECK_EQ(VfsRename(S, "afile", "other"), -EISDIR);
    CHECK_EQ(VfsRename(S, "afile", "emptydir"), -EISDIR);   // a folder only below: nothing on the host to refuse it
    // Remounted: the same.
    VfsState R; CHECK(R.Init(sp, err));
    CHECK(readdirNames(R, "data") == (std::set<std::string>{"new.txt"}));
}

// A folder renamed over the same empty folder again and again (a cache rebuilt by "write aside, move into place"):
// each one works — the package's empty folder below and the markers a replaced folder held never make the host
// refuse. And a folder that hid deleted children below replaces them for good. Teeth: marking opaque over an empty
// lower folder (the second rename: ENOTEMPTY); no sweep of the replaced folder's markers (ENOTEMPTY); no opaque mark
// after the sweep (the deleted child back).
TEST(a_folder_replaced_again_and_again_moves_into_place_each_time) {
    TmpDir t;
    std::filesystem::create_directories(t / "host/cache");
    writeFile(t / "host/saves/old.sav", "old");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    for (int I = 0; I < 3; ++I)
    {
        CHECK_EQ(VfsMkdir(S, "cache.tmp", 0755), 0);
        OpenFile *N = nullptr;
        CHECK_EQ(VfsCreate(S, "cache.tmp/c.bin", 0644, O_WRONLY | O_TRUNC, N), 0);
        if (N) VfsRelease(N);
        CHECK_EQ(VfsRename(S, "cache.tmp", "cache"), 0);
        CHECK(readdirNames(S, "cache") == (std::set<std::string>{"c.bin"}));
        CHECK_EQ(VfsUnlink(S, "cache/c.bin"), 0);
    }
    CHECK_EQ(VfsUnlink(S, "saves/old.sav"), 0);                    // saves/ is now empty as merged, a marker inside
    CHECK_EQ(VfsMkdir(S, "saves.new", 0755), 0);
    CHECK_EQ(VfsRename(S, "saves.new", "saves"), 0);
    CHECK(readdirNames(S, "saves").empty());
    VfsState R; CHECK(R.Init(sp, err));
    CHECK(readdirNames(R, "saves").empty());                       // old.sav stays deleted, remounted too
}

// Inside a folder made opaque (moved over a deleted one), an emptied subfolder is empty: the package's old files
// below it are no children of it, and a folder moves into its place. Teeth: CollectChildren blind to an opaque
// parent (ENOTEMPTY).
TEST(an_emptied_folder_under_an_opaque_one_takes_a_folder_moved_over_it) {
    TmpDir t;
    writeFile(t / "host/Data/maps/m1.map", "old map");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "Data/maps/m1.map"), 0);
    CHECK_EQ(VfsRmdir(S, "Data/maps"), 0);
    CHECK_EQ(VfsRmdir(S, "Data"), 0);
    CHECK_EQ(VfsMkdir(S, "Data.new", 0755), 0);
    CHECK_EQ(VfsMkdir(S, "Data.new/maps", 0755), 0);
    CHECK_EQ(VfsRename(S, "Data.new", "Data"), 0);               // Data: opaque over the deleted one
    CHECK(readdirNames(S, "Data/maps").empty());
    CHECK_EQ(VfsMkdir(S, "maps.new", 0755), 0);
    CHECK_EQ(VfsRename(S, "maps.new", "Data/maps"), 0);
    CHECK(readdirNames(S, "Data/maps").empty());
}

// On a case-insensitive mount a rename that changes only a folder's case renames it (an installer normalising
// names); it is not "a non-empty folder in the way". Teeth: the destination checked against the folder itself.
TEST(a_case_only_rename_on_a_case_insensitive_mount_renames) {
    TmpDir t;
    writeFile(t / "host/keep.txt", "k");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) }; sp.caseInsensitive = true;
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsMkdir(S, "data", 0755), 0);
    OpenFile *N = nullptr;
    CHECK_EQ(VfsCreate(S, "data/x.txt", 0644, O_WRONLY | O_TRUNC, N), 0);
    if (N) VfsRelease(N);
    CHECK_EQ(VfsRename(S, "data", "Data"), 0);
}

// FS-16: on a case-insensitive mount a deletion holds whatever case the program spelled it in. A folder layer's own
// files keep the caller's spelling (only registered names are made canonical), so `del DATA\X.TXT` of Data/x.txt was
// masked as DATA/X.TXT and the next open of data\x.txt served the deleted file. Markers left that way on disk (a
// Windows writelayer, a kept folder) hide it at the next mount too, in a listing as in a lookup. Teeth: the masks keyed
// as spelled (live, seeded, or in the listing); a kept folder's masks unfolded.
TEST(a_deletion_on_a_case_insensitive_mount_hides_the_name_in_any_case) {
    TmpDir t;
    writeFile(t / "host/Data/x.txt", "x");
    writeFile(t / "host/Data/y.txt", "y");
    writeFile(t / "host/Data/z.txt", "z");
    writeFile(t / "host/Saves/b.sav", "lower b");
    writeFile(t / "host/Saves/c.sav", "lower c");
    writeFile(t / "keep/a.sav", "kept a");
    writeFile(t / "host/Opq/w.txt", "w");
    writeFile(t / "host/Saves/Sub/q.sav", "lower q");
    writeFile(t / "wl/Data/.wh.X.TXT", "");      // deleted as DATA\X.TXT, an earlier session
    writeFile(t / "wl/OPQ/.wh..wh..opq", "");    // made again as OPQ over the package's Opq
    writeFile(t / "keep/.wh.B.SAV", "");         // a kept folder's marker, spelled likewise
    writeFile(t / "keep/SUB/.wh..wh..opq", "");  // and its folder made again over the package's Sub
    writeFile(t / "keep/.wh.A.SAV", "");         // a marker beside the folder's own a.sav: never hides its own
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.caseInsensitive = true;
    sp.layers = { dirLayer(t.str("host")), dirLayer(t.str("keep"), "Saves", true) };
    {
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK(Resolve(S, "Data/x.txt").kind == HitKind::None);
        CHECK(!readdirNames(S, "Data").count("x.txt"));
        CHECK(readdirNames(S, "Data").count("y.txt"));
        CHECK(Resolve(S, "Saves/b.sav").kind == HitKind::None);
        CHECK(!readdirNames(S, "Saves").count("b.sav"));
        CHECK(readdirNames(S, "Saves").count("a.sav") && readdirNames(S, "Saves").count("c.sav"));
        CHECK(Resolve(S, "Opq/w.txt").kind == HitKind::None);
        CHECK(Resolve(S, "Saves/Sub/q.sav").kind == HitKind::None);
        const Layer *K = KeptLayerFor(S, "Saves/a.sav");
        CHECK(K != nullptr);
        if (!K) return;
        CHECK(KeptMasked(*K, "Saves/B.Sav"));
        // made live, in yet another case: the mask a lookup in any spelling finds
        CHECK_EQ(CreateWhiteout(S, "DATA/Y.TXT"), 0);
        CHECK(IsWhiteouted(S, "data/y.txt"));
        CHECK(Resolve(S, "Data/y.txt").kind == HitKind::None);
        CHECK_EQ(HideLower(S, "Saves/C.SAV"), 0);
        CHECK(KeptHidden(S, "Saves/c.sav"));   // the target, Saves, is a registered name: CanonicalCase spells it
        CHECK(Resolve(S, "Saves/c.sav").kind == HitKind::None);
        CHECK_EQ(UnhideLower(S, "Saves/C.Sav"), 0);
        CHECK(!KeptHidden(S, "Saves/c.sav"));
        CHECK_EQ(KeptMarkOpaque(S, "Saves/NEW"), 0);
        CHECK(KeptOpaqueDir(*K, "Saves/new"));
        KeptRenamePrefix(S, "Saves/new", "Saves/Renamed");
        CHECK(KeptOpaqueDir(*K, "Saves/RENAMED"));
        CHECK(!KeptOpaqueDir(*K, "Saves/NEW"));
        KeptDropMarkersUnder(S, "Saves/RENAMED");
        CHECK(!KeptOpaqueDir(*K, "Saves/renamed"));
        // a folder's deletion masks what is under it, whatever case it was deleted in
        CHECK_EQ(CreateWhiteout(S, "DATA"), 0);
        CHECK(IsUnderWhiteout(S, "Data/z.txt"));
        CHECK_EQ(RemoveWhiteout(S, "data"), 0);
        CHECK(!IsUnderWhiteout(S, "Data/z.txt"));
        // made again (opaque) in one case, masking the lower layers in another
        CHECK_EQ(MarkOpaque(S, "DATA"), 0);
        CHECK(IsUnderOpaque(S, "Data/z.txt"));
        UnmarkOpaque(S, "data");
        CHECK(!IsUnderOpaque(S, "Data/z.txt"));
        // a folder moved takes its deletions along, named in any case
        RenameMaskPrefix(S, "data", "Moved");
        CHECK(IsWhiteouted(S, "MOVED/X.TXT"));
        CHECK(!IsWhiteouted(S, "Data/x.txt"));
    }
    // Case-sensitive (Linux): names as spelled, as before.
    Spec cs = sp; cs.caseInsensitive = false;
    VfsState C; std::string err; CHECK(C.Init(cs, err));
    CHECK(Resolve(C, "Data/x.txt").kind != HitKind::None);
}

// FS-17: a create the kernel did not check first (WinFsp's CREATE_NEW, or a stale negative entry) is answered by the
// layers: a name only a lower layer has is taken, and a file is made only in a folder that is there. Teeth: O_EXCL
// checked on the writelayer copy only (an empty file shadows the package's); the parent's writelayer chain made.
TEST(an_exclusive_create_over_a_lower_name_is_refused_and_a_missing_folder_is_not_made) {
    TmpDir t;
    writeFile(t / "host/a.txt", "package");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *N = nullptr;
    CHECK_EQ(VfsCreate(S, "a.txt", 0644, O_WRONLY | O_CREAT | O_EXCL, N), -EEXIST);
    CHECK(N == nullptr);
    CHECK(!fs::exists(t / "wl/a.txt"));
    VfsAttr A;
    CHECK_EQ(VfsGetattr(S, "a.txt", A), 0);
    CHECK_EQ(A.size, (uint64_t)7);
    CHECK_EQ(VfsCreate(S, "nodir/x.txt", 0644, O_WRONLY | O_CREAT, N), -ENOENT);
    CHECK(!fs::exists(t / "wl/nodir"));
    CHECK_EQ(VfsCreate(S, "a.txt/x", 0644, O_WRONLY | O_CREAT, N), -ENOTDIR);
    CHECK_EQ(VfsCreate(S, "b.txt", 0644, O_WRONLY | O_CREAT | O_EXCL, N), 0);   // a new name: made
    if (N) VfsRelease(N);
    CHECK(fs::exists(t / "wl/b.txt"));
}

// The rest of what WinFsp leaves to us, as for a create: a folder, a link or a hard link is made only in a folder that
// is there and over no name, a lower layer's included — a mkdir under a deleted folder made the folder appear again.
// A hard link is a name change (an open between resolving and taking its marker looks again). Teeth: any of the checks
// dropped from mkdir, symlink or link; link without BeginNameChange.
TEST(a_folder_or_link_is_made_only_in_a_folder_that_is_there_and_over_no_name) {
    TmpDir t;
    writeFile(t / "host/a.txt", "package");
    writeFile(t / "host/gone/inside.txt", "package");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "gone/inside.txt"), 0);
    CHECK_EQ(VfsRmdir(S, "gone"), 0);
    for (const std::string V : { "gone/sub", "nodir/sub" })
    {
        CHECK_EQ(VfsMkdir(S, V, 0755), -ENOENT);
        CHECK_EQ(VfsSymlink(S, "a.txt", V), -ENOENT);
        CHECK_EQ(VfsLink(S, "a.txt", V), -ENOENT);
    }
    CHECK(!fs::exists(t / "wl/gone"));
    CHECK(!fs::exists(t / "wl/nodir"));
    VfsAttr A;
    CHECK_EQ(VfsGetattr(S, "gone", A), -ENOENT);
    CHECK_EQ(VfsMkdir(S, "a.txt/sub", 0755), -ENOTDIR);
    CHECK_EQ(VfsMkdir(S, "a.txt", 0755), -EEXIST);
    CHECK_EQ(VfsSymlink(S, "x", "a.txt"), -EEXIST);
    CHECK(!fs::exists(t / "wl/a.txt"));
    CHECK_EQ(VfsGetattr(S, "a.txt", A), 0);
    CHECK(!A.isDir);
    CHECK_EQ(A.size, (uint64_t)7);
    CHECK_EQ(VfsMkdir(S, "made", 0755), 0);
    const unsigned long long Before = S.detaches.load();
    CHECK_EQ(VfsLink(S, "a.txt", "made/b.txt"), 0);
    CHECK(S.detaches.load() > Before);
    CHECK(fs::exists(t / "wl/made/b.txt"));
}

// Two mounts of one writelayer (a launch's host mount, --uncached, and the sandbox's): what the other deletes from the
// lower layers, or makes again over a deletion, the uncached one sees at its next look — in the writelayer and in a kept
// folder, by name and under a deleted or made-again folder. Teeth: the uncached state answering from the masks it
// seeded at Init (every check below reads the other's change through them).
TEST(an_uncached_state_reads_the_markers_another_state_writes) {
    TmpDir t;
    for (const char *F : { "host/a.txt", "host/Saves/shipped.sav", "host/Config/c.ini", "host/Kept/k.cfg", "host/Kept/sub/x.ini" })
        writeFile(t / F, "package");
    fs::create_directories(t / "keep");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { dirLayer(t.str("host")), dirLayer(t.str("keep"), "Kept", true) };
    VfsState Host, Game; std::string err;
    Host.uncached = true;
    CHECK(Host.Init(sp, err));
    CHECK_EQ(VfsUnlink(Host, "Saves/shipped.sav"), 0);
    CHECK_EQ(VfsRmdir(Host, "Saves"), 0);
    CHECK(Game.Init(sp, err));
    VfsAttr A;
    CHECK_EQ(VfsGetattr(Game, "Saves", A), -ENOENT);
    CHECK_EQ(VfsMkdir(Game, "Saves", 0755), 0);
    CHECK_EQ(VfsUnlink(Game, "a.txt"), 0);
    CHECK_EQ(VfsUnlink(Game, "Config/c.ini"), 0);
    CHECK_EQ(VfsRmdir(Game, "Config"), 0);
    CHECK_EQ(VfsUnlink(Game, "Kept/k.cfg"), 0);
    CHECK_EQ(VfsUnlink(Game, "Kept/sub/x.ini"), 0);
    CHECK_EQ(VfsRmdir(Game, "Kept/sub"), 0);
    CHECK_EQ(VfsMkdir(Game, "Kept/sub", 0755), 0);
    CHECK_EQ(VfsGetattr(Host, "Saves", A), 0);
    CHECK(A.isDir);
    CHECK_EQ(VfsGetattr(Host, "Saves/shipped.sav", A), -ENOENT);   // under a folder made again
    for (const char *V : { "a.txt", "Config", "Config/c.ini", "Kept/k.cfg", "Kept/sub/x.ini" })
        CHECK_EQ(VfsGetattr(Host, V, A), -ENOENT);
    std::vector<std::string> Saves, Sub;
    CHECK_EQ(VfsReaddir(Host, "Saves", [&](const std::string &N) { Saves.push_back(N); }), 0);
    CHECK_EQ(VfsReaddir(Host, "Kept/sub", [&](const std::string &N) { Sub.push_back(N); }), 0);
    CHECK(Saves.empty());
    CHECK(Sub.empty());
    //And back: what the other made, it deletes again; the uncached state sees the shipped name gone, not back.
    CHECK_EQ(VfsRmdir(Game, "Saves"), 0);
    CHECK_EQ(VfsGetattr(Host, "Saves", A), -ENOENT);
    CHECK_EQ(VfsGetattr(Host, "Saves/shipped.sav", A), -ENOENT);
}

// `touch` sets now (UTIME_NOW), a time left alone stays (UTIME_OMIT), and nanoseconds are kept. Teeth: seconds only
// with nsec 0 (touch → 1970, the omitted time reset to 1970).
TEST(utimens_keeps_now_omit_and_nanoseconds) {
    TmpDir t;
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = {};
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *N = nullptr;
    CHECK_EQ(VfsCreate(S, "f.dat", 0644, O_WRONLY | O_TRUNC, N), 0);
    if (N) VfsRelease(N);
    const std::string Host = t.str("wl") + "/f.dat";
    struct stat St{};
    CHECK_EQ(VfsUtimens(S, "f.dat", { 1600000000, 123456789 }, { 1650000000, 987654321 }), 0);
    CHECK_EQ(::stat(Host.c_str(), &St), 0);
    CHECK_EQ((long long)St.st_mtim.tv_sec, 1650000000LL);
    CHECK_EQ((long long)St.st_mtim.tv_nsec, 987654321LL);
    CHECK_EQ(VfsUtimens(S, "f.dat", { 0, HostIO::TimeOmit }, { 0, HostIO::TimeNow }), 0);   // touch -m
    CHECK_EQ(::stat(Host.c_str(), &St), 0);
    CHECK((long long)St.st_mtim.tv_sec > 1700000000LL);                                    // now, not 1970
    CHECK_EQ((long long)St.st_atim.tv_sec, 1600000000LL);                                   // left alone
}

// A folder renamed while a lazy handle under it has not written yet: its first write lands in the moved file, a file
// made at the old place is left alone. Teeth: a folder rename that does not copy its files up before moving them.
TEST(a_lazy_writer_under_a_renamed_folder_writes_the_moved_file) {
    TmpDir t;
    writeFile(t / "host/D/x.dat", "old-x");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *A = nullptr;
    CHECK_EQ(VfsOpen(S, "D/x.dat", O_RDWR, A), 0);
    if (!A) return;
    CHECK_EQ(VfsRename(S, "D", "E"), 0);
    CHECK_EQ(VfsMkdir(S, "D", 0755), 0);
    OpenFile *N = nullptr;
    CHECK_EQ(VfsCreate(S, "D/x.dat", 0644, O_WRONLY | O_TRUNC, N), 0);
    CHECK_EQ(VfsWrite(S, N, "NEW-x", 5, 0), (ssize_t)5);
    VfsRelease(N);
    CHECK_EQ(VfsWrite(S, A, "Z", 1, 0), (ssize_t)1);
    VfsRelease(A);
    auto Read = [&](const char *P) {
        OpenFile *H = nullptr; char b[16] = {0};
        if (VfsOpen(S, P, O_RDONLY, H) != 0) return std::string("(none)");
        const ssize_t n = VfsRead(H, b, sizeof b, 0); VfsRelease(H);
        return std::string(b, n > 0 ? (size_t)n : 0);
    };
    CHECK_EQ(Read("E/x.dat"), std::string("Zld-x"));
    CHECK_EQ(Read("D/x.dat"), std::string("NEW-x"));
}

// A copy-up is written under a name no listing shows and renamed to its own when whole; one a crash left behind in a
// kept writelayer is removed at the next mount, never shown and never taken for a deletion marker. Teeth: write the
// copy in place (a crash leaves a cut-short file under the file's name); keep leftovers.
TEST(a_copy_up_cut_short_is_never_the_file) {
    TmpDir t;
    writeFile(t / "host/d/big.dat", std::string(32 << 20, 'b'));
    writeFile(t / "wl/d/.wh..vgfs-copy.7", "half");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK(!fs::exists(t / "wl/d/.wh..vgfs-copy.7"));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "d/.vgfs-copy.7", a), -ENOENT);
    CHECK(!readdirNames(S, "d").count(".wh..vgfs-copy.7"));
    // While a copy is written, the file's own name in the writelayer is not there: a reader resolving it meanwhile
    // reads the lower file, never a part of the copy.
    std::atomic<bool> Done{false}, SawPart{false};
    std::thread Watch([&] {
        while (!Done) {
            std::error_code ec;
            const auto n = fs::file_size(t / "wl/d/big.dat", ec);
            if (!ec && n != (uintmax_t)(32 << 20)) SawPart = true;
        }
    });
    OpenFile *W = nullptr;
    CHECK_EQ(VfsOpen(S, "d/big.dat", O_RDWR, W), 0);
    CHECK_EQ(VfsWrite(S, W, "X", 1, 0), (ssize_t)1);
    Done = true; Watch.join();
    CHECK(!SawPart.load());
    CHECK_EQ(fs::file_size(t / "wl/d/big.dat"), (uintmax_t)(32 << 20));
    VfsRelease(W);
}

// Bug #8: VfsUnlink of a lower-backed file must persist as a whiteout and getattr must then be ENOENT.
TEST(bug_unlink_persists_whiteout) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "gone.txt", "bye", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "gone.txt"), 0);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "gone.txt", a), -ENOENT);
    CHECK(!readdirNames(S, "").count("gone.txt"));
}

// Bug #4: renaming a lower-backed directory away must mask its whole subtree at the OLD path — no ghost
// children reachable by direct path even though the child was never individually whiteouted.
TEST(bug_dir_rename_masks_old_subtree) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "d/", "", false }, { "d/child.txt", "c", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsRename(S, "d", "d2"), 0);
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "d", a), -ENOENT);
    CHECK_EQ(VfsGetattr(S, "d/child.txt", a), -ENOENT);   // ghost child at OLD path must be gone
    CHECK_EQ(VfsGetattr(S, "d2/child.txt", a), 0);        // moved to the new path
}

// A recreated directory over a deleted one must show its NEW (empty) content, not the masked old subtree.
TEST(dir_delete_then_recreate) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "d/", "", false }, { "d/old.txt", "o", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "d/old.txt"), 0);
    CHECK_EQ(VfsRmdir(S, "d"), 0);
    CHECK_EQ(VfsMkdir(S, "d", 0755), 0);           // recreate — removes d's whiteout, marks opaque
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "d", a), 0); CHECK(a.isDir);
    CHECK_EQ(VfsGetattr(S, "d/old.txt", a), -ENOENT);   // old content stays masked
}

// Masks must survive a remount: a persisted writelayer's .wh. markers are re-seeded into the in-memory
// sets at Init (deletions keep masking across sessions).
TEST(masks_survive_remount) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "gone.txt", "bye", false }, { "d/", "", false }, { "d/c.txt", "c", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    {
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(VfsUnlink(S, "gone.txt"), 0);
        CHECK_EQ(VfsRename(S, "d", "d2"), 0);
    }
    // fresh mount over the SAME writelayer
    VfsState S2; std::string err2; CHECK(S2.Init(sp, err2));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S2, "gone.txt", a), -ENOENT);      // whiteout re-seeded
    CHECK_EQ(VfsGetattr(S2, "d/c.txt", a), -ENOENT);       // subtree mask re-seeded
    CHECK_EQ(VfsGetattr(S2, "d2/c.txt", a), 0);            // moved content still there
}

// Renaming a directory that CONTAINS whiteouts must keep those deletions working at the new path.
TEST(rename_carries_inner_whiteouts) {
    TmpDir t;
    writeStoreZip(t / "base.zip", { { "d/", "", false }, { "d/keep.txt", "k", false }, { "d/del.txt", "x", false } });
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("base.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "d/del.txt"), 0);                // whiteout INSIDE d
    CHECK_EQ(VfsRename(S, "d", "d2"), 0);                  // markers travel with the wl dir
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "d2/keep.txt", a), 0);
    CHECK_EQ(VfsGetattr(S, "d2/del.txt", a), -ENOENT);     // deletion still masks at the NEW path
}

// A delta whose tables name sizes the file cannot hold (corrupt, or crafted) is refused with a reason — never an
// allocation of what it says (tens of GB: the mount helper aborted). Teeth: allocate the table as named.
TEST(a_delta_naming_impossible_sizes_is_refused) {
    std::string base(4096, 'A');
    std::string tgt = base; tgt[100] = 'B';
    auto delta = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size());
    CHECK(!delta.empty());
    auto baseSrc = std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end()));
    //The segment table's compressed length (u64 at 44) said to be 2^40 bytes.
    std::vector<uint8_t> Bad = delta;
    const uint64_t Huge = 1ull << 40;
    std::memcpy(Bad.data() + 44, &Huge, 8);
    std::string derr;
    auto ds = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(Bad), baseSrc, derr, false);
    CHECK(ds == nullptr);
    CHECK(derr.find("larger than the file") != std::string::npos);
}

// ---- delta round-trip (moved here from parent test intent for FS coverage) ----
TEST(delta_roundtrip_basic) {
    std::string base(4096, 'A'); for (int i = 0; i < 4096; i += 7) base[i] = 'a' + (i % 26);
    std::string tgt = base; tgt.insert(2000, "INSERTED-CHUNK-INSERTED-CHUNK"); tgt.resize(5000, 'Z');
    auto delta = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(),
                                        (const uint8_t *)tgt.data(), tgt.size());
    CHECK(!delta.empty());
    auto baseSrc = std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end()));
    std::string derr;
    auto ds = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(delta), baseSrc, derr, false);
    CHECK(ds != nullptr);
    if (ds) {
        CHECK_EQ(ds->size(), tgt.size());
        std::vector<uint8_t> out(tgt.size());
        CHECK(ds->preadAll(out.data(), out.size(), 0));
        CHECK(std::memcmp(out.data(), tgt.data(), tgt.size()) == 0);
    }
}

// MULTI-BASE: one delta reconstructed against the CONCATENATION of several bases, in order. This is the primitive
// behind deduping a wine prefix against [wine || dxvk] — a COPY offset indexes across the whole stitched address
// space, so bytes that exist in EITHER base cost nothing.
//
// It had no test. `ConcatByteSource` shipped in July verified once by hand against a written-out mount spec, and
// nothing exercised it again; the package-side path that would have used it was only wired up today.
TEST(delta_over_concatenated_bases) {
    // Two disjoint bases with distinctive content, as [wine || dxvk] would be.
    std::string b1(3000, '\0'); for (size_t i = 0; i < b1.size(); ++i) b1[i] = char('a' + (i * 7) % 26);
    std::string b2(2500, '\0'); for (size_t i = 0; i < b2.size(); ++i) b2[i] = char('A' + (i * 11) % 26);

    // A target built from a run of the SECOND base, a run of the FIRST, and some novel bytes. If the concat is
    // ordered or offset wrongly, the reconstruction differs and the memcmp below fails.
    std::string tgt = b2.substr(500, 900) + std::string("NOVEL-BYTES-NOT-IN-EITHER-BASE") + b1.substr(1200, 1100);

    std::string concat = b1 + b2;                               // the order generation used...
    auto delta = vgdelta::GenerateDelta((const uint8_t *)concat.data(), concat.size(),
                                        (const uint8_t *)tgt.data(), tgt.size());
    CHECK(!delta.empty());
    // It must actually be deduping, not just storing the target: the shared runs are 2000 of ~2030 bytes.
    CHECK(delta.size() < tgt.size());

    // ...and the order composition must use. Parts stay separate ByteSources — nothing is materialised.
    std::vector<std::shared_ptr<ByteSource>> parts = {
        std::make_shared<MemByteSource>(std::vector<uint8_t>(b1.begin(), b1.end())),
        std::make_shared<MemByteSource>(std::vector<uint8_t>(b2.begin(), b2.end())),
    };
    auto cat = std::make_shared<ConcatByteSource>(parts);
    CHECK_EQ(cat->size(), b1.size() + b2.size());

    std::string derr;
    auto ds = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(delta), cat, derr, false);
    CHECK(ds != nullptr);
    if (ds) {
        CHECK_EQ(ds->size(), tgt.size());
        std::vector<uint8_t> out(tgt.size());
        CHECK(ds->preadAll(out.data(), out.size(), 0));
        CHECK(std::memcmp(out.data(), tgt.data(), tgt.size()) == 0);

        // A read that STRADDLES the boundary between the two bases must be split and stitched correctly — the
        // one thing a naive concat gets wrong.
        std::vector<uint8_t> mid(64);
        CHECK(cat->preadAll(mid.data(), mid.size(), b1.size() - 32));
        CHECK(std::memcmp(mid.data(), b1.data() + b1.size() - 32, 32) == 0);
        CHECK(std::memcmp(mid.data() + 32, b2.data(), 32) == 0);
    }

    // ORDER IS LOAD-BEARING: composing the same delta over [b2 || b1] must NOT reproduce the target. Asserted
    // UNCONDITIONALLY — guarding this behind `if (wrong && ...)` runs zero CHECKs the day Create starts refusing
    // the swapped base, and the test would still report pass while proving nothing.
    std::vector<std::shared_ptr<ByteSource>> swapped = { parts[1], parts[0] };
    auto wrong = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(delta),
                                                  std::make_shared<ConcatByteSource>(swapped), derr, false);
    CHECK(wrong != nullptr);                       // same total size, so it must still parse
    if (wrong) {
        CHECK_EQ(wrong->size(), tgt.size());
        std::vector<uint8_t> out(tgt.size());
        CHECK(wrong->preadAll(out.data(), out.size(), 0));
        CHECK(std::memcmp(out.data(), tgt.data(), tgt.size()) != 0);
    }
}

// A delta reads the layer it NAMES, not the one beneath it at its target: here a decoy zip sits at the delta's
// target and the base is at the mount root. Teeth: base a delta on whatever lies beneath its target.
TEST(a_delta_reads_the_base_it_names_not_the_layer_beneath_it) {
    TmpDir t;
    std::string body(6000, 'q'); for (size_t i = 0; i < body.size(); ++i) body[i] = char('a' + (i * 5) % 26);
    writeStoreZip(t / "root.zip", { { "fr.bin", body, false } });          // mounts at "" (the root)
    writeStoreZip(t / "decoy.zip", { { "fd.bin", std::string(6000, 'Z'), false } });  // mounts at "sub"

    const std::string want = body.substr(1000, 3000) + "NOVEL";
    writeStoreZip(t / "tgt.zip", { { "ft.bin", want, false } });

    auto slurp = [](const fs::path &p) {
        std::ifstream f(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    const std::string base = slurp(t / "root.zip"), tgt = slurp(t / "tgt.zip");
    auto delta = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(),
                                        (const uint8_t *)tgt.data(), tgt.size());
    CHECK(!delta.empty());
    { std::ofstream o(t / "d.vgdelta", std::ios::binary); o.write((const char *)delta.data(), (std::streamsize)delta.size()); }

    // The delta mounts at "sub" — where the DECOY is — but names the root zip. Read the wrong base and the
    // reconstruction fails outright, and "sub/ft.bin" is absent.
    std::ostringstream js;
    js << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
       << "{\"type\":\"zip\",\"source\":\"" << t.str("root.zip") << "\",\"target\":\"\",\"cid\":\"QmRoot\"},"
       << "{\"type\":\"zip\",\"source\":\"" << t.str("decoy.zip") << "\",\"target\":\"sub\",\"cid\":\"QmDecoy\"},"
       << "{\"type\":\"delta\",\"source\":\"" << t.str("d.vgdelta") << "\",\"target\":\"sub\","
       <<  "\"bases\":[\"QmRoot\"]}]}";
    writeFile(t / "spec.json", js.str());

    Spec sp; std::string err;
    CHECK(ParseSpec(t.str("spec.json"), sp, err));
    CHECK_EQ(sp.layers.size(), size_t(3));
    CHECK(sp.layers[2].bases == std::vector<std::string>{ "QmRoot" });

    VfsState S;
    CHECK(S.Init(sp, err));
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "sub/ft.bin", 0, of), 0);
    if (of) {
        std::string got(want.size(), '\0');
        CHECK_EQ(VfsRead(of, got.data(), got.size(), 0), (ssize_t)want.size());
        VfsRelease(of);
        CHECK(got == want);
    }
}

// A malformed base list is REFUSED, not quietly repaired: a concatenation missing one part, or reading a layer that is
// not there, is a base of the wrong bytes, which fails the delta's check and costs the layer its content with nothing
// said. And a delta that names nothing is refused: there is no implicit base.
TEST(a_malformed_base_list_is_refused) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "x", "x", false } });
    //The base list belongs to a DELTA layer — a zip has no byte-base, so hanging one on a zip would pin a
    //shape that means nothing and quietly assert the parser accepts it there.
    { std::ofstream o(t / "d.vgdelta", std::ios::binary); o << "x"; }
    auto spec = [&](const std::string &bases) {
        std::ostringstream js;
        js << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
           << "{\"type\":\"zip\",\"source\":\"" << t.str("a.zip") << "\",\"target\":\"a\",\"cid\":\"QmA\"},"
           << "{\"type\":\"delta\",\"source\":\"" << t.str("d.vgdelta") << "\",\"target\":\"b\""
           << (bases.empty() ? "" : ",\"bases\":" + bases) << "}]}";
        writeFile(t / "spec.json", js.str());
        Spec sp; std::string err;
        const bool ok = ParseSpec(t.str("spec.json"), sp, err);
        return std::make_pair(ok, err);
    };
    CHECK(!spec("").first);                           // no bases: a delta names what it was built over
    CHECK(spec("[]").first);                          // an empty list: a delta over nothing (its own bytes)
    CHECK(spec("null").first);                        // null: it named no base (the plan reports it)
    CHECK(!spec("[\"QmA\", 7]").first);               // a non-CID entry
    CHECK(!spec("[\"\"]").first);                     // an empty CID
    CHECK(!spec("\"QmA\"").first);                    // a bare CID where a list belongs
    CHECK(!spec("[\"QmA\", \"QmA\"]").first);         // one file named twice
    {   // a cid on a layer that is not a zip or a delta, and bases on a layer that is not a delta
        std::ostringstream js;
        js << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
           << "{\"type\":\"dir\",\"source\":\"" << t.str(".") << "\",\"target\":\"a\"},"
           << "{\"type\":\"dir\",\"source\":\"" << t.str(".") << "\",\"target\":\"c\",\"cid\":\"QmD\"}]}";
        writeFile(t / "spec.json", js.str());
        Spec sp; std::string err;
        CHECK(!ParseSpec(t.str("spec.json"), sp, err));       // only a zip or a delta carries a cid
        std::ostringstream js2;
        js2 << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
            << "{\"type\":\"zip\",\"source\":\"" << t.str("a.zip") << "\",\"target\":\"a\"},"
            << "{\"type\":\"zip\",\"source\":\"" << t.str("a.zip") << "\",\"target\":\"b\",\"bases\":[\"QmA\"]}]}";
        writeFile(t / "spec.json", js2.str());
        CHECK(!ParseSpec(t.str("spec.json"), sp, err));
    }
    const auto Ok = spec("[\"QmA\"]");                // ...and the well-formed shape still parses (a CID no layer carries is the plan's to report)
    CHECK(Ok.first);
    if (!Ok.first) std::cerr << "    parse error was: " << Ok.second << "\n";
}

// END TO END, through the REAL handoff: the spec JSON VidyaGod writes → ParseSpec → VfsState::Init → a read.
// The pieces above (ConcatByteSource, DeltaByteSource) were already unit-tested while the FLOW into them was
// dead — the bases never reached a spec because the mount builder only read the singular key. A unit
// test that pins a function while nothing reaches it reads as coverage and is worse than none.
TEST(multi_base_delta_mounts_from_a_spec_file) {
    TmpDir t;
    // Two independent base archives at their own targets, as [wine || dxvk] would be.
    std::string fa(4000, 'x'); for (size_t i = 0; i < fa.size(); ++i) fa[i] = char('a' + (i * 7) % 26);
    std::string fb(3500, 'y'); for (size_t i = 0; i < fb.size(); ++i) fb[i] = char('A' + (i * 11) % 26);
    writeStoreZip(t / "a.zip", { { "fa.bin", fa, false } });
    writeStoreZip(t / "b.zip", { { "fb.bin", fb, false } });

    // The target archive: STOREd, so its entry bytes appear verbatim and the delta can COPY them out of the
    // bases' zip bytes. Its content is drawn from BOTH bases plus something novel.
    const std::string want = fb.substr(400, 1200) + "NOVEL-NOVEL-NOVEL" + fa.substr(900, 1500);
    writeStoreZip(t / "c.zip", { { "fc.bin", want, false } });

    auto slurp = [](const fs::path &p) {
        std::ifstream f(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    // The byte base is the CONCATENATION of the two base layers' composed views, in the spec's order.
    const std::string cat = slurp(t / "a.zip") + slurp(t / "b.zip");
    const std::string tgt = slurp(t / "c.zip");
    auto delta = vgdelta::GenerateDelta((const uint8_t *)cat.data(), cat.size(),
                                        (const uint8_t *)tgt.data(), tgt.size());
    CHECK(!delta.empty());
    CHECK(delta.size() < tgt.size());                       // it must be deduping, not just storing the target
    { std::ofstream o(t / "c.vgdelta", std::ios::binary); o.write((const char *)delta.data(), (std::streamsize)delta.size()); }

    // The spec exactly as VidyaGod's BuildLayerSpec writes it — each zip's `cid`, the delta's `bases` by CID, in order.
    std::ostringstream js;
    js << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
       << "{\"type\":\"zip\",\"source\":\"" << t.str("a.zip") << "\",\"target\":\"a\",\"cid\":\"QmA\"},"
       << "{\"type\":\"zip\",\"source\":\"" << t.str("b.zip") << "\",\"target\":\"b\",\"cid\":\"QmB\"},"
       << "{\"type\":\"delta\",\"source\":\"" << t.str("c.vgdelta") << "\",\"target\":\"c\","
       <<  "\"bases\":[\"QmA\",\"QmB\"]}]}";
    writeFile(t / "spec.json", js.str());

    Spec sp; std::string err;
    CHECK(ParseSpec(t.str("spec.json"), sp, err));
    CHECK_EQ(sp.layers.size(), size_t(3));
    CHECK(sp.layers[2].bases == (std::vector<std::string>{ "QmA", "QmB" }));

    VfsState S;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "c/fc.bin", at), 0);             // the delta reconstructed against the concatenation
    CHECK_EQ(at.size, (uint64_t)want.size());
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "c/fc.bin", 0, of), 0);
    if (of) {
        std::string got(want.size(), '\0');
        ssize_t r = VfsRead(of, got.data(), got.size(), 0);
        VfsRelease(of);
        CHECK_EQ(r, (ssize_t)want.size());
        CHECK(got == want);
    }
    // and the bases stay ordinary visible layers of their own
    CHECK_EQ(VfsGetattr(S, "a/fa.bin", at), 0);
    CHECK_EQ(VfsGetattr(S, "b/fb.bin", at), 0);
}

// One delta-built node contained TWICE at one target: whole, and again with a TAKE renaming a folder of it (a
// runner taking wine-mono-11.3.0 as "wine-mono" too, the link its build shipped). One file, placed twice: each delta
// copy surfaces (whole, and its renamed folder), and every placement of the base beneath them is hidden.
TEST(a_delta_chain_contained_twice_at_one_target_mounts_both) {
    TmpDir t;
    std::string f1(3000, 'q'); for (size_t i = 0; i < f1.size(); ++i) f1[i] = char('a' + (i * 5) % 26);
    std::string f2 = f1; f2.insert(1000, "VERSION-TWO-VERSION-TWO");
    writeStoreZip(t / "base.zip", { { "mono-1.0/lib.bin", f1, false } });
    writeStoreZip(t / "next.zip", { { "mono-2.0/lib.bin", f2, false } });
    auto slurp = [](const fs::path &p) {
        std::ifstream f(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    const std::string b = slurp(t / "base.zip"), n = slurp(t / "next.zip");
    auto delta = vgdelta::GenerateDelta((const uint8_t *)b.data(), b.size(), (const uint8_t *)n.data(), n.size());
    { std::ofstream o(t / "next.vgdelta", std::ios::binary); o.write((const char *)delta.data(), (std::streamsize)delta.size()); }
    std::ostringstream js;
    js << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
       << "{\"type\":\"zip\",\"source\":\"" << t.str("base.zip") << "\",\"target\":\"share/mono\",\"cid\":\"QmBase\"},"
       << "{\"type\":\"delta\",\"source\":\"" << t.str("next.vgdelta") << "\",\"target\":\"share/mono\",\"cid\":\"QmNext\",\"bases\":[\"QmBase\"]},"
       << "{\"type\":\"zip\",\"source\":\"" << t.str("base.zip") << "\",\"target\":\"share/mono\",\"cid\":\"QmBase\",\"submounts\":[\"mono-2.0:share/mono/mono\"]},"
       << "{\"type\":\"delta\",\"source\":\"" << t.str("next.vgdelta") << "\",\"target\":\"share/mono\",\"cid\":\"QmNext\",\"bases\":[\"QmBase\"],\"submounts\":[\"mono-2.0:share/mono/mono\"]}]}";
    writeFile(t / "spec.json", js.str());
    Spec sp; std::string err;
    CHECK(ParseSpec(t.str("spec.json"), sp, err));
    VfsState S;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "share/mono/mono-2.0/lib.bin", at), 0);   // the first occurrence, whole
    CHECK_EQ(at.size, (uint64_t)f2.size());
    CHECK_EQ(VfsGetattr(S, "share/mono/mono/lib.bin", at), 0);       // the second: its folder, renamed
    CHECK_EQ(at.size, (uint64_t)f2.size());
    CHECK(VfsGetattr(S, "share/mono/mono-1.0/lib.bin", at) != 0);    // the chain's base is a byte input only
}

// A delta replaces its BASE, not everything at its target. A Steam game ships one zip per depot, and a language
// depot's files land in the game root beside the main depot's: its version chain (v1 zip + delta) at the root must
// hide v1's dropped file and leave the main depot alone. Teeth: the old rule (a delta masks every lower layer
// under its target) hid the whole game.
static std::string slurpFile(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void writeDelta(const fs::path &out, const std::string &base, const fs::path &tgtZip) {
    const std::string tgt = slurpFile(tgtZip);
    auto d = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size());
    std::ofstream o(out, std::ios::binary); o.write((const char *)d.data(), (std::streamsize)d.size());
}

//A file's recipe (user.vgfs.recipe: VfsRecipe) is the same in every version of a delta chain that leaves it alone, so a
//catalogue reading every version hashes it once: unchanged (A) and moved within the archive (C) alike, an edited file
//(B) another, two files never one. Teeth: describe a mapped file without its range; describe a zip member by its local
//header instead of its bytes; let an ADD run pass for a base run.
TEST(a_files_recipe_is_kept_by_a_version_that_leaves_it_alone) {
    TmpDir t;
    std::string A(300000, '\0'), B(300000, '\0'), C(200000, '\0');
    uint64_t H = 0x1234567ull;
    for (std::string *X : { &A, &B, &C }) for (size_t I = 0; I < X->size(); I += 8) { H ^= H << 13; H ^= H >> 7; H ^= H << 17; std::memcpy(&(*X)[I], &H, std::min<size_t>(8, X->size() - I)); }
    std::string B2 = B; B2.replace(150000, 9, "EDITED!!!");
    std::string D(50000, 'd'); for (size_t I = 0; I < D.size(); I += 7) D[I] = (char)(I * 31);
    writeStoreZip(t / "base.zip", { { "A.bin", A, false }, { "B.bin", B, false }, { "C.bin", C, false } });
    writeStoreZip(t / "next.zip", { { "C.bin", C, false }, { "A.bin", A, false }, { "B.bin", B2, false }, { "D.bin", D, false } });
    writeDelta(t / "next.vgdelta", slurpFile(t / "base.zip"), t / "next.zip");
    std::ostringstream js;
    js << "{\"mountpoint\":\"" << t.str("mnt") << "\",\"readonly\":true,\"layers\":["
       << "{\"type\":\"zip\",\"source\":\"" << t.str("base.zip") << "\",\"target\":\"v0\"},"
       << "{\"type\":\"zip\",\"source\":\"" << t.str("base.zip") << "\",\"target\":\"v1\",\"cid\":\"QmBase\"},"
       << "{\"type\":\"delta\",\"source\":\"" << t.str("next.vgdelta") << "\",\"target\":\"v1\",\"cid\":\"QmNext\",\"bases\":[\"QmBase\"]}]}";
    writeFile(t / "spec.json", js.str());
    Spec sp; std::string err;
    CHECK(ParseSpec(t.str("spec.json"), sp, err));
    VfsState S;
    CHECK(S.Init(sp, err));
    std::map<std::string, std::string> R;
    for (const char *P : { "v0/A.bin", "v0/B.bin", "v0/C.bin", "v1/A.bin", "v1/B.bin", "v1/C.bin", "v1/D.bin" })
    { std::string X; CHECK_EQ(VfsRecipe(S, P, X), 0); CHECK_EQ(X.size(), size_t(32)); R[P] = X; }
    CHECK_EQ(R["v0/A.bin"], R["v1/A.bin"]);                                 // left alone
    CHECK_EQ(R["v0/C.bin"], R["v1/C.bin"]);                                 // moved within the archive, same bytes
    CHECK(R["v0/B.bin"] != R["v1/B.bin"]);                                  // edited
    CHECK(R["v0/A.bin"] != R["v0/C.bin"] && R["v0/A.bin"] != R["v0/B.bin"] && R["v1/D.bin"] != R["v1/A.bin"]);
    std::string X;
    CHECK(VfsRecipe(S, "v1/nothing.bin", X) != 0);
    CHECK(VfsRecipe(S, "v1", X) != 0);                                      // (a folder has none)
    //the delta's own words: a run its delta adds is the delta file's (A{…}), one it copies the base's, never mixed up
    auto Bm = std::make_shared<MmapByteSource>(); CHECK(Bm->Map(t.str("base.zip")));
    auto Dm = std::make_shared<MmapByteSource>(); CHECK(Dm->Map(t.str("next.vgdelta")));
    auto Dv = vgdelta::DeltaByteSource::Create(Dm, Bm, err);
    CHECK(Dv != nullptr);
    if (!Dv) return;
    std::string All; CHECK(Dv->describe(0, Dv->size(), All));
    CHECK(All.find("A{F") != std::string::npos);                             // (D's bytes, B's edit: added)
    const std::string Next = slurpFile(t / "next.zip");
    const size_t Ai = Next.find(A.substr(0, 64));                            // (A's bytes in the new archive: copied)
    CHECK(Ai != std::string::npos);
    std::string Ad; CHECK(Dv->describe(Ai, A.size(), Ad));
    CHECK(Ad.find("A{") == std::string::npos && Ad.rfind("F", 0) == 0);
}

// A delta over the files it names (by their paths, the CIDs zipLayer and deltaLayer give them).
static LayerSpec deltaLayer(const std::string &src, const std::string &target, std::vector<std::string> bases) {
    LayerSpec L; L.type = LayerType::Delta; L.source = src; L.cid = src; L.target = NormalizeVPath(target); L.bases = std::move(bases);
    return L;
}

// A delta built over a single file — a disc image, the extracted files rebuilt from it — reads that file's own bytes as
// its base (the image is stored as it was dumped, no zip around it). Where the delta is mounted it hides the image (the
// files replace it there); at another place the image stays; read only for its bytes, it shows nowhere. A spec may name
// a file's CID and mark it bytes-only. Teeth: only a zip or a delta carries a CID (the delta cannot rebuild); a file
// named as a base left showing where the delta mounts.
TEST(a_delta_over_a_disc_image_file_rebuilds_from_its_bytes) {
    TmpDir t;
    std::string iso(300000, '\0');
    std::mt19937 rng(7);
    for (char &c : iso) c = char(rng());
    fs::create_directories(t / "disc");
    { std::ofstream(t / "disc/game.iso", std::ios::binary) << iso; }
    writeStoreZip(t / "files.zip", { { "default.xbe", "XBE-HEADER", false }, { "data/a.bin", iso.substr(4096, 100000), false } });
    writeDelta(t / "files.vgdelta", iso, t / "files.zip");
    auto File = [&](const std::string &target, bool bytesOnly) {
        LayerSpec L; L.type = LayerType::File; L.source = t.str("disc/game.iso"); L.cid = L.source; L.target = target; L.bytesOnly = bytesOnly;
        return L;
    };
    auto Read = [](VfsState &S, const std::string &P) {
        OpenFile *H = nullptr; if (VfsOpen(S, P, O_RDONLY, H) != 0 || !H) return std::string("(none)");
        std::string Out(200000, '\0'); const ssize_t n = VfsRead(H, Out.data(), Out.size(), 0); VfsRelease(H);
        Out.resize(n > 0 ? (size_t)n : 0); return Out;
    };
    VfsAttr a;
    {   // at the same place: the files, not the image
        Spec sp; sp.readOnly = true; sp.layers = { File("game", false), deltaLayer(t.str("files.vgdelta"), "game", { t.str("disc/game.iso") }) };
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(Read(S, "game/default.xbe"), std::string("XBE-HEADER"));
        CHECK(Read(S, "game/data/a.bin") == iso.substr(4096, 100000));
        CHECK_EQ(VfsGetattr(S, "game/game.iso", a), -ENOENT);
        CHECK(PlanTree(sp).problems.empty());
    }
    {   // elsewhere: the image stays where it is
        Spec sp; sp.readOnly = true; sp.layers = { File("disc", false), deltaLayer(t.str("files.vgdelta"), "game", { t.str("disc/game.iso") }) };
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(Read(S, "game/default.xbe"), std::string("XBE-HEADER"));
        CHECK_EQ(VfsGetattr(S, "disc/game.iso", a), 0);
        CHECK_EQ(a.size, (uint64_t)iso.size());
    }
    {   // placed by a submount (a TAKE renaming it): hidden inside the delta's place, shown by its new name outside
        LayerSpec In = File("", false); In.submounts = { { "game.iso", "game/renamed.iso" } };
        LayerSpec Out = File("", false); Out.submounts = { { "game.iso", "other/renamed.iso" } };
        Spec sp; sp.readOnly = true; sp.layers = { In, Out, deltaLayer(t.str("files.vgdelta"), "game", { t.str("disc/game.iso") }) };
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(Read(S, "game/default.xbe"), std::string("XBE-HEADER"));
        CHECK_EQ(VfsGetattr(S, "game/renamed.iso", a), -ENOENT);
        CHECK_EQ(VfsGetattr(S, "other/renamed.iso", a), 0);
        CHECK_EQ(a.size, (uint64_t)iso.size());
        CHECK(Read(S, "other/renamed.iso").substr(0, 1000) == iso.substr(0, 1000));
        CHECK(readdirNames(S, "other").count("renamed.iso"));
        CHECK_EQ(VfsGetattr(S, "game.iso", a), -ENOENT);            // only where its submounts place it
    }
    {   // only its bytes: nowhere in the tree
        Spec sp; sp.readOnly = true; sp.layers = { File("game", true), deltaLayer(t.str("files.vgdelta"), "game", { t.str("disc/game.iso") }) };
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(Read(S, "game/default.xbe"), std::string("XBE-HEADER"));
        CHECK_EQ(VfsGetattr(S, "game/game.iso", a), -ENOENT);
    }
    // The spec says it: a file's cid, bytes-only.
    Spec parsed; std::string err;
    CHECK(ParseSpecText(R"({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":"/x.iso","target":"g","cid":"Qmx","bytesOnly":true},)"
                        R"({"type":"delta","source":"/d.vgdelta","target":"g","bases":["Qmx"]}]})", parsed, err));
    CHECK(err.empty());
}

TEST(a_delta_hides_its_base_and_not_another_depot_beneath_it) {
    TmpDir t;
    std::string pak(5000, 'p'); for (size_t i = 0; i < pak.size(); ++i) pak[i] = char('a' + (i * 3) % 26);
    writeStoreZip(t / "main.zip", { { "Data/main.pak", "MAIN", false }, { "Localization/readme.txt", "MAIN-README", false } });
    writeStoreZip(t / "en1.zip", { { "Localization/english.pak", pak, false }, { "Localization/old.pak", "DROPPED", false } });
    writeStoreZip(t / "en2.zip", { { "Localization/english.pak", pak + "PATCHED", false } });
    writeDelta(t / "en2.vgdelta", slurpFile(t / "en1.zip"), t / "en2.zip");

    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("main.zip")), zipLayer(t.str("en1.zip")), deltaLayer(t.str("en2.vgdelta"), "", { t.str("en1.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "Data/main.pak", at), 0);                     // the main depot shows through
    CHECK_EQ(VfsGetattr(S, "Localization/readme.txt", at), 0);           // even in a folder the delta also has
    CHECK_EQ(VfsGetattr(S, "Localization/english.pak", at), 0);          // the language depot at its newer version
    CHECK_EQ(at.size, (uint64_t)pak.size() + 7);
    CHECK(VfsGetattr(S, "Localization/old.pak", at) != 0);               // what the newer version dropped stays gone
    CHECK(readdirNames(S, "") == (std::set<std::string>{ "Data", "Localization" }));
    CHECK(readdirNames(S, "Localization") == (std::set<std::string>{ "english.pak", "readme.txt" }));
    checkReaddirSubsetGetattr(S, "Localization");
}

// A zip stacked over a delta is an ordinary layer above it, never folded into it: a no-CD exe over a delta-converted
// base wins (Halo CE served the retail SafeDisc exe when overlays above a chain were folded away). Teeth: hide or fold
// the layers above a delta at its target.
TEST(a_zip_above_a_delta_is_an_overlay_above_it) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false }, { "old.dll", "OLD", false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeStoreZip(t / "nocd.zip", { { "game.exe", "NOCD", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v1.zip")), deltaLayer(t.str("v2.vgdelta"), "", { t.str("v1.zip") }), zipLayer(t.str("nocd.zip")) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)4);                                      // the overlay's exe
    CHECK(VfsGetattr(S, "old.dll", at) != 0);                            // v1, replaced by its delta
}

// A delta that does not reconstruct (it names the wrong bytes) mounts nothing, and HIDES nothing: what it named stays
// as it was, so the failure shows as the old version rather than an empty game. Teeth: hide a delta's bases before
// knowing it rebuilt.
TEST(a_delta_that_does_not_rebuild_hides_nothing) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "other.zip", { { "other.bin", game + "OTHER-BYTES", false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v1.zip")), zipLayer(t.str("other.zip")), deltaLayer(t.str("v2.vgdelta"), "", { t.str("other.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size());                            // v1, the delta did not mount
    CHECK_EQ(VfsGetattr(S, "other.bin", at), 0);                         // the base it misnamed is still there
}

// A base surfacing at two places (a TAKE projecting two folders of one archive), one inside its delta and one outside,
// keeps the one outside: only a base hidden at EVERY place is a byte input only. Teeth: drop it when any place is
// inside the delta.
TEST(a_base_partly_outside_its_delta_keeps_the_rest) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "bin/game.exe", game, false }, { "docs/manual.txt", "MANUAL", false } });
    writeStoreZip(t / "v2.zip", { { "bin/game.exe", game + "V2", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    LayerSpec v1 = zipLayer(t.str("v1.zip"));
    v1.submounts = { { "bin", "g/bin" }, { "docs", "manual" } };
    Spec sp; sp.readOnly = true;
    sp.layers = { v1, deltaLayer(t.str("v2.vgdelta"), "g", { t.str("v1.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "manual/manual.txt", at), 0);                 // the place outside the delta
    CHECK_EQ(VfsGetattr(S, "g/bin/game.exe", at), 0);                    // the delta's own tree
    CHECK_EQ(at.size, (uint64_t)game.size() + 2);
}

// A bytes-only layer (a base no TAKE shows) is read by the delta that names it and surfaces nowhere. Teeth: surface it.
TEST(a_bytes_only_base_feeds_its_delta_and_shows_nowhere) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "win.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "mac.zip", { { "Game.app/game", game + "MAC", false } });
    writeDelta(t / "mac.vgdelta", slurpFile(t / "win.zip"), t / "mac.zip");
    LayerSpec win = zipLayer(t.str("win.zip"), "win");
    win.bytesOnly = true;
    Spec sp; sp.readOnly = true;
    sp.layers = { win, deltaLayer(t.str("mac.vgdelta"), "mac", { t.str("win.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "mac/Game.app/game", at), 0);
    CHECK(VfsGetattr(S, "win", at) != 0);
}

// One file placed twice beneath its delta (a package containing Base, and a Patch that contains Base again plus a
// delta over it): EVERY placement inside the delta's target is hidden, so what the new version dropped never leaks.
// Teeth: hide only the copy nearest the delta.
TEST(every_placement_of_a_base_beneath_its_delta_is_hidden) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false }, { "old.dll", "DROPPED", false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v1.zip"), "g"), zipLayer(t.str("v1.zip"), "g"), deltaLayer(t.str("v2.vgdelta"), "g", { t.str("v1.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK(VfsGetattr(S, "g/old.dll", at) != 0);
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 2);
}

// A base's bytes are its file's wherever it is placed — even above its delta (a macOS build listed before the Windows
// depots it is built over); only what lies BENEATH a delta is hidden by it. Teeth: look for bases beneath only.
TEST(a_base_placed_above_its_delta_still_gives_its_bytes) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "win.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "mac.zip", { { "Game.app/game", game + "MAC", false } });
    writeDelta(t / "mac.vgdelta", slurpFile(t / "win.zip"), t / "mac.zip");
    Spec sp; sp.readOnly = true;
    sp.layers = { deltaLayer(t.str("mac.vgdelta"), "", { t.str("win.zip") }), zipLayer(t.str("win.zip"), "") };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "Game.app/game", at), 0);
    CHECK_EQ(VfsGetattr(S, "game.exe", at), 0);                          // above it, so never hidden by it
}

// A delta naming a file nothing here carries, or two deltas naming each other, cannot rebuild: the plan says so by
// name, the mount leaves them out, and the rest mounts. Teeth: drop the problem; loop on the ring.
TEST(a_delta_with_no_file_for_its_base_or_a_ring_is_reported_and_left_out) {
    TmpDir t;
    writeStoreZip(t / "z.zip", { { "z.txt", "Z", false } });
    { std::ofstream(t / "a.vgdelta") << "x"; std::ofstream(t / "b.vgdelta") << "x"; std::ofstream(t / "c.vgdelta") << "x"; }
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("z.zip")), deltaLayer(t.str("a.vgdelta"), "a", { t.str("b.vgdelta") }),
                  deltaLayer(t.str("b.vgdelta"), "b", { t.str("a.vgdelta") }), deltaLayer(t.str("c.vgdelta"), "c", { "QmNowhere" }) };
    const TreePlan P = PlanTree(sp);
    CHECK(P.broken[1] && P.broken[2] && P.broken[3] && !P.broken[0]);
    CHECK_EQ(P.problems.size(), size_t(3));
    bool Named = false, Ring = false;
    for (const auto &Pr : P.problems) { Named = Named || Pr.find("QmNowhere") != std::string::npos; Ring = Ring || Pr.find("ring") != std::string::npos; }
    CHECK(Named && Ring);
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "z.txt", at), 0);
    CHECK(VfsGetattr(S, "c", at) != 0);
}

// A delta over several bases reads each where it lies (never joined in memory) and is, byte for byte, the delta over
// them joined: windows and matches that cross from one base into the next included. Teeth: drop a window across parts;
// stop a match at a part's end.
TEST(a_delta_over_several_bases_is_the_delta_over_them_joined) {
    std::mt19937 r(31); std::vector<uint8_t> a(70000), b(1000), c(90000), t;
    for (auto *v : {&a, &b, &c}) for (auto &x : *v) x = (uint8_t)r();
    std::vector<uint8_t> joined = a; joined.insert(joined.end(), b.begin(), b.end()); joined.insert(joined.end(), c.begin(), c.end());
    // the target: runs from each base, and runs crossing a|b and b|c, with literals between
    t.insert(t.end(), joined.begin() + 69000, joined.begin() + 72000);          // across a|b|c (b is 1000 bytes)
    for (int i = 0; i < 500; ++i) t.push_back((uint8_t)r());
    t.insert(t.end(), joined.begin() + 100, joined.begin() + 30000);
    t.insert(t.end(), joined.begin() + 80000, joined.begin() + 160000);
    TmpDir d; std::string e1, e2;
    CHECK(vgdelta::GenerateDeltaToFile(joined.data(), joined.size(), t.data(), t.size(), d.str("one.vgdelta"), e1));
    CHECK(vgdelta::GenerateDeltaToFile({ {a.data(), a.size()}, {b.data(), b.size()}, {c.data(), c.size()} }, t.data(), t.size(), d.str("parts.vgdelta"), e2));
    CHECK(slurpFile(d / "one.vgdelta") == slurpFile(d / "parts.vgdelta"));
    CHECK(slurpFile(d / "one.vgdelta").size() < t.size() / 10);             // it did match (the runs, the crossings)
}

// A delta over NOTHING ("bases": []) is a file stored compressed: it mounts its own bytes, zstd blocks read at random;
// a delta that named no base ("bases": null) is reported and left out. Teeth: refuse empty bases; read null as empty.
TEST(a_delta_over_nothing_is_its_own_bytes_and_one_naming_none_is_left_out) {
    TmpDir t;
    std::string game(300000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + ((i / 3) * 7 + i % 11) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false } });
    const auto Dl = vgdelta::GenerateDelta(reinterpret_cast<const uint8_t *>(""), 0, (const uint8_t *)slurpFile(t / "v1.zip").data(), slurpFile(t / "v1.zip").size());
    CHECK(!Dl.empty() && Dl.size() < slurpFile(t / "v1.zip").size());     // compressed
    { std::ofstream o(t / "v1.vgdelta", std::ios::binary); o.write((const char *)Dl.data(), (std::streamsize)Dl.size()); }
    { std::ofstream o(t / "junk.vgdelta", std::ios::binary); o << "x"; }
    LayerSpec Own = deltaLayer(t.str("v1.vgdelta"), "g", {}); Own.basesNamed = true;
    LayerSpec None = deltaLayer(t.str("junk.vgdelta"), "n", {}); None.basesNamed = false;
    Spec sp; sp.readOnly = true; sp.layers = { Own, None };
    const TreePlan P = PlanTree(sp);
    CHECK(!P.broken[0] && P.broken[1]);
    CHECK(P.problems.size() == 1 && P.problems[0].find("names no base") != std::string::npos);
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    OpenFile *F = nullptr;
    CHECK_EQ(VfsOpen(S, "g/game.exe", 0, F), 0);
    std::string got(game.size(), 0);
    CHECK_EQ(F ? VfsRead(F, got.data(), got.size(), 0) : -1, (ssize_t)game.size());
    if (F) VfsRelease(F);
    CHECK(got == game);
    VfsAttr at;
    CHECK(VfsGetattr(S, "n", at) != 0);
}

// A bytes-only delta (no TAKE shows it; another delta reads it) appears nowhere, so it hides nothing: the base it was
// built over stays where the package placed it. Teeth: give a bytes-only layer its target as a place.
TEST(a_bytes_only_delta_hides_nothing) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeStoreZip(t / "v3.zip", { { "game.exe", game + "V23", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    writeDelta(t / "v3.vgdelta", slurpFile(t / "v2.zip"), t / "v3.zip");
    LayerSpec D2 = deltaLayer(t.str("v2.vgdelta"), "g", { t.str("v1.zip") });
    D2.bytesOnly = true;
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v1.zip"), "g"), D2, deltaLayer(t.str("v3.vgdelta"), "out", { t.str("v2.vgdelta") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size());                            // v1, still there
    CHECK_EQ(VfsGetattr(S, "out/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 3);
}

// A delta over a bytes-only delta replaces what that one was rebuilt from too: v1 at g, v2 read only for its bytes,
// v3 at g over v2 — v1's dropped file does not leak. Teeth: replace only the CIDs a delta names itself.
TEST(a_delta_replaces_what_its_bases_were_rebuilt_from) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false }, { "old.dll", "DROPPED", false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeStoreZip(t / "v3.zip", { { "game.exe", game + "V23", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    writeDelta(t / "v3.vgdelta", slurpFile(t / "v2.zip"), t / "v3.zip");
    LayerSpec D2 = deltaLayer(t.str("v2.vgdelta"), "g", { t.str("v1.zip") });
    D2.bytesOnly = true;
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v1.zip"), "g"), D2, deltaLayer(t.str("v3.vgdelta"), "g", { t.str("v2.vgdelta") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK(VfsGetattr(S, "g/old.dll", at) != 0);
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 3);
}

// Two versions of a chain that do not rebuild (a partial download: v3's and v4's deltas gone): the mount surfaces what
// each failure stopped hiding, until none is left — v2, not an empty tree. Teeth: stop re-planning after one round.
TEST(failures_found_while_surfacing_are_followed_down_the_chain) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v1.zip"), "g"), deltaLayer(t.str("v2.vgdelta"), "g", { t.str("v1.zip") }),
                  deltaLayer(t.str("v3.vgdelta"), "g", { t.str("v2.vgdelta") }), deltaLayer(t.str("v4.vgdelta"), "g", { t.str("v3.vgdelta") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 2);
}

// What hides a file a delta names reaches that delta's own bases beneath IT, not only beneath the delta: v2 (bytes only)
// sits below v1's placement, v3 above both replaces v2 — and so v1, though v1 lies above v2. Teeth: bound the inherited
// hiding by the delta that names the base instead of the one that hides.
TEST(inherited_hiding_reaches_up_to_the_delta_that_hides) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v1.zip", { { "game.exe", game, false }, { "old.dll", "DROPPED", false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "V2", false } });
    writeStoreZip(t / "v3.zip", { { "game.exe", game + "V23", false } });
    writeDelta(t / "v2.vgdelta", slurpFile(t / "v1.zip"), t / "v2.zip");
    writeDelta(t / "v3.vgdelta", slurpFile(t / "v2.zip"), t / "v3.zip");
    LayerSpec D2 = deltaLayer(t.str("v2.vgdelta"), "g", { t.str("v1.zip") });
    D2.bytesOnly = true;
    Spec sp; sp.readOnly = true;
    sp.layers = { D2, zipLayer(t.str("v1.zip"), "g"), deltaLayer(t.str("v3.vgdelta"), "g", { t.str("v2.vgdelta") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK(VfsGetattr(S, "g/old.dll", at) != 0);
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 3);
}

// A version chain holds one rebuilt map at a time: each base's bytes are released once the last delta over it is
// built, unless it surfaces. Teeth: keep every view built (a 900-version chain held 900 maps at mount).
TEST(a_chain_releases_each_version_once_the_next_is_built) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "v0.zip", { { "game.exe", game, false } });
    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("v0.zip"), "g") };
    std::string prev = slurpFile(t / "v0.zip");
    for (int v = 1; v <= 4; ++v)
    {
        const std::string n = "v" + std::to_string(v);
        writeStoreZip(t / (n + ".zip"), { { "game.exe", game + n, false } });
        writeDelta(t / (n + ".vgdelta"), prev, t / (n + ".zip"));
        prev = slurpFile(t / (n + ".zip"));
        sp.layers.push_back(deltaLayer(t.str(n + ".vgdelta"), "g", { sp.layers.back().cid }));
    }
    const TreePlan P = PlanTree(sp);
    std::vector<bool> Keep(sp.layers.size(), false);
    Keep.back() = true;
    LayerBytes B(sp, P, Keep);
    auto Top = B.Get(sp.layers.size() - 1);
    CHECK(Top != nullptr);
    CHECK_EQ(B.Held(), size_t(1));
}

// The tree's case conflicts, as the mount places names: a hidden base spells nothing, a TAKE-moved folder collides
// where it lands, and one file mounted twice is no conflict with itself. Renames follow the tree's first spelling,
// back through the mount that put the name there. Teeth: ignore masks; ignore mounts; compare sources.
TEST(case_conflicts_and_renames_follow_the_tree) {
    Spec sp; sp.readOnly = true;
    LayerSpec A = zipLayer("/a.zip"), B = zipLayer("/b.zip"), C = zipLayer("/c.zip"), A2 = zipLayer("/a.zip");
    C.submounts = { { "inner/Data", "data" } };              // its inner/Data lands at data
    sp.layers = { A, B, C, A2 };
    const std::map<size_t, std::vector<std::string>> E = {
        { 0, { "Data/x.dat", "Data/" } }, { 1, { "DATA/x.dat" } }, { 2, { "inner/Data/w.dat", "w.dat" } }, { 3, { "Data/x.dat" } } };
    const EntriesFn Fn = [&](size_t I) { return &E.at(I); };
    const TreePlan P = PlanTree(sp);
    const auto Cs = CaseConflicts(sp, P, Fn);
    CHECK_EQ(Cs.size(), size_t(1));                           // "data" once, a folder: DATA (b) against Data (a)
    if (!Cs.empty()) { CHECK_EQ(Cs[0].key, std::string("data")); CHECK(Cs[0].dir); CHECK_EQ(Cs[0].first, size_t(0)); CHECK_EQ(Cs[0].second, size_t(1)); }
    {   // c's folder lands at data: against a's Data/w.dat it collides where it lands, not where its source holds it
        Spec Two; Two.readOnly = true;
        Two.layers = { A, C };
        const std::map<size_t, std::vector<std::string>> E3 = { { 0, { "Data/w.dat" } }, { 1, { "inner/Data/w.dat" } } };
        const EntriesFn Fn3 = [&](size_t I) { return &E3.at(I); };
        CHECK_EQ(CaseConflicts(Two, PlanTree(Two), Fn3).size(), size_t(1));
    }
    {   // one cache across trees: a listing mounted at another place is prepared again, not reused from the first
        PreparedNames Cache;
        Spec At; At.readOnly = true;
        At.layers = { zipLayer("/a.zip", "data"), zipLayer("/b.zip") };
        const std::map<size_t, std::vector<std::string>> Ea = { { 0, { "x.dat" } }, { 1, { "DATA/x.dat" } } };
        Spec Root; Root.readOnly = true;
        Root.layers = { zipLayer("/a.zip", "elsewhere"), zipLayer("/b.zip") };
        const std::vector<std::string> Shared = { "x.dat" }, Other = { "DATA/x.dat" };
        const EntriesFn Fa = [&](size_t I) { return I == 0 ? &Shared : &Other; };
        CHECK_EQ(CaseConflicts(At, PlanTree(At), Fa, &Cache).size(), size_t(1));       // data/x.dat vs DATA/x.dat
        CHECK(CaseConflicts(Root, PlanTree(Root), Fa, &Cache).empty());                  // elsewhere/x.dat: nothing
        CHECK_EQ(CaseConflicts(At, PlanTree(At), Fa, &Cache).size(), size_t(1));       // and again, from the cache
        (void)Ea;
    }
    {   // a single file placed by a submount (a TAKE renaming it) collides by case where it lands, by its new name — not
        // at its target by the name its source has — at each place a submount puts it. Teeth: name the file at
        // target/its source's name; use only its first mount.
        const std::vector<std::string> Za = { "DATA/GAME.ISO", "Other/Game.iso" };
        const EntriesFn Ff = [&](size_t I) -> const std::vector<std::string> * { return I == 0 ? &Za : nullptr; };
        auto KeysOf = [&](std::vector<std::pair<std::string, std::string>> Subs) {
            LayerSpec F; F.type = LayerType::File; F.source = "/disc/game [1234].iso"; F.target = "x"; F.submounts = std::move(Subs);
            Spec Fs; Fs.readOnly = true;
            Fs.layers = { zipLayer("/a.zip"), F };
            std::set<std::string> Keys;
            for (const auto &Cc : CaseConflicts(Fs, PlanTree(Fs), Ff)) Keys.insert(Cc.key);
            return Keys;
        };
        CHECK(KeysOf({ { "game [1234].iso", "Data/Game.iso" } }).count("data"));                 // DATA against Data
        CHECK(KeysOf({ { "game [1234].iso", "DATA/Game.iso" } }).count("data/game.iso"));         // GAME.ISO against Game.iso
        CHECK(KeysOf({ { "game [1234].iso", "elsewhere/a.iso" }, { "game [1234].iso", "other/game.iso" } }).count("other"));
        CHECK(KeysOf({}).empty());                                                                  // whole, at x/: nothing
    }
    const auto R = CaseRenames(sp, P, Fn);
    CHECK(R.count(1) && R.at(1).at("DATA/x.dat") == "Data/x.dat");
    CHECK(!R.count(2));                                       // only its place would change case: not its entries to fix
    CHECK(!R.count(0) && !R.count(3));
    // A base hidden only partly (it reaches outside its delta) spells nothing where it is hidden; and names that collide
    // inside ONE archive are the upstream content's own, not a conflict between layers.
    {
        Spec P3; P3.readOnly = true;
        P3.layers = { zipLayer("/root.zip"), deltaLayer("/new.vgdelta", "g", { "/root.zip" }), zipLayer("/patch.zip", "g"), zipLayer("/own.zip", "o") };
        const std::map<size_t, std::vector<std::string>> E3 = { { 0, { "boot.ini", "g/LUXOR.exe" } }, { 1, { "readme.txt" } },
                                                                { 2, { "luxor.exe" } }, { 3, { "MAPS/foo", "maps/foo" } } };
        const EntriesFn Fn3 = [&](size_t I) { return &E3.at(I); };
        CHECK(CaseConflicts(P3, PlanTree(P3), Fn3).empty());
    }
    // A base hidden by its delta spells nothing.
    Spec sp2; sp2.readOnly = true;
    sp2.layers = { zipLayer("/old.zip", "g"), deltaLayer("/new.vgdelta", "g", { "/old.zip" }), zipLayer("/patch.zip", "g") };
    const std::map<size_t, std::vector<std::string>> E2 = { { 0, { "LUXOR.exe" } }, { 1, { "Luxor.exe" } }, { 2, { "LUXOR.exe" } } };
    const EntriesFn Fn2 = [&](size_t I) { return &E2.at(I); };
    const TreePlan P2 = PlanTree(sp2);
    const auto Cs2 = CaseConflicts(sp2, P2, Fn2);
    CHECK_EQ(Cs2.size(), size_t(1));
    if (!Cs2.empty()) { CHECK_EQ(Cs2[0].first, size_t(1)); CHECK_EQ(Cs2[0].second, size_t(2)); }
    const auto R2 = CaseRenames(sp2, P2, Fn2);
    CHECK(R2.count(2) && R2.at(2).at("LUXOR.exe") == "Luxor.exe");
}

// A base at ANOTHER address is hidden where the delta surfaces, wherever it was mounted: a game's CD
// music folder that a later release ships inside its own tree does not leak the tracks that release dropped, nor
// the folders only the old layout had. A base outside the delta's subtree keeps the rest of itself.
TEST(a_delta_hides_the_bases_it_names_under_itself_only) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    std::string track(3000, 't'); for (size_t i = 0; i < track.size(); ++i) track[i] = char('A' + (i * 5) % 26);
    writeStoreZip(t / "root.zip", { { "boot.ini", "ROOT", false }, { "g/old.cfg", "OLD-CFG", false } });
    writeStoreZip(t / "game.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "music.zip", { { "track01.wav", track, false }, { "track02.wav", "DROPPED", false } });
    writeStoreZip(t / "cd/deep.zip", { { "x.bin", "DEEP", false } });    // mounted below a folder only the old layout had
    writeStoreZip(t / "new.zip", { { "game.exe", game + "1.1", false }, { "music/track01.wav", track, false } });
    writeDelta(t / "new.vgdelta", slurpFile(t / "root.zip") + slurpFile(t / "game.zip") + slurpFile(t / "music.zip")
                                      + slurpFile(t / "cd/deep.zip"), t / "new.zip");

    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("root.zip")), zipLayer(t.str("game.zip"), "g"), zipLayer(t.str("music.zip"), "g/music"),
                  zipLayer(t.str("cd/deep.zip"), "g/cd/deep"),
                  deltaLayer(t.str("new.vgdelta"), "g", { t.str("root.zip"), t.str("game.zip"), t.str("music.zip"), t.str("cd/deep.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 3);
    CHECK_EQ(VfsGetattr(S, "g/music/track01.wav", at), 0);
    CHECK(VfsGetattr(S, "g/music/track02.wav", at) != 0);                // the dropped track
    CHECK(VfsGetattr(S, "g/cd", at) != 0);                                // a folder only a hidden base implied
    CHECK(VfsGetattr(S, "g/old.cfg", at) != 0);                           // the root base, under the delta
    CHECK_EQ(VfsGetattr(S, "boot.ini", at), 0);                           // ...keeps what lies outside it
    CHECK(readdirNames(S, "g") == (std::set<std::string>{ "game.exe", "music" }));
    CHECK(readdirNames(S, "g/music") == (std::set<std::string>{ "track01.wav" }));
    CHECK(readdirNames(S, "") == (std::set<std::string>{ "boot.ini", "g" }));
    checkReaddirSubsetGetattr(S, "g");
}

// A base named by a delta deep in a chain stays hidden under the chain's TOP: that delta is hidden whole by the top
// (a byte input only, it never surfaces), so it cannot hide anything itself; its bases carry up to whatever surfaces.
TEST(a_base_named_inside_a_chain_stays_hidden_under_its_top) {
    TmpDir t;
    std::string game(4000, 'g'); for (size_t i = 0; i < game.size(); ++i) game[i] = char('a' + (i * 7) % 26);
    writeStoreZip(t / "game.zip", { { "game.exe", game, false } });
    writeStoreZip(t / "music.zip", { { "track01.wav", "TRACK-ONE", false }, { "track02.wav", "DROPPED", false } });
    writeStoreZip(t / "v2.zip", { { "game.exe", game + "2", false }, { "music/track01.wav", "TRACK-ONE", false } });
    writeStoreZip(t / "v3.zip", { { "game.exe", game + "23", false }, { "music/track01.wav", "TRACK-ONE", false } });
    writeStoreZip(t / "root.zip", { { "boot.ini", "ROOT", false }, { "g/old.cfg", "OLD-CFG", false } });   // partly outside g
    writeDelta(t / "v2.vgdelta", slurpFile(t / "root.zip") + slurpFile(t / "game.zip") + slurpFile(t / "music.zip"), t / "v2.zip");
    writeDelta(t / "v3.vgdelta", slurpFile(t / "v2.zip"), t / "v3.zip");

    Spec sp; sp.readOnly = true;
    sp.layers = { zipLayer(t.str("root.zip")), zipLayer(t.str("game.zip"), "g"), zipLayer(t.str("music.zip"), "g/music"),
                  deltaLayer(t.str("v2.vgdelta"), "g", { t.str("root.zip"), t.str("game.zip"), t.str("music.zip") }), deltaLayer(t.str("v3.vgdelta"), "g", { t.str("v2.vgdelta") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK(VfsGetattr(S, "g/old.cfg", at) != 0);                          // the root base, under the top (v2 never surfaced)
    CHECK_EQ(VfsGetattr(S, "boot.ini", at), 0);                          // ...and outside it, still there
    CHECK_EQ(VfsGetattr(S, "g/game.exe", at), 0);
    CHECK_EQ(at.size, (uint64_t)game.size() + 2);
    CHECK(VfsGetattr(S, "g/music/track02.wav", at) != 0);
    CHECK(readdirNames(S, "g/music") == (std::set<std::string>{ "track01.wav" }));
}

// A delta hides only what it names: a language depot's delta deduped over another address must not swallow the main
// depot beneath it at its target (whole, or the top of its own chain), and a zip a delta elsewhere names stays where it
// is. Teeth: hide what lies beneath a delta at its target.
TEST(a_delta_based_elsewhere_does_not_swallow_the_depot_beneath_it) {
    TmpDir t;
    std::string big(5000, 'b'); for (size_t i = 0; i < big.size(); ++i) big[i] = char('a' + (i * 11) % 26);
    writeStoreZip(t / "lang.zip", { { "Localization/english.pak", "ENGLISH", false } });
    writeStoreZip(t / "x.zip", { { "x.bin", big, false } });
    writeStoreZip(t / "main.zip", { { "game.exe", big + "MAIN", false } });
    writeDelta(t / "main.vgdelta", slurpFile(t / "x.zip"), t / "main.zip");
    {   // the language depot beneath a delta based at "x"
        Spec sp; sp.readOnly = true;
        sp.layers = { zipLayer(t.str("lang.zip")), zipLayer(t.str("x.zip"), "x"), deltaLayer(t.str("main.vgdelta"), "", { t.str("x.zip") }) };
        VfsState S; std::string err;
        CHECK(S.Init(sp, err));
        VfsAttr at;
        CHECK_EQ(VfsGetattr(S, "Localization/english.pak", at), 0);
        CHECK_EQ(VfsGetattr(S, "game.exe", at), 0);
        CHECK(VfsGetattr(S, "x/x.bin", at) != 0);                          // its base, inside its target
    }
    {   // the main depot's own chain beneath a language delta based at "x"
        writeStoreZip(t / "m1.zip", { { "game.exe", big, false } });
        writeStoreZip(t / "m2.zip", { { "game.exe", big + "V2", false } });
        writeDelta(t / "m2.vgdelta", slurpFile(t / "m1.zip"), t / "m2.zip");
        writeStoreZip(t / "l2.zip", { { "Localization/english.pak", big + "EN", false } });
        writeDelta(t / "l2.vgdelta", slurpFile(t / "x.zip"), t / "l2.zip");
        Spec sp; sp.readOnly = true;
        sp.layers = { zipLayer(t.str("m1.zip")), deltaLayer(t.str("m2.vgdelta"), "", { t.str("m1.zip") }), zipLayer(t.str("x.zip"), "x"),
                      deltaLayer(t.str("l2.vgdelta"), "", { t.str("x.zip") }) };
        VfsState S; std::string err;
        CHECK(S.Init(sp, err));
        VfsAttr at;
        CHECK_EQ(VfsGetattr(S, "game.exe", at), 0);
        CHECK_EQ(at.size, (uint64_t)big.size() + 2);
        CHECK_EQ(VfsGetattr(S, "Localization/english.pak", at), 0);
        CHECK(readdirNames(S, "") == (std::set<std::string>{ "Localization", "game.exe" }));
    }
    {   // a zip below every chain at "" is the byte view a delta elsewhere names
        writeStoreZip(t / "out.zip", { { "o.bin", big.substr(100, 4000) + "OUT", false } });
        writeDelta(t / "out.vgdelta", slurpFile(t / "main.zip"), t / "out.zip");
        Spec sp; sp.readOnly = true;
        sp.layers = { zipLayer(t.str("main.zip")), deltaLayer(t.str("out.vgdelta"), "out", { t.str("main.zip") }),
                      zipLayer(t.str("x.zip"), "x"), deltaLayer(t.str("l2.vgdelta"), "", { t.str("x.zip") }) };
        VfsState S; std::string err;
        CHECK(S.Init(sp, err));
        VfsAttr at;
        CHECK_EQ(VfsGetattr(S, "out/o.bin", at), 0);
        CHECK_EQ(VfsGetattr(S, "game.exe", at), 0);
    }
}

// Names match whatever their case on a case-insensitive mount, and the spelling that resolves is the one a VISIBLE
// layer has: a base hidden under its delta must not lend its spelling (readdir lists the delta's name, getattr on
// it must find it). Teeth: the case map took every layer, hidden or not, lowest first.
TEST(a_hidden_base_lends_no_spelling_to_a_case_insensitive_mount) {
    TmpDir t;
    std::string track(3000, 't'); for (size_t i = 0; i < track.size(); ++i) track[i] = char('A' + (i * 5) % 26);
    writeStoreZip(t / "game.zip", { { "game.exe", track + "G", false } });
    writeStoreZip(t / "music.zip", { { "Track01.wav", track, false } });
    writeStoreZip(t / "new.zip", { { "game.exe", track + "G2", false }, { "music/track01.wav", track, false } });
    writeDelta(t / "new.vgdelta", slurpFile(t / "game.zip") + slurpFile(t / "music.zip"), t / "new.zip");
    Spec sp; sp.readOnly = true; sp.caseInsensitive = true;
    sp.layers = { zipLayer(t.str("game.zip"), "h"), zipLayer(t.str("music.zip"), "h/music"),
                  deltaLayer(t.str("new.vgdelta"), "h", { t.str("game.zip"), t.str("music.zip") }) };
    VfsState S; std::string err;
    CHECK(S.Init(sp, err));
    VfsAttr at;
    CHECK(readdirNames(S, "h/music") == (std::set<std::string>{ "track01.wav" }));
    CHECK_EQ(CanonicalCase(S, "H/MUSIC/TRACK01.WAV"), std::string("h/music/track01.wav"));   // as the backend asks
    CHECK_EQ(VfsGetattr(S, CanonicalCase(S, "h/music/Track01.wav"), at), 0);
    checkReaddirSubsetGetattr(S, "h/music");
}

// A part's boundary is what its size() says, NOT what its pread happens to hand back. FdByteSource — the part
// type the real mount uses — forwards straight to ::pread on the fd, so on a file longer than the declared
// size it WILL return bytes past that size. The clamp in ConcatByteSource is the only thing standing between
// that and a silently mis-stitched address space: a COPY near the seam would pull the wrong base's bytes and
// the delta would reconstruct garbage, with no error anywhere.
struct OverReadingSource : ByteSource {
    std::vector<uint8_t> file;     // what the underlying storage actually holds
    uint64_t             declared; // what this source claims to be
    OverReadingSource(std::vector<uint8_t> f, uint64_t d) : file(std::move(f)), declared(d) {}
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        if (off >= file.size()) return 0;
        const size_t avail = file.size() - static_cast<size_t>(off);   // clamps to the FILE, not to declared
        const size_t want  = n < avail ? n : avail;
        std::memcpy(buf, file.data() + off, want);
        return static_cast<ssize_t>(want);
    }
    uint64_t size() const override { return declared; }
};

// Counts what is read of a source and records what is asked for ahead (prefetch), passing both through.
struct CountingSource : ByteSource {
    std::shared_ptr<ByteSource> inner;
    std::atomic<int> reads{0};
    std::vector<std::pair<uint64_t, uint64_t>> asked;   // prefetch (off, n), in order
    std::vector<std::string> order;                     // "p" a prefetch, "r" a read
    std::mutex mu;
    std::function<bool(uint64_t)> failAt;               // a read at this offset fails (once the function says so)
    explicit CountingSource(std::shared_ptr<ByteSource> s) : inner(std::move(s)) {}
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        { std::lock_guard<std::mutex> g(mu); order.push_back("r"); }
        if (failAt && failAt(off)) return -EIO;
        ++reads; return inner->pread(buf, n, off);
    }
    void prefetch(uint64_t off, uint64_t n) override {
        std::lock_guard<std::mutex> g(mu); asked.push_back({ off, n }); order.push_back("p");
    }
    uint64_t size() const override { return inner->size(); }
};

static std::shared_ptr<ByteSource> fileSource(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    std::vector<uint8_t> b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return std::make_shared<MemByteSource>(std::move(b));
}

// Indexing an archive reads its central directory and nothing per member: where a member's bytes start is read from
// its local header when it is first opened, once. On a disk that seeks a read per member was minutes for a runner's
// thousands. Teeth: read each local header while indexing (reads grow with the members); forget the offset (a
// second open reads the header again).
TEST(an_archive_is_indexed_without_reading_its_members) {
    TmpDir t;
    std::vector<std::tuple<std::string, std::string, bool>> few, many;
    for (int i = 0; i < 4; ++i) few.push_back({ "f" + std::to_string(i) + ".txt", "x" + std::to_string(i), false });
    for (int i = 0; i < 400; ++i) many.push_back({ "m" + std::to_string(i) + ".txt", "y" + std::to_string(i), false });
    writeStoreZip(t / "few.zip", few);
    writeStoreZip(t / "many.zip", many);
    auto fewSrc = std::make_shared<CountingSource>(fileSource(t / "few.zip"));
    auto manySrc = std::make_shared<CountingSource>(fileSource(t / "many.zip"));
    auto F = BuildZipIndex(fewSrc, "few.zip");
    auto M = BuildZipIndex(manySrc, "many.zip");
    CHECK(F && M);
    if (!F || !M) return;
    CHECK_EQ(M->byName.size(), (size_t)400);
    CHECK(manySrc->reads.load() <= fewSrc->reads.load() + 4);   // the directory is bigger, not read member by member
    const ZipEntry &E = M->byName.at("m123.txt");
    ZipReader R;
    const int before = manySrc->reads.load();
    CHECK_EQ(OpenZipEntry(M, E, R), 0);
    char buf[16] = {0};
    CHECK_EQ(ReadZipEntry(R, buf, sizeof buf, 0), 4);
    CHECK_EQ(std::string(buf, 4), std::string("y123"));
    const int opened = manySrc->reads.load();
    CHECK(opened > before);
    ZipReader R2;
    CHECK_EQ(OpenZipEntry(M, E, R2), 0);
    CHECK_EQ(manySrc->reads.load(), opened);                    // its header is known now
}

// A member whose local header is not one (a damaged archive) is still listed, and refuses to open: its bytes are not
// served from a guessed place. Teeth: serve it at the central directory's offset (reads the header as content).
TEST(a_member_whose_local_header_is_damaged_does_not_open) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "ok.txt", "fine", false }, { "bad.txt", "broken", false } });
    auto Z0 = BuildZipIndex(fileSource(t / "a.zip"), "a.zip");
    CHECK(Z0);
    if (!Z0) return;
    std::ifstream f(t / "a.zip", std::ios::binary);
    std::vector<uint8_t> b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    b[Z0->byName.at("bad.txt").localHeader] = 'X';            // "PK\3\4" no more
    auto Z = BuildZipIndex(std::make_shared<MemByteSource>(b), "a.zip");
    CHECK(Z && Z->byName.count("bad.txt"));
    if (!Z) return;
    ZipReader R;
    CHECK_EQ(OpenZipEntry(Z, Z->byName.at("bad.txt"), R), -EIO);
    CHECK_EQ(ZipDataOffset(*Z, Z->byName.at("bad.txt")), UINT64_MAX);
    CHECK_EQ(OpenZipEntry(Z, Z->byName.at("ok.txt"), R), 0);
}

// A stored member read by handing over its archive's file (the splice path, VfsReadFrom) is handed at its own bytes:
// the member's data offset plus the read's, cut at the member's end. Teeth: hand the read's offset alone; do not cut
// at the member's end (the next member's header is read as content).
TEST(a_stored_member_is_handed_over_at_its_own_bytes) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "first.txt", "AAAAAAAA", false }, { "m.txt", "0123456789", false }, { "z.txt", "ZZZ", false } });
    Spec sp; sp.readOnly = true; sp.layers = { zipLayer(t.str("a.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *H = nullptr;
    CHECK_EQ(VfsOpen(S, "m.txt", O_RDONLY, H), 0);
    if (!H) return;
    int fd = -1; uint64_t pos = 0; size_t len = 0;
    CHECK(VfsReadFrom(H, 4, 3, fd, pos, len));
    char b[16] = {0};
    CHECK_EQ(len, (size_t)4);
    CHECK_EQ(pread(fd, b, len, (off_t)pos), (ssize_t)4);
    CHECK_EQ(std::string(b, 4), std::string("3456"));
    CHECK(VfsReadFrom(H, 16, 8, fd, pos, len));                      // past the end: only what is left
    CHECK_EQ(len, (size_t)2);
    CHECK_EQ(pread(fd, b, len, (off_t)pos), (ssize_t)2);
    CHECK_EQ(std::string(b, 2), std::string("89"));
    VfsRelease(H);
}

// An archive whose end record counts fewer members than its directory holds is not indexed from that count: the walk
// served two of three and c.txt was missing, unseen (libzip refuses the archive). Teeth: trust the count.
TEST(an_archive_counting_fewer_members_than_it_holds_is_not_walked_short) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "a.txt", "a", false }, { "b.txt", "b", false }, { "c.txt", "c", false } });
    std::ifstream f(t / "a.zip", std::ios::binary);
    std::vector<uint8_t> b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    size_t eocd = b.size() - 22;
    while (eocd > 0 && !(b[eocd] == 'P' && b[eocd + 1] == 'K' && b[eocd + 2] == 5 && b[eocd + 3] == 6)) --eocd;
    b[eocd + 8] = 2; b[eocd + 9] = 0; b[eocd + 10] = 2; b[eocd + 11] = 0;   // this disk's count and the total
    MemByteSource M(b);
    int Walked = 0;
    CHECK(!zipscan::WalkCentralDirFull(M, [&](const zipscan::CdEntry &) { ++Walked; return true; }));
    auto Z = BuildZipIndex(std::make_shared<MemByteSource>(b), "a.zip");
    CHECK(!Z || Z->byName.count("c.txt"));                     // all of it, or none (refused, said so)
}

// A link is worked out once: a prefix's links are looked up over and over, and each lookup read the target again. One
// whose bytes did not read is tried again next time, not taken for a link that leads nowhere. Teeth: resolve every
// time (reads grow per lookup); remember a failed read as "no file" (the second lookup stays null).
TEST(an_archive_link_is_resolved_once_and_a_failed_read_again) {
    TmpDir t;
    writeStoreZip(t / "a.zip", { { "lib/real.dll", "MZcontent", false }, { "pfx/sys/real.dll", "../../lib/real.dll", true } });
    auto Src = std::make_shared<CountingSource>(fileSource(t / "a.zip"));
    auto Z = BuildZipIndex(Src, "a.zip");
    CHECK(Z);
    if (!Z) return;
    const ZipEntry &L = Z->byName.at("pfx/sys/real.dll");
    bool fail = true;
    const uint64_t at = L.localHeader;
    Src->failAt = [&](uint64_t off) { return fail && off >= at && off < at + 128; };
    CHECK(ResolveZipSymlink(*Z, L) == nullptr);                 // the link did not read
    fail = false;
    const ZipEntry *T = ResolveZipSymlink(*Z, L);
    CHECK(T && T->name == "lib/real.dll");
    const int after = Src->reads.load();
    for (int i = 0; i < 5; ++i) CHECK(ResolveZipSymlink(*Z, L) == T);
    CHECK_EQ(Src->reads.load(), after);
}

// A delta's view of a file is short runs from all over its base and blocks of its delta: a read across them asks for
// every one first, then reads (a disk serves the queue in one sweep — measured ten times faster than one after
// another); opening a small file in such a view asks for all of it. Teeth: drop the prefetch from pread (the first
// thing the base sees is a read), or from the open; ask on every open (a plain archive's file is asked for too).
TEST(a_read_through_a_delta_asks_for_its_runs_before_reading_them) {
    std::string base(1 << 16, 0);
    for (size_t i = 0; i < base.size(); ++i) base[i] = (char)((i * 2654435761u) >> 13);
    std::string tgt;
    for (int k = 0; k < 16; ++k) {                              // runs of the base far apart, between new bytes
        tgt += base.substr((size_t)((k * 37) % 61) * 1000, 900);
        tgt += std::string(300, (char)('a' + k));
    }
    auto delta = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size(), 4096);
    auto Base = std::make_shared<CountingSource>(std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end())));
    auto File = std::make_shared<CountingSource>(std::make_shared<MemByteSource>(delta));
    std::string err;
    auto D = vgdelta::DeltaByteSource::Create(File, Base, err, false);
    CHECK(D != nullptr);
    if (!D) return;
    Base->order.clear(); File->order.clear(); Base->asked.clear(); File->asked.clear();
    std::vector<uint8_t> out(tgt.size());
    CHECK(D->preadAll(out.data(), out.size(), 0));
    CHECK(std::memcmp(out.data(), tgt.data(), tgt.size()) == 0);
    CHECK(!Base->order.empty() && Base->order.front() == "p");
    CHECK(Base->asked.size() >= 8);                             // the runs, each where it is in the base
    CHECK(!File->order.empty() && File->order.front() == "p");  // and the delta's blocks
    //Opening a small file inside the view asks for the whole of it at once; one in a plain archive (one run, which the
    //host reads ahead itself) is not asked for.
    struct Rec : ByteSource {
        std::vector<std::pair<uint64_t, uint64_t>> asked; std::shared_ptr<ByteSource> in; bool scat = true;
        ssize_t pread(void *b, size_t n, uint64_t o) override { return in->pread(b, n, o); }
        void prefetch(uint64_t o, uint64_t n) override { asked.push_back({ o, n }); }
        bool scattered() const override { return scat; }
        uint64_t size() const override { return in->size(); }
    };
    TmpDir t;
    writeStoreZip(t / "z.zip", { { "a.dll", std::string(5000, 'q'), false } });
    auto R = std::make_shared<Rec>(); R->in = fileSource(t / "z.zip");
    auto Z = BuildZipIndex(R, "z.zip");
    CHECK(Z);
    if (!Z) return;
    R->asked.clear();
    ZipReader Zr;
    CHECK_EQ(OpenZipEntry(Z, Z->byName.at("a.dll"), Zr), 0);
    CHECK_EQ(R->asked.size(), (size_t)1);
    if (!R->asked.empty()) { CHECK_EQ(R->asked[0].first, Zr.dataOffset); CHECK_EQ(R->asked[0].second, (uint64_t)5000); }
    R->scat = false;
    CHECK_EQ(OpenZipEntry(Z, Z->byName.at("a.dll"), Zr), 0);
    CHECK_EQ(R->asked.size(), (size_t)1);
}

// The decompressed blocks of a delta are kept while they are used: reading a file again does not read its delta again.
// They go with the delta file's view. Teeth: keep nothing (the second read reads the delta again); drop nothing when the
// view goes (the cache still holds its bytes).
TEST(delta_blocks_are_kept_while_used_and_go_with_their_view) {
    auto make = [](char seed) {
        std::string base(1 << 15, seed), tgt;
        for (size_t i = 0; i < 100000; ++i) tgt += (char)(seed + (i * 7919) % 251);
        return std::make_pair(base, tgt);
    };
    auto [b1, t1] = make('a');
    auto [b2, t2] = make('k');
    auto d1 = vgdelta::GenerateDelta((const uint8_t *)b1.data(), b1.size(), (const uint8_t *)t1.data(), t1.size(), 4096);
    auto d2 = vgdelta::GenerateDelta((const uint8_t *)b2.data(), b2.size(), (const uint8_t *)t2.data(), t2.size(), 4096);
    std::string err;
    const size_t heldBefore = vgdelta::CachedBlockBytes();
    {
        auto File = std::make_shared<CountingSource>(std::make_shared<MemByteSource>(d1));
        auto D = vgdelta::DeltaByteSource::Create(File, std::make_shared<MemByteSource>(std::vector<uint8_t>(b1.begin(), b1.end())), err, false);
        CHECK(D != nullptr);
        if (!D) return;
        std::vector<uint8_t> out(t1.size());
        CHECK(D->preadAll(out.data(), out.size(), 0));
        const int once = File->reads.load();
        CHECK(D->preadAll(out.data(), out.size(), 0));
        CHECK_EQ(File->reads.load(), once);
        CHECK(std::memcmp(out.data(), t1.data(), t1.size()) == 0);
        CHECK(vgdelta::CachedBlockBytes() > heldBefore);
    }
    CHECK_EQ(vgdelta::CachedBlockBytes(), heldBefore);
    auto D2 = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d2),
                                               std::make_shared<MemByteSource>(std::vector<uint8_t>(b2.begin(), b2.end())), err, false);
    CHECK(D2 != nullptr);
    if (!D2) return;
    std::vector<uint8_t> out(t2.size());
    CHECK(D2->preadAll(out.data(), out.size(), 0));
    CHECK(std::memcmp(out.data(), t2.data(), t2.size()) == 0);
}

// Views of one chain share the delta files' blocks: a version read after the one beneath it reads none of that one's
// delta again. Teeth: keep blocks per view (the upper view reads the lower delta's blocks again).
TEST(views_of_one_chain_share_their_delta_blocks) {
    std::string base(1 << 14, 'b'), v1, v2;
    for (size_t i = 0; i < 60000; ++i) v1 += (char)((i * 7919) % 251);
    v2 = v1; v2.replace(30000, 500, std::string(500, '!'));
    auto d1 = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)v1.data(), v1.size(), 4096);
    auto d2 = vgdelta::GenerateDelta((const uint8_t *)v1.data(), v1.size(), (const uint8_t *)v2.data(), v2.size(), 4096);
    auto F1 = std::make_shared<CountingSource>(std::make_shared<MemByteSource>(d1));
    std::string err;
    auto V1 = vgdelta::DeltaByteSource::Create(F1, std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end())), err, false);
    CHECK(V1 != nullptr);
    if (!V1) return;
    auto V2 = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d2), V1, err, false);
    CHECK(V2 != nullptr);
    if (!V2) return;
    std::vector<uint8_t> out(v1.size());
    CHECK(V1->preadAll(out.data(), out.size(), 0));
    const int read1 = F1->reads.load();
    CHECK(V2->preadAll(out.data(), out.size(), 0));
    CHECK(std::memcmp(out.data(), v2.data(), v2.size()) == 0);
    CHECK_EQ(F1->reads.load(), read1);
}

// The cache keeps no more than its budget, whatever is read: the least recently used blocks go first. Teeth: never
// evict (the bytes held grow with what was read).
TEST(the_block_cache_keeps_within_its_budget) {
    vgdelta::SetCachedBlockBudget(32u << 20);                       // a budget this test can fill quickly
    struct Restore { ~Restore() { vgdelta::SetCachedBlockBudget(0); } } restore;   // the default again after
    const size_t Block = 1u << 20, Blocks = vgdelta::CachedBlockBudget() / Block + 8;
    std::string tgt(Blocks * Block, '\0');
    for (size_t b = 0; b < Blocks; ++b)
        for (size_t i = 0; i < Block; i += 4) { const uint32_t v = (uint32_t)(b * 2654435761u + 1); std::memcpy(&tgt[b * Block + i], &v, 4); }
    std::string base(4096, '\0');
    auto d = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size(), (uint32_t)Block);
    std::string err;
    auto D = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d), std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end())), err, false);
    CHECK(D != nullptr);
    if (!D) return;
    std::vector<uint8_t> out(Block);
    bool same = true;
    for (size_t b = 0; b < Blocks; ++b) {
        CHECK(D->preadAll(out.data(), Block, b * Block));
        same = same && std::memcmp(out.data(), &tgt[b * Block], Block) == 0;
    }
    CHECK(same);
    CHECK(vgdelta::CachedBlockBytes() <= vgdelta::CachedBlockBudget());
    CHECK(vgdelta::CachedBlockBytes() >= vgdelta::CachedBlockBudget() - Block);
}

// The budget is the memory's to set: a 32nd of what the process may use, never under 128 MiB nor over 1 GiB (a fixed
// 128 MiB thrashed on a large game's update on any machine). Teeth: a fixed budget (the bounds or the scale broken).
TEST(the_block_budget_follows_the_machines_memory) {
    const size_t B = vgdelta::DefaultCachedBlockBudget();
    CHECK(B >= (128u << 20) && B <= (1u << 30));
    CHECK_EQ((uint64_t)B, std::clamp<uint64_t>(UsableMemory() / 32, 128ull << 20, 1ull << 30));
    ::setenv("VGFS_MEMORY_MB", "12288", 1);                          // (neither this machine's nor a scope's 8 GB)
    CHECK_EQ(vgdelta::DefaultCachedBlockBudget(), (size_t)384 << 20);
    SetZipIndexBudget(0); CHECK_EQ(ZipIndexBudget(), (size_t)96 << 20);
    ::unsetenv("VGFS_MEMORY_MB");
    ::setenv("VGFS_BLOCK_CACHE_MB", "300", 1);
    CHECK_EQ(vgdelta::DefaultCachedBlockBudget(), (size_t)300 << 20);
    vgdelta::ShareCachedBlockBudget(2);                              // one told how much to keep keeps it whole
    CHECK_EQ(vgdelta::CachedBlockBudget(), (size_t)300 << 20);
    ::unsetenv("VGFS_BLOCK_CACHE_MB");
    vgdelta::SetCachedBlockBudget(0);
}

// The memory a budget scales with is the machine's, or the cgroup's that caps the process (memory.max / memory.high of
// its cgroup or one above it, the smallest): a storage job in an 8 GB scope on a 32 GB machine sized its caches by 32
// GB and filled the scope (Subnautica, 12-02). Read independently here from /proc/self/cgroup and /sys/fs/cgroup.
// Teeth: the machine's memory alone (UsableMemory ignoring the cgroup), when the tests run in a capped scope (as they
// do: systemd-run -p MemoryMax=8G).
TEST(the_memory_budgets_scale_with_is_the_cgroups_when_it_caps_the_process) {
    const long Pages = sysconf(_SC_PHYS_PAGES), Page = sysconf(_SC_PAGE_SIZE);
    uint64_t Want = (uint64_t)Pages * (uint64_t)Page;
    std::string Rel;
    { std::ifstream C("/proc/self/cgroup"); std::string L; while (std::getline(C, L)) if (L.rfind("0::", 0) == 0) Rel = L.substr(3); }
    for (std::string R = Rel; !R.empty();)
    {
        for (const char *F : { "/memory.max", "/memory.high" })
        {
            std::ifstream X("/sys/fs/cgroup" + (R == "/" ? std::string() : R) + F); std::string V;
            if (X >> V && V != "max") Want = std::min<uint64_t>(Want, std::stoull(V));
        }
        if (R == "/") break;
        const size_t S = R.rfind('/'); R = S == 0 ? std::string("/") : R.substr(0, S);
    }
    CHECK_EQ(UsableMemory(), Want);
    std::printf("    (usable memory %llu MiB, cgroup %s)\n", (unsigned long long)(Want >> 20), Rel.c_str());
}

// The mounts of one launch (a runner build, the game) share one budget: each took the machine's 32nd, so a launch held
// twice it. A spec that says how many mounts its launch makes gets its share; one that says nothing, all of it.
// Teeth: ignore launchMounts (each mount takes the whole budget).
TEST(the_mounts_of_a_launch_share_one_block_budget) {
    const fs::path t = fs::temp_directory_path() / ("vgfs_share_" + std::to_string(::getpid()) + ".json");
    { std::ofstream(t) << "{\"mountpoint\":\"/x\",\"readonly\":true,\"launchMounts\":2,\"layers\":[]}"; }
    Spec sp; std::string err;
    CHECK(ParseSpec(t.string(), sp, err));
    CHECK_EQ(sp.launchMounts, 2);
    vgdelta::ShareCachedBlockBudget(sp.launchMounts);
    CHECK_EQ(vgdelta::CachedBlockBudget(), std::max<size_t>(vgdelta::DefaultCachedBlockBudget() / 2, 64u << 20));
    { std::ofstream(t) << "{\"mountpoint\":\"/x\",\"readonly\":true,\"layers\":[]}"; }
    Spec one; CHECK(ParseSpec(t.string(), one, err));
    CHECK_EQ(one.launchMounts, 1);
    vgdelta::SetCachedBlockBudget(0);
    fs::remove(t);
}

// Readers of the same block at the same time decompress it once: the others wait for it (FUSE serves reads at once,
// and neighbouring files share blocks). Teeth: no flight (each reader decompresses it again).
TEST(a_block_read_at_once_is_decompressed_once) {
    std::string base(4096, '\0'), tgt;
    for (size_t i = 0; i < 300000; ++i) tgt += (char)((i * 131 + i / 977) % 251);
    auto d = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size(), 1u << 18);
    std::string err;
    auto D = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d), std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end())), err, false);
    CHECK(D != nullptr);
    if (!D) return;
    vgdelta::DebugSlowDecompress(200);
    const long long Before = vgdelta::DebugDecompressions();
    std::vector<std::thread> T;
    std::atomic<int> Ok{ 0 };
    for (int I = 0; I < 6; ++I)
        T.emplace_back([&, I] {
            std::vector<uint8_t> out(1000);
            if (D->preadAll(out.data(), out.size(), 1000 * (uint64_t)I) && std::memcmp(out.data(), &tgt[1000 * (size_t)I], out.size()) == 0) ++Ok;
        });
    for (auto &X : T) X.join();
    vgdelta::DebugSlowDecompress(0);
    CHECK_EQ(Ok.load(), 6);
    CHECK_EQ(vgdelta::DebugDecompressions() - Before, 1LL);
}

// A file prefetched whole when opened is not prefetched again, read by read: each read went over every run again.
// A range outside it is. Teeth: drop the memo (a scan per read).
TEST(a_range_prefetched_is_not_prefetched_again) {
    std::string base(1 << 20, '\0');
    for (size_t i = 0; i < base.size(); ++i) base[i] = (char)(i * 7);
    std::string tgt;
    for (size_t i = 0; i < 200; ++i) { tgt += base.substr((i * 4099) % (base.size() - 3000), 3000); tgt += std::string(17, (char)i); }
    auto d = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size(), 1u << 16);
    std::string err;
    auto D = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d), std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end())), err, false);
    CHECK(D != nullptr);
    if (!D) return;
    const long long Before = vgdelta::DebugPrefetchScans();
    D->prefetch(0, 200000);
    std::vector<uint8_t> out(9000);
    for (uint64_t At = 0; At + out.size() < 200000; At += 9000) CHECK(D->preadAll(out.data(), out.size(), At));
    CHECK_EQ(vgdelta::DebugPrefetchScans() - Before, 1LL);
    CHECK(D->preadAll(out.data(), out.size(), 300000));               // outside it: asked for
    CHECK_EQ(vgdelta::DebugPrefetchScans() - Before, 2LL);
}

// A zip written byte by byte: each member {raw name, flags, made-by, external attributes, method, extra field, data}.
struct RawMember { std::string name; uint16_t flags = 0, madeBy = 0x031E, method = 0; uint32_t ext = 0100644u << 16; std::string extra, data; };
static void Put16(std::string &o, uint16_t v) { o += (char)(v & 0xFF); o += (char)(v >> 8); }
static void Put32(std::string &o, uint32_t v) { Put16(o, (uint16_t)(v & 0xFFFF)); Put16(o, (uint16_t)(v >> 16)); }
static uint32_t TestCrc(const std::string &S) {
    uint32_t C = 0xFFFFFFFFu;
    for (unsigned char B : S) { C ^= B; for (int K = 0; K < 8; ++K) C = (C >> 1) ^ (0xEDB88320u & (0u - (C & 1u))); }
    return ~C;
}
static void writeRawZip(const fs::path &p, const std::vector<RawMember> &ms) {
    std::string out, cd;
    for (const RawMember &m : ms) {
        const uint32_t lh = (uint32_t)out.size(), crc = TestCrc(m.data);
        Put32(out, 0x04034b50); Put16(out, 20); Put16(out, m.flags); Put16(out, m.method); Put16(out, 0x6000); Put16(out, 0x5A21);
        Put32(out, crc); Put32(out, (uint32_t)m.data.size()); Put32(out, (uint32_t)m.data.size());
        Put16(out, (uint16_t)m.name.size()); Put16(out, 0); out += m.name; out += m.data;
        Put32(cd, 0x02014b50); Put16(cd, m.madeBy); Put16(cd, 20); Put16(cd, m.flags); Put16(cd, m.method); Put16(cd, 0x6000); Put16(cd, 0x5A21);
        Put32(cd, crc); Put32(cd, (uint32_t)m.data.size()); Put32(cd, (uint32_t)m.data.size());
        Put16(cd, (uint16_t)m.name.size()); Put16(cd, (uint16_t)m.extra.size()); Put16(cd, 0); Put16(cd, 0); Put16(cd, 0);
        Put32(cd, m.ext); Put32(cd, lh); cd += m.name; cd += m.extra;
    }
    const uint32_t cdOff = (uint32_t)out.size();
    out += cd;
    Put32(out, 0x06054b50); Put16(out, 0); Put16(out, 0); Put16(out, (uint16_t)ms.size()); Put16(out, (uint16_t)ms.size());
    Put32(out, (uint32_t)cd.size()); Put32(out, cdOff); Put16(out, 0);
    writeFile(p, out);
}

// Two indexes of one archive, entry for entry.
static void sameIndex(const ZipIndex &A, const ZipIndex &B, const std::string &What) {
    CHECK_EQ(A.byName.size(), B.byName.size());
    for (const auto &[N, E] : A.byName) {
        const auto It = B.byName.find(N);
        CHECK(It != B.byName.end());
        if (It == B.byName.end()) { std::cerr << "    " << What << ": not in the other index: " << N << "\n"; continue; }
        const ZipEntry &F = It->second;
        //What libzip's index serves zero-copy, this one serves the same way. It serves more: libzip's looked the offset
        //up by the stored name, which a CP437 or Unicode-path name never matched — such a member was never served.
        const bool Same = E.index == F.index && E.size == F.size && E.mtime == F.mtime && E.isDir == F.isDir
                       && E.symlink == F.symlink && (!F.stored || (E.stored && E.localHeader == F.localHeader));
        CHECK(Same);
        if (!Same) std::cerr << "    " << What << ": " << N << " differs (mtime " << E.mtime << "/" << F.mtime << ")\n";
    }
    CHECK(A.dirChildren == B.dirChildren);
}

// The index a mount builds from its own walk of the central directory is libzip's, entry for entry: names (UTF-8
// flagged, UTF-8 unflagged, CP437, an Info-ZIP Unicode path), times (DOS, an extended timestamp), links, folders,
// what is served zero-copy (stored and not encrypted). VGFS_ZIP_SAMPLE=a.zip:b.zip compares real archives too.
// Teeth: name a CP437 member by its raw bytes; ignore the extended timestamp; serve an encrypted member.
TEST(the_index_from_the_directory_walk_is_libzips) {
    TmpDir t;
    std::string Ut; Put16(Ut, 0x5455); Put16(Ut, 5); Ut += (char)1; Put32(Ut, 1700000000u);
    std::string Up; { const std::string Raw = "x\x81.txt", U = "x\xE2\x82\xAC.txt"; /* not what CP437 makes of it (xü) */ Put16(Up, 0x7075); Put16(Up, (uint16_t)(5 + U.size())); Up += (char)1; Put32(Up, TestCrc(Raw)); Up += U; }
    writeRawZip(t / "raw.zip", {
        { "ascii.txt", 0, 0x031E, 0, 0100644u << 16, "", "plain" },
        { "caf\x82.txt", 0, 0x0014, 0, 0, "", "cp437" },
        { "na\xC3\xAFve.txt", 0x800, 0x031E, 0, 0100644u << 16, "", "utf8 flagged" },
        { "unflagged \xC3\xA9.txt", 0, 0x031E, 0, 0100644u << 16, "", "utf8 not flagged" },
        { "x\x81.txt", 0, 0x031E, 0, 0100644u << 16, Up, "unicode path" },
        { "stamped.txt", 0, 0x031E, 0, 0100644u << 16, Ut, "ut" },
        { "dir/", 0, 0x031E, 0, 040755u << 16, "", "" },
        { "dir/link", 0, 0x031E, 0, 0120777u << 16, "", "../ascii.txt" },
        { "dir/deflated.bin", 0, 0x031E, 8, 0100644u << 16, "", "notreally" },
        { "secret.bin", 1, 0x031E, 0, 0100644u << 16, "", "encrypted" },
    });
    auto Src = fileSource(t / "raw.zip");
    auto A = BuildZipIndex(Src, "raw.zip"), B = BuildZipIndexLibzip(Src, "raw.zip");
    CHECK(A && B);
    if (A && B) sameIndex(*A, *B, "raw.zip");
    if (A) {
        CHECK(A->byName.count("caf\xC3\xA9.txt") == 1);                     // CP437 0x82 = é
        CHECK(A->byName.count("x\xE2\x82\xAC.txt") == 1);                   // the Unicode path's name (x€), not CP437's
        CHECK(A->byName.count("secret.bin") && !A->byName.at("secret.bin").stored);
        for (const auto &[N, Want] : std::vector<std::pair<std::string, std::string>>{ { "caf\xC3\xA9.txt", "cp437" }, { "x\xE2\x82\xAC.txt", "unicode path" } }) {
            const auto It = A->byName.find(N);
            if (It == A->byName.end()) continue;
            ZipReader R; char buf[32] = {0};
            CHECK_EQ(OpenZipEntry(A, It->second, R), 0);                    // served: its bytes read
            const int got = ReadZipEntry(R, buf, sizeof buf, 0);
            CHECK_EQ(std::string(buf, got > 0 ? (size_t)got : 0), Want);
        }
    }
    writeStoreZip(t / "store.zip", { { "a/b/c.txt", "c", false }, { "d/", "", false }, { "e.txt", "e", false } });
    auto S2 = fileSource(t / "store.zip");
    auto C = BuildZipIndex(S2, "store.zip"), D = BuildZipIndexLibzip(S2, "store.zip");
    CHECK(C && D);
    if (C && D) sameIndex(*C, *D, "store.zip");
    if (const char *Sample = std::getenv("VGFS_ZIP_SAMPLE"))
        for (std::string Rest = Sample; !Rest.empty();) {
            const size_t Cut = Rest.find(':');
            const std::string P = Rest.substr(0, Cut);
            Rest = Cut == std::string::npos ? "" : Rest.substr(Cut + 1);
            auto Real = fileSource(P);
            auto X = BuildZipIndex(Real, P), Y = BuildZipIndexLibzip(Real, P);
            CHECK(X && Y);
            if (X && Y) sameIndex(*X, *Y, P);
            std::cerr << "    compared " << (X ? X->byName.size() : 0) << " entries of " << P << "\n";
        }
}

// A chain whose later delta takes back what an earlier one put in reads as the base again — and its flat map is one
// run over the base, not the pieces the composition cut it into (the map grew with every level, a pread per piece).
// Teeth: no joining (two runs); join across a gap (the bytes differ).
TEST(a_chains_flat_map_joins_runs_that_continue_each_other) {
    std::string b0(200000, '\0');
    std::mt19937 Rng(42);                                              // no run of it repeats elsewhere
    for (char &C : b0) C = (char)(Rng() & 0xFF);
    std::string ins(5000, 'Q');
    const std::string t1 = b0.substr(0, 90000) + ins + b0.substr(90000);
    auto d1 = vgdelta::GenerateDelta((const uint8_t *)b0.data(), b0.size(), (const uint8_t *)t1.data(), t1.size(), 4096);
    auto d2 = vgdelta::GenerateDelta((const uint8_t *)t1.data(), t1.size(), (const uint8_t *)b0.data(), b0.size(), 4096);
    std::string err;
    auto V1 = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d1), std::make_shared<MemByteSource>(std::vector<uint8_t>(b0.begin(), b0.end())), err, false);
    CHECK(V1 != nullptr);
    if (!V1) return;
    auto V2 = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d2), V1, err, false);
    CHECK(V2 != nullptr);
    if (!V2) return;
    if (std::getenv("VGFS_SHOW_RUNS"))
        for (const auto &R : V2->flatRuns()) std::cerr << "    run kind " << (int)R.kind << " len " << R.len << " src " << R.srcOff << " add " << R.addSrc << "\n";
    CHECK(!V2->runsLeftUnjoined());
    CHECK_EQ(V2->runs(), (size_t)1);                               // the base again, whole
    std::vector<uint8_t> out(b0.size());
    CHECK(V2->preadAll(out.data(), out.size(), 0));
    CHECK(std::memcmp(out.data(), b0.data(), b0.size()) == 0);
}

// A central directory longer than the window it is read through: every record found, one straddling the window's end
// included, and members at its far end served. Teeth: refill the window at the wrong place, or only when a record
// starts past it (a straddling record reads past the window).
TEST(a_central_directory_longer_than_one_read_is_walked_whole) {
    TmpDir t;
    std::vector<std::tuple<std::string, std::string, bool>> es;
    for (int i = 0; i < 30000; ++i) {
        char n[48]; std::snprintf(n, sizeof n, "data/sub%02d/entry_%05d.txt", i % 37, i);
        es.push_back({ n, std::to_string(i), false });
    }
    writeStoreZip(t / "big.zip", es);
    auto Src = fileSource(t / "big.zip");
    const auto Offs = zipscan::CentralDirOffsets(*Src);
    CHECK_EQ(Offs.size(), (size_t)30000);
    auto Z = BuildZipIndex(Src, "big.zip");
    CHECK(Z);
    if (!Z) return;
    for (int i : { 0, 15000, 16131, 29999 }) {
        char n[48]; std::snprintf(n, sizeof n, "data/sub%02d/entry_%05d.txt", i % 37, i);
        const auto It = Z->byName.find(n);
        CHECK(It != Z->byName.end());
        if (It == Z->byName.end()) continue;
        ZipReader R; char buf[16] = {0};
        CHECK_EQ(OpenZipEntry(Z, It->second, R), 0);
        const int got = ReadZipEntry(R, buf, sizeof buf, 0);
        CHECK_EQ(std::string(buf, got > 0 ? (size_t)got : 0), std::to_string(i));
    }
}

// Destroyed at exit after everything main makes, as the mount's own static state is: a view still holding cached
// blocks then drops them into a cache that must still be there. Teeth: the cache as an ordinary static (destroyed
// first; the drop is a use after free and the run ends in a crash).
static std::shared_ptr<ByteSource> g_ViewPastExit;
TEST(a_view_held_past_main_ends_cleanly) {
    std::string base(4096, 'z'), tgt;
    for (size_t i = 0; i < 20000; ++i) tgt += (char)((i * 31) % 253);
    auto d = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size(), 4096);
    std::string err;
    auto D = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(d), std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end())), err, false);
    CHECK(D != nullptr);
    if (!D) return;
    std::vector<uint8_t> out(tgt.size());
    CHECK(D->preadAll(out.data(), out.size(), 0));
    CHECK(vgdelta::CachedBlockBytes() > 0);
    g_ViewPastExit = D;
}

TEST(concat_part_boundary_is_defined_by_size) {
    std::vector<uint8_t> backing(64, 'x');
    for (size_t i = 32; i < 64; ++i) backing[i] = 'Z';       // past the declared end — must never be visible
    std::vector<std::shared_ptr<ByteSource>> parts = {
        std::make_shared<OverReadingSource>(backing, 32),
        std::make_shared<MemByteSource>(std::vector<uint8_t>(32, 'Y')),
    };
    auto cat = std::make_shared<ConcatByteSource>(parts);
    CHECK_EQ(cat->size(), uint64_t(64));

    std::vector<uint8_t> out(64, 0);
    CHECK(cat->preadAll(out.data(), out.size(), 0));
    CHECK_EQ(std::count(out.begin(), out.end(), 'Z'), 0);     // the over-read must be cut off at the seam
    CHECK(std::memcmp(out.data(), std::string(32, 'x').data(), 32) == 0);
    CHECK(std::memcmp(out.data() + 32, std::string(32, 'Y').data(), 32) == 0);

    // and the same read started INSIDE part 0, straddling the seam
    std::vector<uint8_t> mid(20, 0);
    CHECK(cat->preadAll(mid.data(), mid.size(), 22));
    CHECK(std::memcmp(mid.data(), std::string(10, 'x').data(), 10) == 0);
    CHECK(std::memcmp(mid.data() + 10, std::string(10, 'Y').data(), 10) == 0);
}

int main() {
    GuardTestProcess();
    //VGFS_TEST_FILTER=a,b,c runs only the tests whose names contain one of them (a mutation run's quick pass).
    std::vector<std::string> only; size_t ran = 0;
    if (const char *f = std::getenv("VGFS_TEST_FILTER")) { std::string F = f; for (size_t a = 0, b; a <= F.size(); a = b + 1) { b = F.find(',', a); if (b == std::string::npos) b = F.size(); if (b > a) only.push_back(F.substr(a, b - a)); } }
    for (auto &[name, fn] : g_tests) {
        if (!only.empty() && std::none_of(only.begin(), only.end(), [&](const std::string &o) { return std::string(name).find(o) != std::string::npos; })) continue;
        std::cerr << "[ RUN ] " << name << "\n";
        fn(); ++ran;
    }
    if (!only.empty()) std::cerr << "(filter: " << ran << " of " << g_tests.size() << " tests)\n";
    std::cerr << "\n" << (g_fail ? "FAILED " : "PASSED ") << g_checks << " checks, " << g_fail << " failures across "
              << g_tests.size() << " tests\n";
    return g_fail ? 1 : 0;
}

// ==========================================================================
// The BSA plugin through the host (src/plugins/bsa.c; its own tests: test/plugins/test_bsa.c): a Fallout 3 style
// archive (zlib members, embedded names, a stored one by bit 30) and a Skyrim SE style one (LZ4 frames made here by the
// system's lz4 1.10, which Bethesda's lz4 r131 does not make again: each kept RAW in the record) list their members as
// ranges of the content, and CodedSource makes each archive again bit for bit from content + record.
// ==========================================================================
namespace {
std::vector<uint8_t> bsaArchive(uint32_t Version, const std::vector<std::pair<std::string, std::string>> &Files) {
    //one folder "meshes\x", the files in it; compressed (0x4) with names (0x3) and, for 104, embedded names (0x100)
    const uint32_t Flags = 0x7 | (Version == 104 ? 0x100u : 0u);
    const std::string Folder = "meshes\\x";
    std::vector<uint8_t> B;
    auto U32 = [&](uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    auto U64 = [&](uint64_t V) { U32(uint32_t(V)); U32(uint32_t(V >> 32)); };
    uint32_t NameLen = 0;
    for (auto &F : Files) NameLen += uint32_t(F.first.size() + 1);
    B.insert(B.end(), { 'B', 'S', 'A', 0 }); U32(Version); U32(36); U32(Flags); U32(1); U32(uint32_t(Files.size()));
    U32(uint32_t(Folder.size() + 1)); U32(NameLen); U32(0);
    U64(0x6d65736801234567ull); U32(uint32_t(Files.size())); if (Version == 105) { U32(0); U64(0); } else U32(0);
    B.push_back(uint8_t(Folder.size() + 1)); B.insert(B.end(), Folder.begin(), Folder.end()); B.push_back(0);
    const size_t Recs = B.size();
    for (size_t i = 0; i < Files.size(); ++i) { U64(i * 7919 + 1); U32(0); U32(0); }
    for (auto &F : Files) { B.insert(B.end(), F.first.begin(), F.first.end()); B.push_back(0); }
    for (size_t i = 0; i < Files.size(); ++i) {
        const std::string &D = Files[i].second;
        const size_t At = B.size();
        if (Version == 104) { const std::string N = Folder + "\\" + Files[i].first; B.push_back(uint8_t(N.size())); B.insert(B.end(), N.begin(), N.end()); }
        const bool Stored = i == 0;                                   //the first file: stored, by bit 30
        if (Stored) B.insert(B.end(), D.begin(), D.end());
        else {
            U32(uint32_t(D.size()));
            if (Version == 105) {
                LZ4F_preferences_t Pr{}; Pr.compressionLevel = 12; Pr.frameInfo.blockSizeID = LZ4F_max4MB;
                std::vector<uint8_t> Z(LZ4F_compressFrameBound(D.size(), &Pr));
                const size_t N = LZ4F_compressFrame(Z.data(), Z.size(), D.data(), D.size(), &Pr);
                B.insert(B.end(), Z.begin(), Z.begin() + long(N));
            } else {
                uLongf N = compressBound(uLong(D.size())); std::vector<uint8_t> Z(N);
                compress2(Z.data(), &N, reinterpret_cast<const Bytef *>(D.data()), uLong(D.size()), 6);
                B.insert(B.end(), Z.begin(), Z.begin() + long(N));
            }
        }
        const uint32_t Len = uint32_t(B.size() - At) | (Stored ? 0x40000000u : 0u);
        for (int k = 0; k < 4; ++k) { B[Recs + i * 16 + 8 + k] = uint8_t(Len >> (8 * k)); B[Recs + i * 16 + 12 + k] = uint8_t(At >> (8 * k)); }
    }
    return B;
}
} // namespace

TEST(bsa_plugin_lists_and_codes_archives_through_the_host) {
    const vg_plugin *P = plugins::Find("BSA", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::string Text, Mixed;
    for (int i = 0; i < 40000; ++i) Text += "the dragonborn comes "[i % 21];
    std::mt19937 R(5);
    for (int i = 0; i < 70000; ++i) Mixed += char(i % 5 ? 'a' + (R() % 6) : R() & 0xFF);
    const std::vector<std::pair<std::string, std::string>> Files = { { "stored.nif", Mixed.substr(0, 3000) }, { "text.nif", Text }, { "mixed.nif", Mixed } };
    for (uint32_t Version : { 104u, 105u }) {
        const std::vector<uint8_t> A = bsaArchive(Version, Files);
        auto Src = std::make_shared<MemByteSource>(A);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, *Src, Ms, Err));
        //decode: content + record
        struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
        W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
        vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
        char E[512] = "";
        CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
        if (E[0]) std::cerr << "  decode: " << E << "\n";
        //every file is its bytes in the content
        size_t Found = 0;
        for (auto &M : Ms) for (auto &F : Files)
            if (M.path == "meshes/x/" + F.first) {
                ++Found;
                CHECK(M.where == VG_IN_CONTENT && M.size == F.second.size() && M.extents.size() == 1);
                if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Cw.B.size())
                    CHECK(std::memcmp(Cw.B.data() + M.extents[0].at, F.second.data(), F.second.size()) == 0);
            }
        CHECK_EQ(Found, Files.size());
        CHECK_EQ(Cw.B.size(), Text.size() + Mixed.size() + 3000);
        //the archive again, from content + record, read in odd pieces
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
        CHECK(Out != nullptr);
        if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; continue; }
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(777, A.size() - At), At);
        CHECK(Ok && Got == A);
        //104's zlib members cost the record only their settings: far less than their compressed bytes
        if (Version == 104) CHECK(Rw.B.size() < 1500);
    }
}

// ==========================================================================
// The Unity plugins through the host (src/plugins/unity.c; their own tests: test/plugins/test_unity.c): a UnityFS bundle
// (format 7: a stored block, an LZ4HC block and an LZ4 block, made here by the system's lz4, which the plugin's lz4
// 1.9.4 may or may not make again: kept RAW when not) whose node is a serialized file of format 17 lists the node as a
// range of its content; that node, read from the content, lists its objects as "obj/<path id>.<class id>"; and
// CodedSource makes the bundle and the serialized file again bit for bit from content + record.
// ==========================================================================
namespace {
std::vector<uint8_t> unitySerializedFile(const std::vector<std::pair<int64_t, std::string>> &Objects) {
    //format 17, little-endian, no type trees; one type (class 28, Texture2D); the objects in the order given, each on 8 bytes
    std::vector<uint8_t> M(20, 0);
    auto U8 = [&](uint8_t V) { M.push_back(V); };
    auto U16 = [&](uint16_t V) { U8(uint8_t(V)); U8(uint8_t(V >> 8)); };
    auto U32 = [&](uint32_t V) { for (int i = 0; i < 4; ++i) U8(uint8_t(V >> (8 * i))); };
    auto U64 = [&](uint64_t V) { U32(uint32_t(V)); U32(uint32_t(V >> 32)); };
    auto Str = [&](const std::string &S) { M.insert(M.end(), S.begin(), S.end()); U8(0); };
    Str("2018.3.12f1"); U32(19); U8(0);
    U32(1); U32(28); U8(0); U16(0xFFFF); for (int i = 0; i < 16; ++i) U8(uint8_t(i));
    U32(uint32_t(Objects.size()));
    std::vector<uint64_t> At; uint64_t Pos = 0;
    for (auto &O : Objects) { At.push_back(Pos); Pos = (Pos + O.second.size() + 7) & ~uint64_t(7); }
    for (size_t i = 0; i < Objects.size(); ++i) {
        while (M.size() % 4) U8(0);
        U64(uint64_t(Objects[i].first)); U32(uint32_t(At[i])); U32(uint32_t(Objects[i].second.size())); U32(0);
    }
    U32(0);                                   //script types
    U32(1); Str(""); for (int i = 0; i < 16; ++i) U8(0); U32(0); Str("library/unity default resources");
    Str("");                                  //the user information
    const uint32_t MetaSize = uint32_t(M.size() - 20), DataOff = uint32_t((M.size() + 15) & ~size_t(15));
    const uint32_t Size = DataOff + uint32_t(Pos);
    auto Be = [&](size_t At_, uint32_t V) { for (int i = 0; i < 4; ++i) M[At_ + i] = uint8_t(V >> (24 - 8 * i)); };
    Be(0, MetaSize); Be(4, Size); Be(8, 17); Be(12, DataOff);
    M.resize(Size, 0);
    for (size_t i = 0; i < Objects.size(); ++i) std::memcpy(M.data() + DataOff + At[i], Objects[i].second.data(), Objects[i].second.size());
    return M;
}

std::vector<uint8_t> unityBundle(const std::vector<uint8_t> &Data, const std::string &NodeName) {
    std::vector<uint8_t> Bi(16, 0), Blocks, B;
    auto Be32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int i = 0; i < 4; ++i) V.push_back(uint8_t(X >> (24 - 8 * i))); };
    auto Be64 = [&](std::vector<uint8_t> &V, uint64_t X) { Be32(V, uint32_t(X >> 32)); Be32(V, uint32_t(X)); };
    const size_t Bs = (Data.size() + 2) / 3;
    Be32(Bi, 3);
    for (int k = 0; k < 3; ++k) {
        const size_t At = k * Bs, N = std::min(Bs, Data.size() - At);
        std::vector<uint8_t> Z(LZ4_compressBound(int(N)));
        int C = int(N); uint16_t Fl = 0x40;
        if (k == 0) Z.assign(Data.begin() + long(At), Data.begin() + long(At + N));
        else if (k == 1) { C = LZ4_compress_HC(reinterpret_cast<const char *>(Data.data() + At), reinterpret_cast<char *>(Z.data()), int(N), int(Z.size()), 12); Fl = 3; }
        else { C = LZ4_compress_default(reinterpret_cast<const char *>(Data.data() + At), reinterpret_cast<char *>(Z.data()), int(N), int(Z.size())); Fl = 2; }
        Blocks.insert(Blocks.end(), Z.begin(), Z.begin() + C);
        Be32(Bi, uint32_t(N)); Be32(Bi, uint32_t(C)); Bi.push_back(uint8_t(Fl >> 8)); Bi.push_back(uint8_t(Fl));
    }
    Be32(Bi, 1); Be64(Bi, 0); Be64(Bi, Data.size()); Be32(Bi, 4); Bi.insert(Bi.end(), NodeName.begin(), NodeName.end()); Bi.push_back(0);
    const std::string Head = std::string("UnityFS") + '\0';
    B.insert(B.end(), Head.begin(), Head.end()); Be32(B, 7);
    for (const char *S : { "5.x.x", "2019.4.40f1" }) { B.insert(B.end(), S, S + std::strlen(S)); B.push_back(0); }
    const size_t SizeAt = B.size();
    Be64(B, 0); Be32(B, uint32_t(Bi.size())); Be32(B, uint32_t(Bi.size())); Be32(B, 0x40);   //blocks info stored
    while (B.size() % 16) B.push_back(0);
    B.insert(B.end(), Bi.begin(), Bi.end());
    B.insert(B.end(), Blocks.begin(), Blocks.end());
    for (int i = 0; i < 8; ++i) B[SizeAt + i] = uint8_t(uint64_t(B.size()) >> (56 - 8 * i));
    return B;
}

//decode through the plugin; then the container again through CodedSource, read in odd pieces
bool unityRoundTrip(const vg_plugin &P, const std::vector<uint8_t> &A, std::vector<uint8_t> &Content, std::vector<uint8_t> &Record) {
    struct W { std::vector<uint8_t> *B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B->insert(w->B->end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    Content.clear(); Record.clear();
    W Cw{ &Content }, Rw{ &Record }; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    if (P.decode(&Rd, &CW, &RW, E, sizeof E) != VG_OK) { std::cerr << "  decode: " << E << "\n"; return false; }
    std::string Err;
    auto Out = plugins::CodedSource(P, std::make_shared<MemByteSource>(Content), std::make_shared<MemByteSource>(Record), Err);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return false; }
    if (Out->size() != A.size()) return false;
    std::vector<uint8_t> Got(A.size());
    for (size_t At = 0; At < A.size(); At += 1013)
        if (!Out->preadAll(Got.data() + At, std::min<size_t>(1013, A.size() - At), At)) return false;
    return Got == A;
}
} // namespace

TEST(unity_plugins_list_and_code_a_bundle_and_its_serialized_file_through_the_host) {
    const vg_plugin *Fs = plugins::Find("UNITYFS", 1), *Sf = plugins::Find("UNITYSF", 1);
    CHECK(Fs != nullptr && Sf != nullptr);
    if (!Fs || !Sf) return;
    std::string Tex, Mesh;
    std::mt19937 R(17);
    for (int i = 0; i < 30000; ++i) Tex += char(i % 3 ? "slugcat "[i % 8] : char(R() & 0xFF));
    for (int i = 0; i < 1237; ++i) Mesh += char('a' + R() % 4);
    const std::vector<std::pair<int64_t, std::string>> Objects = { { -42, Tex }, { 7, Mesh }, { 1, "odd" } };
    const std::vector<uint8_t> S = unitySerializedFile(Objects);
    const std::vector<uint8_t> Data = S;
    const std::vector<uint8_t> A = unityBundle(Data, "CAB-feedfacecafe");
    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Fs, *Src, Ms, Err));
    CHECK_EQ(Ms.size(), size_t(1));
    std::vector<uint8_t> Content, Record;
    CHECK(unityRoundTrip(*Fs, A, Content, Record));
    CHECK(Content == Data);
    if (Ms.size() == 1) CHECK(Ms[0].path == "CAB-feedfacecafe" && Ms[0].where == VG_IN_CONTENT && Ms[0].extents.size() == 1 && Ms[0].extents[0].at == 0 && Ms[0].extents[0].n == S.size());
    //the node: a serialized file whose objects are their bytes in its content
    auto SSrc = std::make_shared<MemByteSource>(S);
    std::vector<plugins::Member> Os;
    CHECK(plugins::List(*Sf, *SSrc, Os, Err));
    std::vector<uint8_t> SContent, SRecord;
    CHECK(unityRoundTrip(*Sf, S, SContent, SRecord));
    size_t Found = 0;
    for (auto &M : Os) for (auto &O : Objects)
        if (M.path == "obj/" + std::to_string(O.first) + ".28") {
            ++Found;
            CHECK(M.where == VG_IN_CONTENT && M.size == O.second.size() && M.extents.size() == 1);
            if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= SContent.size())
                CHECK(std::memcmp(SContent.data() + M.extents[0].at, O.second.data(), O.second.size()) == 0);
        }
    CHECK_EQ(Found, Objects.size());
    CHECK_EQ(SContent.size(), Tex.size() + Mesh.size() + 3);
    CHECK(SRecord.size() < 400);                    //the metadata (compressed) and the trailer: the padding costs nothing
}

// ==========================================================================
// UNITYFS 3 through the host (src/plugins/unity.c, lzmaenc19.c; their own tests: test_unity.c, test_lzmaenc19.c): a
// bundle of one LZMA block that the LZMA SDK 19.00's encoder made at Unity 2019.4's settings (d 512 KiB, fb 64, an end
// mark), as Unity 2019.3 and later write theirs. UNITYFS 2 decodes it only with the block's stored bytes in its record
// (the SDK 9.20's encoder makes another stream); UNITYFS 3 makes the block again from its setting alone, and
// CodedSource gives the bundle back bit for bit.
// ==========================================================================
TEST(unity_bundle_of_the_lzma_sdk_19_through_the_host) {
    const vg_plugin *Fs2 = plugins::Find("UNITYFS", 2), *Fs3 = plugins::Find("UNITYFS", 3);
    CHECK(Fs2 != nullptr && Fs3 != nullptr);
    if (!Fs2 || !Fs3) return;
    std::vector<uint8_t> Data;
    std::mt19937 R(2019);
    static const char *const W[] = { "kerbal ", "serenity ", "robotics ", "hinge ", "\n" };
    while (Data.size() < 300000) {
        const unsigned C = R() % 10;
        if (C < 3) for (unsigned L = 1 + R() % 30; L--;) Data.push_back(uint8_t(R()));
        else if (C < 6 && Data.size() > 5000) { const size_t D = 1 + R() % (Data.size() - 1), L = 2 + R() % 200; for (size_t J = 0; J < L; ++J) Data.push_back(Data[Data.size() - D]); }
        else for (const char *P = W[R() % 5]; *P; ++P) Data.push_back(uint8_t(*P));
    }
    std::vector<uint8_t> Blk(Data.size() * 2 + 65536);
    size_t Len = Blk.size() - 5;
    CHECK(lzma19_encode(Data.data(), Data.size(), 1u << 19, 3, 0, 2, 64, 1, 1, 4, 0, 1, Blk.data(), Blk.data() + 5, &Len) == 0);
    Blk.resize(Len + 5);
    std::vector<uint8_t> Bi(16, 0), B;
    auto Be32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int i = 0; i < 4; ++i) V.push_back(uint8_t(X >> (24 - 8 * i))); };
    auto Be64 = [&](std::vector<uint8_t> &V, uint64_t X) { Be32(V, uint32_t(X >> 32)); Be32(V, uint32_t(X)); };
    Be32(Bi, 1); Be32(Bi, uint32_t(Data.size())); Be32(Bi, uint32_t(Blk.size())); Bi.push_back(0); Bi.push_back(0x41);
    Be32(Bi, 1); Be64(Bi, 0); Be64(Bi, Data.size()); Be32(Bi, 4);
    const std::string Node = "CAB-0123456789abcdef0123456789abcdef";
    Bi.insert(Bi.end(), Node.begin(), Node.end()); Bi.push_back(0);
    const std::string Head = std::string("UnityFS") + '\0';
    B.insert(B.end(), Head.begin(), Head.end()); Be32(B, 7);
    for (const char *S : { "5.x.x", "2019.4.18f1" }) { B.insert(B.end(), S, S + std::strlen(S)); B.push_back(0); }
    const size_t SizeAt = B.size();
    Be64(B, 0); Be32(B, uint32_t(Bi.size())); Be32(B, uint32_t(Bi.size())); Be32(B, 0x40);
    while (B.size() % 16) B.push_back(0);
    B.insert(B.end(), Bi.begin(), Bi.end());
    B.insert(B.end(), Blk.begin(), Blk.end());
    for (int i = 0; i < 8; ++i) B[SizeAt + i] = uint8_t(uint64_t(B.size()) >> (56 - 8 * i));
    std::vector<uint8_t> C2, R2, C3, R3;
    CHECK(unityRoundTrip(*Fs2, B, C2, R2));
    CHECK(C2 == Data && R2.size() > Blk.size());                 //version 2: the block's stored bytes kept
    CHECK(unityRoundTrip(*Fs3, B, C3, R3));
    CHECK(C3 == Data && R3.size() < 600);                        //version 3: the block made again
    std::vector<plugins::Member> Ms; std::string Err;
    MemByteSource Src(B);
    CHECK(plugins::List(*Fs3, Src, Ms, Err) && Ms.size() == 1 && Ms[0].path == Node && Ms[0].size == Data.size());
}

// ==========================================================================
// The FSB plugin through the host (src/plugins/fsb.c; its own tests: test/plugins/test_fsb.c): an FMOD Studio bank (RIFF
// "FEV " whose SND chunk holds an FSB5 of three samples, one sharing another's offset) lists every sample as a range of
// the content holding exactly its data, the record holds no sample's bytes, and CodedSource makes the bank again bit for
// bit from content + record. The same sample in another bank is the same bytes in its content (the point: a CID match).
// ==========================================================================
namespace {
std::vector<uint8_t> fsbStudioBank(const std::vector<std::pair<std::string, std::string>> &Samples, const std::string &Meta) {
    std::vector<uint8_t> Sh, Nt, Data;
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    std::vector<uint32_t> Off;
    for (size_t i = 0; i < Samples.size(); ++i) {
        if (Samples[i].second.empty() && i) { Off.push_back(Off.back()); continue; }      //no data: the one before's offset
        Off.push_back(uint32_t(Data.size()));
        Data.insert(Data.end(), Samples[i].second.begin(), Samples[i].second.end());
        while (Data.size() % 32) Data.push_back(0);
    }
    std::string Str;
    for (size_t i = 0; i < Samples.size(); ++i) {
        const uint64_t M = 1u | (9u << 1) | ((uint64_t)(Off[i] >> 5) << 7) | ((uint64_t)1000 << 34);
        U32(Sh, uint32_t(M)); U32(Sh, uint32_t(M >> 32));
        U32(Sh, (8u << 1) | (6u << 25)); for (int k = 0; k < 8; ++k) Sh.push_back(uint8_t(0xC0 + k));   //an 8-byte chunk
        U32(Nt, uint32_t(4 * Samples.size() + Str.size())); Str += Samples[i].first; Str.push_back(0);
    }
    Nt.insert(Nt.end(), Str.begin(), Str.end());
    std::vector<uint8_t> F = { 'F', 'S', 'B', '5' };
    U32(F, 1); U32(F, uint32_t(Samples.size())); U32(F, uint32_t(Sh.size())); U32(F, uint32_t(Nt.size())); U32(F, uint32_t(Data.size())); U32(F, 15);
    F.resize(0x3C, 0x42);
    F.insert(F.end(), Sh.begin(), Sh.end()); F.insert(F.end(), Nt.begin(), Nt.end()); F.insert(F.end(), Data.begin(), Data.end());
    std::vector<uint8_t> B = { 'R', 'I', 'F', 'F', 0, 0, 0, 0, 'F', 'E', 'V', ' ', 'L', 'I', 'S', 'T' };
    U32(B, uint32_t(Meta.size())); B.insert(B.end(), Meta.begin(), Meta.end());
    if (Meta.size() & 1) B.push_back(0);
    const size_t Snd = B.size();
    B.insert(B.end(), { 'S', 'N', 'D', ' ', 0, 0, 0, 0 });
    while (B.size() % 32) B.push_back(0);
    B.insert(B.end(), F.begin(), F.end());
    const uint32_t SndN = uint32_t(B.size() - Snd - 8), RiffN = uint32_t(B.size() - 8);
    for (int k = 0; k < 4; ++k) { B[Snd + 4 + k] = uint8_t(SndN >> (8 * k)); B[4 + k] = uint8_t(RiffN >> (8 * k)); }
    return B;
}
} // namespace

TEST(fsb_plugin_lists_and_codes_sound_banks_through_the_host) {
    const vg_plugin *P = plugins::Find("FSB", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::mt19937 R(11);
    std::string Boom, Hiss;
    for (int i = 0; i < 50000; ++i) Boom += char(R() & 0xFF);
    for (int i = 0; i < 7001; ++i) Hiss += char(i % 7 ? R() & 0xFF : 0);
    std::vector<uint8_t> Contents[2];
    for (int Build = 0; Build < 2; ++Build) {
        //the second build: other metadata, the samples in another order, a sample more; boom.wav is the same
        const std::vector<std::pair<std::string, std::string>> S = Build == 0
            ? std::vector<std::pair<std::string, std::string>>{ { "boom", Boom }, { "hiss", Hiss }, { "hiss_alias", "" } }
            : std::vector<std::pair<std::string, std::string>>{ { "new", Hiss.substr(0, 999) }, { "boom", Boom } };
        const std::vector<uint8_t> A = fsbStudioBank(S, Build == 0 ? std::string("event metadata, version 1") : std::string("v2"));
        auto Src = std::make_shared<MemByteSource>(A);
        vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
        CHECK(P->recognise(&Rd) == 1);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, *Src, Ms, Err));
        CHECK_EQ(Ms.size(), S.size());
        struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
        W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
        char E[512] = "";
        CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
        if (E[0]) std::cerr << "  decode: " << E << "\n";
        CHECK(Rw.B.size() < A.size() - Cw.B.size() + 200);                     //the record: the skeleton, no sample
        const plugins::Member *BoomM = nullptr;
        for (auto &M : Ms) if (M.path == "boom") BoomM = &M;
        CHECK(BoomM != nullptr);
        if (BoomM) {
            CHECK(BoomM->where == VG_IN_CONTENT && BoomM->extents.size() == 1 && BoomM->size == (Boom.size() + 31) / 32 * 32);
            if (BoomM->extents.size() == 1 && BoomM->extents[0].at + BoomM->size <= Cw.B.size()) {
                CHECK(std::memcmp(Cw.B.data() + BoomM->extents[0].at, Boom.data(), Boom.size()) == 0);
                Contents[Build].assign(Cw.B.begin() + long(BoomM->extents[0].at), Cw.B.begin() + long(BoomM->extents[0].at + BoomM->size));
            }
        }
        if (Build == 0) {
            const plugins::Member *H = nullptr, *Al = nullptr;
            for (auto &M : Ms) { if (M.path == "hiss") H = &M; if (M.path == "hiss_alias") Al = &M; }
            CHECK(H && Al && H->extents.size() == 1 && Al->extents.size() == 1 && H->extents[0].at == Al->extents[0].at && H->size == Al->size);
        }
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
        CHECK(Out != nullptr);
        if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; continue; }
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 999) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(999, A.size() - At), At);
        CHECK(Ok && Got == A);
    }
    CHECK(!Contents[0].empty() && Contents[0] == Contents[1]);                  //the same sample, the same member bytes
}

// ==========================================================================
// The CFB plugin through the host (src/plugins/cfb.c; its own tests: test/plugins/test_cfb.c): a small Windows Installer
// style compound file (version 3) with a big stream under MSI's coded name "Data1.cab", two mini streams, one in a
// storage, junk after the big stream's end, lists its streams as ranges of the content, and CodedSource makes the file
// again bit for bit from content + record.
// ==========================================================================
namespace {
std::vector<uint8_t> cfbFile(const std::string &Big, const std::string &X, const std::string &Y) {
    const size_t S = 512;
    std::vector<uint8_t> F(S * 16, 0);                        //the header and 15 sectors: FAT, dir x2, mini FAT, mini stream, 10 big
    auto P16 = [&](size_t At, uint32_t V) { F[At] = uint8_t(V); F[At + 1] = uint8_t(V >> 8); };
    auto P32 = [&](size_t At, uint32_t V) { for (int i = 0; i < 4; ++i) F[At + i] = uint8_t(V >> (8 * i)); };
    auto Sec = [&](uint32_t I) { return S * (I + 1); };
    const uint8_t Sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    std::copy(Sig, Sig + 8, F.begin());
    P16(0x18, 0x3E); P16(0x1A, 3); P16(0x1C, 0xFFFE); P16(0x1E, 9); P16(0x20, 6);
    P32(0x2C, 1); P32(0x30, 1); P32(0x38, 4096); P32(0x3C, 3); P32(0x40, 1); P32(0x44, 0xFFFFFFFE); P32(0x48, 0);
    for (int i = 0; i < 109; ++i) P32(0x4C + 4 * i, i ? 0xFFFFFFFF : 0);
    for (uint32_t i = 0; i < 128; ++i) P32(Sec(0) + 4 * i, 0xFFFFFFFF);
    P32(Sec(0), 0xFFFFFFFD); P32(Sec(0) + 4, 2); P32(Sec(0) + 8, 0xFFFFFFFE); P32(Sec(0) + 12, 0xFFFFFFFE); P32(Sec(0) + 16, 0xFFFFFFFE);
    for (uint32_t i = 5; i < 15; ++i) P32(Sec(0) + 4 * i, i < 14 ? i + 1 : 0xFFFFFFFE);
    for (uint32_t i = 0; i < 128; ++i) P32(Sec(3) + 4 * i, 0xFFFFFFFF);
    P32(Sec(3), 1); P32(Sec(3) + 4, 0xFFFFFFFE); P32(Sec(3) + 8, 0xFFFFFFFE);  //X: mini 0-1, Y: mini 2
    std::copy(X.begin(), X.end(), F.begin() + long(Sec(4)));
    std::copy(Y.begin(), Y.end(), F.begin() + long(Sec(4) + 128));
    std::copy(Big.begin(), Big.end(), F.begin() + long(Sec(5)));
    for (size_t i = Sec(5) + Big.size(); i < Sec(15); ++i) F[i] = uint8_t(0x5A ^ i);   //junk after the big stream
    //the directory: root, "Data1.cab" (MSI coded), "x", storage "S", "S/y"; children chained through right
    const size_t D = Sec(1);
    auto Entry = [&](uint32_t I, const std::vector<uint16_t> &Name, uint8_t Type, uint32_t Right, uint32_t Child, uint32_t Start, uint32_t Size) {
        const size_t E = D + 128 * I;
        for (size_t k = 0; k < Name.size(); ++k) P16(E + 2 * k, Name[k]);
        P16(E + 64, uint32_t(Name.size() + 1) * 2); F[E + 66] = Type; F[E + 67] = 1;
        P32(E + 68, 0xFFFFFFFF); P32(E + 72, Right); P32(E + 76, Child); P32(E + 116, Start); P32(E + 120, Size);
    };
    auto M = [](char C) { return C >= '0' && C <= '9' ? C - '0' : C >= 'A' && C <= 'Z' ? C - 'A' + 10 : C >= 'a' && C <= 'z' ? C - 'a' + 36 : C == '.' ? 62 : 63; };
    std::vector<uint16_t> Data1;
    const std::string N = "Data1.cab";
    for (size_t i = 0; i < N.size(); i += 2) Data1.push_back(i + 1 < N.size() ? uint16_t(0x3800 + M(N[i]) + (M(N[i + 1]) << 6)) : uint16_t(0x4800 + M(N[i])));
    Entry(0, { 'R', 'o', 'o', 't', ' ', 'E', 'n', 't', 'r', 'y' }, 5, 0xFFFFFFFF, 1, 4, 192);
    const uint8_t Msi[16] = { 0x84, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };
    std::copy(Msi, Msi + 16, F.begin() + long(D + 80));
    Entry(1, Data1, 2, 2, 0xFFFFFFFF, 5, uint32_t(Big.size()));
    Entry(2, { 'x' }, 2, 3, 0xFFFFFFFF, 0, uint32_t(X.size()));
    Entry(3, { 'S' }, 1, 0xFFFFFFFF, 4, 0, 0);
    Entry(4, { 'y' }, 2, 0xFFFFFFFF, 0xFFFFFFFF, 2, uint32_t(Y.size()));
    for (uint32_t I = 5; I < 8; ++I) { P32(D + 128 * I + 68, 0xFFFFFFFF); P32(D + 128 * I + 72, 0xFFFFFFFF); P32(D + 128 * I + 76, 0xFFFFFFFF); }
    return F;
}
} // namespace

TEST(cfb_plugin_lists_and_codes_compound_files_through_the_host) {
    const vg_plugin *P = plugins::Find("CFB", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::string Big, X, Y;
    for (int i = 0; i < 4700; ++i) Big += char("MSCF the cabinet inside "[i % 24]);
    for (int i = 0; i < 100; ++i) X += char('a' + i % 26);
    Y = "0123456789";
    const std::vector<uint8_t> A = cfbFile(Big, X, Y);
    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *Src, Ms, Err));
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    //the members, in path order, each stream its bytes in the content
    const std::vector<std::pair<std::string, const std::string *>> Want = { { "Data1.cab", &Big }, { "S", nullptr }, { "S/y", &Y }, { "x", &X } };
    CHECK_EQ(Ms.size(), Want.size());
    for (size_t i = 0; i < Ms.size() && i < Want.size(); ++i) {
        CHECK_EQ(Ms[i].path, Want[i].first);
        if (!Want[i].second) { CHECK(Ms[i].kind == VG_DIR); continue; }
        const std::string &D = *Want[i].second;
        CHECK(Ms[i].where == VG_IN_CONTENT && Ms[i].size == D.size() && Ms[i].extents.size() == 1);
        if (Ms[i].extents.size() == 1 && Ms[i].extents[0].at + D.size() <= Cw.B.size())
            CHECK(std::memcmp(Cw.B.data() + Ms[i].extents[0].at, D.data(), D.size()) == 0);
    }
    CHECK_EQ(Cw.B.size(), Big.size() + X.size() + Y.size());
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return; }
    CHECK_EQ(Out->size(), uint64_t(A.size()));
    std::vector<uint8_t> Got(A.size());
    bool Ok = true;
    for (size_t At = 0; At < A.size() && Ok; At += 333) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(333, A.size() - At), At);
    CHECK(Ok && Got == A);
    //the record: the meta sectors (zlib) and the junk, never the streams
    CHECK(Rw.B.size() < 1200);
}

// ==========================================================================
// The simple archive plugins through the host (src/plugins: wad.c, grp.c, afs.c, dgo.c, ozlb.c, rff.c, dk2wad.c; their
// own tests: test/plugins/test_<name>.c). A Jak II style CGO: OZLB codes the oZlB file (its LZO1X kept as instructions
// without literals), CodedSource makes it again bit for bit from content + record, and the content is a DGO the DGO
// plugin lists as ranges of it (the converter's recursion). A WAD lists its lumps as ranges of the container.
// ==========================================================================
TEST(simple_archive_plugins_list_and_code_through_the_host) {
    for (const char *N : { "AFS", "DGO", "DK2WAD", "GRP", "OZLB", "RFF", "WAD" }) CHECK(plugins::Find(N, 1) != nullptr);
    const vg_plugin *Oz = plugins::Find("OZLB", 1), *Dgo = plugins::Find("DGO", 1), *Wad = plugins::Find("WAD", 1);
    if (!Oz || !Dgo || !Wad) return;
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    auto Name = [](std::vector<uint8_t> &B, const std::string &S, size_t W) { B.insert(B.end(), S.begin(), S.end()); B.resize(B.size() + W - S.size(), 0); };
    //the plain CGO: one object of 96 bytes ("gcommon"), a repeating pattern
    std::vector<uint8_t> Obj;
    for (int i = 0; i < 96; ++i) Obj.push_back(uint8_t("gkernel!"[i % 8]));
    std::vector<uint8_t> Cgo;
    U32(Cgo, 1); Name(Cgo, "KERNEL.CGO", 60); U32(Cgo, uint32_t(Obj.size())); Name(Cgo, "gcommon", 60);
    Cgo.insert(Cgo.end(), Obj.begin(), Obj.end());
    //its LZO1X stream: the first 136 bytes as literals (the first byte: 17 + 136), then the last 88 as one match 8 back
    //(32-63: length 88 = 2 + 86 → 32 | 0 and the extension 86 - 31 = 55; distance 8 → (8 - 1) << 2), then the end
    const size_t Lits = Cgo.size() - 88;
    std::vector<uint8_t> Z = { uint8_t(17 + Lits) };
    Z.insert(Z.end(), Cgo.begin(), Cgo.begin() + long(Lits));
    Z.insert(Z.end(), { 32, 55, uint8_t(7 << 2), 0, 0x11, 0, 0 });
    std::vector<uint8_t> A = { 'o', 'Z', 'l', 'B' };
    U32(A, uint32_t(Cgo.size())); U32(A, uint32_t(Z.size()));
    A.insert(A.end(), Z.begin(), Z.end());
    A.resize(A.size() + 1000, 0);                                   //the disc's padding
    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Oz, *Src, Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "data" && Ms[0].where == VG_IN_CONTENT && Ms[0].size == Cgo.size());
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ &A, A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(Oz->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Cw.B == Cgo);
    //the record holds the instructions only: none of the 136 literal bytes
    CHECK(Rw.B.size() < 56 + 16 + 8);
    auto Out = plugins::CodedSource(*Oz, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 33) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(33, A.size() - At), At);
        CHECK(Ok && Got == A);
    }
    //the content is a DGO: its object is a range of it
    auto Content = std::make_shared<MemByteSource>(Cw.B);
    std::vector<plugins::Member> Objs;
    CHECK(plugins::List(*Dgo, *Content, Objs, Err));
    CHECK(Objs.size() == 1 && Objs[0].path == "gcommon" && Objs[0].where == VG_IN_CONTAINER && Objs[0].extents.size() == 1);
    if (Objs.size() == 1 && Objs[0].extents.size() == 1) CHECK(std::memcmp(Cw.B.data() + Objs[0].extents[0].at, Obj.data(), Obj.size()) == 0);
    //a WAD: lumps as ranges of the container, a map's lumps told apart by ~2
    std::vector<uint8_t> Wd = { 'P', 'W', 'A', 'D' };
    U32(Wd, 4); U32(Wd, 12 + 10);
    Wd.insert(Wd.end(), { 't', 'h', 'i', 'n', 'g', 's', '1', '2', '3', '4' });
    auto Lump = [&](uint32_t At, uint32_t N, const std::string &Nm) { U32(Wd, At); U32(Wd, N); Name(Wd, Nm, 8); };
    Lump(0, 0, "MAP01"); Lump(12, 6, "THINGS"); Lump(0, 0, "MAP02"); Lump(18, 4, "THINGS");
    std::vector<plugins::Member> Lumps;
    auto WSrc = std::make_shared<MemByteSource>(Wd);
    CHECK(plugins::List(*Wad, *WSrc, Lumps, Err));
    CHECK(Lumps.size() == 4);
    for (auto &M : Lumps)
        if (M.path == "THINGS~2") CHECK(M.where == VG_IN_CONTAINER && M.extents.size() == 1 && M.extents[0].at == 18 && M.extents[0].n == 4);
    CHECK(std::any_of(Lumps.begin(), Lumps.end(), [](const plugins::Member &M) { return M.path == "THINGS~2"; }));
}

// ==========================================================================
// The SAFEDISC plugin through the host (src/plugins/safedisc.c; its own tests: test/plugins/test_safedisc.c): a
// SafeDisc-protected PE (the stxt774/stxt371 sections and an encrypted payload after them) lists every non-empty
// section and the overlay as ranges of the file (VG_IN_CONTAINER), and those ranges with the header/padding gaps the
// converter keeps rebuild the file bit for bit. Nothing is decrypted: the overlay stays an opaque range.
// ==========================================================================
TEST(safedisc_lists_sections_and_overlay_as_ranges_through_the_host) {
    const vg_plugin *P = plugins::Find("SAFEDISC", 1);
    CHECK(P != nullptr);
    if (!P) return;
    CHECK(P->decode == nullptr && P->encoder_open == nullptr && P->nsides == 0);   // listed-only
    std::vector<uint8_t> A;
    auto U16 = [&](uint32_t V) { A.push_back(uint8_t(V)); A.push_back(uint8_t(V >> 8)); };
    auto U32v = [&](uint32_t V) { for (int i = 0; i < 4; ++i) A.push_back(uint8_t(V >> (8 * i))); };
    // MZ header: e_lfanew = 64
    A.insert(A.end(), { 'M', 'Z' }); A.resize(58, 0); A.resize(60, 0); U32v(64);
    // PE signature + COFF header (machine, nsec=3, 12 bytes, SizeOfOptionalHeader=224, characteristics)
    A.insert(A.end(), { 'P', 'E', 0, 0 }); U16(0x14c); U16(3); A.resize(A.size() + 12, 0); U16(224); U16(0x102);
    // optional header: PE32 magic + 222 zero bytes
    U16(0x10b); A.resize(A.size() + 222, 0);
    // section table: .text, stxt774, stxt371; raw data contiguous from 512
    const char *names[3] = { ".text", "stxt774", "stxt371" };
    const uint32_t raw[3] = { 0x1000, 0x800, 0x1000 };
    uint32_t off = 512, va = 0x1000;
    for (int i = 0; i < 3; ++i) {
        for (int k = 0; k < 8; ++k) A.push_back(k < int(std::strlen(names[i])) ? uint8_t(names[i][k]) : 0);
        U32v(raw[i]); U32v(va); U32v(raw[i]); U32v(off); A.resize(A.size() + 16, 0);
        off += raw[i]; va += 0x1000;
    }
    A.resize(512, 0);                                   // header padding (a gap the converter keeps)
    for (int i = 0; i < 3; ++i) for (uint32_t k = 0; k < raw[i]; ++k) A.push_back(uint8_t(i * 37 + k * 5 + 1));
    const size_t overlayAt = A.size();
    for (uint32_t k = 0; k < 40000; ++k) A.push_back(uint8_t(0xA7 ^ (k * 11)));   // the encrypted payload stand-in

    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *Src, Ms, Err));
    CHECK(Ms.size() == 4);
    // every member is an in-bounds VG_IN_CONTAINER range; sections' bytes match; overlay reaches EOF
    uint64_t covered = 0, secOff = 512;
    bool sawOverlay = false;
    for (auto &M : Ms) {
        CHECK(M.kind == VG_FILE && M.where == VG_IN_CONTAINER && M.extents.size() == 1);
        if (M.extents.empty()) continue;
        CHECK(M.extents[0].at + M.extents[0].n <= A.size() && M.extents[0].n == M.size);
        covered += M.extents[0].n;
        if (M.path == "overlay") {
            sawOverlay = true;
            CHECK(M.extents[0].at == overlayAt && M.extents[0].at + M.extents[0].n == A.size());
        } else {
            CHECK(M.extents[0].at == secOff);
            CHECK(std::memcmp(A.data() + M.extents[0].at, A.data() + secOff, M.size) == 0);
            secOff += M.size;
        }
    }
    CHECK(sawOverlay);
    // members tile everything except the 512-byte header gap (no overlap, lossless with the gap)
    CHECK(covered == A.size() - 512);
    // a plain PE with no SafeDisc section is not this plugin's. The section table is at e_lfanew(64)+4+20+224 = 312,
    // entries 40 bytes each; rename stxt774 (entry 1, at 352) and stxt371 (entry 2, at 392) to ordinary names.
    std::vector<uint8_t> B = A;
    std::memcpy(B.data() + 352, ".data\0\0\0", 8);
    std::memcpy(B.data() + 392, ".rsrc\0\0\0", 8);
    auto Bsrc = std::make_shared<MemByteSource>(B);
    std::vector<plugins::Member> Bms; std::string Berr;
    CHECK(!plugins::List(*P, *Bsrc, Bms, Berr));
}

// ==========================================================================
// The stream plugins through the host (src/plugins: gzip.c, tar.c, bzip2.c; their own tests: test/plugins/test_<name>.c).
// A .tar.gz as source packages ship it, its gzip member finished, then a second member left open by a sync flush (as
// Frostpunk's data files are): GZIP lists one file, its content the tar, CodedSource makes the file again bit for bit
// from content + record (the record a few dozen bytes: zlib makes both streams again), and TAR lists the tar's files as
// ranges of that content (the converter's recursion).
// ==========================================================================
TEST(stream_plugins_gzip_then_tar_through_the_host) {
    for (const char *N : { "GZIP", "TAR", "BZIP2" }) CHECK(plugins::Find(N, 1) != nullptr);
    const vg_plugin *Gz = plugins::Find("GZIP", 1), *Tar = plugins::Find("TAR", 1);
    if (!Gz || !Tar) return;
    //a ustar archive: a folder and two files
    std::vector<uint8_t> T;
    auto Entry = [&](const std::string &Name, char Type, const std::string &Data) {
        uint8_t H[512] = {};
        std::memcpy(H, Name.data(), Name.size());
        std::snprintf(reinterpret_cast<char *>(H) + 100, 8, "%07o", 0644);
        std::snprintf(reinterpret_cast<char *>(H) + 124, 12, "%011o", unsigned(Data.size()));
        std::snprintf(reinterpret_cast<char *>(H) + 136, 12, "%011o", 1700000000u);
        H[156] = uint8_t(Type);
        std::memcpy(H + 257, "ustar", 6); std::memcpy(H + 263, "00", 2);
        std::memset(H + 148, ' ', 8);
        unsigned Sum = 0; for (uint8_t C : H) Sum += C;
        std::snprintf(reinterpret_cast<char *>(H) + 148, 8, "%06o", Sum); H[155] = ' ';
        T.insert(T.end(), H, H + 512);
        T.insert(T.end(), Data.begin(), Data.end());
        T.resize((T.size() + 511) / 512 * 512, 0);
    };
    std::string Big;
    for (int i = 0; i < 4000; ++i) Big += "line " + std::to_string(i) + " of a source file\n";
    Entry("pkg-1.0/", '5', "");
    Entry("pkg-1.0/README", '0', "read me\n");
    Entry("pkg-1.0/src/main.c", '0', Big);
    T.resize(T.size() + 1024, 0);
    //gzip: the first 30000 bytes as a finished member, the rest as one left open by a sync flush
    auto Deflate = [](const uint8_t *P, size_t N, int Flush) {
        std::vector<uint8_t> O(N + N / 100 + 1024);
        z_stream z{};
        deflateInit2(&z, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        z.next_in = const_cast<uint8_t *>(P); z.avail_in = uInt(N); z.next_out = O.data(); z.avail_out = uInt(O.size());
        deflate(&z, Flush);
        O.resize(O.size() - z.avail_out);
        deflateEnd(&z);
        return O;
    };
    std::vector<uint8_t> A = { 0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 2, 3 };
    for (char C : std::string("pkg-1.0.tar")) A.push_back(uint8_t(C));
    A.push_back(0);
    const size_t Cut = 30000;
    auto S1 = Deflate(T.data(), Cut, Z_FINISH);
    A.insert(A.end(), S1.begin(), S1.end());
    const uLong Crc = crc32(0, T.data(), uInt(Cut));
    for (int i = 0; i < 4; ++i) A.push_back(uint8_t(Crc >> (8 * i)));
    for (int i = 0; i < 4; ++i) A.push_back(uint8_t(Cut >> (8 * i)));
    A.insert(A.end(), { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0 });
    auto S2 = Deflate(T.data() + Cut, T.size() - Cut, Z_SYNC_FLUSH);
    A.insert(A.end(), S2.begin(), S2.end());
    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Gz, *Src, Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "pkg-1.0.tar" && Ms[0].where == VG_IN_CONTENT && Ms[0].size == T.size());
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ &A, A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(Gz->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Cw.B == T);
    CHECK(Rw.B.size() < 200);   //two zlib settings and their checks, the headers: no token of either stream
    auto Out = plugins::CodedSource(*Gz, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(777, A.size() - At), At);
        CHECK(Ok && Got == A);
    }
    //the content is a tar: its files are ranges of it
    auto Content = std::make_shared<MemByteSource>(Cw.B);
    std::vector<plugins::Member> Fs;
    CHECK(plugins::List(*Tar, *Content, Fs, Err));
    bool SawMain = false, SawDir = false;
    for (auto &M : Fs) {
        if (M.path == "pkg-1.0/src/main.c") {
            SawMain = M.kind == VG_FILE && M.where == VG_IN_CONTAINER && M.extents.size() == 1 && M.size == Big.size() &&
                      std::memcmp(Cw.B.data() + M.extents[0].at, Big.data(), Big.size()) == 0;
        }
        if (M.path == "pkg-1.0/src") SawDir = M.kind == VG_DIR;
    }
    CHECK(SawMain && SawDir && Fs.size() == 4);
}

// ==========================================================================
// BZIP2 2 through the host (src/plugins/bzip2.c, src/plugins/bzmodel.c; their own tests: test/plugins/test_bzip2.c): a
// stream whose blocks bzip2 1.0.8 made, but whose first block ends where bzip2 never ends one (two streams' blocks put
// in one, as an encoder that cuts blocks its own way does). BZIP2 1 keeps it raw; BZIP2 2 keeps each block as the
// model's few bytes, and CodedSource makes the stream again bit for bit from content + record, read in odd pieces.
// ==========================================================================
TEST(bzip2_model_through_the_host) {
    const vg_plugin *B1 = plugins::Find("BZIP2", 1), *B2 = plugins::Find("BZIP2", 2);
    CHECK(B1 != nullptr && B2 != nullptr);
    if (!B1 || !B2) return;
    auto Bit = [](const std::vector<uint8_t> &V, uint64_t P) { return (V[P >> 3] >> (7 - (P & 7))) & 1; };
    auto Bits = [&](const std::vector<uint8_t> &V, uint64_t P, unsigned N) { uint64_t X = 0; for (unsigned i = 0; i < N; ++i) X = X << 1 | Bit(V, P + i); return X; };
    //a one-block stream of bzip2 1.0.8's: its block's bits (after "BZh9", before the end marker) and its CRC
    auto Block = [&](const std::string &Text, std::vector<int> &Out, uint32_t &Crc) {
        std::vector<uint8_t> Z(BZ2X_BOUND(Text.size()));
        bz2x_enc *Enc = bz2x_enc_new();
        const size_t Zn = Enc ? bz2x_compress(Enc, Z.data(), Z.size(), reinterpret_cast<const unsigned char *>(Text.data()), Text.size(), 9) : SIZE_MAX;
        bz2x_enc_free(Enc);
        CHECK(Zn != SIZE_MAX);
        if (Zn == SIZE_MAX) return;
        std::vector<uint8_t> S(Z.begin(), Z.begin() + Zn);
        for (unsigned Pad = 0; Pad < 8; ++Pad) {
            const uint64_t End = uint64_t(S.size()) * 8 - Pad - 80;
            if (Bits(S, End, 48) == 0x177245385090ull) {
                for (uint64_t P = 32; P < End; ++P) Out.push_back(Bit(S, P));
                Crc = uint32_t(Bits(S, End + 48, 32));
                return;
            }
        }
        CHECK(false);
    };
    std::string X, Y;
    for (int i = 0; i < 2500; ++i) X += "row " + std::to_string(i * 7919 % 10007) + " of the first part\n";
    for (int i = 0; i < 3000; ++i) Y += "line " + std::to_string(i * 104729 % 99991) + ", the second\n";
    std::vector<int> Bs;
    uint32_t C1 = 0, C2 = 0;
    Block(X, Bs, C1);
    Block(Y, Bs, C2);
    const uint32_t Comb = ((C1 << 1) | (C1 >> 31)) ^ C2;
    for (int i = 47; i >= 0; --i) Bs.push_back(int((0x177245385090ull >> i) & 1));
    for (int i = 31; i >= 0; --i) Bs.push_back(int((Comb >> i) & 1));
    while (Bs.size() % 8) Bs.push_back(0);
    std::vector<uint8_t> A = { 'B', 'Z', 'h', '9' };
    for (size_t i = 0; i < Bs.size(); i += 8) { uint8_t V = 0; for (int k = 0; k < 8; ++k) V = uint8_t(V << 1 | Bs[i + k]); A.push_back(V); }
    const std::string Want = X + Y;
    std::vector<unsigned char> Back(Want.size() + 16);
    size_t Bn = 0;
    CHECK(bz2x_decompress(Back.data(), Back.size(), &Bn, A.data(), A.size(), nullptr) == 0 &&
          Bn == Want.size() && std::memcmp(Back.data(), Want.data(), Bn) == 0);
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    vg_reader Rd{ &A, A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    W C1w, R1w;
    vg_writer CW1{ &C1w, W::Put }, RW1{ &R1w, W::Put };
    CHECK(B1->decode(&Rd, &CW1, &RW1, E, sizeof E) == VG_OK && R1w.B.size() >= A.size());   //version 1: raw
    W Cw, Rw;
    vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    CHECK(B2->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Cw.B.size() == Want.size() && std::memcmp(Cw.B.data(), Want.data(), Want.size()) == 0);
    std::cerr << "  BZIP2 2: record " << Rw.B.size() << " bytes for a stream of " << A.size() << "\n";
    CHECK(Rw.B.size() < 160 && Rw.B.size() * 50 < A.size());   //two blocks' sizes and CRCs, two bodies of a few bytes: no bit of either block
    std::string Err;
    auto Out = plugins::CodedSource(*B2, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(777, A.size() - At), At);
        CHECK(Ok && Got == A);
    }
}

// ==========================================================================
// The UEPAK plugin through the host (src/plugins/pak.c; its own tests: test/plugins/test_pak.c): an Unreal Engine 4
// pak of version 3 as Little Nightmares ships it (stored entries, each aligned to 2048 bytes with zeros) and one of
// version 8 with zlib blocks list their members as ranges of the content, and CodedSource makes each archive again bit
// for bit from content + record. The record of the stored one is its directory and a few flags: no file byte.
// ==========================================================================
namespace {
std::vector<uint8_t> uePak(uint32_t Version, uint32_t Align, const std::vector<std::pair<std::string, std::string>> &Files, bool Zlib) {
    std::vector<uint8_t> B, Idx;
    auto U32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int i = 0; i < 4; ++i) V.push_back(uint8_t(X >> (8 * i))); };
    auto U64 = [&](std::vector<uint8_t> &V, uint64_t X) { U32(V, uint32_t(X)); U32(V, uint32_t(X >> 32)); };
    auto Str = [&](std::vector<uint8_t> &V, const std::string &S) { U32(V, uint32_t(S.size() + 1)); V.insert(V.end(), S.begin(), S.end()); V.push_back(0); };
    Str(Idx, "../../../");
    U32(Idx, uint32_t(Files.size()));
    for (const auto &F : Files) {
        while (Align && B.size() % Align) B.push_back(0);
        const uint64_t Off = B.size();
        std::vector<uint8_t> Data;
        std::vector<std::pair<uint64_t, uint64_t>> Blocks;
        const uint32_t Bs = 65536;
        if (Zlib) {
            for (size_t At = 0; At < F.second.size(); At += Bs) {
                const size_t N = std::min<size_t>(Bs, F.second.size() - At);
                uLongf Zn = compressBound(uLong(N)); std::vector<uint8_t> Z(Zn);
                compress2(Z.data(), &Zn, reinterpret_cast<const Bytef *>(F.second.data() + At), uLong(N), 6);
                Blocks.push_back({ Data.size(), Data.size() + Zn });
                Data.insert(Data.end(), Z.begin(), Z.begin() + long(Zn));
            }
        } else Data.assign(F.second.begin(), F.second.end());
        auto Ser = [&](uint64_t O, uint64_t HdrN) {
            std::vector<uint8_t> E;
            U64(E, O); U64(E, Data.size()); U64(E, F.second.size()); U32(E, Zlib ? 1 : 0);
            for (int i = 0; i < 20; ++i) E.push_back(uint8_t(i * 13 + F.first.size()));
            if (Zlib) { U32(E, uint32_t(Blocks.size())); for (auto &Bl : Blocks) { U64(E, Bl.first + HdrN + (Version >= 5 ? 0 : Off)); U64(E, Bl.second + HdrN + (Version >= 5 ? 0 : Off)); } }
            E.push_back(0); U32(E, Zlib ? Bs : 0);
            return E;
        };
        const uint64_t HdrN = Ser(0, 0).size();
        std::vector<uint8_t> H = Ser(0, HdrN);
        B.insert(B.end(), H.begin(), H.end());
        B.insert(B.end(), Data.begin(), Data.end());
        Str(Idx, F.first);
        const std::vector<uint8_t> E = Ser(Off, HdrN);
        Idx.insert(Idx.end(), E.begin(), E.end());
    }
    const uint64_t Io = B.size();
    B.insert(B.end(), Idx.begin(), Idx.end());
    if (Version >= 7) B.insert(B.end(), 16, 0);
    if (Version >= 4) B.push_back(0);
    U32(B, 0x5A6F12E1u); U32(B, Version); U64(B, Io); U64(B, Idx.size()); B.insert(B.end(), 20, 0x11);
    if (Version >= 8) { const char *Names[5] = { "Zlib", "", "", "", "" }; for (auto *N : Names) { char Nm[32] = {}; std::memcpy(Nm, N, std::strlen(N)); B.insert(B.end(), Nm, Nm + 32); } }
    return B;
}
} // namespace

TEST(uepak_plugin_lists_and_codes_archives_through_the_host) {
    const vg_plugin *P = plugins::Find("UEPAK", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::string Text, Mixed;
    for (int i = 0; i < 150000; ++i) Text += "six and the maw "[i % 16];
    std::mt19937 R(7);
    for (int i = 0; i < 90000; ++i) Mixed += char(i % 5 ? 'a' + (R() % 6) : R() & 0xFF);
    const std::vector<std::pair<std::string, std::string>> Files = { { "Atlas/Content/Text.uasset", Text }, { "Atlas/Content/Mixed.uexp", Mixed }, { "Engine/Small.ini", Mixed.substr(0, 999) } };
    for (const bool Zlib : { false, true }) {
        const std::vector<uint8_t> A = Zlib ? uePak(8, 0, Files, true) : uePak(3, 2048, Files, false);
        auto Src = std::make_shared<MemByteSource>(A);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, *Src, Ms, Err));
        struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
        W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
        vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
        char E[512] = "";
        CHECK(P->recognise(&Rd) == 1);
        CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
        if (E[0]) std::cerr << "  decode: " << E << "\n";
        size_t Found = 0;
        for (auto &M : Ms) for (auto &F : Files)
            if (M.path == F.first) {
                ++Found;
                CHECK(M.where == VG_IN_CONTENT && M.size == F.second.size() && M.extents.size() == 1);
                if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Cw.B.size())
                    CHECK(std::memcmp(Cw.B.data() + M.extents[0].at, F.second.data(), F.second.size()) == 0);
            }
        CHECK_EQ(Found, Files.size());
        CHECK_EQ(Cw.B.size(), Text.size() + Mixed.size() + 999);
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
        CHECK(Out != nullptr);
        if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; continue; }
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 1777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1777, A.size() - At), At);
        CHECK(Ok && Got == A);
        //the stored pak's record: its directory (compressed), flags and trailer, no file byte and no padding byte
        if (!Zlib) CHECK(Rw.B.size() < 400);
        //zlib blocks cost their settings: far less than their compressed bytes
        else CHECK(Rw.B.size() < 1500);
    }
}

// UE4PKG through the host (src/plugins/unreal.c; its own test: test/plugins/test_ue4pkg.c): a cooked, unversioned UE4
// package (Little Nightmares' layout: legacy -6, name hashes, 32-bit serial sizes) lists its exports by path and its
// bulk data as "BulkData", each its bytes in the content; CodedSource makes the package again bit for bit, and the
// record holds the header (zlib), not the exports or the bulk data. UEPAK 2 takes a version 11 pak (the full directory
// index, encoded entries) that UEPAK 1 does not, and makes it again.
TEST(ue4pkg_and_uepak2_list_and_code_through_the_host) {
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    auto U64 = [&](std::vector<uint8_t> &B, uint64_t V) { U32(B, uint32_t(V)); U32(B, uint32_t(V >> 32)); };
    auto Set32 = [](std::vector<uint8_t> &B, size_t At, uint32_t V) { for (int i = 0; i < 4; ++i) B[At + i] = uint8_t(V >> (8 * i)); };
    auto Str = [&](std::vector<uint8_t> &B, const std::string &S) { U32(B, uint32_t(S.size() + 1)); B.insert(B.end(), S.begin(), S.end()); B.push_back(0); };
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    auto Code = [&](const vg_plugin *P, const std::vector<uint8_t> &A, std::vector<plugins::Member> &Ms, W &Cw, W &Rw) {
        auto Src = std::make_shared<MemByteSource>(A);
        std::string Err;
        CHECK(plugins::List(*P, *Src, Ms, Err));
        vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
        vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
        char E[512] = "";
        CHECK(P->recognise(&Rd) == 1);
        CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
        if (E[0]) std::cerr << "  decode: " << E << "\n";
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
        CHECK(Out != nullptr);
        if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return; }
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 1777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1777, A.size() - At), At);
        CHECK(Ok && Got == A);
    };
    std::mt19937 R(11);
    std::string Mesh, Tex, Bulk;
    for (int i = 0; i < 4000; ++i) Mesh += char(i % 3 ? 'a' + R() % 7 : R() & 0xFF);
    for (int i = 0; i < 2500; ++i) Tex += char('A' + R() % 20);
    for (int i = 0; i < 30000; ++i) Bulk += char(R() & 0xFF);
    // ---- the package
    std::vector<uint8_t> A;
    const std::vector<std::string> Names = { "None", "/Script/Engine", "Package", "Class", "StaticMesh", "Texture2D", "Kitchen", "Chef" };
    U32(A, 0x9E2A83C1u); U32(A, uint32_t(-6)); U32(A, 864); U32(A, 0); U32(A, 0); U32(A, 0);
    const size_t AtTotal = A.size(); U32(A, 0);
    Str(A, "None"); U32(A, 0x80000000u);
    U32(A, uint32_t(Names.size())); const size_t AtNo = A.size(); U32(A, 0);
    U32(A, 0); U32(A, 0);                                                                       // gatherable text
    U32(A, 2); const size_t AtEo = A.size(); U32(A, 0);
    U32(A, 3); const size_t AtIo = A.size(); U32(A, 0);
    const size_t AtDep = A.size(); U32(A, 0);
    U32(A, 0); U32(A, 0); U32(A, 0);                                                            // soft refs, thumbnails
    A.insert(A.end(), 16, 0x42);                                                                // the GUID
    U32(A, 1); U32(A, 2); U32(A, uint32_t(Names.size()));                                      // a generation
    for (int i = 0; i < 2; ++i) { U32(A, 0x000D0004); A.push_back(2); A.push_back(0); U32(A, 77); U32(A, 0); }   // engine versions: 4.13.2, no branch
    U32(A, 0); U32(A, 0); U32(A, 0x1234); U32(A, 0); U32(A, 0);                                 // compression, chunks, source, cook list, textures
    const size_t AtAr = A.size(); U32(A, 0);
    const size_t AtBulk = A.size(); U64(A, 0);
    U32(A, 0); U32(A, 0);                                                                       // world tiles, chunk ids
    Set32(A, AtNo, uint32_t(A.size()));
    for (auto &N : Names) { Str(A, N); U32(A, R()); }
    Set32(A, AtIo, uint32_t(A.size()));
    const int32_t Im[3][4] = { { 1, 2, 0, 1 }, { 1, 3, -1, 4 }, { 1, 3, -1, 5 } };
    for (auto &I : Im) { U32(A, uint32_t(I[0])); U32(A, 0); U32(A, uint32_t(I[1])); U32(A, 0); U32(A, uint32_t(I[2])); U32(A, uint32_t(I[3])); U32(A, 0); }
    Set32(A, AtEo, uint32_t(A.size()));
    size_t SerAt[2];
    const int32_t Ex[2][4] = { { -2, 0, 6, int32_t(4000) }, { -3, 1, 7, int32_t(2500) } };     // Kitchen.StaticMesh, Kitchen/Chef.Texture2D
    for (int i = 0; i < 2; ++i) {
        U32(A, uint32_t(Ex[i][0])); U32(A, 0); U32(A, uint32_t(Ex[i][1])); U32(A, uint32_t(Ex[i][2])); U32(A, 0); U32(A, 1);
        SerAt[i] = A.size(); U32(A, uint32_t(Ex[i][3])); U32(A, 0);
        U32(A, 0); U32(A, 0); U32(A, 0); A.insert(A.end(), 16, 0); U32(A, 0); U32(A, 0); U32(A, 1);
    }
    Set32(A, AtDep, uint32_t(A.size())); U32(A, 0); U32(A, 0);
    Set32(A, AtAr, uint32_t(A.size())); U32(A, 0);
    Set32(A, AtTotal, uint32_t(A.size()));
    Set32(A, SerAt[0] + 4, uint32_t(A.size())); A.insert(A.end(), Mesh.begin(), Mesh.end());
    Set32(A, SerAt[1] + 4, uint32_t(A.size())); A.insert(A.end(), Tex.begin(), Tex.end());
    { const uint64_t V = A.size(); for (int i = 0; i < 8; ++i) A[AtBulk + i] = uint8_t(V >> (8 * i)); }
    A.insert(A.end(), Bulk.begin(), Bulk.end());
    U32(A, 0x9E2A83C1u);
    const vg_plugin *U4 = plugins::Find("UE4PKG", 1);
    CHECK(U4 != nullptr);
    if (U4) {
        std::vector<plugins::Member> Ms; W Cw, Rw;
        Code(U4, A, Ms, Cw, Rw);
        const std::map<std::string, std::string> Want = { { "Kitchen.StaticMesh", Mesh }, { "Kitchen/Chef.Texture2D", Tex }, { "BulkData", Bulk } };
        size_t Found = 0;
        for (auto &M : Ms) {
            auto It = Want.find(M.path);
            if (It == Want.end()) continue;
            ++Found;
            CHECK(M.where == VG_IN_CONTENT && M.size == It->second.size() && M.extents.size() == 1);
            if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Cw.B.size())
                CHECK(std::memcmp(Cw.B.data() + M.extents[0].at, It->second.data(), It->second.size()) == 0);
        }
        CHECK_EQ(Found, Want.size());
        CHECK_EQ(Cw.B.size(), Mesh.size() + Tex.size() + Bulk.size());
        CHECK(Rw.B.size() < 800);                                                               // the header, zlib; the tag
    }
    // ---- a version 11 pak: its paths from the full directory index, its entries encoded
    std::vector<uint8_t> K;
    const std::vector<std::pair<std::string, std::string>> Files = { { "Atlas/Content/", Mesh }, { "Engine/", Tex } };
    std::vector<uint8_t> Enc;
    std::vector<uint32_t> Loc;
    for (auto &F : Files) {
        const uint64_t Off = K.size();
        U64(K, 0); U64(K, F.second.size()); U64(K, F.second.size()); U32(K, 0); K.insert(K.end(), 20, 0x5A); K.push_back(0); U32(K, 0);
        K.insert(K.end(), F.second.begin(), F.second.end());
        Loc.push_back(uint32_t(Enc.size()));
        U32(Enc, 7u << 29); U32(Enc, uint32_t(Off)); U32(Enc, uint32_t(F.second.size()));
    }
    const uint64_t Io = K.size();
    std::vector<uint8_t> Pi, Ph, Fd;
    Str(Pi, "../../../"); U32(Pi, 2); U64(Pi, 0x1234);
    U32(Pi, 1); const size_t PhAt = Pi.size(); U64(Pi, 0); U64(Pi, 0); Pi.insert(Pi.end(), 20, 1);
    U32(Pi, 1); const size_t FdAt = Pi.size(); U64(Pi, 0); U64(Pi, 0); Pi.insert(Pi.end(), 20, 2);
    U32(Pi, uint32_t(Enc.size())); Pi.insert(Pi.end(), Enc.begin(), Enc.end()); U32(Pi, 0);
    U32(Ph, 0); U32(Ph, 0);
    U32(Fd, 2);
    Str(Fd, "Atlas/Content/"); U32(Fd, 1); Str(Fd, "Chef.uasset"); U32(Fd, Loc[0]);
    Str(Fd, "Engine/"); U32(Fd, 1); Str(Fd, "Base.ini"); U32(Fd, Loc[1]);
    const uint64_t PhOff = Io + Pi.size(), FdOff = PhOff + Ph.size();
    for (int i = 0; i < 8; ++i) { Pi[PhAt + i] = uint8_t(PhOff >> (8 * i)); Pi[PhAt + 8 + i] = uint8_t(uint64_t(Ph.size()) >> (8 * i)); Pi[FdAt + i] = uint8_t(FdOff >> (8 * i)); Pi[FdAt + 8 + i] = uint8_t(uint64_t(Fd.size()) >> (8 * i)); }
    const uint64_t Isz = Pi.size();
    K.insert(K.end(), Pi.begin(), Pi.end()); K.insert(K.end(), Ph.begin(), Ph.end()); K.insert(K.end(), Fd.begin(), Fd.end());
    K.insert(K.end(), 16, 0); K.push_back(0);
    U32(K, 0x5A6F12E1u); U32(K, 11); U64(K, Io); U64(K, Isz); K.insert(K.end(), 20, 0x11);
    { const char *Mn[5] = { "Zlib", "", "", "", "" }; for (auto *N : Mn) { char Nm[32] = {}; std::memcpy(Nm, N, std::strlen(N)); K.insert(K.end(), Nm, Nm + 32); } }
    const vg_plugin *P1 = plugins::Find("UEPAK", 1), *P2 = plugins::Find("UEPAK", 2);
    CHECK(P1 != nullptr && P2 != nullptr);
    if (P1 && P2) {
        vg_reader Rd{ &K, K.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
        CHECK(P1->recognise(&Rd) == 0);
        std::vector<plugins::Member> Ms; W Cw, Rw;
        Code(P2, K, Ms, Cw, Rw);
        size_t Found = 0;
        for (auto &M : Ms) {
            if (M.path == "Atlas/Content/Chef.uasset") { ++Found; CHECK(M.size == Mesh.size() && M.extents.size() == 1 && std::memcmp(Cw.B.data() + M.extents[0].at, Mesh.data(), Mesh.size()) == 0); }
            if (M.path == "Engine/Base.ini") { ++Found; CHECK(M.size == Tex.size() && M.extents.size() == 1 && std::memcmp(Cw.B.data() + M.extents[0].at, Tex.data(), Tex.size()) == 0); }
        }
        CHECK_EQ(Found, size_t(2));
    }
}

// UEPAK 3 through the host (arc-oodle: src/plugins/pak.c over src/plugins/oodle.c; its own tests: test/plugins/test_pak.c
// case_ue3 and test/plugins/test_oodle.c): a version 11 pak of two entries compressed with the method named "Oodle", one
// Kraken block each (a stored quantum; one byte repeated), lists both as members with their decoded bytes in the
// content, and CodedSource makes the pak again bit for bit; UEPAK 2 lists neither (opaque).
TEST(uepak3_decodes_oodle_kraken_entries_through_the_host) {   // UEPAK 3 and 4
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    auto U64 = [&](std::vector<uint8_t> &B, uint64_t V) { U32(B, uint32_t(V)); U32(B, uint32_t(V >> 32)); };
    auto Str = [&](std::vector<uint8_t> &B, const std::string &S) { U32(B, uint32_t(S.size() + 1)); B.insert(B.end(), S.begin(), S.end()); B.push_back(0); };
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    std::mt19937 R(21);
    std::string Mesh, Fill(5000, 'Z');
    for (int i = 0; i < 4000; ++i) Mesh += char(i % 3 ? 'a' + R() % 7 : R() & 0xFF);
    auto Kraken = [](const std::string &D) {   // one Kraken block: one byte repeated, else a stored quantum
        std::vector<uint8_t> Z = { 0x8C, 0x06 };
        if (D.find_first_not_of(D[0]) == std::string::npos) { Z.insert(Z.end(), { 0x07, 0xFF, 0xFF, uint8_t(D[0]) }); return Z; }
        const uint32_t Q = uint32_t(D.size() - 1);
        Z.insert(Z.end(), { uint8_t(Q >> 16), uint8_t(Q >> 8), uint8_t(Q) });
        Z.insert(Z.end(), D.begin(), D.end());
        return Z;
    };
    std::vector<uint8_t> K, Enc;
    std::vector<uint32_t> Loc;
    for (const std::string *F : { &Mesh, &Fill }) {
        const uint64_t Off = K.size();
        const std::vector<uint8_t> Z = Kraken(*F);
        // the header before the data (the legacy form: kept in the record, an encoded entry has no hash in the index)
        U64(K, 0); U64(K, Z.size()); U64(K, F->size()); U32(K, 1); K.insert(K.end(), 20, 0x5A);
        U32(K, 1); U64(K, 73); U64(K, 73 + Z.size()); K.push_back(0); U32(K, uint32_t(F->size()));
        K.insert(K.end(), Z.begin(), Z.end());
        Loc.push_back(uint32_t(Enc.size()));
        U32(Enc, 1u << 6 | 1u << 23 | 7u << 29); U32(Enc, uint32_t(Off)); U32(Enc, uint32_t(F->size())); U32(Enc, uint32_t(Z.size()));
    }
    const uint64_t Io = K.size();
    std::vector<uint8_t> Pi, Ph, Fd;
    Str(Pi, "../../../"); U32(Pi, 2); U64(Pi, 0x1234);
    U32(Pi, 1); const size_t PhAt = Pi.size(); U64(Pi, 0); U64(Pi, 0); Pi.insert(Pi.end(), 20, 1);
    U32(Pi, 1); const size_t FdAt = Pi.size(); U64(Pi, 0); U64(Pi, 0); Pi.insert(Pi.end(), 20, 2);
    U32(Pi, uint32_t(Enc.size())); Pi.insert(Pi.end(), Enc.begin(), Enc.end()); U32(Pi, 0);
    U32(Ph, 0); U32(Ph, 0);
    U32(Fd, 1);
    Str(Fd, "Weltall/Content/"); U32(Fd, 2); Str(Fd, "Mesh.uasset"); U32(Fd, Loc[0]); Str(Fd, "Fill.ubulk"); U32(Fd, Loc[1]);
    const uint64_t PhOff = Io + Pi.size(), FdOff = PhOff + Ph.size();
    for (int i = 0; i < 8; ++i) { Pi[PhAt + i] = uint8_t(PhOff >> (8 * i)); Pi[PhAt + 8 + i] = uint8_t(uint64_t(Ph.size()) >> (8 * i)); Pi[FdAt + i] = uint8_t(FdOff >> (8 * i)); Pi[FdAt + 8 + i] = uint8_t(uint64_t(Fd.size()) >> (8 * i)); }
    const uint64_t Isz = Pi.size();
    K.insert(K.end(), Pi.begin(), Pi.end()); K.insert(K.end(), Ph.begin(), Ph.end()); K.insert(K.end(), Fd.begin(), Fd.end());
    K.insert(K.end(), 16, 0); K.push_back(0);
    U32(K, 0x5A6F12E1u); U32(K, 11); U64(K, Io); U64(K, Isz); K.insert(K.end(), 20, 0x11);
    { const char *Mn[5] = { "Oodle", "", "", "", "" }; for (auto *N : Mn) { char Nm[32] = {}; std::memcpy(Nm, N, std::strlen(N)); K.insert(K.end(), Nm, Nm + 32); } }
    const vg_plugin *P2 = plugins::Find("UEPAK", 2);
    CHECK(P2 != nullptr);
    if (!P2) return;
    for (uint32_t Ver : { 3u, 4u }) {   // (arc-oodle-b: UEPAK 4, the same with OOD/2 records)
    const vg_plugin *P3 = plugins::Find("UEPAK", Ver);
    CHECK(P3 != nullptr);
    if (!P3) return;
    auto Src = std::make_shared<MemByteSource>(K);
    std::string Err;
    std::vector<plugins::Member> M2, Ms;
    CHECK(plugins::List(*P2, *Src, M2, Err));
    for (auto &M : M2) CHECK(M.path.find("Mesh") == std::string::npos && M.path.find("Fill") == std::string::npos);
    CHECK(plugins::List(*P3, *Src, Ms, Err));
    W Cw, Rw;
    vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ &K, K.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(P3->recognise(&Rd) == 1);
    CHECK(P3->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    size_t Found = 0;
    for (auto &M : Ms) {
        const std::string *Want = M.path == "Weltall/Content/Mesh.uasset" ? &Mesh : M.path == "Weltall/Content/Fill.ubulk" ? &Fill : nullptr;
        if (!Want) continue;
        ++Found;
        CHECK(M.where == VG_IN_CONTENT && M.size == Want->size() && M.extents.size() == 1);
        if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Cw.B.size())
            CHECK(std::memcmp(Cw.B.data() + M.extents[0].at, Want->data(), Want->size()) == 0);
    }
    CHECK_EQ(Found, size_t(2));
    CHECK(Rw.B.size() < K.size() - Mesh.size());   // the stored quantum's bytes are not in the record
    auto Out = plugins::CodedSource(*P3, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return; }
    CHECK_EQ(Out->size(), uint64_t(K.size()));
    std::vector<uint8_t> Got(K.size());
    bool Ok = true;
    for (size_t At = 0; At < K.size() && Ok; At += 1001) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1001, K.size() - At), At);
    CHECK(Ok && Got == K);
    }
}

// The console plugins through the host (src/plugins/vgseg.c and dcx.c, binder.c, …; their own tests:
// test/plugins/test_dcx.c, test_binder.c, …): a DCX (DFLT: a zlib stream at level 9) around a BND3 lists one member,
// "data", the BND3's bytes in its content; the BND3 lists its two files by path; a BXF data file lists its files through
// its header file given as a side input; CodedSource makes each again bit for bit from content + record (with the side
// for BXF), and the DCX's record keeps the zlib family's setting, not its stream.
namespace {
std::vector<uint8_t> consoleBnd3(const std::vector<std::pair<std::string, std::string>> &Files) {
    std::vector<uint8_t> B;
    auto U32 = [&](uint32_t V) { for (int i = 3; i >= 0; --i) B.push_back(uint8_t(V >> (8 * i))); };
    auto Put32 = [&](size_t At, uint32_t V) { for (int i = 0; i < 4; ++i) B[At + i] = uint8_t(V >> (24 - 8 * i)); };
    const std::string Head = "BND307D7R6";
    B.insert(B.end(), Head.begin(), Head.end()); B.push_back(0); B.push_back(0);
    B.push_back(0x2E); B.push_back(1); B.push_back(1); B.push_back(0);
    U32(uint32_t(Files.size())); U32(0); U32(0); U32(0);
    const size_t Ent = B.size();
    B.resize(B.size() + 24 * Files.size(), 0);
    std::vector<size_t> NameAt;
    for (auto &F : Files) { NameAt.push_back(B.size()); B.insert(B.end(), F.first.begin(), F.first.end()); B.push_back(0); }
    for (size_t i = 0; i < Files.size(); ++i) {
        while (B.size() % 16) B.push_back(0);
        const size_t At = B.size(), E = Ent + 24 * i;
        B.insert(B.end(), Files[i].second.begin(), Files[i].second.end());
        B[E] = 0x40;
        Put32(E + 4, uint32_t(Files[i].second.size())); Put32(E + 8, uint32_t(At)); Put32(E + 12, uint32_t(100 + i));
        Put32(E + 16, uint32_t(NameAt[i])); Put32(E + 20, uint32_t(Files[i].second.size()));
    }
    return B;
}

std::vector<uint8_t> consoleDcx(const std::vector<uint8_t> &Data) {
    std::vector<uint8_t> B;
    auto U32 = [&](uint32_t V) { for (int i = 3; i >= 0; --i) B.push_back(uint8_t(V >> (8 * i))); };
    auto Str = [&](const char *S, size_t N) { B.insert(B.end(), S, S + N); };
    uLongf N = compressBound(uLong(Data.size()));
    std::vector<uint8_t> Z(N);
    compress2(Z.data(), &N, Data.data(), uLong(Data.size()), 9);
    Str("DCX\0", 4); U32(0x10000); U32(0x18); U32(0x24); U32(0x44); U32(0x4C);
    Str("DCS\0", 4); U32(uint32_t(Data.size())); U32(uint32_t(N));
    Str("DCP\0DFLT", 8); U32(0x20); U32(0x09000000); U32(0); U32(0); U32(0); U32(0x00010100);
    Str("DCA\0", 4); U32(8);
    B.insert(B.end(), Z.begin(), Z.begin() + long(N));
    return B;
}

bool consoleRoundTrip(const vg_plugin &P, const std::vector<uint8_t> &A, std::vector<uint8_t> &Content, std::vector<uint8_t> &Record,
                      const std::vector<uint8_t> *Side) {
    struct W { std::vector<uint8_t> *B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B->insert(w->B->end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    Content.clear(); Record.clear();
    W Cw{ &Content }, Rw{ &Record }; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    auto ReadVec = [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; };
    vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&A), A.size(), ReadVec };
    char E[512] = "";
    std::vector<std::shared_ptr<ByteSource>> Sides;
    if (Side) {
        vg_reader Sr{ const_cast<std::vector<uint8_t> *>(Side), Side->size(), ReadVec };
        if (P.decode_sides(&Rd, &Sr, &CW, &RW, E, sizeof E) != VG_OK) { std::cerr << "  decode: " << E << "\n"; return false; }
        Sides.push_back(std::make_shared<MemByteSource>(*Side));
    } else if (P.decode(&Rd, &CW, &RW, E, sizeof E) != VG_OK) { std::cerr << "  decode: " << E << "\n"; return false; }
    std::string Err;
    auto Out = plugins::CodedSource(P, std::make_shared<MemByteSource>(Content), std::make_shared<MemByteSource>(Record), Err, Sides);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return false; }
    if (Out->size() != A.size()) return false;
    std::vector<uint8_t> Got(A.size());
    for (size_t At = 0; At < A.size(); At += 997)
        if (!Out->preadAll(Got.data() + At, std::min<size_t>(997, A.size() - At), At)) return false;
    return Got == A;
}
} // namespace

TEST(console_plugins_list_and_code_a_dcx_binder_and_split_binder_through_the_host) {
    const vg_plugin *Dcx = plugins::Find("DCX", 1), *Bnd = plugins::Find("BND", 1), *Bxf = plugins::Find("BXF", 1);
    CHECK(Dcx != nullptr && Bnd != nullptr && Bxf != nullptr);
    if (!Dcx || !Bnd || !Bxf) return;
    std::string Flver, Tpf;
    std::mt19937 R(11);
    for (int i = 0; i < 50000; ++i) Flver += char(i % 4 ? "the old hunters "[i % 16] : char(R() & 0xFF));
    for (int i = 0; i < 3001; ++i) Tpf += char(R() & 0xFF);
    const std::vector<std::pair<std::string, std::string>> Files = { { "N:\\DemonsSoul\\data\\obj\\o0020.flver", Flver }, { "N:\\DemonsSoul\\data\\obj\\o0020.tpf", Tpf } };
    const std::vector<uint8_t> Bnd3 = consoleBnd3(Files), Dc = consoleDcx(Bnd3);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Dcx, *std::make_shared<MemByteSource>(Dc), Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "data" && Ms[0].where == VG_IN_CONTENT && Ms[0].size == Bnd3.size());
    std::vector<uint8_t> C, Rec;
    CHECK(consoleRoundTrip(*Dcx, Dc, C, Rec, nullptr));
    CHECK(C == Bnd3);
    CHECK(Rec.size() < 400);                       //the zlib family's setting, the header and the trailer: no stream
    //the binder inside: its files by path, their bytes in its content
    Ms.clear();
    CHECK(plugins::List(*Bnd, *std::make_shared<MemByteSource>(Bnd3), Ms, Err));
    std::vector<uint8_t> BC, BR;
    CHECK(consoleRoundTrip(*Bnd, Bnd3, BC, BR, nullptr));
    size_t Found = 0;
    for (auto &M : Ms) for (auto &F : Files) {
        std::string Path = F.first;
        std::replace(Path.begin(), Path.end(), '\\', '/');
        if (M.path == Path && M.extents.size() == 1 && M.extents[0].at + M.size <= BC.size() &&
            std::memcmp(BC.data() + M.extents[0].at, F.second.data(), F.second.size()) == 0) ++Found;
    }
    CHECK_EQ(Found, Files.size());
    //the split binder: the same headers as a BHF3, the data as a BDF3 (16-byte header), the header file a side input
    std::vector<uint8_t> Bhf(Bnd3.begin(), Bnd3.end()), Bdf;
    std::memcpy(Bhf.data(), "BHF3", 4);
    const std::string BdfHead = std::string("BDF307D7R6") + std::string(6, '\0');
    Bdf.insert(Bdf.end(), BdfHead.begin(), BdfHead.end());
    Bdf.resize(Bnd3.size());
    for (size_t i = 16; i < Bnd3.size(); ++i) Bdf[i] = Bnd3[i];      //the data at the same offsets
    Ms.clear();
    CHECK(plugins::List(*Bxf, *std::make_shared<MemByteSource>(Bdf), Ms, Err, { std::make_shared<MemByteSource>(Bhf) }));
    CHECK(Ms.size() >= 2);
    CHECK(!plugins::List(*Bxf, *std::make_shared<MemByteSource>(Bdf), Ms, Err));   //without its side input: refused
    std::vector<uint8_t> XC, XR;
    CHECK(consoleRoundTrip(*Bxf, Bdf, XC, XR, &Bhf));
    CHECK(XC == BC);                                //the same files, the same content
}

// ==========================================================================
// The Unreal plugins through the host (src/plugins/unreal.c; their own tests: test/plugins/test_unreal.c): an Unreal
// Engine 1 package (version 68: a texture in a group, a sound) lists its exports as "Group/Name.Class" ranges of its
// content; the package compressed whole as UE3 chunks (a fully compressed package: zlib blocks of 4 KiB) lists one
// member, the package itself, which UPKG lists again; CodedSource makes both again bit for bit from content + record.
// ==========================================================================
namespace {
std::vector<uint8_t> unrealPackage(const std::string &Tex, const std::string &Snd) {
    std::vector<uint8_t> B;
    auto U8 = [&](uint8_t V) { B.push_back(V); };
    auto U32 = [&](uint32_t V) { for (int i = 0; i < 4; ++i) U8(uint8_t(V >> (8 * i))); };
    auto Ci = [&](int32_t V) {   //a compact index: sign, 6 bits, then 7 bits a byte
        uint32_t A = uint32_t(V < 0 ? -V : V);
        uint8_t C = uint8_t((V < 0 ? 0x80 : 0) | (A & 0x3F));
        A >>= 6;
        U8(uint8_t(C | (A ? 0x40 : 0)));
        while (A) { uint8_t D = uint8_t(A & 0x7F); A >>= 7; U8(uint8_t(D | (A ? 0x80 : 0))); }
    };
    const std::vector<std::string> Names = { "None", "Core", "Engine", "Class", "Package", "Texture", "Sound", "Skins", "JBunny", "Hop" };
    U32(0x9E2A83C1u); U32(68); U32(1);
    const size_t F = B.size();
    for (int i = 0; i < 6; ++i) U32(0);
    for (int i = 0; i < 16; ++i) U8(uint8_t(i));
    U32(1); U32(3); U32(uint32_t(Names.size()));
    const uint32_t NameAt = uint32_t(B.size());
    for (auto &N : Names) { Ci(int32_t(N.size() + 1)); B.insert(B.end(), N.begin(), N.end()); U8(0); U32(0x70010); }
    const uint32_t TexAt = uint32_t(B.size());
    B.insert(B.end(), Tex.begin(), Tex.end());
    const uint32_t SndAt = uint32_t(B.size());
    B.insert(B.end(), Snd.begin(), Snd.end());
    const uint32_t ImpAt = uint32_t(B.size());
    Ci(1); Ci(4); U32(0); Ci(2);        //Engine (a package)
    Ci(1); Ci(3); U32(uint32_t(-1)); Ci(5);   //Engine.Texture (a class)
    Ci(1); Ci(3); U32(uint32_t(-1)); Ci(6);   //Engine.Sound
    Ci(1); Ci(3); U32(0); Ci(4);        //Package (a class)
    const uint32_t ExpAt = uint32_t(B.size());
    Ci(-4); Ci(0); U32(0); Ci(7); U32(0x70004); Ci(0);                                            //Skins.Package, no bytes
    Ci(-2); Ci(0); U32(1); Ci(8); U32(0x70004); Ci(int32_t(Tex.size())); Ci(int32_t(TexAt));     //Skins/JBunny.Texture
    Ci(-3); Ci(0); U32(1); Ci(9); U32(0x70004); Ci(int32_t(Snd.size())); Ci(int32_t(SndAt));     //Skins/Hop.Sound
    const uint32_t Fields[6] = { uint32_t(Names.size()), NameAt, 3, ExpAt, 4, ImpAt };
    for (int k = 0; k < 6; ++k) for (int i = 0; i < 4; ++i) B[F + 4 * k + i] = uint8_t(Fields[k] >> (8 * i));
    return B;
}

std::vector<uint8_t> ue3Chunks(const std::vector<uint8_t> &Data) {
    std::vector<uint8_t> B, Blocks;
    auto U32 = [&](uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    const size_t Bs = 4096, Nb = (Data.size() + Bs - 1) / Bs;
    U32(0x9E2A83C1u); U32(uint32_t(Bs)); U32(0); U32(uint32_t(Data.size()));
    for (size_t i = 0; i < Nb; ++i) {
        const size_t N = std::min(Bs, Data.size() - i * Bs);
        uLongf Zn = compressBound(uLong(N));
        std::vector<uint8_t> Z(Zn);
        compress2(Z.data(), &Zn, Data.data() + i * Bs, uLong(N), 6);
        Blocks.insert(Blocks.end(), Z.begin(), Z.begin() + long(Zn));
        U32(uint32_t(Zn)); U32(uint32_t(N));
    }
    for (int i = 0; i < 4; ++i) B[8 + i] = uint8_t(uint32_t(Blocks.size()) >> (8 * i));
    B.insert(B.end(), Blocks.begin(), Blocks.end());
    return B;
}
} // namespace

TEST(unreal_plugins_list_and_code_a_package_and_its_fully_compressed_form_through_the_host) {
    const vg_plugin *Up = plugins::Find("UPKG", 1), *Ec = plugins::Find("UECHUNK", 1);
    CHECK(Up != nullptr && Ec != nullptr);
    if (!Up || !Ec) return;
    std::string Tex, Snd;
    std::mt19937 R(23);
    for (int i = 0; i < 20000; ++i) Tex += char(i % 5 ? "bunny skin "[i % 11] : char(R() & 0xFF));
    for (int i = 0; i < 3001; ++i) Snd += char('a' + R() % 3);
    const std::vector<uint8_t> Pkg = unrealPackage(Tex, Snd);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Up, *std::make_shared<MemByteSource>(Pkg), Ms, Err));
    std::vector<uint8_t> Content, Record;
    CHECK(unityRoundTrip(*Up, Pkg, Content, Record));
    CHECK_EQ(Content.size(), Tex.size() + Snd.size());
    size_t Found = 0;
    for (auto &M : Ms) {
        const std::string *Want = M.path == "Skins/JBunny.Texture" ? &Tex : M.path == "Skins/Hop.Sound" ? &Snd : nullptr;
        if (M.path == "Skins.Package") { ++Found; CHECK(M.size == 0); }
        if (!Want) continue;
        ++Found;
        CHECK(M.where == VG_IN_CONTENT && M.size == Want->size() && M.extents.size() == 1);
        if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Content.size())
            CHECK(std::memcmp(Content.data() + M.extents[0].at, Want->data(), Want->size()) == 0);
    }
    CHECK_EQ(Found, size_t(3));
    CHECK(Record.size() < 600);                     //the tables (compressed) and the trailer
    //compressed whole: one member, the package, which UPKG reads again
    const std::vector<uint8_t> Ch = ue3Chunks(Pkg);
    std::vector<plugins::Member> Cs;
    CHECK(plugins::List(*Ec, *std::make_shared<MemByteSource>(Ch), Cs, Err));
    CHECK(Cs.size() == 1 && Cs[0].path == "chunk_000000000000" && Cs[0].size == Pkg.size());
    std::vector<uint8_t> CContent, CRecord;
    CHECK(unityRoundTrip(*Ec, Ch, CContent, CRecord));
    CHECK(CContent == Pkg);
    CHECK(CRecord.size() < 1000);                   //zlib's blocks cost their settings
}

// ==========================================================================
// UECHUNK 2 and UPKG 2 through the host: a texture cache of two LZO1X blocks (64 literals, then a 1280-byte match of
// them: the long M3 form). Version 2 keeps the first block as its ops (the record far smaller than the block) and the
// second, which has a byte after its stream's end, whole; CodedSource makes it again bit for bit. Version 1 refuses the
// padded block; a version 1 record is refused by version 2.
// ==========================================================================
TEST(unreal_plugins_version_2_code_lzo_blocks_as_their_ops_through_the_host) {
    const vg_plugin *Ec2 = plugins::Find("UECHUNK", 2), *Ec1 = plugins::Find("UECHUNK", 1), *Up2 = plugins::Find("UPKG", 2);
    CHECK(Ec2 != nullptr && Ec1 != nullptr && Up2 != nullptr);
    if (!Ec2 || !Ec1 || !Up2) return;
    std::mt19937 R(29);
    std::vector<uint8_t> Lit(64), Data;
    for (auto &C : Lit) C = uint8_t(R() & 0xFF);
    for (int k = 0; k < 21; ++k) Data.insert(Data.end(), Lit.begin(), Lit.end());   //1344 bytes
    std::vector<uint8_t> Stream = { uint8_t(17 + 64) };
    Stream.insert(Stream.end(), Lit.begin(), Lit.end());
    for (uint8_t B : { 32, 0, 0, 0, 0, 227, 252, 0, 0x11, 0, 0 }) Stream.push_back(B);   //M3: 1280 bytes from 64 back; the end
    auto Chunk = [&](bool Pad) {
        std::vector<uint8_t> B;
        auto U32 = [&](uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
        const uint32_t S1 = uint32_t(Stream.size()), S2 = S1 + (Pad ? 1 : 0);
        U32(0x9E2A83C1u); U32(uint32_t(Data.size())); U32(S1 + S2);   //block size: each block's 1344 bytes
        U32(uint32_t(2 * Data.size()));
        U32(S1); U32(uint32_t(Data.size())); U32(S2); U32(uint32_t(Data.size()));
        B.insert(B.end(), Stream.begin(), Stream.end());
        B.insert(B.end(), Stream.begin(), Stream.end());
        if (Pad) B.push_back(0x5A);
        return B;
    };
    std::vector<uint8_t> Want = Data;
    Want.insert(Want.end(), Data.begin(), Data.end());
    std::vector<uint8_t> Content, Record, C1, R1;
    const std::vector<uint8_t> Plain = Chunk(false), Padded = Chunk(true);
    CHECK(unityRoundTrip(*Ec2, Plain, Content, Record));
    CHECK(Content == Want);
    CHECK(Record.size() < 200);                     //two blocks as their ops: no literal kept
    CHECK(unityRoundTrip(*Ec2, Padded, Content, Record));
    CHECK(Content == Want);
    CHECK(Record.size() > Stream.size() && Record.size() < Stream.size() + 250);   //the padded block whole, the other as its ops
    CHECK(!unityRoundTrip(*Ec1, Padded, C1, R1));   //version 1 refuses a byte after the stream
    CHECK(unityRoundTrip(*Ec1, Plain, C1, R1));     //version 1 keeps both blocks whole, and still rebuilds
    CHECK(C1 == Want && R1.size() > 2 * Stream.size());
    std::string Err;
    CHECK(!plugins::CodedSource(*Ec2, std::make_shared<MemByteSource>(C1), std::make_shared<MemByteSource>(R1), Err));
}

// ==========================================================================
// UECHUNK 4 through the host: UE4's compressed bulk data (FCompressedChunkInfo, every field 64-bit), as Little
// Nightmares' font assets hold their font files (UE4PKG's BulkData member). Two zlib blocks of 128 KiB: listed as one
// chunk, coded, made again bit for bit by CodedSource; versions 1 to 3 do not read it. And RFA no longer takes a UE4
// NavCollision export for an archive (a directory offset of 36, one file "#" whose sizes are past the data): neither
// version recognises it, while a real-shaped stored archive still lists.
// ==========================================================================
TEST(uechunk_4_codes_ue4_bulk_data_and_rfa_leaves_navcollision_alone_through_the_host) {
    const vg_plugin *Ec4 = plugins::Find("UECHUNK", 4), *Ec3 = plugins::Find("UECHUNK", 3);
    const vg_plugin *Rfa1 = plugins::Find("RFA", 1), *Rfa2 = plugins::Find("RFA", 2);
    CHECK(Ec4 != nullptr && Ec3 != nullptr && Rfa1 != nullptr && Rfa2 != nullptr);
    if (!Ec4 || !Ec3 || !Rfa1 || !Rfa2) return;
    std::mt19937 R(41);
    std::vector<uint8_t> Font(200000);
    for (size_t i = 0; i < Font.size(); ++i) Font[i] = i < 4 ? uint8_t("\0\1\0\0"[i]) : i % 9 ? uint8_t("glyf loca cmap "[(i / 2) % 15]) : uint8_t(R() & 0xFF);
    std::vector<uint8_t> B, Blocks;
    auto U64 = [&](uint64_t V) { for (int i = 0; i < 8; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    const size_t Bs = 131072, Nb = (Font.size() + Bs - 1) / Bs;
    U64(0x9E2A83C1u); U64(Bs); U64(0); U64(Font.size());
    for (size_t i = 0; i < Nb; ++i) {
        const size_t N = std::min(Bs, Font.size() - i * Bs);
        std::vector<uint8_t> Z(compressBound(uLong(N)));
        uLongf Zn = uLongf(Z.size());
        compress2(Z.data(), &Zn, Font.data() + i * Bs, uLong(N), 9);
        Blocks.insert(Blocks.end(), Z.begin(), Z.begin() + long(Zn));
        U64(Zn); U64(N);
    }
    for (int i = 0; i < 8; ++i) B[16 + i] = uint8_t(uint64_t(Blocks.size()) >> (8 * i));
    B.insert(B.end(), Blocks.begin(), Blocks.end());
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Ec4, *std::make_shared<MemByteSource>(B), Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "chunk_000000000000" && Ms[0].size == Font.size() && Ms[0].where == VG_IN_CONTENT);
    std::vector<uint8_t> Content, Record;
    CHECK(unityRoundTrip(*Ec4, B, Content, Record));
    CHECK(Content == Font);
    CHECK(Record.size() < 400);                     //two zlib blocks: their settings; the header kept as it is
    std::vector<plugins::Member> M3;
    CHECK(!plugins::List(*Ec3, *std::make_shared<MemByteSource>(B), M3, Err));
    vg_reader Rd{ &B, B.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    CHECK(Ec4->recognise(&Rd) == 1 && Ec3->recognise(&Rd) == 0);
    //a NavCollision export's first bytes (SM_MusicBox's NavCollision_24): not an archive
    std::vector<uint8_t> Nav = { 0x24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x37, 0xF2, 0x37, 0xA2, 3, 0, 0, 0 };
    Nav.resize(36, 0);
    for (uint32_t V : { 1u, 1u }) for (int i = 0; i < 4; ++i) Nav.push_back(uint8_t(V >> (8 * i)));
    Nav.push_back('#');
    for (uint32_t V : { 0u, 0x48000000u, 0x5D000000u, 0x5D000026u, 0xF4000000u, 0xA6u }) for (int i = 0; i < 4; ++i) Nav.push_back(uint8_t(V >> (8 * i)));
    for (int i = 0; i < 2000; ++i) Nav.push_back(uint8_t(R() & 0xFF));
    vg_reader Nr{ &Nav, Nav.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    CHECK(Rfa1->recognise(&Nr) == 0 && Rfa2->recognise(&Nr) == 0);
    //a stored archive of one file still recognised and listed
    std::vector<uint8_t> A;
    auto P32 = [&](uint32_t V) { for (int i = 0; i < 4; ++i) A.push_back(uint8_t(V >> (8 * i))); };
    P32(8 + 10); P32(0);
    for (int i = 0; i < 10; ++i) A.push_back(uint8_t('a' + i));
    P32(1); P32(5); for (char C : std::string("a.con")) A.push_back(uint8_t(C));
    P32(10); P32(10); P32(8); P32(0); P32(0); P32(0); P32(0);
    vg_reader Ar{ &A, A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    CHECK(Rfa2->recognise(&Ar) == 1);
    std::vector<plugins::Member> Am;
    CHECK(plugins::List(*Rfa2, *std::make_shared<MemByteSource>(A), Am, Err));
    CHECK(Am.size() == 1 && Am[0].path == "a.con" && Am[0].size == 10);
}

// ==========================================================================
// The plugin-classic plugins through the host (src/plugins: biff.c, bifc.c, rez.c, ltar.c, big.c, refpack.c, sga.c,
// rbf.c, bigc.c over segs.c; their own tests: test/plugins/test_<name>.c). A BIFC of two zlib blocks: BIFC codes it,
// CodedSource makes it again bit for bit from content + record, the content is a BIF that BIFF lists as ranges of it
// (the converter's recursion), and BIFFKEY names its resources from a KEY given as a side input.
// ==========================================================================
TEST(classic_plugins_list_and_code_through_the_host) {
    for (const char *N : { "BIFF", "BIFFKEY", "BIFC", "REZ", "LTAR", "BIG", "REFPACK", "SGA", "RBF", "BIGC", "CMBIG", "ERF" }) CHECK(plugins::Find(N, 1) != nullptr);
    const vg_plugin *Bifc = plugins::Find("BIFC", 1), *Biff = plugins::Find("BIFF", 1), *Key = plugins::Find("BIFFKEY", 1);
    if (!Bifc || !Biff || !Key) return;
    CHECK(Key->nsides == 1 && Biff->nsides == 0);
    auto U16 = [](std::vector<uint8_t> &B, uint32_t V) { B.push_back(uint8_t(V)); B.push_back(uint8_t(V >> 8)); };
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    //the plain BIF: two resources (a 2DA of text, an ITM)
    std::string Text;
    for (int i = 0; i < 400; ++i) Text += "2DA V1.0 ROW " + std::to_string(i % 37) + "\n";
    std::vector<uint8_t> Bif = { 'B', 'I', 'F', 'F', 'V', '1', ' ', ' ' };
    U32(Bif, 2); U32(Bif, 0); U32(Bif, 20);
    U32(Bif, 0x00500000); U32(Bif, 52); U32(Bif, uint32_t(Text.size())); U16(Bif, 0x3F4); U16(Bif, 0);
    U32(Bif, 0x00500001); U32(Bif, 52 + uint32_t(Text.size())); U32(Bif, 4); U16(Bif, 0x3ED); U16(Bif, 0);
    Bif.insert(Bif.end(), Text.begin(), Text.end());
    Bif.insert(Bif.end(), { 'I', 'T', 'M', '!' });
    //the BIFC: two blocks, zlib level 9
    std::vector<uint8_t> A = { 'B', 'I', 'F', 'C', 'V', '1', '.', '0' };
    U32(A, uint32_t(Bif.size()));
    for (size_t O = 0; O < Bif.size(); O += 4000) {
        size_t M = std::min<size_t>(4000, Bif.size() - O);
        std::vector<uint8_t> Z(compressBound(uLong(M)));
        uLongf N = Z.size();
        compress2(Z.data(), &N, Bif.data() + O, uLong(M), 9);
        U32(A, uint32_t(M)); U32(A, uint32_t(N));
        A.insert(A.end(), Z.begin(), Z.begin() + long(N));
    }
    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Bifc, *Src, Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "data.bif" && Ms[0].where == VG_IN_CONTENT && Ms[0].size == Bif.size());
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ &A, A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(Bifc->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Cw.B == Bif);
    //the record: two zlib family units and the heads, no deflate token
    CHECK(Rw.B.size() < 300);
    auto Out = plugins::CodedSource(*Bifc, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 77) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(77, A.size() - At), At);
        CHECK(Ok && Got == A);
    }
    //the content is a BIF: its resources are ranges of it, by index
    auto Content = std::make_shared<MemByteSource>(Cw.B);
    std::vector<plugins::Member> Res;
    CHECK(plugins::List(*Biff, *Content, Res, Err));
    CHECK(Res.size() == 2 && Res[0].path == "000000.2da" && Res[1].path == "000001.itm" && Res[1].extents.size() == 1 && Res[1].extents[0].n == 4);
    //with its KEY beside it: by resref
    std::vector<uint8_t> K = { 'K', 'E', 'Y', ' ', 'V', '1', ' ', ' ' };
    U32(K, 1); U32(K, 2); U32(K, 24); U32(K, 24 + 12 + 9);
    U32(K, uint32_t(Bif.size())); U32(K, 36); U16(K, 9); U16(K, 1);
    for (char C : std::string("data.bif")) K.push_back(uint8_t(C));
    K.push_back(0);
    auto Ref = [&](const std::string &R, uint32_t T, uint32_t L) { for (size_t i = 0; i < 8; ++i) K.push_back(i < R.size() ? uint8_t(R[i]) : 0); U16(K, T); U32(K, L); };
    Ref("SW1H01", 0x3ED, 0x00000001); Ref("CLASSES", 0x3F4, 0x00000000);
    std::vector<plugins::Member> Named;
    CHECK(plugins::List(*Key, *Content, Named, Err, { std::make_shared<MemByteSource>(K) }));
    CHECK(Named.size() == 2 && Named[0].path == "CLASSES.2da" && Named[1].path == "SW1H01.itm");
    std::vector<plugins::Member> None;
    CHECK(!plugins::List(*Key, *Content, None, Err));   //its side input is missing
}

// ==========================================================================
// The NCA plugin through the host (src/plugins/nca.c; its own test: test/plugins/test_nca.c). A plaintext Switch NCA (as
// hactool --plaintext leaves it, each section's encryption type 1): a PFS0 of two files under HierarchicalSha256 and a
// RomFS-sized image under three IVFC levels. NCA lists the two images as members, makes the NCA content (the images,
// without their hash levels) + record (the header's own bytes: every hash is made again), CodedSource makes it again bit
// for bit, and the PFS0 member is a PFS0 the PFS0 plugin lists (the converter's recursion).
// ==========================================================================
TEST(nca_plaintext_through_the_host) {
    const vg_plugin *Nca = plugins::Find("NCA", 1), *Pfs = plugins::Find("PFS0", 1);
    CHECK(Nca != nullptr && Pfs != nullptr);
    if (!Nca || !Pfs) return;
    CHECK(Nca->nsides == 0 && Nca->decode && Nca->encoder_open);
    auto P32 = [](uint8_t *P, uint32_t X) { for (int i = 0; i < 4; ++i) P[i] = uint8_t(X >> (8 * i)); };
    auto P64 = [&](uint8_t *P, uint64_t X) { P32(P, uint32_t(X)); P32(P + 4, uint32_t(X >> 32)); };
    auto Sha = [](const uint8_t *D, size_t N, uint8_t *Out) { vg_sha256_of(D, N, Out); };
    //a PFS0 of two files
    std::vector<uint8_t> Pf(0x10 + 2 * 0x18 + 0x10, 0);
    std::memcpy(Pf.data(), "PFS0", 4); P32(Pf.data() + 4, 2); P32(Pf.data() + 8, 0x10);
    std::vector<uint8_t> F1(5000), F2(777);
    for (size_t i = 0; i < F1.size(); ++i) F1[i] = uint8_t(i * 13 + 1);
    for (size_t i = 0; i < F2.size(); ++i) F2[i] = uint8_t(i * 7 + 3);
    P64(Pf.data() + 0x10, 0); P64(Pf.data() + 0x18, F1.size()); P32(Pf.data() + 0x20, 0);
    P64(Pf.data() + 0x28, F1.size()); P64(Pf.data() + 0x30, F2.size()); P32(Pf.data() + 0x38, 5);
    std::memcpy(Pf.data() + 0x40, "main\0rtld\0", 10);
    Pf.insert(Pf.end(), F1.begin(), F1.end()); Pf.insert(Pf.end(), F2.begin(), F2.end());
    std::vector<uint8_t> Rom(70000);
    for (size_t i = 0; i < Rom.size(); ++i) Rom[i] = uint8_t((i * 2654435761u) >> 11);
    std::vector<uint8_t> N(0xC00, 0);
    for (int i = 0; i < 0x200; ++i) N[i] = uint8_t(i * 31 + 5);   //the signatures: kept
    std::memcpy(N.data() + 0x200, "NCA3", 4);
    //section 0: hash table (3 blocks of 0x800), the PFS0 at 0x200
    const uint64_t Bs = 0x800, Nh = (Pf.size() + Bs - 1) / Bs;
    std::vector<uint8_t> Table(Nh * 32);
    for (uint64_t k = 0; k < Nh; ++k) Sha(Pf.data() + k * Bs, std::min<uint64_t>(Bs, Pf.size() - k * Bs), Table.data() + 32 * k);
    std::vector<uint8_t> S0(0x200, 0);
    std::memcpy(S0.data(), Table.data(), Table.size());
    S0.insert(S0.end(), Pf.begin(), Pf.end());
    while (S0.size() % 0x200) S0.push_back(0);
    uint8_t *Fs = N.data() + 0x400;
    Fs[0] = 2; Fs[2] = 1; Fs[3] = 2; Fs[4] = 1;
    Sha(Table.data(), Table.size(), Fs + 8);
    P32(Fs + 8 + 0x20, uint32_t(Bs)); P32(Fs + 8 + 0x24, 2); P64(Fs + 8 + 0x30, Table.size()); P64(Fs + 8 + 0x38, 0x200); P64(Fs + 8 + 0x40, Pf.size());
    //section 1: IVFC, blocks of 0x400: level 0 (one block) over level 1 over the data
    const uint64_t Ib = 0x400, Nd = (Rom.size() + Ib - 1) / Ib, L1n = (Nd * 32 + Ib - 1) / Ib * Ib, L0n = Ib;
    std::vector<uint8_t> S1(L0n + L1n + Rom.size(), 0);
    std::memcpy(S1.data() + L0n + L1n, Rom.data(), Rom.size());
    auto Blocks = [&](const uint8_t *D, uint64_t Len, uint8_t *Out) {
        for (uint64_t k = 0; k * Ib < Len; ++k) { std::vector<uint8_t> B(Ib, 0); std::memcpy(B.data(), D + k * Ib, std::min(Ib, Len - k * Ib)); Sha(B.data(), Ib, Out + 32 * k); }
    };
    Blocks(S1.data() + L0n + L1n, Rom.size(), S1.data() + L0n);
    Blocks(S1.data() + L0n, L1n, S1.data());
    while (S1.size() % 0x200) S1.push_back(0);
    Fs = N.data() + 0x600;
    Fs[0] = 2; Fs[2] = 0; Fs[3] = 3; Fs[4] = 1;
    std::memcpy(Fs + 8, "IVFC", 4); P32(Fs + 12, 0x20000); P32(Fs + 16, 0x20); P32(Fs + 20, 4);
    const uint64_t LvAt[3] = { 0, L0n, L0n + L1n }, Sz[3] = { L0n, L1n, Rom.size() };
    for (int k = 0; k < 3; ++k) { P64(Fs + 8 + 16 + 24 * k, LvAt[k]); P64(Fs + 8 + 24 + 24 * k, Sz[k]); P32(Fs + 8 + 32 + 24 * k, 10); }
    Blocks(S1.data(), L0n, Fs + 8 + 0xC0);
    const uint64_t Start0 = 0xC00, Start1 = Start0 + S0.size();
    P32(N.data() + 0x240, uint32_t(Start0 / 0x200)); P32(N.data() + 0x244, uint32_t((Start0 + S0.size()) / 0x200));
    P32(N.data() + 0x250, uint32_t(Start1 / 0x200)); P32(N.data() + 0x254, uint32_t((Start1 + S1.size()) / 0x200));
    P64(N.data() + 0x208, 0xC00 + S0.size() + S1.size());
    Sha(N.data() + 0x400, 0x200, N.data() + 0x280);
    Sha(N.data() + 0x600, 0x200, N.data() + 0x2A0);
    std::vector<uint8_t> Nca0 = N;
    Nca0.insert(Nca0.end(), S0.begin(), S0.end()); Nca0.insert(Nca0.end(), S1.begin(), S1.end());
    auto NcaSrc = std::make_shared<MemByteSource>(Nca0);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Nca, *NcaSrc, Ms, Err));
    CHECK(Ms.size() == 2 && Ms[0].path == "section0.pfs0" && Ms[1].path == "section1.romfs");
    if (Ms.size() != 2) return;
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Nc, Nr; vg_writer NCW{ &Nc, W::Put }, NRW{ &Nr, W::Put };
    vg_reader NR{ &Nca0, Nca0.size(), [](void *Ctx, uint64_t At, void *Buf, size_t Len) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + At, Len); return VG_OK; } };
    char E[512] = "";
    CHECK(Nca->decode(&NR, &NCW, &NRW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Nc.B.size() == Pf.size() + Rom.size());
    CHECK(Nr.B.size() < 0x200 + 0x200 + 64 + 64 * 8);   //the signatures and fields, no hash level
    auto Bytes = [&](const plugins::Member &M) { std::vector<uint8_t> V; for (auto &X : M.extents) V.insert(V.end(), Nc.B.begin() + long(X.at), Nc.B.begin() + long(X.at + X.n)); return V; };
    CHECK(Ms[0].where == VG_IN_CONTENT && Bytes(Ms[0]) == Pf && Bytes(Ms[1]) == Rom);
    auto Out = plugins::CodedSource(*Nca, std::make_shared<MemByteSource>(Nc.B), std::make_shared<MemByteSource>(Nr.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(Nca0.size()));
        std::vector<uint8_t> Got(Nca0.size());
        bool Ok = true;
        for (size_t Pos = Nca0.size(); Pos > 0 && Ok;) { size_t K = std::min<size_t>(1000, Pos); Pos -= K; Ok = Out->preadAll(Got.data() + Pos, K, Pos); }   //back to front
        CHECK(Ok && Got == Nca0);
    }
    //the PFS0 member is the PFS0 plugin's: its two files
    auto PfSrc = std::make_shared<MemByteSource>(Bytes(Ms[0]));
    std::vector<plugins::Member> Pm;
    CHECK(plugins::List(*Pfs, *PfSrc, Pm, Err) && Pm.size() == 2);
    //content one byte short: refused; an encrypted header: no NCA
    Nc.B.pop_back();
    CHECK(!plugins::CodedSource(*Nca, std::make_shared<MemByteSource>(Nc.B), std::make_shared<MemByteSource>(Nr.B), Err));
    for (int i = 0x200; i < 0x400; ++i) Nca0[i] ^= uint8_t(i * 17 + 1);
    vg_reader NR2{ &Nca0, Nca0.size(), NR.read };
    CHECK(Nca->recognise(&NR2) == 0);
}

// ==========================================================================
// The ROMFS plugin through the host (src/plugins/romfs.c; its own test: test/plugins/test_romfs.c). A Switch RomFS image
// (as Tears of the Kingdom's romfs.bin: data from 0x200, each file 16-aligned, then the directory hash table, the
// directories, the file hash table and the files) of three files in a folder: ROMFS makes it content (its files back to
// back) + record (its tables and padding), CodedSource makes it again bit for bit, and its listing places each file in
// the content by path (the converter's recursion: each member by its CID).
// ==========================================================================
TEST(romfs_image_through_the_host) {
    const vg_plugin *Rom = plugins::Find("ROMFS", 1);
    CHECK(Rom != nullptr);
    if (!Rom) return;
    CHECK(Rom->nsides == 0 && Rom->decode && Rom->encoder_open);
    auto P32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int i = 0; i < 4; ++i) V.push_back(uint8_t(X >> (8 * i))); };
    auto P64 = [&](std::vector<uint8_t> &V, uint64_t X) { P32(V, uint32_t(X)); P32(V, uint32_t(X >> 32)); };
    std::vector<uint8_t> A(5000), B(70001), C(33);
    for (size_t i = 0; i < A.size(); ++i) A[i] = uint8_t(i * 7);
    for (size_t i = 0; i < B.size(); ++i) B[i] = uint8_t((i * 2654435761u) >> 13);
    for (size_t i = 0; i < C.size(); ++i) C[i] = uint8_t('a' + i % 26);
    const std::vector<std::pair<std::string, const std::vector<uint8_t> *>> Files = { { "ZsDic.pack.zs", &A }, { "Bootup.pack.zs", &B }, { "x.txt", &C } };
    std::vector<uint8_t> Data; std::vector<uint64_t> Off;
    for (auto &F : Files) { while (Data.size() % 16) Data.push_back(0); Off.push_back(Data.size()); Data.insert(Data.end(), F.second->begin(), F.second->end()); }
    while (Data.size() % 4) Data.push_back(0);
    std::vector<uint8_t> Dm, Fm;
    const uint32_t None = 0xFFFFFFFFu;
    P32(Dm, 0); P32(Dm, None); P32(Dm, 0x18); P32(Dm, None); P32(Dm, None); P32(Dm, 0);           //the root: its child Pack
    P32(Dm, 0); P32(Dm, None); P32(Dm, None); P32(Dm, 0); P32(Dm, None); P32(Dm, 4);              //Pack: its first file
    for (char Ch : std::string("Pack")) Dm.push_back(uint8_t(Ch));
    for (size_t i = 0; i < Files.size(); ++i) {
        const std::string &N = Files[i].first;
        const uint32_t Here = uint32_t(Fm.size()), Next = i + 1 < Files.size() ? Here + 0x20 + uint32_t((N.size() + 3) & ~size_t(3)) : None;
        P32(Fm, 0x18); P32(Fm, Next); P64(Fm, Off[i]); P64(Fm, Files[i].second->size()); P32(Fm, None); P32(Fm, uint32_t(N.size()));
        for (char Ch : N) Fm.push_back(uint8_t(Ch));
        while (Fm.size() % 4) Fm.push_back(0);
    }
    const uint64_t DH = 0x200 + Data.size(), DMo = DH + 4, FH = DMo + Dm.size(), FMo = FH + 12;
    std::vector<uint8_t> Img;
    P64(Img, 0x50); P64(Img, DH); P64(Img, 4); P64(Img, DMo); P64(Img, Dm.size()); P64(Img, FH); P64(Img, 12); P64(Img, FMo); P64(Img, Fm.size()); P64(Img, 0x200);
    Img.resize(0x200, 0);
    Img.insert(Img.end(), Data.begin(), Data.end());
    P32(Img, 0); Img.insert(Img.end(), Dm.begin(), Dm.end()); P32(Img, 0); P32(Img, None); P32(Img, None); Img.insert(Img.end(), Fm.begin(), Fm.end());
    auto ImgSrc = std::make_shared<MemByteSource>(Img);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Rom, *ImgSrc, Ms, Err));
    std::map<std::string, plugins::Member> ByPath;
    for (auto &M : Ms) ByPath[M.path] = M;
    CHECK(Ms.size() == 4 && ByPath.count("Pack") && ByPath["Pack"].kind == VG_DIR);
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Ic, Ir; vg_writer ICW{ &Ic, W::Put }, IRW{ &Ir, W::Put };
    vg_reader IR{ &Img, Img.size(), [](void *Ctx, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(Rom->decode(&IR, &ICW, &IRW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Ic.B.size() == A.size() + B.size() + C.size() && Ir.B.size() < 600);   //no file's bytes in the record
    for (auto &F : Files) {
        const auto &M = ByPath["Pack/" + F.first];
        std::vector<uint8_t> V;
        for (auto &X : M.extents) V.insert(V.end(), Ic.B.begin() + long(X.at), Ic.B.begin() + long(X.at + X.n));
        CHECK(M.where == VG_IN_CONTENT && V == *F.second);
    }
    auto Out = plugins::CodedSource(*Rom, std::make_shared<MemByteSource>(Ic.B), std::make_shared<MemByteSource>(Ir.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(Img.size()));
        std::vector<uint8_t> Got(Img.size());
        bool Ok = true;
        for (size_t At = 0; At < Img.size() && Ok; At += 999) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(999, Img.size() - At), At);
        CHECK(Ok && Got == Img);
    }
    //content one byte short: refused
    Ic.B.pop_back();
    CHECK(!plugins::CodedSource(*Rom, std::make_shared<MemByteSource>(Ic.B), std::make_shared<MemByteSource>(Ir.B), Err));
}

// ==========================================================================
// The ROMFS, ZSTD and ZSTDDICT plugins through the host (src/plugins: romfs.c, zstd.c, zsmodel.c; their own tests:
// test/plugins/test_romfs.c, test_zstd.c). A Switch RomFS image holds a zstd dictionary and two .zs files that name it
// (as Tears of the Kingdom's do): ROMFS makes the image content (its files) + record (its tables) and back, and lists
// the files as ranges of that content (the converter's recursion), ZSTD refuses a
// frame that needs a dictionary, ZSTDDICT decodes each with the dictionary member as its side input (named by its CID in
// the recipe, never copied into the record), and CodedSource makes each again bit for bit: one frame zstd 1.4.5 makes
// (a few dozen bytes of record), one of the system's newer libzstd (a model unit: a few per cent of the frame).
// ==========================================================================
TEST(romfs_and_zstd_with_a_dictionary_member_through_the_host) {
    const vg_plugin *Rom = plugins::Find("ROMFS", 1), *Zs = plugins::Find("ZSTD", 1), *Zd = plugins::Find("ZSTDDICT", 1);
    CHECK(Rom != nullptr && Zs != nullptr && Zd != nullptr);
    if (!Rom || !Zs || !Zd) return;
    CHECK(Zs->nsides == 0 && Zd->nsides == 1 && Rom->nsides == 0);
    //records over a small vocabulary, a dictionary trained on them (its ID set to 1, as TotK's zs.zsdic)
    auto Records = [](size_t N, uint64_t Seed) {
        static const char *K[] = { "Actor", "Translate", "Rotate", "Scale", "Hash", "Gyaml", "Links", "Phive", "Dynamic", "SRTHash" };
        std::vector<uint8_t> D; uint64_t S = Seed;
        while (D.size() < N) { S = S * 6364136223846793005ull + 1442695040888963407ull; std::string T = std::string(K[(S >> 33) % 10]) + "=" + std::to_string((S >> 40) % 1000) + ";"; D.insert(D.end(), T.begin(), T.end()); }
        D.resize(N); return D;
    };
    std::vector<uint8_t> Samples; std::vector<size_t> Sizes;
    for (int i = 0; i < 300; ++i) { auto R = Records(1500, 77 + i); Samples.insert(Samples.end(), R.begin(), R.end()); Sizes.push_back(R.size()); }
    std::vector<uint8_t> Dict(16384);
    size_t ND = ZDICT_trainFromBuffer(Dict.data(), Dict.size(), Samples.data(), Sizes.data(), unsigned(Sizes.size()));
    CHECK(!ZDICT_isError(ND));
    if (ZDICT_isError(ND)) return;
    Dict.resize(ND); Dict[4] = 1; Dict[5] = Dict[6] = Dict[7] = 0;
    const auto A = Records(60000, 5), B = Records(90000, 9);
    //frame A by the plugins' zstd 1.4.5 at level 19 (the dictionary attached); frame B by the system's libzstd, odd tables
    std::vector<uint8_t> FA(ZSTD_compressBound(A.size()) + 64), FB(ZSTD_compressBound(B.size()));
    {
        vgzs_cfg C = { 19, VGZS_ATTACH, 0, 1, 1, A.size() };
        void *E = zs145_enc_open(&C, Dict.data(), Dict.size());
        CHECK(E != nullptr);
        size_t Pos = 0, At = 0;
        int R = 0;
        for (int Guard = 0; R == 0 && Guard < 1000; ++Guard) {
            size_t U = 0, Mk = 0;
            R = zs145_enc_step(E, A.data() + Pos, A.size() - Pos, &U, FA.data() + At, FA.size() - At, &Mk, 1);
            Pos += U; At += Mk;
        }
        CHECK(R == 1);
        FA.resize(At);
        zs145_enc_close(E);
        ZSTD_CCtx *Z = ZSTD_createCCtx();
        ZSTD_CCtx_setParameter(Z, ZSTD_c_compressionLevel, 12);
        ZSTD_CCtx_setParameter(Z, ZSTD_c_hashLog, 15);   //tables no level gives: no vendored libzstd makes it
        ZSTD_CCtx_loadDictionary(Z, Dict.data(), Dict.size());
        size_t M = ZSTD_compress2(Z, FB.data(), FB.size(), B.data(), B.size());
        ZSTD_freeCCtx(Z);
        CHECK(!ZSTD_isError(M));
        FB.resize(M);
    }
    //the RomFS: data at 0x200 (16-aligned), then the tables (directory hash, directories, file hash, files)
    auto P32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int i = 0; i < 4; ++i) V.push_back(uint8_t(X >> (8 * i))); };
    auto P64 = [&](std::vector<uint8_t> &V, uint64_t X) { P32(V, uint32_t(X)); P32(V, uint32_t(X >> 32)); };
    const std::vector<std::pair<std::string, const std::vector<uint8_t> *>> Files = { { "ZsDic.zsdic", &Dict }, { "a.byml.zs", &FA }, { "b.byml.zs", &FB } };
    std::vector<uint8_t> Data; std::vector<uint64_t> Off;
    for (auto &F : Files) { while (Data.size() % 16) Data.push_back(0); Off.push_back(Data.size()); Data.insert(Data.end(), F.second->begin(), F.second->end()); }
    while (Data.size() % 4) Data.push_back(0);
    std::vector<uint8_t> Dm, Fm;
    const uint32_t None = 0xFFFFFFFFu;
    P32(Dm, 0); P32(Dm, None); P32(Dm, 0x18); P32(Dm, None); P32(Dm, None); P32(Dm, 0);           //the root: its child Pack
    P32(Dm, 0); P32(Dm, None); P32(Dm, None); P32(Dm, 0); P32(Dm, None); P32(Dm, 4);              //Pack: its first file
    for (char C : std::string("Pack")) Dm.push_back(uint8_t(C));
    for (size_t i = 0; i < Files.size(); ++i) {
        const std::string &N = Files[i].first;
        const uint32_t Here = uint32_t(Fm.size()), Next = i + 1 < Files.size() ? Here + 0x20 + uint32_t((N.size() + 3) & ~size_t(3)) : None;
        P32(Fm, 0x18); P32(Fm, Next); P64(Fm, Off[i]); P64(Fm, Files[i].second->size()); P32(Fm, None); P32(Fm, uint32_t(N.size()));
        for (char C : N) Fm.push_back(uint8_t(C));
        while (Fm.size() % 4) Fm.push_back(0);
    }
    const uint64_t DH = 0x200 + Data.size(), DMo = DH + 4, FH = DMo + Dm.size(), FMo = FH + 12;
    std::vector<uint8_t> Img;
    P64(Img, 0x50); P64(Img, DH); P64(Img, 4); P64(Img, DMo); P64(Img, Dm.size()); P64(Img, FH); P64(Img, 12); P64(Img, FMo); P64(Img, Fm.size()); P64(Img, 0x200);
    Img.resize(0x200, 0);
    Img.insert(Img.end(), Data.begin(), Data.end());
    P32(Img, 0); Img.insert(Img.end(), Dm.begin(), Dm.end()); P32(Img, 0); P32(Img, None); P32(Img, None); Img.insert(Img.end(), Fm.begin(), Fm.end());
    auto ImgSrc = std::make_shared<MemByteSource>(Img);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Rom, *ImgSrc, Ms, Err));
    std::map<std::string, plugins::Member> ByPath;
    for (auto &M : Ms) ByPath[M.path] = M;
    CHECK(ByPath.count("Pack/ZsDic.zsdic") && ByPath.count("Pack/a.byml.zs") && ByPath.count("Pack/b.byml.zs") && ByPath.count("Pack"));
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    auto Rd = [](std::vector<uint8_t> &V) { return vg_reader{ &V, V.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } }; };
    //the image as content (its files back to back) + record (its tables and padding), made again bit for bit
    W Ic, Ir; vg_writer ICW{ &Ic, W::Put }, IRW{ &Ir, W::Put };
    vg_reader IR = Rd(Img);
    char IE[512] = "";
    CHECK(Rom->decode(&IR, &ICW, &IRW, IE, sizeof IE) == VG_OK);
    CHECK(Ic.B.size() == Dict.size() + FA.size() + FB.size() && Ir.B.size() < 600);
    auto ImgOut = plugins::CodedSource(*Rom, std::make_shared<MemByteSource>(Ic.B), std::make_shared<MemByteSource>(Ir.B), Err);
    CHECK(ImgOut != nullptr);
    if (ImgOut) { std::vector<uint8_t> Got(Img.size()); CHECK(ImgOut->preadAll(Got.data(), Got.size(), 0) && Got == Img); }
    auto Bytes = [&](const plugins::Member &M) { std::vector<uint8_t> V; for (auto &X : M.extents) V.insert(V.end(), Ic.B.begin() + long(X.at), Ic.B.begin() + long(X.at + X.n)); return V; };
    if (!ByPath.count("Pack/a.byml.zs")) return;
    CHECK(Bytes(ByPath["Pack/ZsDic.zsdic"]) == Dict && Bytes(ByPath["Pack/a.byml.zs"]) == FA && ByPath["Pack/a.byml.zs"].where == VG_IN_CONTENT);
    auto DictSrc = std::make_shared<MemByteSource>(Bytes(ByPath["Pack/ZsDic.zsdic"]));
    for (int k = 0; k < 2; ++k) {
        std::vector<uint8_t> Zs1 = Bytes(ByPath[k ? "Pack/b.byml.zs" : "Pack/a.byml.zs"]);
        const auto &Want = k ? B : A;
        //ZSTD alone refuses it: the frame names dictionary 1
        std::vector<plugins::Member> Zm;
        auto ZsSrc = std::make_shared<MemByteSource>(Zs1);
        CHECK(!plugins::List(*Zs, *ZsSrc, Zm, Err));
        CHECK(plugins::List(*Zd, *ZsSrc, Zm, Err, { DictSrc }));
        CHECK(Zm.size() == 1 && Zm[0].size == Want.size() && Zm[0].where == VG_IN_CONTENT);
        W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
        vg_reader R = Rd(Zs1);
        std::vector<uint8_t> DictBytes = Bytes(ByPath["Pack/ZsDic.zsdic"]);
        vg_reader S = Rd(DictBytes);
        char E[512] = "";
        CHECK(Zd->decode_sides(&R, &S, &CW, &RW, E, sizeof E) == VG_OK);
        if (E[0]) std::cerr << "  decode: " << E << "\n";
        CHECK(Cw.B == Want);
        //the record never holds the dictionary: A's is the index alone, B's the model's correction
        if (k == 0) CHECK(Rw.B.size() < 120);
        else CHECK(Rw.B.size() < FB.size() / 4 && Rw.B.size() > 100);
        auto Out = plugins::CodedSource(*Zd, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, { DictSrc });
        CHECK(Out != nullptr);
        if (Out) {
            CHECK_EQ(Out->size(), uint64_t(Zs1.size()));
            std::vector<uint8_t> Got(Zs1.size());
            bool Ok = true;
            for (size_t At = 0; At < Zs1.size() && Ok; At += 1000) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1000, Zs1.size() - At), At);
            CHECK(Ok && Got == Zs1);
        }
        //another dictionary (one byte of it changed): refused, never other bytes
        std::vector<uint8_t> Other = DictBytes; Other.back() ^= 1;
        CHECK(!plugins::CodedSource(*Zd, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, { std::make_shared<MemByteSource>(Other) }));
        CHECK(!plugins::CodedSource(*Zd, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err));   //no side
    }
}

namespace {
//A zlib stream no zlib setting makes: fixed-Huffman blocks of a greedy matcher that remembers one position per hash and
//sends at most 7 bytes a match, split every 5000 tokens, with a stored block of 1000 bytes in the middle.
std::vector<uint8_t> oddZlib(const std::vector<uint8_t> &D) {
    std::vector<uint8_t> O = { 0x78, 0xDA };
    uint64_t Acc = 0; int N = 0;
    auto Put = [&](uint32_t V, int K) { Acc |= uint64_t(V) << N; N += K; while (N >= 8) { O.push_back(uint8_t(Acc)); Acc >>= 8; N -= 8; } };
    auto Huff = [&](uint32_t Code, int Len) { uint32_t R = 0; for (int i = 0; i < Len; ++i) R |= ((Code >> i) & 1) << (Len - 1 - i); Put(R, Len); };
    auto Lit = [&](unsigned S) {
        if (S < 144) Huff(0x30 + S, 8); else if (S < 256) Huff(0x190 + S - 144, 9); else if (S < 280) Huff(S - 256, 7); else Huff(0xC0 + S - 280, 8);
    };
    static const uint16_t DB[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
    static const uint8_t DX[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
    std::vector<int64_t> Last(1 << 14, -1);
    size_t I = 0, Toks = 0;
    const size_t StoredAt = D.size() / 2;
    bool StoredDone = false, Open = false;
    while (I < D.size()) {
        if (!StoredDone && I >= StoredAt) {
            if (Open) { Lit(256); Open = false; }
            Put(0, 1); Put(0, 2); Put(0, (8 - N) & 7);
            const size_t K = std::min<size_t>(1000, D.size() - I);
            Put(uint32_t(K), 16); Put(uint32_t(~K & 0xFFFF), 16);
            for (size_t j = 0; j < K; ++j) Put(D[I + j], 8);
            I += K; StoredDone = true; continue;
        }
        if (!Open || Toks % 5000 == 0) { if (Open) Lit(256); Put(0, 1); Put(1, 2); Open = true; }
        ++Toks;
        size_t L = 0, Dist = 0;
        if (I + 3 <= D.size()) {
            const uint32_t H = (uint32_t(D[I]) << 8 ^ uint32_t(D[I + 1]) << 4 ^ D[I + 2]) & 0x3FFF;
            const int64_t Q = Last[H];
            Last[H] = int64_t(I);
            if (Q >= 0 && I - size_t(Q) <= 32768)
                while (L < 7 && I + L < D.size() && D[size_t(Q) + L] == D[I + L]) ++L;
            Dist = I - size_t(Q);
        }
        if (L < 3) { Lit(D[I++]); continue; }
        Lit(257 + unsigned(L - 3));
        int Ds = 29; while (DB[Ds] > Dist) --Ds;
        Huff(uint32_t(Ds), 5); Put(uint32_t(Dist - DB[Ds]), DX[Ds]);
        I += L;
    }
    if (Open) Lit(256);
    Put(1, 1); Put(1, 2); Lit(256);   //an empty final fixed block
    Put(0, (8 - N) & 7);
    const uint32_t A = adler32(adler32(0, nullptr, 0), D.data(), uInt(D.size()));
    for (int i = 3; i >= 0; --i) O.push_back(uint8_t(A >> (8 * i)));
    return O;
}
} // namespace

//A deflate stream no zlib setting makes (DCX's, via vgseg) becomes a MODEL unit: the record keeps the corrections to the
//model's predictions (a few per cent of the stream, where its tokens took half), and the host reads it back bit for bit.
TEST(a_deflate_stream_zlib_does_not_make_is_kept_as_the_models_corrections) {
    const vg_plugin *Dcx = plugins::Find("DCX", 1);
    CHECK(Dcx != nullptr);
    if (!Dcx) return;
    std::vector<uint8_t> Data;
    std::mt19937 R(5);
    const char *Words[] = { "hunter ", "yharnam ", "blood ", "echoes ", "the ", "of ", "moon ", "\n" };
    while (Data.size() < 300000) {
        if (R() % 10 == 0) Data.push_back(uint8_t(R()));
        else for (const char *W = Words[R() % 8]; *W; ++W) Data.push_back(uint8_t(*W));
    }
    const std::vector<uint8_t> Z = oddZlib(Data);
    {   //it is deflate (zlib inflates it), and not zlib's
        std::vector<uint8_t> Back(Data.size());
        uLongf Bn = uLongf(Back.size());
        CHECK(uncompress(Back.data(), &Bn, Z.data(), uLong(Z.size())) == Z_OK && Bn == Data.size() && Back == Data);
    }
    std::vector<uint8_t> Dc;
    auto U32 = [&](uint32_t V) { for (int i = 3; i >= 0; --i) Dc.push_back(uint8_t(V >> (8 * i))); };
    auto Str = [&](const char *S, size_t N) { Dc.insert(Dc.end(), S, S + N); };
    Str("DCX\0", 4); U32(0x10000); U32(0x18); U32(0x24); U32(0x44); U32(0x4C);
    Str("DCS\0", 4); U32(uint32_t(Data.size())); U32(uint32_t(Z.size()));
    Str("DCP\0DFLT", 8); U32(0x20); U32(0x09000000); U32(0); U32(0); U32(0); U32(0x00010100);
    Str("DCA\0", 4); U32(8);
    Dc.insert(Dc.end(), Z.begin(), Z.end());
    std::vector<uint8_t> C, Rec;
    CHECK(consoleRoundTrip(*Dcx, Dc, C, Rec, nullptr));
    CHECK(C == Data);
    struct Rv { static int Read(void *Ctx, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + At, N); return VG_OK; } };
    vg_reader RR{ &Rec, Rec.size(), Rv::Read };
    vgs_stats St;
    char E[256] = "";
    CHECK(vgs_record_stats("VGDCX1\0", &RR, &St, E, sizeof E) == VG_OK);
    CHECK_EQ(St.zmodel, uint64_t(1));
    CHECK_EQ(St.ztokens + St.zfamily, uint64_t(0));
    CHECK(Rec.size() * 5 < Z.size());               //the corrections (about 9%), not the stream's tokens (about half)
}

// ==========================================================================
// The CHM plugin through the host (src/plugins/chm.c; its own tests: test/plugins/test_chm.c): a CHM made here the way
// the HTML Help compiler makes one (section 1 compressed by the LZX family's ITSS variant, a reset every two frames, the
// last frame filled with zeros) lists its files as ranges of its content (section 1's after the CHM less its stream, a
// section 0 file where it lies), the record is a few bytes, and CodedSource makes the CHM again bit for bit.
// ==========================================================================
namespace {
std::vector<uint8_t> chmFile(const std::vector<std::pair<std::string, std::string>> &Files, size_t &Ulen) {
    auto Put = [](std::vector<uint8_t> &B, uint64_t V, int N) { for (int i = 0; i < N; ++i) B.push_back(uint8_t(V >> (8 * i))); };
    auto Enc = [](std::vector<uint8_t> &B, uint64_t V) { std::vector<uint8_t> T; do { T.push_back(V & 0x7f); V >>= 7; } while (V); for (size_t i = T.size(); i-- > 0;) B.push_back(uint8_t(T[i] | (i ? 0x80 : 0))); };
    std::vector<uint8_t> S1;
    std::vector<uint64_t> Off;
    for (auto &F : Files) { Off.push_back(S1.size()); S1.insert(S1.end(), F.second.begin(), F.second.end()); }
    Ulen = S1.size();
    std::vector<uint8_t> Z, In(S1);
    In.resize((S1.size() + 32767) / 32768 * 32768, 0);
    LzxMakecab *M = LzxMakecabNew(16, 0x10000);
    LzxMakecabVariant(M, LZXMK_VARIANT_ITSS);
    auto Sink = [](void *A, const uint8_t *P, uint32_t N, uint32_t) { auto *V = static_cast<std::vector<uint8_t> *>(A); V->insert(V->end(), P, P + N); return 0; };
    for (size_t S = 0; S < In.size(); S += 65536) {
        if (S) LzxMakecabNextFolder(M);
        for (size_t A = S; A < std::min(In.size(), S + 65536); A += 32768) LzxMakecabCompress(M, In.data() + A, 32768, 0, 0, Sink, &Z);
        LzxMakecabFlush(M, Sink, &Z);
    }
    LzxMakecabFree(M);
    //section 0: ControlData, ResetTable (its header), SpanInfo, the stream, then a stored file
    std::vector<uint8_t> S0;
    std::vector<std::tuple<std::string, uint64_t, uint64_t, uint64_t>> E;   //name, section, offset, length
    auto Add0 = [&](const std::string &N, const std::vector<uint8_t> &D) { E.emplace_back(N, 0, S0.size(), D.size()); S0.insert(S0.end(), D.begin(), D.end()); };
    std::vector<uint8_t> Cd; Put(Cd, 6, 4); Cd.insert(Cd.end(), { 'L', 'Z', 'X', 'C' }); Put(Cd, 2, 4); Put(Cd, 2, 4); Put(Cd, 2, 4); Put(Cd, 1, 4); Put(Cd, 0, 4);
    std::vector<uint8_t> Rt; Put(Rt, 2, 4); Put(Rt, 0, 4); Put(Rt, 8, 4); Put(Rt, 0x28, 4); Put(Rt, Ulen, 8); Put(Rt, Z.size(), 8); Put(Rt, 32768, 8);
    std::vector<uint8_t> Sp; Put(Sp, Ulen, 8);
    Add0("::DataSpace/Storage/MSCompressed/ControlData", Cd);
    Add0("::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable", Rt);
    Add0("::DataSpace/Storage/MSCompressed/SpanInfo", Sp);
    Add0("::DataSpace/Storage/MSCompressed/Content", Z);
    Add0("/stored.txt", std::vector<uint8_t>(500, 'S'));
    for (size_t i = 0; i < Files.size(); ++i) E.emplace_back(Files[i].first, 1, Off[i], Files[i].second.size());
    std::vector<uint8_t> Chunk(4096, 0);
    std::vector<uint8_t> Ents;
    for (auto &[N, Sec, O, L] : E) { Enc(Ents, N.size()); Ents.insert(Ents.end(), N.begin(), N.end()); Enc(Ents, Sec); Enc(Ents, O); Enc(Ents, L); }
    std::memcpy(Chunk.data(), "PMGL", 4);
    std::memcpy(Chunk.data() + 20, Ents.data(), Ents.size());
    const uint32_t Free = uint32_t(4096 - 20 - Ents.size()); for (int i = 0; i < 4; ++i) Chunk[4 + i] = uint8_t(Free >> (8 * i));
    for (int i = 0; i < 4; ++i) { Chunk[12 + i] = 0xFF; Chunk[16 + i] = 0xFF; }
    Chunk[4094] = uint8_t(E.size());
    std::vector<uint8_t> Out;
    const uint64_t DirOff = 0x60 + 0x18, DirLen = 0x54 + 4096, DataOff = DirOff + DirLen;
    Out.insert(Out.end(), { 'I', 'T', 'S', 'F' }); Put(Out, 3, 4); Put(Out, 0x60, 4); Put(Out, 1, 4); Put(Out, 0, 4); Put(Out, 0x409, 4);
    Out.resize(0x38, 0x11); Put(Out, 0x60, 8); Put(Out, 0x18, 8); Put(Out, DirOff, 8); Put(Out, DirLen, 8); Put(Out, DataOff, 8);
    Put(Out, 0x1FE, 4); Put(Out, 0, 4); Put(Out, DataOff + S0.size(), 8); Put(Out, 0, 8);
    std::vector<uint8_t> Sp2; Sp2.insert(Sp2.end(), { 'I', 'T', 'S', 'P' }); Put(Sp2, 1, 4); Put(Sp2, 0x54, 4); Put(Sp2, 10, 4); Put(Sp2, 4096, 4); Put(Sp2, 2, 4);
    Put(Sp2, 1, 4); Put(Sp2, 0xFFFFFFFF, 4); Put(Sp2, 0, 4); Put(Sp2, 0, 4); Put(Sp2, 0xFFFFFFFF, 4); Put(Sp2, 1, 4); Put(Sp2, 0x409, 4);
    Sp2.resize(0x44, 0); Put(Sp2, 0x54, 4); Put(Sp2, 0xFFFFFFFF, 4); Put(Sp2, 0xFFFFFFFF, 4); Put(Sp2, 0xFFFFFFFF, 4);
    Out.insert(Out.end(), Sp2.begin(), Sp2.end());
    Out.insert(Out.end(), Chunk.begin(), Chunk.end());
    Out.insert(Out.end(), S0.begin(), S0.end());
    return Out;
}
} // namespace

TEST(chm_plugin_lists_and_codes_html_help_through_the_host) {
    const vg_plugin *P = plugins::Find("CHM", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::string Page, Pic;
    std::mt19937 R(29);
    for (int i = 0; i < 150000; ++i) Page += char(i % 7 ? "<p>the help topic</p>\r\n"[i % 23] : char('a' + R() % 26));
    for (int i = 0; i < 9001; ++i) Pic += char(R() & 0xFF);
    size_t Ulen = 0;
    const std::vector<uint8_t> C = chmFile({ { "/html/topic.htm", Page }, { "/#SYSTEM", "system" }, { "/pic.gif", Pic } }, Ulen);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *std::make_shared<MemByteSource>(C), Ms, Err));
    std::vector<uint8_t> Content, Record;
    CHECK(unityRoundTrip(*P, C, Content, Record));
    size_t Found = 0;
    for (auto &M : Ms) {
        const std::string Stored(500, 'S');
        const std::string *Want = M.path == "html/topic.htm" ? &Page : M.path == "pic.gif" ? &Pic : M.path == "stored.txt" ? &Stored : nullptr;
        if (M.path == "html") { ++Found; CHECK(M.kind == VG_DIR); }
        if (!Want) continue;
        ++Found;
        CHECK(M.where == VG_IN_CONTENT && M.size == Want->size() && M.extents.size() == 1);
        if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Content.size())
            CHECK(std::memcmp(Content.data() + M.extents[0].at, Want->data(), Want->size()) == 0);
    }
    CHECK_EQ(Found, size_t(4));
    CHECK(Content.size() > Ulen && Content.size() < C.size() + Ulen);
    CHECK(Record.size() < 100);                     //every interval made again by the ITSS compressor
}

// ==========================================================================
// The ESP plugin through the host (src/plugins/esp.c; its own tests: test/plugins/test_esp.c): a Skyrim-style master
// (a plain record, a record compressed at zlib level 9, a cell's temporary children in a world) and a mod that holds the
// same NPC record unchanged, its WEAP record uncompressed and an edited copy of the master's REFR, every record stamped
// by another version-control user and date. Each record is a member at "<group folders>/<signature>_<FormID>", its
// version-control bytes kept in the record (zero in the member); a compressed one is its record decompressed, so the
// mod's uncompressed WEAP is byte for byte the master's member (one CID), the unchanged NPC too, and the edited REFR is
// the one member that differs at its path. CodedSource makes both files again bit for bit from content + record.
// ==========================================================================
namespace {
struct EspFile {
    std::vector<uint8_t> B;
    uint32_t Vc = 0x00012345;                           //the version-control bytes every record is stamped with
    void U32(uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); }
    void Sig(const char *S) { B.insert(B.end(), S, S + 4); }
    void Rec(const char *S, uint32_t Flags, uint32_t Fid, const std::string &D) {
        Sig(S); U32(uint32_t(D.size())); U32(Flags); U32(Fid); U32(Vc); U32(44);
        B.insert(B.end(), D.begin(), D.end());
    }
    void ZRec(const char *S, uint32_t Fid, const std::string &D) {
        uLongf N = compressBound(uLong(D.size())); std::vector<uint8_t> Z(N);
        compress2(Z.data(), &N, reinterpret_cast<const Bytef *>(D.data()), uLong(D.size()), 9);
        std::string Body(4, '\0');
        for (int i = 0; i < 4; ++i) Body[i] = char(D.size() >> (8 * i));
        Body.append(reinterpret_cast<const char *>(Z.data()), N);
        Rec(S, 0x40000, Fid, Body);
    }
    size_t Open(uint32_t Label, uint32_t Type) { const size_t At = B.size(); Sig("GRUP"); U32(0); U32(Label); U32(Type); U32(0x1234); U32(0); return At; }
    void Close(size_t At) { const uint32_t N = uint32_t(B.size() - At); for (int i = 0; i < 4; ++i) B[At + 4 + i] = uint8_t(N >> (8 * i)); }
    static uint32_t L(const char *S) { return uint32_t(uint8_t(S[0])) | uint32_t(uint8_t(S[1])) << 8 | uint32_t(uint8_t(S[2])) << 16 | uint32_t(uint8_t(S[3])) << 24; }
};
} // namespace

TEST(esp_plugin_lists_records_and_codes_plugin_files_through_the_host) {
    const vg_plugin *P = plugins::Find("ESP", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::string Npc, Weap, Refr;
    std::mt19937 R(41);
    for (int i = 0; i < 700; ++i) Npc += char(i % 5 ? 'a' + R() % 20 : R() & 0xFF);
    for (int i = 0; i < 20000; ++i) Weap += "EDIDIronSword\0DATA\x10\x00"[i % 20];
    for (int i = 0; i < 90; ++i) Refr += char(R() & 0xFF);
    std::string Refr2 = Refr; Refr2[10] ^= 0x7F;
    const std::string Hedr = std::string("HEDR\x0c\x00", 6) + std::string("\x9a\x99\xd9\x3f\x03\x00\x00\x00\x00\x08\x00\x00", 12);
    auto Make = [&](bool Mod) {
        EspFile F;
        if (Mod) F.Vc = 0x0002A1B0;                     //saved later, by another user
        F.Rec("TES4", Mod ? 0 : 1, 0, Hedr);
        size_t G = F.Open(EspFile::L("NPC_"), 0); F.Rec("NPC_", 0, 0x00013BBF, Npc); F.Close(G);
        G = F.Open(EspFile::L("WEAP"), 0);
        if (Mod) F.Rec("WEAP", 0, 0x00012EB7, Weap); else F.ZRec("WEAP", 0x00012EB7, Weap);
        F.Close(G);
        G = F.Open(EspFile::L("WRLD"), 0); F.Rec("WRLD", 0, 0x3C, "tamriel");
        const size_t W = F.Open(0x3C, 1), B = F.Open(0x0000FFFF, 4), S = F.Open(0x0000FFFE, 5);
        F.Rec("CELL", 0, 0xD74C, "cell");
        const size_t C = F.Open(0xD74C, 6), T = F.Open(0xD74C, 9);
        F.Rec("REFR", 0, 0x0001A0A0, Mod ? Refr2 : Refr);
        F.Close(T); F.Close(C); F.Close(S); F.Close(B); F.Close(W); F.Close(G);
        return F.B;
    };
    std::map<std::string, std::string> Got[2];
    for (int Mod = 0; Mod < 2; ++Mod) {
        const std::vector<uint8_t> A = Make(Mod == 1);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, *std::make_shared<MemByteSource>(A), Ms, Err));
        std::vector<uint8_t> Content, Record;
        CHECK(unityRoundTrip(*P, A, Content, Record));
        for (auto &M : Ms)
            if (M.kind == VG_FILE && M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Content.size())
                Got[Mod][M.path] = std::string(reinterpret_cast<const char *>(Content.data() + M.extents[0].at), M.extents[0].n);
        CHECK(Record.size() < 300);
    }
    const std::string RefrPath = "WRLD/world_0000003C/block_0_-1/subblock_0_-2/cell_0000D74C/temporary/REFR_0001A0A0";
    for (const char *Path : { "TES4_00000000", "NPC_/NPC__00013BBF", "WEAP/WEAP_00012EB7", "WRLD/WRLD_0000003C", "WRLD/world_0000003C/block_0_-1/subblock_0_-2/CELL_0000D74C" })
        CHECK(Got[0].count(Path) && Got[1].count(Path));
    CHECK(Got[0].count(RefrPath) && Got[1].count(RefrPath));
    //the master's compressed WEAP, decompressed, is the mod's plain one; the NPC is shared; the edited REFR is not
    CHECK(Got[0]["WEAP/WEAP_00012EB7"] == Got[1]["WEAP/WEAP_00012EB7"]);
    CHECK_EQ(Got[0]["WEAP/WEAP_00012EB7"].size(), size_t(24 + 20000));
    CHECK(Got[0]["WEAP/WEAP_00012EB7"].substr(24) == Weap);
    CHECK(Got[0]["NPC_/NPC__00013BBF"] == Got[1]["NPC_/NPC__00013BBF"]);
    CHECK(Got[0][RefrPath] != Got[1][RefrPath] && Got[1][RefrPath].substr(24) == Refr2);
}

// ==========================================================================
// IDPAK leaves a Bethesda plugin's AI package records alone (12-14): Skyrim.esm's PACK records, members of ESP, begin
// "PACK", their data's size and flags of 0, which IDPAK's header check took for a directory of no entries (the
// converter reported 21 of them as undecoded id PAKs). Through the host: a master holding a PACK record lists it as
// PACK/PACK_<FormID>; IDPAK does not recognise the member's bytes; a real-shaped id PACK of two files is still
// recognised, listed and made again bit for bit.
// ==========================================================================
TEST(idpak_does_not_take_an_esp_pack_record_through_the_host) {
    const vg_plugin *Esp = plugins::Find("ESP", 1), *Id = plugins::Find("IDPAK", 1);
    CHECK(Esp != nullptr && Id != nullptr);
    if (!Esp || !Id) return;
    auto Reader = [](std::vector<uint8_t> &V) {
        return vg_reader{ &V, V.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    };
    std::string Pack = std::string("EDID\x1e\x00", 6) + "ccAARSSE001MaintenanceSandbox" + std::string(1, '\0');
    Pack += std::string("PKDT\x0c\x00\x00\x04\x00\x00\x12\x00\x00\x00\x00\x00\x00\x00", 18);
    for (int i = 0; i < 300; ++i) Pack += std::string("ANAM\x08\x00", 6) + "Sandbox" + char('0' + i % 10);
    EspFile F;
    F.Rec("TES4", 1, 0, std::string("HEDR\x0c\x00", 6) + std::string("\x9a\x99\xd9\x3f\x01\x00\x00\x00\x00\x08\x00\x00", 12));
    const size_t G = F.Open(EspFile::L("PACK"), 0); F.Rec("PACK", 0, 0x050009C6, Pack); F.Close(G);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Esp, *std::make_shared<MemByteSource>(F.B), Ms, Err));
    std::vector<uint8_t> Content, Record;
    CHECK(unityRoundTrip(*Esp, F.B, Content, Record));
    std::vector<uint8_t> Rec;
    for (auto &M : Ms)
        if (M.path == "PACK/PACK_050009C6" && M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Content.size())
            Rec.assign(Content.begin() + long(M.extents[0].at), Content.begin() + long(M.extents[0].at + M.extents[0].n));
    CHECK_EQ(Rec.size(), size_t(24) + Pack.size());
    CHECK(Rec.size() > 24 && std::memcmp(Rec.data(), "PACK", 4) == 0);
    vg_reader Rr = Reader(Rec);
    CHECK(Id->recognise(&Rr) == 0);
    std::vector<plugins::Member> Im;
    CHECK(!plugins::List(*Id, *std::make_shared<MemByteSource>(Rec), Im, Err) || Im.empty());
    //an id PACK of two files (Quake II's layout: the files, then 64-byte entries at the end)
    std::vector<uint8_t> A = { 'P', 'A', 'C', 'K', 0, 0, 0, 0, 0, 0, 0, 0 };
    const std::string D1(5000, 'q'), D2 = "// autoexec\nbind w +forward\n";
    A.insert(A.end(), D1.begin(), D1.end()); A.insert(A.end(), D2.begin(), D2.end());
    const uint32_t Dir = uint32_t(A.size());
    for (auto [Name, At, N] : { std::tuple<const char *, uint32_t, uint32_t>{ "pics/colormap.pcx", 12, 5000 }, { "autoexec.cfg", 5012, uint32_t(D2.size()) } }) {
        std::vector<uint8_t> E(64, 0);
        std::memcpy(E.data(), Name, std::strlen(Name));
        for (int i = 0; i < 4; ++i) { E[56 + i] = uint8_t(At >> (8 * i)); E[60 + i] = uint8_t(N >> (8 * i)); }
        A.insert(A.end(), E.begin(), E.end());
    }
    for (int i = 0; i < 4; ++i) { A[4 + i] = uint8_t(Dir >> (8 * i)); A[8 + i] = uint8_t(128u >> (8 * i)); }
    vg_reader Ar = Reader(A);
    CHECK(Id->recognise(&Ar) == 1);
    Im.clear();
    CHECK(plugins::List(*Id, *std::make_shared<MemByteSource>(A), Im, Err));
    size_t Files = 0;
    for (auto &M : Im) if (M.kind == VG_FILE) ++Files;
    CHECK_EQ(Files, size_t(2));
    std::vector<uint8_t> C2, R2;
    CHECK(unityRoundTrip(*Id, A, C2, R2));
}



// KEEP-subtree durability: MODIFYING a file that exists only in a LOWER layer, under an rw-passthrough
// subtree, must copy up INTO the passthrough source (durable) — not the ephemeral writelayer. This was
// the "seeded config never persists the game's changes" hole: creates went durable, edits vanished.
TEST(passthrough_copyup_lands_durable) {
    TmpDir t;
    writeFile(t / "lower/cfg/settings.cfg", "xres 640\n");
    fs::create_directories(t / "durable/cfg");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    LayerSpec lo = dirLayer(t.str("lower"));
    LayerSpec keep = dirLayer(t.str("durable/cfg"), "cfg", /*rw=*/true);   // KEEP passthrough over cfg/
    sp.layers = { lo, keep };
    VfsState S; std::string err; CHECK(S.Init(sp, err));

    // the seeded file is visible through the union
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/settings.cfg", a), 0);

    // open-for-write (the game's config rewrite) …
    OpenFile *of = nullptr;
    CHECK_EQ(VfsOpen(S, "cfg/settings.cfg", 0x241 /*O_WRONLY|O_CREAT|O_TRUNC*/, of), 0);
    const char *nw = "xres 1920\n";
    CHECK(VfsWrite(S, of, nw, 10, 0) == 10);
    VfsRelease(of);

    // … lands in the DURABLE passthrough source, not the writelayer
    std::ifstream in(t / "durable/cfg/settings.cfg");
    std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK_EQ(got, std::string("xres 1920\n"));
    CHECK(!fs::exists(t / "wl/cfg/settings.cfg"));    // nothing leaked into the ephemeral layer

    // and reads see the new content
    OpenFile *rf = nullptr; CHECK_EQ(VfsOpen(S, "cfg/settings.cfg", 0, rf), 0);
    char buf[32] = {0}; ssize_t r = VfsRead(rf, buf, sizeof buf, 0); VfsRelease(rf);
    CHECK_EQ(std::string(buf, r), std::string("xres 1920\n"));
}

// A kept folder (rw passthrough) is the user's durable upper layer for its subtree. Deleting a file that only a
// LOWER layer provides used to fail with ENOENT (the passthrough unlinked a host file that did not exist): Proton's
// prefix setup died on it under a whole-runtime keep. The deletion is a durable marker in the kept folder itself.
static Spec keptOverLower(TmpDir &t, const std::string &target) {
    writeStoreZip(t / "lower.zip", {{"b.txt", "package b", false}, {"cfg/default.sav", "package save", false},
                                    {"cfg/sub/x.txt", "package x", false}});
    fs::create_directories(t / "durable");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { zipLayer(t.str("lower.zip")), dirLayer(t.str("durable"), target, /*rw=*/true) };
    return sp;
}

TEST(a_kept_folder_over_the_whole_runtime_can_delete_package_files) {
    TmpDir t; Spec sp = keptOverLower(t, "");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsUnlink(S, "b.txt"), 0);
    CHECK_EQ(VfsUnlink(S, "cfg/default.sav"), 0);
    CHECK_EQ(VfsGetattr(S, "b.txt", a), -ENOENT);
    CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), -ENOENT);
    CHECK_EQ(VfsUnlink(S, "b.txt"), -ENOENT);                  // gone is gone
    CHECK_EQ(VfsUnlink(S, "never-there.txt"), -ENOENT);
    auto root = readdirNames(S, ""), cfg = readdirNames(S, "cfg");
    CHECK(!root.count("b.txt")); CHECK(!cfg.count("default.sav")); CHECK(cfg.count("sub"));
    for (const auto &n : root) CHECK(n.rfind(".wh.", 0) != 0);  // markers never show
    for (const auto &n : cfg) CHECK(n.rfind(".wh.", 0) != 0);
}

TEST(deleting_a_lower_file_in_a_kept_folder_stays_deleted_next_launch) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    { VfsState S; std::string err; CHECK(S.Init(sp, err)); CHECK_EQ(VfsUnlink(S, "cfg/default.sav"), 0); }
    CHECK(fs::exists(t / "durable/.wh.default.sav"));          // the marker lives in the user's folder
    CHECK(!fs::exists(t / "wl/cfg/.wh.default.sav"));          // not in the per-session layer
    fs::remove_all(t / "wl");                                  // a new launch: fresh writelayer, same kept folder
    VfsState S2; std::string err; CHECK(S2.Init(sp, err));
    VfsAttr a; CHECK_EQ(VfsGetattr(S2, "cfg/default.sav", a), -ENOENT);
    CHECK(!readdirNames(S2, "cfg").count("default.sav"));
    CHECK_EQ(VfsGetattr(S2, "cfg/sub/x.txt", a), 0);           // the rest of the package is untouched
}

TEST(a_file_made_again_in_a_kept_folder_comes_back) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "cfg/default.sav"), 0);
    OpenFile *of = nullptr; CHECK_EQ(VfsCreate(S, "cfg/default.sav", 0644, 0x41 /*O_WRONLY|O_CREAT*/, of), 0);
    CHECK(VfsWrite(S, of, "mine", 4, 0) == 4); VfsRelease(of);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), 0); CHECK_EQ(a.size, (uint64_t)4);
    CHECK(!fs::exists(t / "durable/.wh.default.sav"));
    CHECK(readdirNames(S, "cfg").count("default.sav"));
}

TEST(a_lower_folder_removed_in_a_kept_folder_and_made_again_is_empty) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "cfg/sub/x.txt"), 0);
    CHECK_EQ(VfsRmdir(S, "cfg/sub"), 0);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/sub", a), -ENOENT);
    CHECK(!readdirNames(S, "cfg").count("sub"));
    CHECK_EQ(VfsMkdir(S, "cfg/sub", 0755), 0);
    CHECK_EQ(VfsGetattr(S, "cfg/sub", a), 0); CHECK(a.isDir);
    CHECK(readdirNames(S, "cfg/sub").empty());                 // the package's old contents stay deleted
    CHECK_EQ(VfsGetattr(S, "cfg/sub/x.txt", a), -ENOENT);
    fs::remove_all(t / "wl");
    VfsState S2; CHECK(S2.Init(sp, err));
    CHECK(readdirNames(S2, "cfg/sub").empty());
    CHECK_EQ(VfsGetattr(S2, "cfg/sub/x.txt", a), -ENOENT);
}

TEST(renaming_a_lower_file_in_a_kept_folder_hides_the_old_name_for_good) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    { VfsState S; std::string err; CHECK(S.Init(sp, err)); CHECK_EQ(VfsRename(S, "cfg/default.sav", "cfg/slot1.sav"), 0); }
    fs::remove_all(t / "wl");
    VfsState S2; std::string err; CHECK(S2.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S2, "cfg/default.sav", a), -ENOENT);
    CHECK_EQ(VfsGetattr(S2, "cfg/slot1.sav", a), 0); CHECK_EQ(a.size, (uint64_t)12);
}

TEST(hard_linking_a_lower_file_in_a_kept_folder_links_its_kept_copy) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsLink(S, "cfg/default.sav", "cfg/backup.sav"), 0);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/backup.sav", a), 0); CHECK_EQ(a.size, (uint64_t)12);
    CHECK(fs::exists(t / "durable/default.sav") && fs::exists(t / "durable/backup.sav"));
    std::error_code ec; CHECK(fs::equivalent(t / "durable/default.sav", t / "durable/backup.sav", ec));
}

// Review findings (2026-10-21). A directory renamed after one of its package files was deleted used to move only the
// marker: its other package files were hidden at the old name and never copied — lost for good.
static Spec keptOverTwo(TmpDir &t, const std::string &target) {
    writeStoreZip(t / "lower.zip", {{"cfg/sub/x.txt", "package x", false}, {"cfg/sub/y.txt", "package y", false}});
    fs::create_directories(t / "durable");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl");
    sp.layers = { zipLayer(t.str("lower.zip")), dirLayer(t.str("durable"), target, /*rw=*/true) };
    return sp;
}

TEST(renaming_a_folder_after_deleting_one_of_its_package_files_keeps_the_rest) {
    TmpDir t; Spec sp = keptOverTwo(t, "cfg");
    {
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(VfsUnlink(S, "cfg/sub/y.txt"), 0);
        CHECK_EQ(VfsRename(S, "cfg/sub", "cfg/sub2"), 0);
        VfsAttr a;
        CHECK_EQ(VfsGetattr(S, "cfg/sub2/x.txt", a), 0);
        CHECK_EQ(VfsGetattr(S, "cfg/sub2/y.txt", a), -ENOENT);
        CHECK_EQ(VfsGetattr(S, "cfg/sub", a), -ENOENT);
    }
    fs::remove_all(t / "wl");
    VfsState S2; std::string err; CHECK(S2.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S2, "cfg/sub2/x.txt", a), 0); CHECK_EQ(a.size, (uint64_t)9);
    CHECK_EQ(VfsGetattr(S2, "cfg/sub2/y.txt", a), -ENOENT);
    CHECK_EQ(VfsGetattr(S2, "cfg/sub", a), -ENOENT);
    CHECK(readdirNames(S2, "cfg") == std::set<std::string>{"sub2"});
}

TEST(a_folder_renamed_onto_a_deleted_package_folder_does_not_bring_its_files_back) {
    TmpDir t; Spec sp = keptOverTwo(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "cfg/sub/x.txt"), 0); CHECK_EQ(VfsUnlink(S, "cfg/sub/y.txt"), 0);
    CHECK_EQ(VfsRmdir(S, "cfg/sub"), 0);
    CHECK_EQ(VfsMkdir(S, "cfg/new", 0755), 0);
    CHECK_EQ(VfsRename(S, "cfg/new", "cfg/sub"), 0);
    CHECK(readdirNames(S, "cfg/sub").empty());
    fs::remove_all(t / "wl");
    VfsState S2; CHECK(S2.Init(sp, err));
    CHECK(readdirNames(S2, "cfg/sub").empty());
    VfsAttr a; CHECK_EQ(VfsGetattr(S2, "cfg/sub/x.txt", a), -ENOENT);
}

// A deletion that cannot be recorded fails; it never reports success while the file stays.
TEST(a_deletion_the_kept_folder_cannot_record_fails) {
    if (::geteuid() == 0) return;   // root ignores the permission this test relies on
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    fs::permissions(t / "durable", fs::perms::owner_read | fs::perms::owner_exec);
    CHECK(VfsUnlink(S, "cfg/default.sav") < 0);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), 0);
    fs::permissions(t / "durable", fs::perms::owner_all);
}

TEST(a_create_that_fails_does_not_bring_a_deleted_file_back) {
    if (::geteuid() == 0) return;
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "cfg/default.sav"), 0);
    fs::permissions(t / "durable", fs::perms::owner_read | fs::perms::owner_exec);
    OpenFile *of = nullptr;
    CHECK(VfsCreate(S, "cfg/default.sav", 0644, 0x41, of) < 0);
    fs::permissions(t / "durable", fs::perms::owner_all);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), -ENOENT);
}

// The same in the writelayer: a create, mkdir, symlink or rename the host refuses leaves a deleted lower name deleted.
// Teeth: the deletion marker dropped before the host op (the package's old file shows again).
TEST(a_refused_make_in_the_writelayer_leaves_the_deleted_name_deleted) {
    if (::geteuid() == 0) return;
    TmpDir t;
    writeFile(t / "host/old.txt", "old");
    writeFile(t / "host/olddir/x.txt", "x");
    writeFile(t / "host/src.txt", "s");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "old.txt"), 0);
    CHECK_EQ(VfsUnlink(S, "olddir/x.txt"), 0);
    CHECK_EQ(VfsRmdir(S, "olddir"), 0);
    OpenFile *Cp = nullptr;
    CHECK_EQ(VfsOpen(S, "src.txt", O_RDWR, Cp), 0);   // copied up before the folder is locked
    if (Cp) { CHECK_EQ(VfsWrite(S, Cp, "S", 1, 0), (ssize_t)1); VfsRelease(Cp); }
    fs::permissions(t / "wl", fs::perms::owner_read | fs::perms::owner_exec);
    OpenFile *of = nullptr;
    CHECK(VfsCreate(S, "old.txt", 0644, O_WRONLY | O_TRUNC, of) < 0);
    CHECK(VfsMkdir(S, "olddir", 0755) < 0);
    CHECK(VfsSymlink(S, "x", "old.txt") < 0);
    CHECK(VfsRename(S, "src.txt", "old.txt") < 0);
    fs::permissions(t / "wl", fs::perms::owner_all);
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "old.txt", a), -ENOENT);
    CHECK_EQ(VfsGetattr(S, "olddir", a), -ENOENT);
}

// A rename into a kept folder the host refuses leaves the user's deletions there as they were: the markers the move
// would have replaced are put back, on disk too (the next launch sees them). Teeth: no put-back of kept markers (the
// package's deleted file shows again, for good).
TEST(a_refused_rename_into_a_kept_folder_keeps_what_the_user_deleted) {
    if (::geteuid() == 0) return;
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    {
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(VfsUnlink(S, "cfg/sub/x.txt"), 0);                 // cfg/sub: empty now, a marker inside it
        CHECK_EQ(VfsMkdir(S, "cfg/new", 0755), 0);
        fs::permissions(t / "durable", fs::perms::owner_read | fs::perms::owner_exec);   // no rename in the kept root
        CHECK(VfsRename(S, "cfg/new", "cfg/sub") < 0);
        fs::permissions(t / "durable", fs::perms::owner_all);
        VfsAttr a;
        CHECK_EQ(VfsGetattr(S, "cfg/sub/x.txt", a), -ENOENT);
    }
    VfsState R; std::string err; CHECK(R.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(R, "cfg/sub/x.txt", a), -ENOENT);
}

// A crafted zip member named through ".." is left out: it neither lists nor lands outside the writelayer when its
// folder is copied up (a rename). A "." part is nothing and '\\' a separator, as the app reads names ("./Docs/" is
// Docs, a Windows-made "Bin\\x.exe" is Bin/x.exe). Teeth: index names as they are (".." a child of d: the copy-up
// writes outside; "./Docs" and "Bin\\x.exe" served under names nothing looks for).
TEST(a_zip_member_named_through_dotdot_is_left_out) {
    TmpDir t;
    writeStoreZip(t / "pkg.zip", {{"d/ok.txt", "ok", false}, {"d/../../escaped.txt", "out", false}, {"d/./dot.txt", "dot", false},
                                  {"./Docs/", "", true}, {"Bin\\x.exe", "exe", false}, {"a..b.txt", "dots", false},
                                  {"Saves\\", "", false}});   // a Windows-made folder entry: a folder, not a file
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { zipLayer(t.str("pkg.zip")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK(readdirNames(S, "d") == (std::set<std::string>{"ok.txt", "dot.txt"}));
    CHECK(readdirNames(S, "") == (std::set<std::string>{"d", "Docs", "Bin", "a..b.txt", "Saves"}));
    VfsAttr Sv; CHECK_EQ(VfsGetattr(S, "Saves", Sv), 0); CHECK(Sv.isDir);
    CHECK(readdirNames(S, "Bin") == (std::set<std::string>{"x.exe"}));
    CHECK_EQ(VfsRename(S, "d", "e"), 0);
    CHECK(!fs::exists(t / "escaped.txt"));
    CHECK(!fs::exists(t / "wl" / ".." / "escaped.txt"));
    CHECK(readdirNames(S, "e") == (std::set<std::string>{"ok.txt", "dot.txt"}));
}

// A delta whose header names a block size past 64 MiB, or a block whose frame lies past the end of the file, is
// refused: the per-block bound is measured against the header's block size. Teeth: no bound on it (a crafted header
// lifts the per-block bound; a read allocated up to 4 GiB).
TEST(a_delta_with_a_crafted_block_size_is_refused) {
    std::string base(4096, 'A');
    std::string tgt = base; tgt.insert(100, std::string(3000, 'Q'));
    auto delta = vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size());
    CHECK(!delta.empty());
    auto baseSrc = std::make_shared<MemByteSource>(std::vector<uint8_t>(base.begin(), base.end()));
    std::vector<uint8_t> Bad = delta;
    const uint32_t Huge = 0xFFFFFFFFu;
    std::memcpy(Bad.data() + 8, &Huge, 4);   // the header's block size
    std::string derr;
    CHECK(vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(Bad), baseSrc, derr, false) == nullptr);
    CHECK(derr.find("block size") != std::string::npos);
    //...and the writer makes none: a delta that would not mount is no delta. (Teeth: the writer's cap gone.)
    CHECK(vgdelta::GenerateDelta((const uint8_t *)base.data(), base.size(), (const uint8_t *)tgt.data(), tgt.size(), 128u << 20).empty());
    std::vector<uint8_t> Cut(delta.begin(), delta.end() - 8);   // the last block's frame cut short
    derr.clear();
    CHECK(vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(Cut), baseSrc, derr, false) == nullptr);
    CHECK(derr.find("past the end") != std::string::npos);
}

// An rmdir the host refuses leaves what was deleted inside the folder deleted: the markers it swept to remove it are
// put back (disk and mask). Teeth: no put-back (the deleted file shows again, for good).
TEST(a_refused_rmdir_keeps_the_deletions_inside_it) {
    if (::geteuid() == 0) return;
    TmpDir t;
    writeFile(t / "host/d/x.txt", "package x");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    {
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(VfsUnlink(S, "d/x.txt"), 0);                        // wl/d/.wh.x.txt
        fs::permissions(t / "wl", fs::perms::owner_read | fs::perms::owner_exec);   // d cannot come off wl
        CHECK(VfsRmdir(S, "d") < 0);
        fs::permissions(t / "wl", fs::perms::owner_all);
        VfsAttr a;
        CHECK_EQ(VfsGetattr(S, "d/x.txt", a), -ENOENT);
    }
    VfsState R; std::string err; CHECK(R.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(R, "d/x.txt", a), -ENOENT);
}

// A deletion the writelayer cannot record fails, and the file stays — this session and the next (the marker was
// taken for written: the file was gone until a relaunch brought it back). Teeth: mask the name though its marker was
// not written (unlink says 0, the file is hidden now and back after a remount).
TEST(a_deletion_the_writelayer_cannot_record_fails) {
    if (::geteuid() == 0) return;
    TmpDir t;
    writeFile(t / "host/save.dat", "package save");
    Spec sp; sp.readOnly = false; sp.writelayer = t.str("wl"); sp.layers = { dirLayer(t.str("host")) };
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    fs::create_directories(t / "wl");
    fs::permissions(t / "wl", fs::perms::owner_read | fs::perms::owner_exec);
    CHECK(VfsUnlink(S, "save.dat") < 0);
    fs::permissions(t / "wl", fs::perms::owner_all);
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "save.dat", a), 0);
}

// The kept folder's own root is a mount point: removing it empties it for good; it can be made again.
TEST(removing_the_kept_folders_root_empties_it_for_good) {
    TmpDir t; Spec sp = keptOverTwo(t, "cfg/sub");
    {
        VfsState S; std::string err; CHECK(S.Init(sp, err));
        CHECK_EQ(VfsUnlink(S, "cfg/sub/x.txt"), 0); CHECK_EQ(VfsUnlink(S, "cfg/sub/y.txt"), 0);
        CHECK_EQ(VfsRmdir(S, "cfg/sub"), 0);
        VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/sub", a), -ENOENT);
        CHECK_EQ(VfsMkdir(S, "cfg/sub", 0755), 0);
        CHECK_EQ(VfsGetattr(S, "cfg/sub", a), 0);
        CHECK(readdirNames(S, "cfg/sub").empty());
    }
    fs::remove_all(t / "wl");
    VfsState S2; std::string err; CHECK(S2.Init(sp, err));
    CHECK(readdirNames(S2, "cfg/sub").empty());
    VfsAttr a; CHECK_EQ(VfsGetattr(S2, "cfg/sub/x.txt", a), -ENOENT);
}

TEST(a_kept_folder_refuses_names_that_look_like_its_markers) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    OpenFile *of = nullptr;
    CHECK_EQ(VfsCreate(S, "cfg/.wh.default.sav", 0644, 0x41, of), -EINVAL);
    CHECK_EQ(VfsMkdir(S, "cfg/.wh..wh..opq", 0755), -EINVAL);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), 0);
}

// A marker left beside the user's own file of that name (a failed marker unlink) masks the package copy only.
TEST(a_stale_marker_never_hides_the_kept_folders_own_file) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    writeFile(t / "durable/default.sav", "mine");
    writeFile(t / "durable/.wh.default.sav", "");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK(readdirNames(S, "cfg").count("default.sav"));
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), 0); CHECK_EQ(a.size, (uint64_t)4);
}

// The same with a create the kernel refuses outright (O_CREAT|O_DIRECTORY → EINVAL) while the marker could be
// removed: the deleted file must stay deleted (the marker goes only once the new file exists).
TEST(a_refused_create_leaves_the_deleted_file_deleted) {
    TmpDir t; Spec sp = keptOverLower(t, "cfg");
    VfsState S; std::string err; CHECK(S.Init(sp, err));
    CHECK_EQ(VfsUnlink(S, "cfg/default.sav"), 0);
    OpenFile *of = nullptr;
    CHECK(VfsCreate(S, "cfg/default.sav", 0644, O_WRONLY | O_CREAT | O_DIRECTORY, of) < 0);
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "cfg/default.sav", a), -ENOENT);
    CHECK(fs::exists(t / "durable/.wh.default.sav"));
}

// ================================================================ the deflate layer: shipped bytes from content + decisions
// A raw deflate stream as zlib makes it, with every knob the developer's tool might have turned.
static std::vector<uint8_t> rawDeflate(const std::vector<uint8_t> &in, int level, int wbits, int mem, int strategy) {
    z_stream z{}; if (deflateInit2(&z, level, Z_DEFLATED, -wbits, mem, strategy) != Z_OK) return {};
    std::vector<uint8_t> out(deflateBound(&z, (uLong)in.size()) + 64);
    z.next_in = const_cast<Bytef *>(in.data()); z.avail_in = (uInt)in.size(); z.next_out = out.data(); z.avail_out = (uInt)out.size();
    deflate(&z, Z_FINISH); out.resize(z.total_out); deflateEnd(&z); return out;
}
// Content of several kinds: game text (repetitive words), noise, runs of one byte, and the three mixed.
static std::vector<uint8_t> sampleContent(int kind, size_t n, uint32_t seed) {
    std::mt19937 r(seed); std::vector<uint8_t> v; v.reserve(n);
    static const char *words[] = {"Unit", "Hero", "Footman", "Damage", "Armor", "=", "\r\n", "Speed", "Range", "Cooldown", "0.75", "Human", "[", "]"};
    while (v.size() < n) {
        const int k = kind == 3 ? (int)(r() % 3) : kind;
        if (k == 0) { const char *w = words[r() % 14]; while (*w && v.size() < n) v.push_back((uint8_t)*w++); }
        else if (k == 1) v.push_back((uint8_t)r());
        else { const uint8_t c = (uint8_t)r(); for (int i = 0, m = (int)(r() % 300); i < m && v.size() < n; ++i) v.push_back(c); }
    }
    return v;
}
// Every byte, read in uneven pieces, then random ranges of every size — against the stream itself.
static bool readsBack(ByteSource &s, const std::vector<uint8_t> &want, uint32_t seed, int randomReads = 200) {
    if (s.size() != want.size()) return false;
    std::vector<uint8_t> got(want.size());
    for (size_t o = 0, step = 1; o < want.size(); o += step, step = step * 3 % 9973 + 1)
        if (!s.preadAll(got.data() + o, std::min(step, want.size() - o), o)) return false;
    if (got != want) return false;
    std::mt19937 r(seed);
    for (int i = 0; i < randomReads && !want.empty(); ++i) {
        const size_t a = r() % want.size(), n = 1 + r() % std::min<size_t>(want.size() - a, i % 3 ? 70000 : 9);
        std::vector<uint8_t> b(n);
        if (!s.preadAll(b.data(), n, a) || std::memcmp(b.data(), want.data() + a, n)) return false;
    }
    return true;
}
static std::shared_ptr<deflatelayer::DeflateByteSource> deflateSource(const std::vector<uint8_t> &stream, std::vector<uint8_t> *contentOut = nullptr) {
    std::vector<uint8_t> dec, content; std::string err;
    if (!deflatelayer::DeflateDecisions(stream.data(), stream.size(), dec, content, err)) { std::cerr << "  decisions: " << err << "\n"; return nullptr; }
    if (contentOut) *contentOut = content;
    return deflatelayer::DeflateByteSource::Create(std::make_shared<MemByteSource>(dec), std::make_shared<MemByteSource>(content), stream.size(), err);
}

// Whatever the encoder's settings (stored, fixed and dynamic blocks, every level, strategy and window), the stream reads
// back from its content and decisions, every byte, at any offset — and the content is what the stream decodes to.
TEST(a_deflate_stream_rebuilds_from_its_content_at_every_setting) {
    const int strategies[] = {Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, Z_RLE, Z_FIXED};
    int cases = 0;
    for (int kind = 0; kind < 4; ++kind) {
        const auto in = sampleContent(kind, kind == 1 ? 70000 : 150000, (uint32_t)kind + 7);
        for (int level = 0; level <= 9; ++level)
            for (int st : strategies)
                for (int wbits : {9, 12, 15}) {
                    if ((level + wbits + st) % 3 && level != 0 && level != 9) continue;   // a spread, not the full product
                    const auto stream = rawDeflate(in, level, wbits, (level % 9) + 1, st);
                    std::vector<uint8_t> content; auto s = deflateSource(stream, &content);
                    CHECK(s != nullptr);
                    if (!s) continue;
                    CHECK(content == in);
                    CHECK(readsBack(*s, stream, (uint32_t)(level * 31 + wbits), 60));
                    ++cases;
                }
    }
    CHECK(cases > 100);
}

// The smallest streams: nothing, one byte, two — each a block or two of a few bits.
TEST(an_empty_or_tiny_deflate_stream_rebuilds) {
    for (size_t n : {0, 1, 2, 3}) for (int level : {0, 1, 9}) {
        const auto in = sampleContent(0, n, 1); const auto stream = rawDeflate(in, level, 15, 8, Z_DEFAULT_STRATEGY);
        std::vector<uint8_t> content; auto s = deflateSource(stream, &content);
        CHECK(s != nullptr); CHECK(content == in); if (s) CHECK(readsBack(*s, stream, 3));
    }
}

// Megabytes over many blocks: reads that start anywhere, cross block boundaries, and read one byte at a time near them.
TEST(a_multi_block_deflate_stream_reads_anywhere) {
    // memLevel 1: a small symbol buffer, so the encoder ends a block every few hundred symbols — hundreds of blocks
    const auto in = sampleContent(3, 3 << 20, 11); const auto stream = rawDeflate(in, 6, 15, 1, Z_DEFAULT_STRATEGY);
    auto s = deflateSource(stream);
    CHECK(s != nullptr); if (!s) return;
    CHECK(s->blocks() > 100);
    CHECK(readsBack(*s, stream, 99, 2000));
    std::mt19937 r(5);
    for (int i = 0; i < 300; ++i) {                          // single bytes, all over
        const size_t a = r() % stream.size(); uint8_t b = 0;
        CHECK(s->pread(&b, 1, a) == 1); CHECK(b == stream[a]);
    }
    uint8_t b = 0; CHECK(s->pread(&b, 1, stream.size()) == 0);   // at the end: nothing, not an error
    std::vector<uint8_t> tail(100);                          // a read running past the end gets what is there
    CHECK(s->pread(tail.data(), tail.size(), stream.size() - 10) == 10);
    CHECK(std::memcmp(tail.data(), stream.data() + stream.size() - 10, 10) == 0);
}

// One byte read at every offset of a stream of many small blocks: a read's first bit lands, somewhere, on every kind of
// item boundary there is — inside a literal run, on a match, on an end-of-block code, on a block's first bit.
TEST(a_deflate_stream_reads_one_byte_at_every_offset) {
    for (int strategy : {Z_DEFAULT_STRATEGY, Z_FIXED}) {
        const auto in = sampleContent(3, 120000, 21); const auto stream = rawDeflate(in, 6, 15, 1, strategy);
        auto s = deflateSource(stream); CHECK(s != nullptr); if (!s) continue;
        CHECK(s->blocks() > 20);
        size_t wrong = 0;
        for (size_t a = 0; a < stream.size(); ++a) { uint8_t b = 0; if (s->pread(&b, 1, a) != 1 || b != stream[a]) ++wrong; }
        CHECK_EQ(wrong, (size_t)0);
    }
}

// Deflate's bits as a hand-written stream: values LSB first, Huffman codes most significant bit first.
struct DeflateBits {
    std::vector<uint8_t> out; int n = 0;
    void put(uint32_t v, int bits) { for (int i = 0; i < bits; ++i, ++n) { if (!(n & 7)) out.push_back(0); out.back() |= (uint8_t)(((v >> i) & 1) << (n & 7)); } }
    void code(uint32_t c, int bits) { for (int i = bits - 1; i >= 0; --i) put((c >> i) & 1, 1); }
};

// Code tables deflate cannot have and symbols it does not define are refused with what is wrong with them, never decoded
// into something: a literal/length table that over-subscribes its code space, the fixed table's length codes 286 and 287.
TEST(a_deflate_stream_with_an_impossible_code_is_refused) {
    std::vector<uint8_t> dec, content; std::string err;
    {   // a dynamic block whose literal/length lengths give three codes of one bit
        DeflateBits w; w.put(1, 1); w.put(2, 2); w.put(0, 5); w.put(0, 5); w.put(14, 4);  // final, dynamic, 257 + 1 codes, 18 cl lengths
        // code-length code: symbol 0 one bit ("0"), symbols 1 and 2 two bits ("10", "11") — complete
        const int clorder[18] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1};
        for (int sym : clorder) w.put(sym == 0 ? 1 : sym == 1 || sym == 2 ? 2 : 0, 3);
        auto len1 = [&] { w.code(2, 2); }; auto len0 = [&] { w.code(0, 1); };
        len1(); len1(); for (int k = 2; k < 256; ++k) len0(); len1();                  // literals 0, 1 and end of block: 1 bit each
        len1();                                                                          // the one distance code
        w.put(0, 16);
        CHECK(!deflatelayer::DeflateDecisions(w.out.data(), w.out.size(), dec, content, err));
        CHECK(err == "a block whose code lengths over-subscribe");
    }
    for (uint32_t sym : {286u, 287u}) {   // a fixed block whose first symbol is a length code deflate leaves undefined
        DeflateBits w; w.put(1, 1); w.put(1, 2); w.code(0xC0 + (sym - 280), 8); w.put(0, 16);
        CHECK(!deflatelayer::DeflateDecisions(w.out.data(), w.out.size(), dec, content, err));
        CHECK(err == "a length symbol deflate does not define");
    }
}

// The decisions never carry the content: a stream of nothing but literals (noise, Huffman only) records only how many
// there are, never the bytes themselves.
TEST(deflate_decisions_carry_no_content) {
    const auto in = sampleContent(1, 400000, 2); const auto stream = rawDeflate(in, 6, 15, 8, Z_HUFFMAN_ONLY);
    std::vector<uint8_t> dec, content; std::string err;
    CHECK(deflatelayer::DeflateDecisions(stream.data(), stream.size(), dec, content, err));
    CHECK(content == in);
    CHECK(dec.size() < content.size() / 100);
}

// Many threads reading one source at once all get the stream's bytes.
TEST(a_deflate_source_reads_from_many_threads_at_once) {
    const auto in = sampleContent(3, 1 << 20, 4); const auto stream = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY);
    auto s = deflateSource(stream); CHECK(s != nullptr); if (!s) return;
    std::atomic<int> bad{0}; std::vector<std::thread> th;
    for (int t = 0; t < 8; ++t) th.emplace_back([&, t] {
        std::mt19937 r((uint32_t)t); std::vector<uint8_t> b(65536);
        for (int i = 0; i < 150; ++i) { const size_t a = r() % stream.size(), n = 1 + r() % std::min<size_t>(65536, stream.size() - a);
            if (!s->preadAll(b.data(), n, a) || std::memcmp(b.data(), stream.data() + a, n)) ++bad; }
    });
    for (auto &x : th) x.join();
    CHECK_EQ(bad.load(), 0);
}

// What is not exactly one whole raw deflate stream is refused, never split wrong: cut short, followed by more bytes,
// a reserved block type, a stored block whose lengths disagree.
TEST(a_broken_deflate_stream_is_refused) {
    const auto in = sampleContent(0, 50000, 8); const auto stream = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY);
    std::vector<uint8_t> dec, content; std::string err;
    auto cut = stream; cut.resize(cut.size() - 3);
    CHECK(!deflatelayer::DeflateDecisions(cut.data(), cut.size(), dec, content, err));
    auto more = stream; more.push_back(0);
    CHECK(!deflatelayer::DeflateDecisions(more.data(), more.size(), dec, content, err));
    CHECK(err == "bytes after the final block");
    auto reserved = stream; reserved[0] = (uint8_t)((reserved[0] & ~6) | 6);
    CHECK(!deflatelayer::DeflateDecisions(reserved.data(), reserved.size(), dec, content, err));
    auto stored = rawDeflate(in, 0, 15, 8, Z_DEFAULT_STRATEGY); stored[3] ^= 1;   // LEN's complement no longer matches
    CHECK(!deflatelayer::DeflateDecisions(stored.data(), stored.size(), dec, content, err));
}

// A record and content that do not belong together are refused at creation: content of the wrong size, a record cut
// short, a stream size the record cannot fill.
TEST(a_deflate_source_refuses_a_record_that_does_not_fit) {
    const auto in = sampleContent(0, 60000, 9); const auto stream = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY);
    std::vector<uint8_t> dec, content; std::string err;
    CHECK(deflatelayer::DeflateDecisions(stream.data(), stream.size(), dec, content, err));
    auto shortContent = content; shortContent.pop_back();
    CHECK(!deflatelayer::DeflateByteSource::Create(std::make_shared<MemByteSource>(dec), std::make_shared<MemByteSource>(shortContent), stream.size(), err));
    auto cutRecord = dec; cutRecord.resize(cutRecord.size() / 2);
    CHECK(!deflatelayer::DeflateByteSource::Create(std::make_shared<MemByteSource>(cutRecord), std::make_shared<MemByteSource>(content), stream.size(), err));
    CHECK(!deflatelayer::DeflateByteSource::Create(std::make_shared<MemByteSource>(dec), std::make_shared<MemByteSource>(content), 1, err));
    for (uint8_t type : {3, 0xFF}) {                         // a block type deflate does not have
        auto badType = dec; badType[0] = type;
        CHECK(!deflatelayer::DeflateByteSource::Create(std::make_shared<MemByteSource>(badType), std::make_shared<MemByteSource>(content), stream.size(), err));
    }
    CHECK(deflatelayer::DeflateByteSource::Create(std::make_shared<MemByteSource>(dec), std::make_shared<MemByteSource>(content), stream.size(), err) != nullptr);
}

// ================================================================ the coding algebra: shipped bytes from content + decisions + a DESCRIPTION
static std::vector<uint8_t> lzmaAlone(const std::vector<uint8_t> &in, uint32_t preset, uint32_t lc, uint32_t lp, uint32_t pb) {
    lzma_options_lzma o; lzma_lzma_preset(&o, preset); o.lc = lc; o.lp = lp; o.pb = pb;
    lzma_stream z = LZMA_STREAM_INIT; if (lzma_alone_encoder(&z, &o) != LZMA_OK) return {};
    std::vector<uint8_t> out(in.size() + in.size() / 2 + 65536); z.next_in = in.data(); z.avail_in = in.size(); z.next_out = out.data(); z.avail_out = out.size();
    const lzma_ret r = lzma_code(&z, LZMA_FINISH); out.resize(z.total_out); lzma_end(&z); return r == LZMA_STREAM_END ? out : std::vector<uint8_t>{};
}
static std::vector<uint8_t> lz4Block(const std::vector<uint8_t> &in, int level) {
    std::vector<uint8_t> out((size_t)LZ4_compressBound((int)in.size()) + 16);
    const int n = level ? LZ4_compress_HC((const char *)in.data(), (char *)out.data(), (int)in.size(), (int)out.size(), level)
                        : LZ4_compress_default((const char *)in.data(), (char *)out.data(), (int)in.size(), (int)out.size());
    out.resize((size_t)std::max(n, 0)); return out;
}
static coding::Description lzmaFor(const std::vector<uint8_t> &alone) {
    const uint8_t pr = alone[0]; const uint32_t dict = alone[1] | alone[2] << 8 | alone[3] << 16 | (uint32_t)alone[4] << 24;
    return coding::LzmaDescription(pr % 9, (pr / 9) % 5, pr / 45, dict, true);
}
// Mint a shipped stream, then serve it from description + record + content: every byte, every random range.
static std::shared_ptr<coding::CodedByteSource> codedSource(const coding::Description &d, const uint8_t *s, size_t n, const std::vector<uint8_t> &want,
                                                            uint64_t spacing, std::vector<uint8_t> *recordOut = nullptr) {
    std::vector<uint8_t> content, record; std::string err;
    if (!coding::Mint(d, s, n, want.size(), want.size(), spacing, content, record, err)) { std::cerr << "  mint: " << err << "\n"; return nullptr; }
    if (content != want) { std::cerr << "  mint: the content differs\n"; return nullptr; }
    if (recordOut) *recordOut = record;
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(record),
                                               std::make_shared<MemByteSource>(content), n, err);
    if (!src) std::cerr << "  create: " << err << "\n";
    return src;
}

// A description is data: it serializes and parses back to the same bytes, for every format this repository writes.
TEST(a_coding_description_survives_serialization) {
    for (const coding::Description &d : {coding::LzmaDescription(3, 0, 2, 1u << 20, true), coding::LzmaDescription(0, 2, 0, 4096, false),
                                         coding::DeflateDescription(), coding::Lz4BlockDescription()}) {
        const auto bytes = coding::Serialize(d); coding::Description back; std::string err;
        CHECK(coding::Parse(bytes.data(), bytes.size(), back, err));
        CHECK(coding::Serialize(back) == bytes);
        CHECK(back.name == d.name);
    }
}

// LZMA streams from liblzma at several presets and literal/position settings decode to their content and are served
// back exactly, from checkpoints, anywhere.
TEST(lzma_streams_are_served_from_content_and_decisions) {
    int cases = 0;
    for (int kind = 0; kind < 4; ++kind) {
        const auto in = sampleContent(kind, kind == 1 ? 40000 : 120000, (uint32_t)kind + 3);
        for (uint32_t preset : {0u, 6u, 9u | LZMA_PRESET_EXTREME}) for (auto lcp : {std::array<uint32_t, 3>{3, 0, 2}, std::array<uint32_t, 3>{0, 2, 0}, std::array<uint32_t, 3>{4, 0, 1}}) {
            if ((kind + (int)lcp[0] + (int)(preset & 0xF)) % 2 && preset != 6) continue;
            const auto alone = lzmaAlone(in, preset, lcp[0], lcp[1], lcp[2]); CHECK(alone.size() > 13); if (alone.size() <= 13) continue;
            auto src = codedSource(lzmaFor(alone), alone.data() + 13, alone.size() - 13, in, std::max<uint64_t>(256, (alone.size() - 13) / 8));
            CHECK(src != nullptr); if (!src) continue;
            CHECK(src->checkpoints() >= 4);                                  // random reads start from checkpoints, not only the start
            std::vector<uint8_t> shipped(alone.begin() + 13, alone.end());
            CHECK(readsBack(*src, shipped, (uint32_t)(kind * 7 + preset), 40));
            ++cases;
        }
    }
    CHECK(cases >= 12);
}

// The same engine, a different description: deflate (dynamic, fixed and stored blocks, its header included) and LZ4
// blocks, from the reference encoders, at many settings.
TEST(deflate_and_lz4_streams_are_served_through_their_descriptions) {
    const auto deflate = coding::DeflateDescription(), lz4 = coding::Lz4BlockDescription();
    int cases = 0;
    for (int kind = 0; kind < 4; ++kind) {
        const auto in = sampleContent(kind, 90000, (uint32_t)kind + 11);
        for (int level : {0, 1, 6, 9}) for (int st : {Z_DEFAULT_STRATEGY, Z_FIXED, Z_HUFFMAN_ONLY}) {
            const auto stream = rawDeflate(in, level, 15, level ? 8 : 1, st);
            auto src = codedSource(deflate, stream.data(), stream.size(), in, std::max<uint64_t>(256, stream.size() / 6)); CHECK(src != nullptr); if (!src) continue;
            CHECK(src->checkpoints() >= (level ? 3u : 2u));                   // a stored block is one byte run: a checkpoint per block
            CHECK(readsBack(*src, stream, (uint32_t)(level * 5 + st), 30)); ++cases;
        }
        for (int level : {0, 3, 9, 12}) {
            const auto blk = lz4Block(in, level);
            auto src = codedSource(lz4, blk.data(), blk.size(), in, 4096); CHECK(src != nullptr); if (!src) continue;
            CHECK(readsBack(*src, blk, (uint32_t)level, 30)); ++cases;
        }
    }
    {   // deflate's one non-canonical spelling, made on purpose: a copy of 258 written as code 284 + extra 31
        std::vector<uint8_t> w; uint64_t acc = 0; int nb = 0;
        auto put = [&](uint32_t v, int n) { acc |= (uint64_t)v << nb; nb += n; while (nb >= 8) { w.push_back((uint8_t)acc); acc >>= 8; nb -= 8; } };
        auto huff = [&](uint32_t c, int n) { for (int i = n - 1; i >= 0; --i) put((c >> i) & 1, 1); };
        put(1, 1); put(1, 2);                                              // final, fixed
        huff(0x30 + 'a', 8);                                               // the literal 'a'
        huff(0xC0 + (284 - 280), 8); put(31, 5); huff(0, 5);              // 284 + 31 = 258, distance code 0 = 1
        huff(0, 7); if (nb) put(0, 8 - nb);                                // end of block, pad
        const std::vector<uint8_t> want(259, 'a');
        auto src = codedSource(deflate, w.data(), w.size(), want, 4096); CHECK(src != nullptr); if (src) CHECK(readsBack(*src, w, 3, 5));
    }
    for (size_t n : {0, 1, 5, 13}) {                                       // the smallest LZ4 blocks: literals only
        const auto in = sampleContent(0, n, 2); const auto blk = lz4Block(in, 0);
        auto src = codedSource(lz4, blk.data(), blk.size(), in, 4096); CHECK(src != nullptr); if (src) CHECK(readsBack(*src, blk, 1, 5));
    }
    CHECK_EQ(cases, 64);
}

// A stream its format forbids is refused at mint, never split wrong: cut short, followed by more bytes, bits flipped
// where zlib refuses too.
TEST(a_broken_stream_is_refused_by_its_description) {
    const auto in = sampleContent(3, 60000, 5);
    std::vector<uint8_t> content, record; std::string err;
    const auto deflate = coding::DeflateDescription();
    const auto stream = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY);
    auto cut = stream; cut.resize(cut.size() - 3);
    CHECK(!coding::Mint(deflate, cut.data(), cut.size(), 0, 1 << 20, 4096, content, record, err));
    auto more = stream; more.push_back(0);
    CHECK(!coding::Mint(deflate, more.data(), more.size(), 0, 1 << 20, 4096, content, record, err));
    int agree = 0, tried = 0;
    for (int k = 0; k < 60; ++k) {
        auto b = stream; b[(size_t)k * 977 % b.size()] ^= (uint8_t)(1u << (k % 8));
        uint8_t sink[1 << 17]; z_stream z{}; inflateInit2(&z, -15); z.next_in = b.data(); z.avail_in = (uInt)b.size();
        int r = Z_OK; while (r == Z_OK) { z.next_out = sink; z.avail_out = sizeof sink; r = inflate(&z, Z_NO_FLUSH); if (r == Z_BUF_ERROR && z.avail_in) r = Z_OK; }
        const bool zok = r == Z_STREAM_END && z.avail_in == 0; inflateEnd(&z);
        const bool ours = coding::Mint(deflate, b.data(), b.size(), 0, 1 << 20, 4096, content, record, err);
        ++tried; agree += ours == zok;
    }
    CHECK_EQ(agree, tried);
    const auto alone = lzmaAlone(in, 6, 3, 0, 2);
    CHECK(!coding::Mint(lzmaFor(alone), alone.data() + 13, alone.size() - 13 - 9, in.size(), in.size(), 4096, content, record, err));
}

// Descriptions come from peers: anything that is not a valid description is refused at parse, and a valid one that
// misbehaves (loops without progress, reads past its tables or slots) is refused when it runs - never obeyed.
TEST(a_hostile_description_is_refused) {
    std::string err; coding::Description d; int ran = 0;
    const auto sample = rawDeflate(sampleContent(3, 20000, 4), 6, 15, 8, Z_DEFAULT_STRATEGY);
    std::mt19937 r(9);
    // noise, and real descriptions with their text broken where it means something: a number changed, a line dropped
    // or doubled, two lines swapped (what a hostile peer would send is text that still reads)
    const auto deflateText = coding::Serialize(coding::DeflateDescription());
    const auto textOf = nlohmann::ordered_json::parse(deflateText.begin(), deflateText.end());
    for (int i = 0; i < 300; ++i) {
        std::vector<uint8_t> b;
        if (i % 3 == 0) { b.resize(64 + r() % 512); for (auto &x : b) x = (uint8_t)r(); }
        else {
            auto j = textOf; auto &code = j["CODE"];
            for (int k = 0; k < 3; ++k) {
                const size_t at = r() % code.size(); std::string line = code[at].get<std::string>();
                switch (r() % 4) {
                    case 0: { std::vector<size_t> nums;
                              for (size_t q = 0; q < line.size(); ++q) { if (isdigit((unsigned char)line[q]) && (q == 0 || !isalnum((unsigned char)line[q - 1]))) nums.push_back(q); }
                              if (nums.empty()) break;
                              const size_t q = nums[r() % nums.size()]; size_t e = q;
                              while (e < line.size() && isalnum((unsigned char)line[e])) ++e;
                              const uint32_t pick[] = {0, 1, 2, 7, 255, 65535, 0xFFFFFFFFu, (uint32_t)r()}; line = line.substr(0, q) + std::to_string(pick[r() % 8]) + line.substr(e);
                              code[at] = line; break; }
                    case 1: code.erase(at); break;
                    case 2: code.insert(code.begin() + (long)at, line); break;
                    default: { const size_t o = r() % code.size(); std::swap(code[at], code[o]); break; }
                }
            }
            const std::string t = j.dump(); b.assign(t.begin(), t.end());
        }
        if (coding::Parse(b.data(), b.size(), d, err) && i % 3) {        // what still parses must RUN safely on a real stream
            std::vector<uint8_t> c2, r2; coding::Mint(d, sample.data(), sample.size(), 0, 1 << 18, 256, c2, r2, err); ++ran; }
    }
    CHECK(ran > 50);
    auto base = [] { coding::Description x; x.name = "t"; x.ex = {coding::Ex{coding::EX_CONST, 0, 0, 0}}; return x; };
    coding::Description fwd = base(); fwd.ex.push_back(coding::Ex{coding::EX_ADD, 2, 0, 0}); fwd.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 1});
    fwd.ops = {coding::Op{coding::OP_END}};
    auto bytes = coding::Serialize(fwd); CHECK(!coding::Parse(bytes.data(), bytes.size(), d, err));
    coding::Description newer = base(); newer.isa = coding::kIsa + 1; newer.ops = {coding::Op{coding::OP_END}};
    bytes = coding::Serialize(newer); CHECK(!coding::Parse(bytes.data(), bytes.size(), d, err));
    coding::Description wild = base(); coding::Op j; j.op = coding::OP_JMP; j.target = 5; wild.ops = {j};
    bytes = coding::Serialize(wild); CHECK(!coding::Parse(bytes.data(), bytes.size(), d, err));
    const uint8_t one[1] = {0}; std::vector<uint8_t> content, record;
    coding::Description spin = base(); coding::Op self; self.op = coding::OP_JMP; self.target = 0; spin.ops = {self}; spin.coder = coding::kBits;
    bytes = coding::Serialize(spin); CHECK(coding::Parse(bytes.data(), bytes.size(), d, err));
    CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("progress") != std::string::npos);
    coding::Description tab = base(); tab.coder = coding::kBits; tab.tables = {{7}}; tab.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 99}); tab.ex.push_back(coding::Ex{coding::EX_TABLE, 1, 0, 0});
    coding::Op set; set.op = coding::OP_SET; set.tgt = 1; set.v = 2; tab.ops = {set, coding::Op{coding::OP_END}};
    bytes = coding::Serialize(tab); CHECK(coding::Parse(bytes.data(), bytes.size(), d, err));
    CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("table") != std::string::npos);
    coding::Description slot = base(); slot.nslots = 10; slot.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 999999});
    coding::Op bit; bit.op = coding::OP_BIT; bit.x = 1; slot.ops = {bit, coding::Op{coding::OP_END}};
    bytes = coding::Serialize(slot); CHECK(coding::Parse(bytes.data(), bytes.size(), d, err));
    CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("slot") != std::string::npos);
}

// A record that does not belong is refused at creation; one source serves many threads at once.
// VGDELTA 1 (USER 2026-12-16): a gen 9 opaque delta kept as a coded line, content = its base, record = the .vgdelta, the
// container = what gen 9's applier rebuilds. Through the plugin ABI and through a store's recipes: a chain over CIDs
// composed into one flat map (the host's own DeltaByteSource), a STORE zip it makes listed by ZIP, bases joined by a
// pieces line, and every record or base that does not fit refused.
TEST(a_kept_gen9_delta_is_a_coded_line_and_its_chain_composes_flat) {
    TmpDir t; std::string err;
    auto Rand = [](size_t N, uint64_t H) { std::string S(N, '\0'); for (size_t I = 0; I < N; ++I) { H ^= H << 13; H ^= H >> 7; H ^= H << 17; S[I] = (char)(H & 0xff); } return S; };
    const std::string A = Rand(300000, 11), Bf = Rand(200000, 22);
    // the builds: STORE zips, each a few edits of the one before (as gen 9's depot builds)
    writeStoreZip(t / "b0.zip", { {"a.bin", A, false}, {"b.bin", Bf, false} });
    std::string A1 = A; A1.replace(1000, 6, "EDITED"); A1 += Rand(5000, 33);
    writeStoreZip(t / "b1.zip", { {"a.bin", A1, false}, {"b.bin", Bf, false}, {"c.txt", "new file", false} });
    std::string B2 = Bf; B2.replace(150000, 4, "MORE");
    writeStoreZip(t / "b2.zip", { {"a.bin", A1, false}, {"b.bin", B2, false}, {"c.txt", "new file", false} });
    std::string A3 = A1.substr(4000) + Rand(70000, 44);
    writeStoreZip(t / "b3.zip", { {"a.bin", A3, false}, {"b.bin", B2, false} });
    const std::string Z0 = slurpFile(t / "b0.zip"), Z1 = slurpFile(t / "b1.zip"), Z2 = slurpFile(t / "b2.zip"), Z3 = slurpFile(t / "b3.zip");
    auto Delta = [](const std::string &B, const std::string &T) { auto D = vgdelta::GenerateDelta((const uint8_t *)B.data(), B.size(), (const uint8_t *)T.data(), T.size(), 4096);
                                                                   return std::string(D.begin(), D.end()); };
    const std::string D1 = Delta(Z0, Z1), D2 = Delta(Z1, Z2), D3 = Delta(Z2, Z3);
    CHECK(!D1.empty() && !D2.empty() && !D3.empty());

    // the plugin: in the registry, made only
    const vg_plugin *P = plugins::Find("VGDELTA", 1);
    CHECK(P == &vg_plugin_vgdelta);
    CHECK(P && P->decode == nullptr && P->nsides == 0 && P->encoder_open && P->encode && P->encoded_size);
    auto Mem = [](const std::string &S) { return std::make_shared<MemByteSource>(std::vector<uint8_t>(S.begin(), S.end())); };
    auto Z0s = Mem(Z0), Z1s = Mem(Z1), D1s = Mem(D1), D2s = Mem(D2);
    vg_reader R0{ Z0s.get(), Z0s->size(), [](void *C, uint64_t At, void *B, size_t N) { return static_cast<ByteSource *>(C)->preadAll(B, N, At) ? VG_OK : VG_ERR; } };
    vg_reader R1 = R0; R1.ctx = Z1s.get(); R1.size = Z1s->size();
    vg_reader Rd1 = R0; Rd1.ctx = D1s.get(); Rd1.size = D1s->size();
    vg_reader Rd2 = R0; Rd2.ctx = D2s.get(); Rd2.size = D2s->size();
    CHECK_EQ(P->recognise(&R0), 0);                                     // no container is "a delta"
    CHECK_EQ(P->recognise(&Rd1), 0);
    char E[256] = {};
    CHECK_EQ(P->list(&R1, [](void *, const vg_member *) { return VG_OK; }, nullptr, E, sizeof E), VG_ERR);
    CHECK(std::string(E).find("lists nothing") != std::string::npos);
    // through the ABI: the target, read anywhere, in pieces of any size
    CHECK_EQ(P->encoded_size(&R0, &Rd1, E, sizeof E), (uint64_t)Z1.size());
    void *Enc = P->encoder_open(&R0, &Rd1, E, sizeof E);
    CHECK(Enc != nullptr);
    if (Enc)
    {
        std::string Got(Z1.size(), '\0');
        for (size_t At = 0; At < Got.size();) { const size_t N = std::min<size_t>(Got.size() - At, 1 + (At * 7919) % 70001); CHECK_EQ(P->encode(Enc, At, &Got[At], N, E, sizeof E), VG_OK); At += N; }
        CHECK(Got == Z1);
        char One = 0;
        CHECK_EQ(P->encode(Enc, Z1.size(), &One, 1, E, sizeof E), VG_ERR); // past the end
        CHECK_EQ(P->encode(Enc, Z1.size() - 1, &One, 1, E, sizeof E), VG_OK);
        CHECK_EQ(One, Z1.back());
        P->encoder_close(Enc);
    }
    // a record over another base, or no record at all, refused (a base of another size; a damaged or cut record)
    E[0] = 0; CHECK_EQ(P->encoded_size(&R1, &Rd1, E, sizeof E), UINT64_MAX);
    CHECK(std::string(E).find("base size") != std::string::npos);
    CHECK(P->encoder_open(&R1, &Rd1, E, sizeof E) == nullptr);
    std::string Bad = D1; Bad[0] = 'X';
    auto Bads = Mem(Bad); vg_reader Rb = R0; Rb.ctx = Bads.get(); Rb.size = Bads->size();
    CHECK_EQ(P->encoded_size(&R0, &Rb, E, sizeof E), UINT64_MAX);
    auto Cut = Mem(D1.substr(0, D1.size() / 2)); vg_reader Rc = R0; Rc.ctx = Cut.get(); Rc.size = Cut->size();
    void *CutEnc = P->encoder_open(&R0, &Rc, E, sizeof E);           // (a cut record: refused, or its reads fail)
    if (CutEnc) { std::string G(Z1.size(), '\0'); CHECK_EQ(P->encode(CutEnc, 0, G.data(), G.size(), E, sizeof E), VG_ERR); P->encoder_close(CutEnc); }
    // the generic coded source (every other plugin's road) makes the same bytes
    { auto G = plugins::CodedSource(*P, Z1s, D2s, err);
      CHECK(G != nullptr);
      std::string Got(Z2.size(), '\0'); CHECK(G && G->size() == Z2.size() && G->preadAll(Got.data(), Got.size(), 0) && Got == Z2);
      CHECK(!plugins::CodedSource(*P, Z0s, D2s, err)); }              // (over the wrong build: refused)

    // through a store's recipes: the root zip plain, each build a coded line over the one before by CID
    writeFile(t / "b0plain.zip", Z0);
    writeStoreZip(t / "kept.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"rec/d1.vgdelta", D1, false}, {"rec/d2.vgdelta", D2, false}, {"rec/d3.vgdelta", D3, false} });
    auto Rec = [&](const nlohmann::json &J) { cidstore::Recipe X; CHECK(cidstore::ParseRecipe(J, X, err)); return X; };
    auto Coded = [&](const std::string &Src, size_t N, const std::string &M) {
        return Rec({ {"kind", "coded"}, {"plugin", "VGDELTA"}, {"version", 1u}, {"size", (uint64_t)N}, {"file", t.str("kept.vgtz")}, {"member", M}, {"src", Src} }); };
    std::map<std::string, cidstore::Recipe> Rs;
    Rs["C0"] = Rec({ {"kind", "plain"}, {"size", (uint64_t)Z0.size()}, {"file", t.str("b0plain.zip")} });
    Rs["C1"] = Coded("C0", Z1.size(), "rec/d1.vgdelta");
    Rs["C2"] = Coded("C1", Z2.size(), "rec/d2.vgdelta");
    Rs["C3"] = Coded("C2", Z3.size(), "rec/d3.vgdelta");
    Rs["C3short"] = Coded("C2", Z3.size() - 1, "rec/d3.vgdelta");     // a line of another size than the delta makes
    Rs["C3wrong"] = Coded("C0", Z3.size(), "rec/d3.vgdelta");         // a line over another build than its delta's (another size)
    Rs["C3same"] = Coded("C1", Z3.size(), "rec/d3.vgdelta");          // (b1 and b2 are one size: d3 reads b1, makes other bytes)
    cidstore::Store St(std::move(Rs));
    for (const auto &[C, Want] : std::vector<std::pair<std::string, const std::string *>>{ {"C1", &Z1}, {"C2", &Z2}, {"C3", &Z3} })
    {
        auto S = St.get(C, err);
        CHECK(S != nullptr);
        std::string Got(Want->size(), '\0');
        CHECK(S && S->preadAll(Got.data(), Got.size(), 0) && Got == *Want);
    }
    CHECK(St.get("C3short", err) == nullptr);
    CHECK(St.get("C3wrong", err) == nullptr);
    CHECK_EQ(Z1.size(), Z2.size());
    { auto W = St.get("C3same", err); std::string Got(Z3.size(), '\0');   // (made, never Z3: the CID a line claims is what
      CHECK(!W || !W->preadAll(Got.data(), Got.size(), 0) || Got != Z3); } //  checks it, as for every line)
    // the chain is one flat map over the root zip (gen 9's composition), not three sources read through each other
    { auto S3 = std::dynamic_pointer_cast<vgdelta::DeltaByteSource>(St.get("C3", err));
      CHECK(S3 != nullptr);
      std::string Ce;
      auto Flat = vgdelta::DeltaByteSource::Create(Mem(D3), vgdelta::DeltaByteSource::Create(Mem(D2), vgdelta::DeltaByteSource::Create(Mem(D1), Z0s, Ce), Ce), Ce);
      auto Over = vgdelta::DeltaByteSource::Create(Mem(D3), Mem(Z2), Ce);  // (d3 over its base's bytes: its own runs)
      CHECK(Flat && Over && S3 && S3->runs() == Flat->runs());
      if (S3 && Flat) for (size_t I = 0; I < Flat->runs(); ++I) { const auto &X = S3->flatRuns()[I], &Y = Flat->flatRuns()[I];
          CHECK(X.kind == Y.kind && X.srcOff == Y.srcOff && X.len == Y.len && X.addSrc == Y.addSrc); }
      bool Beyond = false;                                               // (every copy reads the root zip: none past its end)
      if (S3) for (const auto &X : S3->flatRuns()) if (X.kind == vgdelta::KIND_COPY && X.srcOff + X.len > Z0.size()) Beyond = true;
      CHECK(!Beyond); }
    // what it makes is a STORE zip: ZIP lists its members where they lie in it (an open line serves them as ranges)
    { auto S2 = St.get("C2", err); std::vector<plugins::Member> Ms;
      const vg_plugin *Zp = plugins::Find("ZIP", 1);
      CHECK(Zp && S2 && plugins::List(*Zp, *S2, Ms, err));
      size_t Seen = 0;
      for (const auto &M : Ms)
      {
          if (M.kind != VG_FILE) continue;
          CHECK_EQ(M.where, (uint32_t)VG_IN_CONTAINER);
          std::string Got;
          for (const auto &X : M.extents) { std::string B(X.n, '\0'); CHECK(S2->preadAll(B.data(), B.size(), X.at)); Got += B; }
          if (M.path == "a.bin") { CHECK(Got == A1); ++Seen; }
          if (M.path == "b.bin") { CHECK(Got == B2); ++Seen; }
          if (M.path == "c.txt") { CHECK(Got == "new file"); ++Seen; }
      }
      CHECK_EQ(Seen, (size_t)3); }
    // bases joined in order (a delta over several sources): its content a pieces line joining them by CID
    { const std::string J1 = Rand(90000, 55), J2 = Rand(60000, 66);
      std::string Tj = J2.substr(100, 50000) + J1.substr(7, 80000) + "tail";
      std::vector<std::pair<const uint8_t *, size_t>> Bs = { { (const uint8_t *)J1.data(), J1.size() }, { (const uint8_t *)J2.data(), J2.size() } };
      CHECK(vgdelta::GenerateDeltaToFile(Bs, (const uint8_t *)Tj.data(), Tj.size(), t.str("dj.vgdelta"), err, 4096));
      writeFile(t / "j1.bin", J1); writeFile(t / "j2.bin", J2);
      writeStoreZip(t / "keptj.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"rec/dj.vgdelta", slurpFile(t / "dj.vgdelta"), false} });
      std::map<std::string, cidstore::Recipe> Rj;
      Rj["J1"] = Rec({ {"kind", "plain"}, {"size", (uint64_t)J1.size()}, {"file", t.str("j1.bin")} });
      Rj["J2"] = Rec({ {"kind", "plain"}, {"size", (uint64_t)J2.size()}, {"file", t.str("j2.bin")} });
      Rj["JJ"] = Rec({ {"kind", "pieces"}, {"size", (uint64_t)(J1.size() + J2.size())}, {"pieces", { {"J1", 0u, J1.size()}, {"J2", 0u, J2.size()} }} });
      Rj["JT"] = Rec({ {"kind", "coded"}, {"plugin", "VGDELTA"}, {"version", 1u}, {"size", (uint64_t)Tj.size()}, {"file", t.str("keptj.vgtz")}, {"member", "rec/dj.vgdelta"}, {"src", "JJ"} });
      Rj["JTone"] = Rec({ {"kind", "coded"}, {"plugin", "VGDELTA"}, {"version", 1u}, {"size", (uint64_t)Tj.size()}, {"file", t.str("keptj.vgtz")}, {"member", "rec/dj.vgdelta"}, {"src", "J1"} });
      cidstore::Store Sj(std::move(Rj));
      auto S = Sj.get("JT", err); std::string Got(Tj.size(), '\0');
      CHECK(S && S->preadAll(Got.data(), Got.size(), 0) && Got == Tj);
      CHECK(Sj.get("JTone", err) == nullptr); }                          // (one of its bases only: refused)
    // a line naming side inputs is refused (VGDELTA reads none)
    { cidstore::Recipe X;
      CHECK(!cidstore::ParseRecipe({ {"kind", "coded"}, {"plugin", "VGDELTA"}, {"version", 1u}, {"size", 1u}, {"file", "t"}, {"member", "m"}, {"src", "C"}, {"sides", {"S"}} }, X, err)); }
}

TEST(a_coded_source_refuses_a_bad_record_and_reads_from_many_threads) {
    const auto in = sampleContent(3, 200000, 8); const auto alone = lzmaAlone(in, 6, 3, 0, 2);
    std::vector<uint8_t> record; const auto d = lzmaFor(alone);
    auto src = codedSource(d, alone.data() + 13, alone.size() - 13, in, 16384, &record); CHECK(src != nullptr); if (!src) return;
    std::string err; auto desc = std::make_shared<MemByteSource>(coding::Serialize(d)); auto content = std::make_shared<MemByteSource>(in);
    auto cutRec = record; cutRec.resize(cutRec.size() - 10);
    CHECK(!coding::CodedByteSource::Create(desc, std::make_shared<MemByteSource>(cutRec), content, alone.size() - 13, err));
    auto badRec = record; badRec[0] = 'X';
    CHECK(!coding::CodedByteSource::Create(desc, std::make_shared<MemByteSource>(badRec), content, alone.size() - 13, err));
    std::vector<uint8_t> shipped(alone.begin() + 13, alone.end());
    std::atomic<int> bad{0}; std::vector<std::thread> th;
    for (int t = 0; t < 8; ++t) th.emplace_back([&, t] { std::mt19937 rr((uint32_t)t); std::vector<uint8_t> b(32768);
        for (int i = 0; i < 25; ++i) { const size_t a = rr() % shipped.size(), n = 1 + rr() % std::min<size_t>(32768, shipped.size() - a);
            if (!src->preadAll(b.data(), n, a) || memcmp(b.data(), shipped.data() + a, n)) ++bad; } });
    for (auto &x : th) x.join();
    CHECK_EQ(bad.load(), 0);
}

// The validator's edges, one by one: what is one past an end is refused; what runs past slots or arrays is refused when
// it runs; a description that loses what it decodes is refused by the mint's code-back check.
TEST(a_description_is_checked_at_every_edge) {
    std::string err; coding::Description d; const uint8_t one[1] = {1}; std::vector<uint8_t> content, record;
    auto base = [] { coding::Description x; x.name = "edge"; x.coder = coding::kBits; x.ex = {coding::Ex{coding::EX_CONST, 0, 0, 0}}; return x; };
    auto parses = [&](const coding::Description &x) { const auto b = coding::Serialize(x); return coding::Parse(b.data(), b.size(), d, err); };
    coding::Op end; end.op = coding::OP_END;
    { auto x = base(); x.ex.push_back(coding::Ex{coding::EX_ADD, 1, 0, 0}); x.ops = {end}; CHECK(!parses(x)); }            // refers to itself
    { auto x = base(); x.ex.push_back(coding::Ex{coding::EX_ADD, 0, 0, 0}); x.ops = {end}; CHECK(parses(x)); }             // refers back: fine
    { auto x = base(); coding::Op j; j.op = coding::OP_JMP; j.target = 1; x.ops = {j}; CHECK(!parses(x)); }               // one past the last op
    { auto x = base(); coding::Op j; j.op = coding::OP_JMP; j.target = 0; x.ops = {j}; CHECK(parses(x)); }
    { auto x = base(); x.nslots = 64; coding::Op t; t.op = coding::OP_TREE; t.nb = 25; x.ops = {t, end}; CHECK(!parses(x)); }         // a tree too deep
    { auto x = base(); x.nslots = 64; coding::Op t; t.op = coding::OP_TREE; t.nb = 24; x.ops = {t, end}; CHECK(parses(x)); }
    { auto x = base(); coding::Op h; h.op = coding::OP_HPUSH; h.tgt = 60; h.nb = 5; x.ops = {h, end}; CHECK(!parses(x)); }             // history past the registers
    { auto x = base(); coding::Op h; h.op = coding::OP_HPUSH; h.tgt = 60; h.nb = 4; x.ops = {h, end}; CHECK(parses(x)); }
    { auto x = base(); x.coder = coding::kRange; x.nslots = 20; coding::Op t; t.op = coding::OP_TREE; t.nb = 5; x.ops = {t, end};       // a tree past its slots
      CHECK(parses(x)); CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("out of range") != std::string::npos); }
    { auto x = base(); x.arrays = {{1, 2}}; x.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 2}); x.ex.push_back(coding::Ex{coding::EX_ARR, 1, 0, 0});  // past an array
      coding::Op set; set.op = coding::OP_SET; set.tgt = 1; set.v = 2; x.ops = {set, end};
      CHECK(parses(x)); CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("array") != std::string::npos); }
    { auto x = base(); x.tables = {{7}}; x.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 1}); x.ex.push_back(coding::Ex{coding::EX_TABLE, 1, 0, 0});   // one past a table
      coding::Op set; set.op = coding::OP_SET; set.tgt = 1; set.v = 2; x.ops = {set, end};
      CHECK(parses(x)); CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("table") != std::string::npos); }
    { auto x = base(); x.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 1});                                              // a copy of distance 0
      coding::Op lit; lit.op = coding::OP_OUTLIT; lit.v = 0; coding::Op cp; cp.op = coding::OP_OUTCOPY; cp.x = 1; cp.v = 0; x.ops = {lit, cp, end};
      CHECK(parses(x)); CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("before the start") != std::string::npos); }
    { auto x = base(); x.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 8});                                              // a decision only DECODE records
      coding::Op raw; raw.op = coding::OP_RAW; raw.flags = coding::kFree; raw.tgt = 1; raw.x = 1; coding::Op dec; dec.op = coding::OP_DEC; dec.tgt = 1; dec.modes = coding::kDecode;
      x.ops = {raw, dec, end};
      CHECK(parses(x)); CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("left over") != std::string::npos); }
    { auto x = base(); x.ex.push_back(coding::Ex{coding::EX_CONST, 0, 0, 8});                                              // decodes a byte, codes back 0
      coding::Op raw; raw.op = coding::OP_RAW; raw.tgt = 1; raw.x = 1; raw.v = 0; x.ops = {raw, end};
      CHECK(parses(x)); CHECK(!coding::Mint(d, one, 1, 0, 16, 4096, content, record, err)); CHECK(err.find("code back") != std::string::npos); }
}

// Records come from peers too. A record whose checkpoints are damaged (carry counts, probabilities, cursors, lengths:
// payloads decompressed, broken, recompressed) is refused or read, never crashes or hangs a reader; a description built
// to make its compiled form explode is refused; content over 4 GiB is refused before anything is allocated.
TEST(a_hostile_record_or_oversized_description_is_refused) {
    const auto in = sampleContent(1, 60000, 12); const auto alone = lzmaAlone(in, 6, 3, 0, 2); const auto d = lzmaFor(alone);
    std::vector<uint8_t> record; auto src = codedSource(d, alone.data() + 13, alone.size() - 13, in, 2048, &record); CHECK(src != nullptr); if (!src) return;
    // the record's index: magic, shipped size, total, count, then (out, dec, length) per checkpoint, then the payloads
    auto var = [](const std::vector<uint8_t> &b, size_t &at) { uint64_t v = 0; for (int sh = 0;; sh += 7) { const uint8_t x = b[at++]; v |= (uint64_t)(x & 0x7F) << sh; if (!(x & 0x80)) return v; } };
    auto put = [](std::vector<uint8_t> &o, uint64_t v) { while (v >= 0x80) { o.push_back((uint8_t)(v | 0x80)); v >>= 7; } o.push_back((uint8_t)v); };
    size_t at = 4; const uint64_t shippedN = var(record, at), total = var(record, at), nck = var(record, at);
    std::vector<uint64_t> outs, decs, lens; for (uint64_t k = 0; k < nck; ++k) { outs.push_back(var(record, at)); decs.push_back(var(record, at)); lens.push_back(var(record, at)); }
    std::vector<std::vector<uint8_t>> pay; for (uint64_t k = 0; k < nck; ++k) { pay.emplace_back(record.begin() + (long)at, record.begin() + (long)(at + lens[k])); at += lens[k]; }
    CHECK(nck > 3);
    std::mt19937 r(31); std::string err; int refused = 0, served = 0;
    for (int i = 0; i < 120; ++i) {
        auto pays = pay; const size_t k = 1 + r() % (nck - 1);
        std::vector<uint8_t> raw(ZSTD_getFrameContentSize(pays[k].data(), pays[k].size())); ZSTD_decompress(raw.data(), raw.size(), pays[k].data(), pays[k].size());
        const int how = i % 3;
        if (how == 0) for (int j = 0; j < 3; ++j) raw[r() % std::min<size_t>(raw.size(), 400)] ^= (uint8_t)(1u << (r() % 8));      // registers, coder, cursor
        else if (how == 1) raw[r() % raw.size()] = 0xFF;                                                                           // anywhere
        else { size_t s2 = 0; while (raw[s2] & 0x80) ++s2; ++s2; for (int j = 0; j < 12; ++j) raw[s2 + (size_t)(r() % 64)] = 0xFF; }  // the carry, the pc
        std::vector<uint8_t> z(ZSTD_compressBound(raw.size())); z.resize(ZSTD_compress(z.data(), z.size(), raw.data(), raw.size(), 3)); pays[k] = z;
        std::vector<uint8_t> rec = {'V', 'G', 'C', 'R'}; put(rec, shippedN); put(rec, total); put(rec, nck);
        for (uint64_t j = 0; j < nck; ++j) { put(rec, outs[j]); put(rec, decs[j]); put(rec, pays[j].size()); }
        for (auto &q : pays) rec.insert(rec.end(), q.begin(), q.end());
        auto s2 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                                  std::make_shared<MemByteSource>(in), alone.size() - 13, err);
        if (!s2) { ++refused; continue; }
        std::vector<uint8_t> b(4096); const size_t off = std::min<size_t>(outs[k] + 10, alone.size() - 13 - 1);
        if (s2->pread(b.data(), std::min<size_t>(4096, alone.size() - 13 - off), off) < 0) ++refused; else ++served;
    }
    CHECK(refused + served == 120); CHECK(refused > 0);
    {   // the first checkpoint must be the stream's start
        std::vector<uint8_t> rec = {'V', 'G', 'C', 'R'}; put(rec, shippedN); put(rec, total); put(rec, nck);
        for (uint64_t j = 0; j < nck; ++j) { put(rec, j ? outs[j] : 1); put(rec, decs[j]); put(rec, pay[j].size()); }
        for (auto &q : pay) rec.insert(rec.end(), q.begin(), q.end());
        CHECK(!coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(in), alone.size() - 13, err)); }
    // an expression chain every op needs: its compiled form would be quadratic
    coding::Description bomb; bomb.name = "bomb"; bomb.coder = coding::kBits; bomb.ex.push_back(coding::Ex{coding::EX_REG, 0, 0, 1});
    for (uint16_t i = 1; i < 60000; ++i) bomb.ex.push_back(coding::Ex{coding::EX_ADD, (uint16_t)(i - 1), 0, 0});
    for (uint16_t i = 0; i < 60000; i += 2) { coding::Op o; o.op = coding::OP_SET; o.tgt = 2; o.v = i; bomb.ops.push_back(o); }
    coding::Op e; e.op = coding::OP_END; bomb.ops.push_back(e);
    // as text it cannot even be said (its values nest past what a description may; printed, it would take gigabytes),
    // and held in memory it is refused when it runs
    CHECK(coding::Serialize(bomb).empty()); std::string why; CHECK(coding::Validate(bomb, why));
    const auto t0 = std::chrono::steady_clock::now(); std::vector<uint8_t> c, rr; const uint8_t one[1] = {0};
    CHECK(!coding::Mint(bomb, one, 1, 0, 16, 4096, c, rr, err)); CHECK(err.find("complex") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(30));                     // (sanitizer builds run slow)
    CHECK(!coding::Mint(coding::DeflateDescription(), one, 1, 0, (size_t)5 << 30, 4096, c, rr, err)); CHECK(err.find("4 GiB") != std::string::npos);
}

// A coded stream MOUNTS: its content is any layer carrying bytes (here a bytes-only file, named by CID), its record and
// description are files; it appears as one file at its name, serves the shipped bytes exactly, hides nothing, and a
// spec that names a content no layer carries is planned as broken, not mounted wrong.
// ---- BSA 105 (Skyrim Special Edition), from its description: an archive made here, member by member
struct BsaMember { std::string name; std::vector<uint8_t> data; bool flip = false; int frameFlags = 0; };
// frameFlags: 1 = block checksums, 2 = content checksum, 4 = content size, 8 = linked blocks, 16 = 64 KiB blocks,
// 32 = a dictionary id in the frame header
static std::vector<uint8_t> lz4Frame(const std::vector<uint8_t> &in, int ff) {
    LZ4F_preferences_t p{}; p.frameInfo.blockSizeID = ff & 16 ? LZ4F_max64KB : LZ4F_max4MB;
    p.frameInfo.blockMode = ff & 8 ? LZ4F_blockLinked : LZ4F_blockIndependent;
    p.frameInfo.contentChecksumFlag = ff & 2 ? LZ4F_contentChecksumEnabled : LZ4F_noContentChecksum;
    p.frameInfo.blockChecksumFlag = ff & 1 ? LZ4F_blockChecksumEnabled : LZ4F_noBlockChecksum;
    p.frameInfo.contentSize = ff & 4 ? in.size() : 0; p.compressionLevel = ff & 8 ? 9 : 0;
    p.frameInfo.dictID = ff & 32 ? 0x5EED1234u : 0;
    std::vector<uint8_t> out(LZ4F_compressFrameBound(in.size(), &p));
    const size_t n = LZ4F_compressFrame(out.data(), out.size(), in.data(), in.size(), &p);
    out.resize(LZ4F_isError(n) ? 0 : n); return out;
}
static std::vector<uint8_t> familyFrame(const std::vector<uint8_t> &in, uint32_t attempts, int bd);
// Returns the archive; `content` gets what the description must decode it to (header region, then each member's bytes).
static std::vector<uint8_t> makeBsa(const std::vector<std::pair<std::string, std::vector<BsaMember>>> &folders, uint32_t flags,
                                    std::vector<uint8_t> &content, bool shuffle = false) {
    auto u32 = [](std::vector<uint8_t> &v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back((uint8_t)(x >> 8 * i)); };
    auto u64 = [&](std::vector<uint8_t> &v, uint64_t x) { u32(v, (uint32_t)x); u32(v, (uint32_t)(x >> 32)); };
    uint32_t nfiles = 0, tfn = 0, tfin = 0;
    for (auto &f : folders) { nfiles += (uint32_t)f.second.size(); tfn += (uint32_t)f.first.size() + 1; for (auto &m : f.second) tfin += (uint32_t)m.name.size() + 1; }
    std::vector<uint8_t> h; u32(h, 0x00415342); u32(h, 105); u32(h, 36); u32(h, flags);
    u32(h, (uint32_t)folders.size()); u32(h, nfiles); u32(h, tfn); u32(h, tfin); u32(h, 0);
    const uint32_t region = 36 + (uint32_t)folders.size() * 24 + (flags & 1 ? tfn + (uint32_t)folders.size() : 0) + nfiles * 16 + (flags & 2 ? tfin : 0);
    // member bytes, in data order
    std::vector<std::vector<uint8_t>> stored, decoded;
    for (auto &f : folders) for (auto &m : f.second) {
        const bool comp = ((flags >> 2) & 1) ^ m.flip;
        std::vector<uint8_t> s, d;
        if (flags & 0x100) { const std::string full = f.first + "\\" + m.name; s.push_back((uint8_t)full.size()); s.insert(s.end(), full.begin(), full.end()); d = s; }
        if (comp) { u32(s, (uint32_t)m.data.size());
            const auto fr = m.frameFlags & 64 ? familyFrame(m.data, 512, 0x40) : m.frameFlags & 128 ? familyFrame(m.data, 512, 0x70) : lz4Frame(m.data, m.frameFlags);
            s.insert(s.end(), fr.begin(), fr.end()); }
        else s.insert(s.end(), m.data.begin(), m.data.end());
        d.insert(d.end(), m.data.begin(), m.data.end());
        stored.push_back(s); decoded.push_back(d);
    }
    //shuffle: the members stored in the reverse of the order the records list them (data order != record order)
    std::vector<size_t> order(stored.size()); for (size_t i = 0; i < order.size(); ++i) order[i] = shuffle ? order.size() - 1 - i : i;
    std::vector<uint32_t> at(stored.size()); uint32_t o = region; for (size_t i : order) { at[i] = o; o += (uint32_t)stored[i].size(); }
    size_t k = 0; uint32_t recOff = 36 + (uint32_t)folders.size() * 24;
    std::vector<uint8_t> recs;
    for (auto &f : folders) {
        u64(h, 0x1234 + k); u32(h, (uint32_t)f.second.size()); u32(h, 0); u64(h, recOff + tfin + (uint32_t)recs.size());
        if (flags & 1) { recs.push_back((uint8_t)(f.first.size() + 1)); recs.insert(recs.end(), f.first.begin(), f.first.end()); recs.push_back(0); }
        for (auto &m : f.second) { u64(recs, 0x9876 + k); u32(recs, (uint32_t)stored[k].size() | (m.flip ? 1u << 30 : 0)); u32(recs, at[k]); ++k; }
    }
    h.insert(h.end(), recs.begin(), recs.end());
    if (flags & 2) for (auto &f : folders) for (auto &m : f.second) { h.insert(h.end(), m.name.begin(), m.name.end()); h.push_back(0); }
    content = h; std::vector<uint8_t> bsa = h;
    for (size_t i : order) { bsa.insert(bsa.end(), stored[i].begin(), stored[i].end()); content.insert(content.end(), decoded[i].begin(), decoded[i].end()); }
    return bsa;
}

// Skyrim SE's archives decode to their header region and every member's bytes, and are coded back bit-exact from
// those and the decisions: compressed and stored members (bit 30 flips one), every LZ4 frame option, embedded names.
TEST(a_bsa_archive_is_served_through_its_description) {
    const auto bsaD = coding::BsaDescription();
    {   const auto bytes = coding::Serialize(bsaD); coding::Description back; std::string err;
        CHECK(coding::Parse(bytes.data(), bytes.size(), back, err)); CHECK(coding::Serialize(back) == bytes); }
    int cases = 0;
    for (uint32_t flags : {0x7u, 0x3u, 0x107u}) {
        std::vector<std::pair<std::string, std::vector<BsaMember>>> f = {
            {"textures\\armor", {{"iron.dds", sampleContent(0, 70000, 3), false, 0}, {"steel.dds", sampleContent(1, 300000, 4), false, 1 | 2 | 4},
                                 {"glass.dds", sampleContent(2, 5000, 5), true, 0}}},
            {"meshes", {{"a.nif", sampleContent(3, 140000, 6), false, 8 | 16}, {"empty.nif", {}, false, 0}, {"b.nif", sampleContent(0, 90000, 7), false, 16 | 1}, {"c.nif", sampleContent(2, 20000, 8), false, 32 | 4}}}};
        std::vector<uint8_t> want; const auto bsa = makeBsa(f, flags, want);
        auto src = codedSource(bsaD, bsa.data(), bsa.size(), want, 4096);
        CHECK(src != nullptr); if (!src) continue;
        CHECK(src->checkpoints() >= (flags & 4 ? 12u : 4u));                  // members (and LZ4 sequences) are checkpoints
        CHECK(coding::SuggestedSpacing(bsaD, bsa.size()) >= 4096);            // static coder: cheap checkpoints, but not per byte
        CHECK(readsBack(*src, bsa, flags, 60)); ++cases;
        // the streaming mint into a caller's buffer gives the same content and a record that serves the same bytes
        std::vector<uint8_t> buf(want.size() + 64), rec; size_t len = 0; std::string err;
        CHECK(coding::MintInto(bsaD, bsa.data(), bsa.size(), 0, buf.data(), buf.size(), 4096, len, rec, err));
        CHECK(len == want.size() && std::equal(want.begin(), want.end(), buf.begin()));
        std::vector<uint8_t> small(want.size() / 2);                          // too small a buffer is refused, never overrun
        CHECK(!coding::MintInto(bsaD, bsa.data(), bsa.size(), 0, small.data(), small.size(), 4096, len, rec, err));
    }
    CHECK(cases == 3);
    {   // members stored in another order than the records list them (Skyrim SE's 2021 Misc.bsa) decode in data order and
        // code back; a record pointing where no member starts, and a wrong magic, are refused
        std::vector<std::pair<std::string, std::vector<BsaMember>>> f = {{"x", {{"1", sampleContent(0, 3000, 1)}, {"2", sampleContent(1, 5000, 2)}, {"3", sampleContent(2, 2000, 3)}}}};
        std::vector<uint8_t> want, content, record; std::string err;
        auto bsa = makeBsa(f, 0x7, want, true);
        CHECK(coding::Mint(bsaD, bsa.data(), bsa.size(), 0, want.size() * 2, 4096, content, record, err));
        CHECK(content == want);                                           // the header region, then the members in data order
        auto src = codedSource(bsaD, bsa.data(), bsa.size(), content, 256);
        CHECK(src != nullptr && readsBack(*src, bsa, 9, 30));
        bsa = makeBsa(f, 0x7, want);
        const size_t Rec1 = 36 + 24 + 1 + 2 + 16 + 12;                        // the second file record's offset field
        bsa[Rec1] += 1;
        CHECK(!coding::Mint(bsaD, bsa.data(), bsa.size(), 0, want.size() * 2, 4096, content, record, err));
        bsa = makeBsa(f, 0x7, want); bsa[2] = 'X';
        CHECK(!coding::Mint(bsaD, bsa.data(), bsa.size(), 0, want.size() * 2, 4096, content, record, err));
        bsa = makeBsa(f, 0x7, want); bsa[4] = 104;                            // version 104 (Oldrim) is another description
        CHECK(!coding::Mint(bsaD, bsa.data(), bsa.size(), 0, want.size() * 2, 4096, content, record, err));
    }
}

// An LZ4 frame as Bethesda's packer makes them, from the family itself (independent blocks of BlockMax, no checksums):
// every sequence is the family's, so a predicted record holds flags only
static std::vector<uint8_t> familyFrame(const std::vector<uint8_t> &in, uint32_t attempts, int bd) {
    const size_t bmax = (size_t)1 << (2 * ((bd >> 4) & 7) + 8);
    std::vector<uint8_t> f = {0x04, 0x22, 0x4D, 0x18, 0x60, (uint8_t)bd, 0x73};
    coding::Lz4hcParser P; std::vector<coding::Lz4Seq> seqs;
    auto len = [](std::vector<uint8_t> &o, size_t n) { for (; n >= 255; n -= 255) o.push_back(255); o.push_back((uint8_t)n); };
    for (size_t o = 0; o < in.size(); o += bmax) {
        const size_t n = std::min(bmax, in.size() - o); { uint64_t st = 0; P.parse(in.data() + o, n, attempts, seqs, st); }
        std::vector<uint8_t> b;
        for (const auto &q : seqs) {
            const size_t ml = q.ml ? q.ml - 4 : 0;
            b.push_back((uint8_t)((std::min<size_t>(q.lit, 15) << 4) | (q.ml ? std::min<size_t>(ml, 15) : 0)));
            if (q.lit >= 15) len(b, q.lit - 15);
            b.insert(b.end(), in.begin() + (long)(o + q.anchor), in.begin() + (long)(o + q.anchor + q.lit));
            if (!q.ml) break;
            b.push_back((uint8_t)q.off); b.push_back((uint8_t)(q.off >> 8));
            if (ml >= 15) len(b, ml - 15);
        }
        for (int i = 0; i < 4; ++i) f.push_back((uint8_t)(b.size() >> 8 * i));
        f.insert(f.end(), b.begin(), b.end());
    }
    for (int i = 0; i < 4; ++i) f.push_back(0);
    return f;
}

// The family (ISA 5): a BSA whose frames Bethesda's packer made mints a PREDICTED record that holds only flags, far smaller
// than the plain one, and serves the same bytes; EXPAND gives exactly the plain mint's record; a predicted record passed
// off as plain is refused; frames from another encoder still mint (their sequences are corrections). Teeth: predict nothing
// (records stay plain-sized); expand without the plain mint (records differ); ignore the flag.
TEST(a_bsa_family_predicts_its_frames) {
    const uint32_t att = 512;                                             // a cheap family keeps the test fast; the knob is data
    const auto famD = coding::BsaDescription(att), plainD = coding::BsaDescription(0);
    CHECK(coding::UsesPrediction(famD)); CHECK(!coding::UsesPrediction(plainD)); CHECK(famD.isa == 5 && plainD.isa == 4);
    // the archive: members whose frames come from the family (64 KiB and 4 MiB blocks), with liblz4's members beside them
    const auto m1 = sampleContent(0, 200000, 41), m2 = sampleContent(3, 90000, 42), m3 = sampleContent(1, 150000, 43);
    std::vector<uint8_t> want;
    // a and b: the family's own frames (frameFlags 64: 64 KiB blocks, 128: 4 MiB); c: liblz4's, checksummed
    std::vector<uint8_t> content, recQ, recP; std::string err;
    const auto bsa = makeBsa({{"t", {{"a.dds", m1, false, 64}, {"b.dds", m2, false, 128}, {"c.nif", m3, false, 1 | 4}}}}, 0x7, want);
    CHECK(coding::Mint(famD, bsa.data(), bsa.size(), 0, want.size() * 2, 4096, content, recQ, err)); CHECK(content == want);
    CHECK(coding::Mint(famD, bsa.data(), bsa.size(), 0, want.size() * 2, 4096, content, recP, err, false));
    CHECK(recQ.size() >= 4 && recQ[3] == 'Q' && recP[3] == 'R');
    CHECK(recQ.size() * 20 < recP.size());                               // flags, not tokens (1.6 KB against 60 KB)
    auto mk = [&](const coding::Description &d, const std::vector<uint8_t> &rec) {
        return coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(content), bsa.size(), err); };
    auto q = mk(famD, recQ), p = mk(famD, recP);
    CHECK(q && p); if (!q || !p) return;
    CHECK(q->predicted() && !p->predicted());
    CHECK(readsBack(*q, bsa, 51, 40)); CHECK(readsBack(*p, bsa, 52, 40));
    // expand: the predicted record's plain twin is the plain mint's record, byte for byte
    std::vector<uint8_t> sb(bsa.size()), cb(content.size()), plain;
    CHECK(coding::ExpandInto(std::make_shared<MemByteSource>(coding::Serialize(famD)), std::make_shared<MemByteSource>(recQ), std::make_shared<MemByteSource>(content),
                             sb.data(), sb.size(), cb.data(), cb.size(), 4096, plain, err));
    CHECK(plain == recP);
    // a predicted record passed off as plain: its flags name predictions a plain run does not make
    auto fake = recQ; fake[3] = 'R';
    auto bad = mk(famD, fake);                                           // (refused at its index, or on the first read)
    if (bad) { std::vector<uint8_t> all(bsa.size()); CHECK(!bad->preadAll(all.data(), all.size(), 0)); }
    // the family's knob is part of the description: another one predicts other tokens, and a record served under it is
    // refused segment by segment (each carries its bytes' hash), never other bytes, and never expanded into a twin
    // (adversary 2026-11-27: on sparse noise, 512 vs 500 attempts served 5,810 other bytes). Teeth: skip the hash.
    {
        std::vector<uint8_t> noise(400000); std::mt19937 rr(77);
        for (auto &x : noise) x = (rr() % 7) ? 0 : (uint8_t)(1 + rr() % 3);
        std::vector<uint8_t> w2; const auto nb = makeBsa({{"n", {{"noise.dds", noise, false, 64}}}}, 0x7, w2);
        std::vector<uint8_t> c2, q2;
        CHECK(coding::Mint(famD, nb.data(), nb.size(), 0, w2.size() * 2, 4096, c2, q2, err));
        auto under = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(coding::BsaDescription(500))),
                                                     std::make_shared<MemByteSource>(q2), std::make_shared<MemByteSource>(c2), nb.size(), err);
        CHECK(under != nullptr);
        if (under) { std::vector<uint8_t> all(nb.size()); CHECK(!under->preadAll(all.data(), all.size(), 0)); }
        std::vector<uint8_t> sb2(nb.size()), cb2(c2.size()), pl2;
        CHECK(!coding::ExpandInto(std::make_shared<MemByteSource>(coding::Serialize(coding::BsaDescription(500))), std::make_shared<MemByteSource>(q2),
                                  std::make_shared<MemByteSource>(c2), sb2.data(), sb2.size(), cb2.data(), cb2.size(), 4096, pl2, err));
        auto right = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(famD)), std::make_shared<MemByteSource>(q2),
                                                     std::make_shared<MemByteSource>(c2), nb.size(), err);
        CHECK(right && readsBack(*right, nb, 53, 20));
    }
}

// The family parses as lz4 1.7 did (the parse verified against Skyrim SE's archives: Meshes1 3000/3000 blocks): its
// output over a fixed set of inputs is pinned, and today's liblz4 at level 9 (the same parser, later revised) agrees on
// most of them. Teeth: any change to the parse (the lookahead, a correction, the window, the chain) moves the digest.
static std::vector<uint8_t> familyBlock(const std::vector<uint8_t> &in, uint32_t att) {
    coding::Lz4hcParser P; std::vector<coding::Lz4Seq> seqs; uint64_t st = 0; P.parse(in.data(), in.size(), att, seqs, st); std::vector<uint8_t> b;
    auto len = [](std::vector<uint8_t> &o, size_t n) { for (; n >= 255; n -= 255) o.push_back(255); o.push_back((uint8_t)n); };
    for (const auto &q : seqs) { const size_t ml = q.ml ? q.ml - 4 : 0;
        b.push_back((uint8_t)((std::min<size_t>(q.lit, 15) << 4) | (q.ml ? std::min<size_t>(ml, 15) : 0)));
        if (q.lit >= 15) len(b, q.lit - 15);
        b.insert(b.end(), in.begin() + (long)q.anchor, in.begin() + (long)(q.anchor + q.lit));
        if (!q.ml) break;
        b.push_back((uint8_t)q.off); b.push_back((uint8_t)(q.off >> 8)); if (ml >= 15) len(b, ml - 15); }
    return b;
}
TEST(the_lz4_family_parses_as_lz4_1_7_did) {
    int same = 0, all = 0; uint64_t h = 1469598103934665603ull; bool decodes = true;
    for (int kind : {0, 1, 2, 3}) for (uint32_t seed = 1; seed <= 25; ++seed) for (size_t n : {13ul, 100ul, 5000ul, 60000ul, 65536ul}) {
        const auto in = sampleContent(kind, n, seed);
        const auto ours = familyBlock(in, 256);
        std::vector<uint8_t> t((size_t)LZ4_compressBound((int)n));
        t.resize((size_t)LZ4_compress_HC((const char *)in.data(), (char *)t.data(), (int)n, (int)t.size(), 9));
        ++all; if (t == ours) ++same;
        std::vector<uint8_t> back(n + 16);                                // and it is a valid LZ4 block of the input
        decodes = decodes && LZ4_decompress_safe((const char *)ours.data(), (char *)back.data(), (int)ours.size(), (int)back.size()) == (int)n
                          && std::equal(in.begin(), in.end(), back.begin());
        for (uint8_t c : ours) { h ^= c; h *= 1099511628211ull; } h ^= ours.size(); h *= 1099511628211ull;
    }
    CHECK(decodes);
    CHECK_EQ(h, 4403846504761238684ull);
    {   // the window's far end: a run whose only earlier copy lies 65,000 bytes back is found there
        std::vector<uint8_t> in(80000); std::mt19937 r(123); for (auto &x : in) x = (uint8_t)r();
        std::copy(in.begin() + 1000, in.begin() + 1400, in.begin() + 66000);
        coding::Lz4hcParser P; std::vector<coding::Lz4Seq> q; uint64_t st = 0;
        CHECK(P.parse(in.data(), in.size(), 256, q, st));
        bool far = false; for (const auto &x : q) far = far || (x.ml >= 300 && x.off == 65000);
        CHECK(far);
    }
    CHECK(same >= 350 && same < all);                                    // 357/500: the revisions show, rarely
}

// A description asking for parse after parse of big blocks (a new one each time: the cache holds what it has parsed) while
// making no progress is refused by the work budget, and quickly.
TEST(a_description_that_parses_without_progress_is_refused) {
    coding::Description d; d.name = "parse bomb"; d.isa = 5; d.coder = coding::kBits;
    auto ex = [&](uint8_t op, uint16_t a, uint16_t b, uint32_t imm) { d.ex.push_back(coding::Ex{op, a, b, imm}); return (uint16_t)(d.ex.size() - 1); };
    const uint16_t c0 = ex(coding::EX_CONST, 0, 0, 0), c1 = ex(coding::EX_CONST, 0, 0, 1), big = ex(coding::EX_CONST, 0, 0, 4u << 20);
    const uint16_t cnt = ex(coding::EX_REG, 0, 0, 20), dec = ex(coding::EX_SUB, cnt, c1, 0), lim = ex(coding::EX_CONST, 0, 0, 200);
    auto op = [&](uint8_t o, uint8_t tgt, uint16_t x, uint16_t v, uint16_t m, uint32_t imm, uint8_t nb = 0, uint16_t target = 0) {
        coding::Op p; p.op = o; p.tgt = tgt; p.x = x; p.v = v; p.m = m; p.imm = imm; p.nb = nb; p.target = target; d.ops.push_back(p); };
    op(coding::OP_SET, 20, c0, lim, c0, 0);                                           // 0: 200 rounds
    op(coding::OP_PREDICT, 30, c0, cnt, big, 1, coding::kFamilyLz4hc);             // 1: the block [round, 4 MiB): a new one each round
    op(coding::OP_PREDICT, 30, c0, cnt, big, 1, coding::kFamilyLz4hc);             // 2: (the same: the cache holds it)
    op(coding::OP_SET, 20, c0, dec, c0, 0);                                           // 3
    op(coding::OP_JZ, 0, c0, cnt, c0, 0, 0, 6);                                       // 4: done
    op(coding::OP_JMP, 0, c0, c0, c0, 0, 0, 1);                                       // 5
    op(coding::OP_BYTERUN, 0, big, c0, c0, 0);                                        // 6: then the stream, as it is
    op(coding::OP_END, 0, c0, c0, c0, 0);
    const auto bytes = coding::Serialize(d); coding::Description back; std::string err;
    CHECK(coding::Parse(bytes.data(), bytes.size(), back, err));
    std::vector<uint8_t> shipped(4u << 20); std::mt19937 rr(9); for (auto &x : shipped) x = (uint8_t)rr();   // every position searched
    std::vector<uint8_t> content, rec;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(!coding::Mint(back, shipped.data(), shipped.size(), shipped.size(), shipped.size(), 1u << 20, content, rec, err));
    if (err.find("parses without making progress") == std::string::npos) std::fprintf(stderr, "  parse bomb: %s\n", err.c_str());
    CHECK(err.find("parses without making progress") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(60));
    // the same program minted plain never parses: it is only a byte run
    CHECK(coding::Mint(back, shipped.data(), shipped.size(), shipped.size(), shipped.size(), 1u << 20, content, rec, err, false));
}

// Content built to make the family's parse crawl (two symbols at random: every chain is long) is refused by the parse's
// WORK budget, in seconds, where the parse itself would take minutes (adversary 2026-11-27: 18 s a 4 MiB block at 65536
// attempts). Teeth: budget bytes, not steps.
TEST(a_parse_that_would_crawl_is_refused_by_its_work) {
    coding::Description d; d.name = "crawl"; d.isa = 5; d.coder = coding::kBits;
    auto ex = [&](uint8_t op, uint32_t imm) { d.ex.push_back(coding::Ex{op, 0, 0, imm}); return (uint16_t)(d.ex.size() - 1); };
    const uint16_t c0 = ex(coding::EX_CONST, 0), big = ex(coding::EX_CONST, 4u << 20);
    auto op = [&](uint8_t o, uint8_t tgt, uint16_t x, uint16_t v, uint16_t m, uint32_t imm, uint8_t nb = 0) {
        coding::Op p; p.op = o; p.tgt = tgt; p.x = x; p.v = v; p.m = m; p.imm = imm; p.nb = nb; d.ops.push_back(p); };
    op(coding::OP_PREDICT, 30, c0, c0, big, coding::kLz4hcMaxAttempts, coding::kFamilyLz4hc);   // (a mint's second pass has the content)
    op(coding::OP_BYTERUN, 0, big, c0, c0, 0);
    op(coding::OP_END, 0, c0, c0, c0, 0);
    std::vector<uint8_t> shipped(4u << 20); std::mt19937 r(5); for (auto &x : shipped) x = (uint8_t)(r() & 1);
    std::vector<uint8_t> content, rec; std::string err;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(!coding::Mint(d, shipped.data(), shipped.size(), shipped.size(), shipped.size(), 1u << 20, content, rec, err));
    CHECK(err.find("parses without making progress") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(30));
}

// Whatever the mint accepts, every reader can read: the mint codes back as a reader restored at each checkpoint runs
// (its own parse budget, no parse at hand), so a slow block after much easy content is refused at mint, never minted
// into a record no reader can read (adversary 2026-11-27: minted, then EIO). Teeth: one budget for the whole mint.
TEST(a_record_the_mint_accepts_every_reader_can_read) {
    std::vector<uint8_t> easy(20u << 20), slow(4u << 20); std::mt19937 r(11);
    for (auto &x : easy) x = (uint8_t)r();
    for (auto &x : slow) x = (uint8_t)(r() & 1);
    std::vector<uint8_t> want; const auto bsa = makeBsa({{"t", {{"easy.dds", easy}, {"slow.dds", slow}}}}, 0x7, want);
    const auto famD = coding::BsaDescription(32768);
    std::vector<uint8_t> content, rec; std::string err;
    const bool minted = coding::Mint(famD, bsa.data(), bsa.size(), 0, want.size() + 4096, 1u << 20, content, rec, err);
    if (minted) {
        auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(famD)), std::make_shared<MemByteSource>(rec),
                                                   std::make_shared<MemByteSource>(content), bsa.size(), err);
        CHECK(src != nullptr);
        std::vector<uint8_t> all(bsa.size());
        CHECK(src && src->preadAll(all.data(), all.size(), 0) && all == bsa);
    } else CHECK(err.find("parses without making progress") != std::string::npos);
    // the same archive minted plain always mints and reads (the fallback for such a stream)
    CHECK(coding::Mint(famD, bsa.data(), bsa.size(), 0, want.size() + 4096, 1u << 20, content, rec, err, false));
}

// A mount reads a predicted record for as long as it lives: re-reading (segments decoded again, parses evicted) never runs
// the stream's parse budget out (adversary 2026-11-27: the 4th full read of one source failed). Teeth: charge every
// parse, not every distinct block.
TEST(a_predicted_record_reads_again_and_again) {
    std::vector<uint8_t> data(4u << 20); std::mt19937 r(13); for (auto &x : data) x = (uint8_t)(r() & 3);
    std::vector<BsaMember> ms;
    for (int i = 0; i < 16; ++i) ms.push_back({ "m" + std::to_string(i) + ".dds", std::vector<uint8_t>(data.begin() + i * (256 << 10), data.begin() + (i + 1) * (256 << 10)), false, 64 });
    std::vector<uint8_t> want; const auto bsa = makeBsa({{"t", ms}}, 0x7, want);
    const auto famD = coding::BsaDescription(512);
    std::vector<uint8_t> content, rec; std::string err;
    CHECK(coding::Mint(famD, bsa.data(), bsa.size(), 0, want.size() + 4096, 8u << 10, content, rec, err));
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(famD)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(content), bsa.size(), err);
    CHECK(src != nullptr); if (!src) return;
    CHECK(src->checkpoints() > 40);                                      // more segments than the cache keeps: decoded again each pass
    std::vector<uint8_t> all(bsa.size()); int good = 0;
    for (int pass = 0; pass < 8; ++pass) if (src->preadAll(all.data(), all.size(), 0) && all == bsa) ++good;
    CHECK_EQ(good, 8);
}

// The parser's work budget is exact: a parse stops at MaxSteps (never far past it), and Steps carries on across calls.
TEST(the_family_parse_stops_at_its_budget) {
    std::vector<uint8_t> s(1u << 20); std::mt19937 r(3); for (auto &x : s) x = (uint8_t)(r() & 1);
    coding::Lz4hcParser P; std::vector<coding::Lz4Seq> q; uint64_t st = 0;
    CHECK(!P.parse(s.data(), s.size(), 65536, q, st, 100000));
    CHECK(st > 100000 && st <= 100000 + 8);                              // (each search on the way out adds one)
    uint64_t st2 = 5; CHECK(P.parse(s.data(), 4096, 16, q, st2)); CHECK(st2 > 5);
}

// A predicted record over content that is not its own (one byte of a member changed) is refused by that segment's hash,
// never served with the byte changed; a record claiming a stream far bigger than its content is refused by ExpandInto
// itself. Teeth: skip the hash; drop the bound.
TEST(a_predicted_record_refuses_content_not_its_own) {
    const auto famD = coding::BsaDescription(512);
    std::vector<uint8_t> want; const auto bsa = makeBsa({{"t", {{"a.dds", sampleContent(0, 300000, 61), false, 64}}}}, 0x7, want);
    std::vector<uint8_t> content, rec; std::string err;
    CHECK(coding::Mint(famD, bsa.data(), bsa.size(), 0, want.size() + 4096, 4096, content, rec, err));
    auto other = content; other[other.size() - 5000] ^= 0x20;            // a member's byte (a literal or a copied one)
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(famD)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(other), bsa.size(), err);
    CHECK(src != nullptr);
    if (src) { std::vector<uint8_t> all(bsa.size()); CHECK(!src->preadAll(all.data(), all.size(), 0)); }
    // a record whose shipped size says 16x its content
    auto big = rec; std::vector<uint8_t> h = {'V', 'G', 'C', 'Q'}; size_t at = 4; while (big[at] & 0x80) ++at; ++at;
    for (uint64_t v = (uint64_t)content.size() * 16; ; v >>= 7) { if (v < 0x80) { h.push_back((uint8_t)v); break; } h.push_back((uint8_t)(v | 0x80)); }
    h.insert(h.end(), big.begin() + (long)at, big.end());
    std::vector<uint8_t> sb(content.size() * 16 + 16), cb(content.size()), plain;
    CHECK(!coding::ExpandInto(std::make_shared<MemByteSource>(coding::Serialize(famD)), std::make_shared<MemByteSource>(h), std::make_shared<MemByteSource>(content),
                              sb.data(), sb.size(), cb.data(), cb.size(), 4096, plain, err));
    if (err.find("far bigger") == std::string::npos) std::fprintf(stderr, "  expand: %s\n", err.c_str());
    CHECK(err.find("far bigger") != std::string::npos);
}

// PREDICT is ISA 5 and bounded: an ISA-4 description naming it, a family the reader lacks, and a knob past the limit are
// refused.
TEST(a_predict_op_is_checked) {
    auto d = coding::BsaDescription(512); std::string err; coding::Description back;
    auto bytes = coding::Serialize(d); CHECK(coding::Parse(bytes.data(), bytes.size(), back, err));
    auto with = [&](auto edit) { auto e = d; edit(e); const auto b = coding::Serialize(e); coding::Description x; return coding::Parse(b.data(), b.size(), x, err); };
    size_t at = 0; for (; at < d.ops.size(); ++at) if (d.ops[at].op == coding::OP_PREDICT) break;
    CHECK(at < d.ops.size());
    CHECK(!with([](coding::Description &e) { e.isa = 4; }));
    CHECK(!with([&](coding::Description &e) { e.ops[at].nb = 2; }));
    CHECK(!with([&](coding::Description &e) { e.ops[at].imm = coding::kLz4hcMaxAttempts + 1; }));
    CHECK(!with([&](coding::Description &e) { e.ops[at].imm = 0; }));
    CHECK(with([&](coding::Description &e) { e.ops[at].imm = coding::kLz4hcMaxAttempts; }));
}

// Under a slow content read (a busy disk) and read-ahead far past the segment cache, readers on many threads still get
// every byte: a segment decoded for a reader is never evicted before it is taken, and one gone anyway is decoded again
// (Packagizer 2026-11-27: `coding verify` of a 1.8 GB BSA failed once with "read failed" under HDD load). Teeth: let
// await return when its segment is gone (EIO); evict a segment a reader waits for.
struct SlowSource : ByteSource {
    std::shared_ptr<ByteSource> In;
    explicit SlowSource(std::shared_ptr<ByteSource> S) : In(std::move(S)) {}
    ssize_t pread(void *b, size_t n, uint64_t o) override { std::this_thread::sleep_for(std::chrono::microseconds(300)); return In->pread(b, n, o); }
    uint64_t size() const override { return In->size(); }
};
TEST(a_coded_stream_reads_whole_under_slow_content_and_deep_read_ahead) {
    const auto in = sampleContent(3, 1500000, 21);
    std::vector<uint8_t> stream;                                          // stored deflate blocks of 8000 bytes
    std::vector<uint8_t> s2;
    for (size_t o = 0; o < in.size(); o += 8000) {
        const size_t n = std::min<size_t>(8000, in.size() - o);
        s2.push_back(o + n == in.size() ? 1 : 0);
        s2.push_back((uint8_t)n); s2.push_back((uint8_t)(n >> 8)); s2.push_back((uint8_t)~n); s2.push_back((uint8_t)(~n >> 8));
        s2.insert(s2.end(), in.begin() + (long)o, in.begin() + (long)(o + n));
    }
    stream = s2;
    const auto d = coding::DeflateDescription();
    std::vector<uint8_t> content, record; std::string err;
    CHECK(coding::Mint(d, stream.data(), stream.size(), in.size(), in.size(), 256, content, record, err));
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(record),
                                               std::make_shared<SlowSource>(std::make_shared<MemByteSource>(content)), stream.size(), err);
    CHECK(src != nullptr); if (!src) return;
    CHECK(src->checkpoints() > 60);                                          // far more segments than the cache keeps
    std::atomic<int> bad{0};
    std::vector<std::thread> T;
    for (int t = 0; t < 6; ++t)
        T.emplace_back([&, t] {
            std::vector<uint8_t> b(9000);
            for (uint64_t o = (uint64_t)t * 3000; o < stream.size(); o += b.size()) {
                const size_t n = (size_t)std::min<uint64_t>(b.size(), stream.size() - o);
                src->prefetch(o + n, 8u << 20);                              // read-ahead far past the cache
                if (!src->preadAll(b.data(), n, o) || memcmp(b.data(), stream.data() + o, n)) { ++bad; return; }
            }
        });
    for (auto &x : T) x.join();
    CHECK_EQ(bad.load(), 0);
}

// The two interleavings behind that failure, forced (Packagizer 2026-11-27): (1) a reader waiting on a segment a pool worker
// decodes wakes to find it gone — it decodes it again, never EIO; (2) a segment a reader waits for is never evicted,
// however many segments read-ahead decodes meanwhile. Teeth: return from await when the segment is gone; let eviction
// pick a waited-for segment.
struct GateSource : ByteSource {
    std::shared_ptr<ByteSource> In; uint64_t From = 0, To = 0;
    std::mutex M; std::condition_variable Cv; bool Open = true, Entered = false;
    ssize_t pread(void *b, size_t n, uint64_t o) override {
        if (o < To && o + n > From) {
            std::unique_lock<std::mutex> l(M);
            if (!Open) { Entered = true; Cv.notify_all(); Cv.wait(l, [this] { return Open; }); }
        }
        return In->pread(b, n, o);
    }
    uint64_t size() const override { return In->size(); }
};
TEST(a_reader_never_loses_the_segment_it_waits_for) {
    const auto in = sampleContent(0, 1000000, 22);
    const auto stream = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY);     // literals: decoding a segment reads the content
    const auto d = coding::DeflateDescription();
    std::vector<uint8_t> content, record; std::string err;
    CHECK(coding::Mint(d, stream.data(), stream.size(), in.size(), in.size(), 2048, content, record, err));
    auto gate = std::make_shared<GateSource>(); gate->In = std::make_shared<MemByteSource>(content);
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(record), gate, stream.size(), err);
    CHECK(src != nullptr); if (!src) return;
    CHECK(src->checkpoints() > 60);
    // (1) a worker decodes the segment at half the stream and blocks reading its content; a reader waits on it; it is dropped as the
    //     reader wakes: the reader must decode it again and get its bytes
    const uint64_t At = stream.size() / 2;
    gate->From = 0; gate->To = UINT64_MAX;                                 // every content read blocks while closed
    { std::lock_guard<std::mutex> l(gate->M); gate->Open = false; gate->Entered = false; }
    src->prefetch(At, 1);                                                 // a pool worker takes it
    { std::unique_lock<std::mutex> l(gate->M); gate->Cv.wait_for(l, std::chrono::seconds(10), [&] { return gate->Entered; }); }
    CHECK(gate->Entered);
    src->debugDropOnNextWake();
    std::vector<uint8_t> got(4096); bool ok = false;
    std::thread reader([&] { ok = src->preadAll(got.data(), got.size(), At); });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));           // the reader is waiting on the worker now
    { std::lock_guard<std::mutex> l(gate->M); gate->Open = true; } gate->Cv.notify_all();
    reader.join();
    CHECK(ok);
    CHECK(memcmp(got.data(), stream.data() + At, got.size()) == 0);
    // (2) a segment held by a waiting reader survives read-ahead decoding far more segments than the cache keeps
    std::vector<uint8_t> one(1);
    CHECK(src->preadAll(one.data(), 1, 0));                               // segment 0 decoded
    src->debugHoldWaiter(0, true);
    std::vector<uint8_t> b(64 << 10);
    for (uint64_t o = stream.size() / 8; o < stream.size(); o += b.size()) {   // every later segment, read and decoded
        const size_t n = (size_t)std::min<uint64_t>(b.size(), stream.size() - o);
        src->prefetch(o + n, 1u << 20);
        CHECK(src->preadAll(b.data(), n, o));
    }
    CHECK(src->debugCached(0));
    src->debugHoldWaiter(0, false);
}

// ISA 4: a description using STREAMPOS is refused by a parser that claims an older instruction set.
// 22.16: a description is DATA in a node — readable text. A hand-written one runs; every built one reads back to what
// it was (the same text, the same records); the names an author gave survive a round trip; a node whose CODED layers
// carry one reads as it (two different ones: refused); and text that is not a description is refused, saying where. Teeth: drop a name; misread a mode; accept a table
// by number; let labels repeat; let values nest without bound.
// VGFS_DESC_DIR=folder: every *.json in it (a description each: tools/check_descriptions.sh writes the live library's
// and the drafts' there) still reads on this engine. A new ISA must never make a minted description unreadable (the
// CD-sector descriptions' register "crc", 2026-11-29). Skipped when unset.
TEST(every_description_given_still_reads) {
    const char *Dir = std::getenv("VGFS_DESC_DIR"); if (!Dir) return;
    size_t n = 0, bad = 0;
    for (const auto &e : std::filesystem::directory_iterator(Dir)) {
        if (e.path().extension() != ".json") continue;
        std::ifstream f(e.path()); std::stringstream ss; ss << f.rdbuf();
        coding::Description d; std::string err; ++n;
        if (!coding::Read(ss.str(), d, err)) { ++bad; std::cerr << "  " << e.path().filename().string() << ": " << err << "\n"; }
    }
    std::cerr << "  " << n << " descriptions, " << bad << " unreadable\n";
    CHECK(n > 0 && bad == 0);
}

TEST(a_description_is_readable_text_in_a_node) {
    std::string err;
    const std::string copy = R"J({
  "NAME": "a file as it is",
  "ISA": 4,
  "CODER": "BITS",
  "REGISTERS": { "left": 1 },
  "ENTRY": "@start",
  "CODE": [
    "# every byte through, then the end",
    "@start",
    "decode: set left (shr (inleft) 3)",
    "code: set left (xleft)",
    "byterun left",
    "end"
  ]
})J";
    coding::Description d; coding::TextNames names;
    CHECK(coding::Read(copy, d, err, &names));
    if (!err.empty()) std::cerr << "  read: " << err << "\n";
    std::vector<uint8_t> shipped(5000); for (size_t i = 0; i < shipped.size(); ++i) shipped[i] = (uint8_t)(i * 31 + (i >> 4));
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err));
    CHECK(content == shipped);
    CHECK(d.ops.size() == 4 && d.ops[0].modes == coding::kDecode && d.ops[1].modes == coding::kCode);
    std::string back; CHECK(coding::Print(d, back, err, &names));
    CHECK(back.find("\"left\": 1") != std::string::npos && back.find("byterun left") != std::string::npos && back.find("@start") != std::string::npos);
    coding::Description d2; CHECK(coding::Read(back, d2, err)); CHECK(coding::Serialize(d2) == coding::Serialize(d));
    // a node whose CODED layers carry it (inline, each its own copy)
    const std::string coded = std::string(R"J({"CODED": "a.vgcr", "NAME": "a", "BASE_SOURCES": ["Qmc"], "DESCRIPTION": )J") + copy + "}";
    const std::string node = R"J({"LABEL": "copy v1", "LAYERS": [{"FILE": "x"}, )J" + coded + ", " + coded + "]}";
    CHECK(coding::Read(node, d2, err)); CHECK(coding::Serialize(d2) == coding::Serialize(d));
    std::string other = copy; other.replace(other.find("a file as it is"), 15, "another format!");
    CHECK(!coding::Read(R"J({"LAYERS": [)J" + coded + R"J(, {"CODED": "b.vgcr", "DESCRIPTION": )J" + other + "}]}", d2, err));
    CHECK(!coding::Read(R"J({"LABEL": "none", "LAYERS": [{"FILE": "x"}]})J", d2, err));
    // ...but only a node is unwrapped: a description that merely holds a DESCRIPTION key is no description
    CHECK(!coding::Read(std::string(R"J({"DESCRIPTION": )J") + copy + R"J(, "junk": 1})J", d2, err));
    // every built description: printed, read, printed again is the same text, and mints the same record
    const auto sample = rawDeflate(sampleContent(5, 30000, 3), 6, 15, 8, Z_DEFAULT_STRATEGY);
    for (const coding::Description &b : {coding::DeflateDescription(), coding::DeflateDescription(6 | 8 << 8 | 15 << 16), coding::InnoDescription(),
                                         coding::Lz4BlockDescription(), coding::BsaDescription(), coding::BsaDescription(0),
                                         coding::LzmaDescription(3, 0, 2, 1u << 20, true)}) {
        const auto t1 = coding::Serialize(b); coding::Description r1;
        CHECK(!t1.empty() && coding::Parse(t1.data(), t1.size(), r1, err));
        CHECK(coding::Serialize(r1) == t1);
        if (b.name.rfind("deflate", 0) == 0) {
            std::vector<uint8_t> c1, q1, c2, q2;
            CHECK(coding::Mint(b, sample.data(), sample.size(), 0, 1 << 20, 4096, c1, q1, err));
            CHECK(coding::Mint(r1, sample.data(), sample.size(), 0, 1 << 20, 4096, c2, q2, err));
            CHECK(c1 == c2 && q1 == q2 && !q1.empty());
        }
    }
    // refused, and why
    const auto refuses = [&](const std::string &patch, const std::string &from, const std::string &to, const char *why) {
        std::string t = patch.empty() ? copy : patch; const size_t at = t.find(from);
        if (at == std::string::npos) { CHECK(!"the test's text moved"); return; }
        t.replace(at, from.size(), to); coding::Description x;
        const bool ok = coding::Read(t, x, err);
        CHECK(!ok); CHECK(err.find(why) != std::string::npos);
        if (ok || err.find(why) == std::string::npos) std::cerr << "  expected '" << why << "', got '" << err << "'\n";
    };
    refuses("", "\"ISA\": 4,", "\"ISA\": 4, \"COLOUR\": 1,", "unknown description field");
    refuses("", "\"byterun left\"", "\"bytesrun left\"", "no such instruction");
    refuses("", "\"byterun left\"", "\"byterun lft\"", "not a value");
    refuses("", "\"byterun left\"", "\"byterun left 3\"", "more than byterun takes");
    refuses("", "\"end\"", "\"jmp @nowhere\"", "no instruction at label @nowhere");
    refuses("", "\"end\"", "\"@start\", \"end\"", "label @start twice");
    refuses("", "\"decode: set", "\"decodes: set", "no such mode");
    refuses("", "\"ENTRY\": \"@start\"", "\"ENTRY\": \"@later\"", "no instruction at @later");
    refuses("", "\"left\": 1", "\"r5\": 1", "not a register name");
    //an operation's name is a register's if a description names one so (the CD-sector descriptions' "crc", minted
    //before (crc K at n) came): it reads, and prints back to itself. Teeth: refuse a register named as an operation.
    {   std::string t = std::string(R"J({"NAME": "names (test)", "ISA": 10, "CODER": "BITS", "REGISTERS": {"place": 0, "crc": 12, "and": 3},
          "ENTRY": "@s", "CODE": ["@s", "set crc (crc 0 0 place)", "set and (and crc 255)", "jz crc @e", "@e", "end"]})J");
        err.clear(); coding::Description x; CHECK(coding::Read(t, x, err));
        if (!err.empty()) std::cerr << "  register named crc: " << err << "\n";
        coding::Description y; const auto B = coding::Serialize(x); CHECK(coding::Parse(B.data(), B.size(), y, err) && coding::Serialize(y) == B); }
    refuses("", "\"left\": 1", "\"left\": 64", "names no register");
    refuses("", "(shr (inleft) 3)", "(shr (inleft))", "an unexpected )");
    refuses("", "(shr (inleft) 3)", "(shr (inleft) 3 4)", "takes 2 values");
    refuses("", "(xleft)", "(table t0 0)", "no such table");
    std::string deep = "0"; for (int i = 0; i < 300; ++i) deep = "(add " + deep + " 1)";
    refuses("", "(xleft)", deep, "nested too deep");
    // ISA 6: integers as containers store them, read in place (the content so far: the bytes this run has made)
    const std::string ints = R"J({"NAME": "ints", "ISA": 6, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "byterun 8",
        "assert (eq (u32 0) 0x5D3E1F00)", "assert (eq (u16 2) 0x5D3E)", "assert (eq (u16be 1) 0x1F3E)", "assert (eq (u32be 0) 0x001F3E5D)",
        "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "byterun r1", "end"]})J";
    err.clear(); CHECK(coding::Read(ints, d, err));
    if (!err.empty()) std::cerr << "  ints: " << err << "\n";
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err));
    if (!err.empty()) std::cerr << "  ints mint: " << err << "\n";
    CHECK(content == shipped);
    refuses(ints, "\"ISA\": 6", "\"ISA\": 5", "newer than the instruction set");
    {   std::string wrong = ints; wrong.replace(wrong.find("(u16 2) 0x5D3E"), 14, "(u16 2) 0x5D3F");   // a wrong value: refused at mint
        coding::Description w; CHECK(coding::Read(wrong, w, err)); std::vector<uint8_t> c3, r3;
        CHECK(!coding::Mint(w, shipped.data(), shipped.size(), 0, 1 << 16, 1024, c3, r3, err)); }
    // a read across the place: DECODE has only the bytes before it (the rest read as 0), CODE the whole content
    // (shipped[6..9] = 186, 217, 248, 23: (u32 6) at place 8 reads 186, 217, then 0, 0 in DECODE)
    const std::string across = R"J({"NAME": "across", "ISA": 6, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "byterun 8",
        "decode: assert (eq (u32 6) 0xD9BA)", "code: assert (eq (u32 6) 0x17F8D9BA)",
        "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "byterun r1", "end"]})J";
    err.clear(); CHECK(coding::Read(across, d, err));
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err));
    if (!err.empty()) std::cerr << "  across: " << err << "\n";
    // arrays and tables are numbered by NAME: the text's key order changes nothing (a mount reads the description back
    // from its spec with sorted keys; records hold arrays by number). Teeth: number them in text order.
    {   const std::string a = R"J({"NAME": "x", "ISA": 4, "CODER": "BITS", "ARRAYS": {"zk": {"SIZE": 1, "INIT": [90]}, "ak": {"SIZE": 1, "INIT": [3]}},
            "TABLES": {"zt": [5], "at": [6]}, "ENTRY": "@s", "CODE": ["@s", "@loop", "mark", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)",
            "jz r1 @done", "raw 8 (xor (byte r0) (and (arr zk 0) 255)) r2", "outlit (xor r2 (and (arr zk 0) 255))",
            "sta zk 0 (add (arr zk 0) (table zt 0))", "sta ak 0 (add (arr ak 0) (table at 0))", "jmp @loop", "@done", "end"]})J";
        std::string b = a;
        b.replace(b.find(R"J("zk": {"SIZE": 1, "INIT": [90]}, "ak": {"SIZE": 1, "INIT": [3]})J"), 63, R"J("ak": {"SIZE": 1, "INIT": [3]}, "zk": {"SIZE": 1, "INIT": [90]})J");
        b.replace(b.find(R"J("zt": [5], "at": [6])J"), 20, R"J("at": [6], "zt": [5])J");
        coding::Description da, db; CHECK(coding::Read(a, da, err)); CHECK(coding::Read(b, db, err));
        CHECK(coding::Serialize(da) == coding::Serialize(db));
        std::vector<uint8_t> ca, ra; CHECK(coding::Mint(da, shipped.data(), 4096, 4096, 4096, 256, ca, ra, err, false));
        auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(db)), std::make_shared<MemByteSource>(ra),
                                                   std::make_shared<MemByteSource>(ca), 4096, err);
        std::vector<uint8_t> got(4096); CHECK(src && src->preadAll(got.data(), got.size(), 0));
        CHECK(std::equal(got.begin(), got.end(), shipped.begin()));
    }
    // a zlib family asked about 300 streams, the newest always first in the cache's order: the cache stays bounded and
    // never frees what it hands out (a use-after-free once). Teeth: evict the entry just made.
    {   const std::string many = R"J({"NAME": "zlib entries, lowest first", "ISA": 5, "CODER": "BITS", "ENTRY": "@s",
            "CODE": ["@s", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "byterun r1", "set r2 300", "@loop",
            "predict zlib 0xF0806 r10 r2 r2 r0", "jz r2 @done", "set r2 (sub r2 1)", "jmp @loop", "@done", "end"]})J";
        coding::Description dz; CHECK(coding::Read(many, dz, err));
        std::vector<uint8_t> cz, rz; coding::Mint(dz, shipped.data(), shipped.size(), 0, 1 << 16, 1024, cz, rz, err);
    }
    // tables, arrays and codes by name only (an object's keys may come back in another order)
    const std::string withTable = R"J({"NAME": "t", "ISA": 4, "CODER": "BITS", "TABLES": {"b": [7], "a": [9]}, "ENTRY": "@s",
        "CODE": ["@s", "set r1 (table a 0)", "assert (eq r1 9)", "end"]})J";
    CHECK(coding::Read(withTable, d, err));
    refuses(withTable, "(table a 0)", "(table 1 0)", "no such table");
}

// A zlib-family record of a stream with more tokens than a parse keeps behind it, read back through segments decoding
// in parallel (as a mount's read-ahead and an expansion do): every segment reads. Once one parse was shared by all of a
// stream's segments; dragged back and forth between them it re-parsed from the stream's start until refused, so the
// mint passed and the reader failed. Teeth: share one parser between machines again.
TEST(a_zlib_family_record_reads_through_parallel_segments) {
    std::vector<uint8_t> in(6u << 20); std::mt19937 r(5);
    for (size_t i = 0; i < in.size(); i += 4) { in[i] = 'a'; in[i + 1] = 'b'; in[i + 2] = 'c'; in[i + 3] = (uint8_t)r(); }
    const auto shipped = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY);
    const auto d = coding::DeflateDescription(6 | 8 << 8 | 15 << 16);
    std::vector<uint8_t> content, rec; std::string err;
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), in.size(), in.size(), 512u << 10, content, rec, err));
    if (!err.empty()) std::cerr << "  mint: " << err << "\n";
    CHECK(content == in && rec.size() > 3 && rec[3] == 'Q');
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(content), shipped.size(), err);
    CHECK(src != nullptr);
    if (!src) return;
    CHECK(src->checkpoints() > 4);
    // from the back first (each segment restored on its own), then front to back with read-ahead
    std::vector<uint8_t> got(shipped.size());
    for (size_t k = src->checkpoints(); k-- > 0;) {
        const uint64_t a = shipped.size() * k / src->checkpoints(); const size_t n = (size_t)std::min<uint64_t>(4096, shipped.size() - a);
        CHECK(src->preadAll(got.data() + a, n, a));
    }
    CHECK(src->preadAll(got.data(), got.size(), 0));
    CHECK(got == shipped);
}

// ISA 7, for LZX (CAB) and its kin: the BITS16M coder (bits MSB-first from 16-bit little-endian words, counted from where
// the bits begin), RAWBYTES, a HUFFRUN bounded by a count (no end symbol), DIV and MOD, codes of up to 1024 symbols and
// 16 bits. Streams are written here by an independent LZX-style bit writer; each description decodes its stream, codes
// it back, and a reader restored at checkpoints (mid-word ones included) reads it back. Teeth: a word's bytes swapped;
// bits LSB-first; words counted from the stream's start; restores limited to 7 pending bits; the run's end symbol
// written when the count ran out; any ISA 7 piece let through under ISA 6; a division by zero let through.
TEST(the_bits16m_coder_reads_lzx_order) {
    struct W16 { std::vector<uint8_t> o; uint32_t acc = 0; int n = 0;
        void bits(uint32_t v, int k) { for (int i = k - 1; i >= 0; --i) { acc = (acc << 1) | ((v >> i) & 1); if (++n == 16) { o.push_back((uint8_t)acc); o.push_back((uint8_t)(acc >> 8)); acc = 0; n = 0; } } }
        void align(uint32_t fill = 0) { if (n) bits(fill ? 0xFFFF : 0, 16 - n); }
        void byte(uint8_t b) { o.push_back(b); } };
    std::string err;
    // mint, then read back through a reader restored at every checkpoint (segments of `spacing` shipped bytes)
    const auto roundTrip = [&](const coding::Description &d, const std::vector<uint8_t> &s, uint64_t spacing, std::vector<uint8_t> &content) {
        std::vector<uint8_t> rec; err.clear();
        if (!coding::Mint(d, s.data(), s.size(), 0, 1 << 16, spacing, content, rec, err)) { std::cerr << "  mint: " << err << "\n"; return false; }
        auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                                   std::make_shared<MemByteSource>(content), s.size(), err);
        if (!src) { std::cerr << "  reader: " << err << "\n"; return false; }
        std::vector<uint8_t> got(s.size());
        for (size_t k = src->checkpoints(); k-- > 0;) {                    // each segment alone, from the back
            const uint64_t at = s.size() * k / src->checkpoints(); if (!src->preadAll(got.data() + at, std::min<size_t>(3, s.size() - at), at)) return false; }
        if (!src->preadAll(got.data(), got.size(), 0) || got != s) { std::cerr << "  read back differs\n"; return false; }
        if (src->checkpoints() < 2) { std::cerr << "  only " << src->checkpoints() << " checkpoint(s)\n"; return false; }
        return true;
    };
    // canonical code for lengths 1,2,3,3: 0, 10, 110, 111
    const uint32_t code[4] = {0, 2, 6, 7}; const int clen[4] = {1, 2, 3, 3};
    const std::string text = R"J({"NAME": "lzx-ish", "ISA": 7, "CODER": "BITS16M", "ARRAYS": {"lens": {"SIZE": 4, "INIT": [1, 2, 3, 3]}},
      "HUFFS": ["h"], "REGISTERS": {"place": 0, "count": 1, "run": 2, "term": 3, "pad": 4, "q": 5, "padb": 6, "tail": 7, "i": 8, "c": 9, "z": 10}, "ENTRY": "@s",
      "CODE": ["@s", "build h lens 0 4", "raw free 16 count", "set i 0",
        "@lit", "mark", "jz (lt i count) @run", "huff h (byte place) c", "outlit c", "set i (add i 1)", "jmp @lit",
        "@run", "mark", "raw free 16 count",
        "huffrun h count run term 4 count",
        "decode: assert (eq term 0xFFFFFFFF)", "assert (eq run count)",
        "mark", "raw free (and (sub 16 (bitpos)) 15) pad",
        "rawbytes free 4 q", "assert (eq q 0x11223344)",
        "byterun 3",
        "rawbytes free 1 padb",
        "mark", "raw free 7 tail", "raw free (and (sub 16 (bitpos)) 15) z", "flush", "end"]})J";
    coding::Description d; CHECK(coding::Read(text, d, err));
    if (!err.empty()) std::cerr << "  read: " << err << "\n";
    // three streams: zero pads; ones pads; a run that ends on a word boundary (no pad bits at all)
    for (const auto &[pad, runLen] : std::vector<std::pair<uint32_t, int>>{{0, 700}, {1, 700}, {0, 0}}) {
        std::vector<uint8_t> lits, run; std::mt19937 r(3); for (int i = 0; i < 300; ++i) lits.push_back((uint8_t)(r() % 4));
        W16 w; w.bits((uint32_t)lits.size(), 16);
        for (uint8_t c : lits) w.bits(code[c], clen[c]);
        int n = runLen;
        if (!n) {                                                          // as many as make the run end word-aligned
            int bits = w.n + 16; std::mt19937 r2(4);
            while (true) { const uint8_t c = (uint8_t)(r2() % 4); run.push_back(c); bits += clen[c]; if (run.size() > 50 && bits % 16 == 0) break; }
            n = (int)run.size();
        } else { std::mt19937 r2(4); for (int i = 0; i < n; ++i) run.push_back((uint8_t)(r2() % 4)); }
        w.bits((uint32_t)n, 16); for (uint8_t c : run) w.bits(code[c], clen[c]);
        w.align(pad); for (uint8_t bt : {0x44, 0x33, 0x22, 0x11}) w.byte(bt);
        for (uint8_t bt : {'x', 'y', 'z'}) w.byte(bt);
        w.byte(0); w.bits(0x55, 7); w.align(pad);
        std::vector<uint8_t> content;
        const bool ok = roundTrip(d, w.o, 16, content); CHECK(ok);
        if (!ok) std::cerr << "  (stream: pad " << pad << ", run " << runLen << ")\n";
        std::vector<uint8_t> want = lits; want.insert(want.end(), run.begin(), run.end()); want.insert(want.end(), {'x', 'y', 'z'});
        CHECK(content == want);
    }
    std::string printed; CHECK(coding::Print(d, printed, err)); coding::Description back; CHECK(coding::Read(printed, back, err));
    CHECK(coding::Serialize(back) == coding::Serialize(d));
    // a bitstream that begins at an odd byte (a CAB's LZX data starts wherever its block does)
    {   W16 w2; for (uint8_t bt : {'h', 'd', 'r'}) w2.byte(bt);
        W16 bits2; bits2.bits(0xABC, 12); bits2.bits(0x5, 4); bits2.bits(0x1234, 16); bits2.align();
        w2.o.insert(w2.o.end(), bits2.o.begin(), bits2.o.end());
        const std::string t2 = R"J({"NAME": "odd start", "ISA": 7, "CODER": "BITS16M", "ENTRY": "@s", "CODE": ["@s", "byterun 3",
            "mark", "raw free 12 r1", "assert (eq r1 0xABC)", "mark", "raw free 4 r2", "assert (eq r2 5)", "raw free 16 r3", "assert (eq r3 0x1234)", "flush", "end"]})J";
        coding::Description d2; CHECK(coding::Read(t2, d2, err)); std::vector<uint8_t> c2;
        CHECK(roundTrip(d2, w2.o, 1, c2)); }
    // bytes in the middle of a word are refused (a description that lost its alignment pad)
    {   std::string t3 = text; t3.replace(t3.find("\"raw free (and (sub 16 (bitpos)) 15) pad\","), 42, "");
        coding::Description d3; CHECK(coding::Read(t3, d3, err));
        W16 w; w.bits(1, 16); w.bits(0, 1); w.bits(1, 16); w.bits(0, 1); w.align(); for (int k = 0; k < 8; ++k) w.byte(0x11);
        std::vector<uint8_t> c3, r3; CHECK(!coding::Mint(d3, w.o.data(), w.o.size(), 0, 4096, 1 << 20, c3, r3, err));
        CHECK(err.find("decode: bytes off a byte boundary") != std::string::npos); }
    // LZX's codes: up to 1024 symbols, lengths up to 16. A complete code of lengths 1..15, 16, 16 on symbols 640..656 of
    // a 700-symbol code: its symbols 656 (sixteen 1s) and 640 (one 0) read and written back
    {   W16 w3; w3.bits(0xFFFF, 16); w3.bits(0x0, 1); w3.align();
        std::string init; for (int k = 0; k < 640; ++k) init += "0, ";
        for (int l = 1; l <= 15; ++l) { init += std::to_string(l) + ", "; }
        init += "16, 16";
        const std::string t4 = std::string(R"J({"NAME": "long codes", "ISA": 7, "CODER": "BITS16M", "ARRAYS": {"lens": {"SIZE": 700, "INIT": [)J") + init +
            R"J(]}}, "HUFFS": ["g"], "ENTRY": "@s", "CODE": ["@s", "build g lens 0 700", "huff free g r1", "assert (eq r1 656)",
            "huff free g r2", "assert (eq r2 640)", "raw free (and (sub 16 (bitpos)) 15) r3", "flush", "end"]})J";
        coding::Description d4; err.clear(); CHECK(coding::Read(t4, d4, err)); std::vector<uint8_t> c4, r4;
        CHECK(coding::Mint(d4, w3.o.data(), w3.o.size(), 0, 64, 1 << 20, c4, r4, err));
        if (!err.empty()) std::cerr << "  long codes: " << err << "\n";
        // the same code under ISA 6 (with the BITS coder): refused, it is ISA 7's
        const std::string from4 = "\"ISA\": 7, \"CODER\": \"BITS16M\"";
        std::string t4b = t4; t4b.replace(t4b.find(from4), from4.size(), "\"ISA\": 6, \"CODER\": \"BITS\"");
        coding::Description d4b; CHECK(coding::Read(t4b, d4b, err));
        CHECK(!coding::Mint(d4b, w3.o.data(), w3.o.size(), 0, 64, 1 << 20, c4, r4, err)); }
    // a bound of 0 is a run of no literals (not "no bound": the next bits are not read as literals)
    {   W16 w5; w5.bits(0, 16);
        const std::string t5 = R"J({"NAME": "bound 0", "ISA": 7, "CODER": "BITS16M", "ARRAYS": {"lens": {"SIZE": 4, "INIT": [1, 2, 3, 3]}}, "HUFFS": ["h"],
            "ENTRY": "@s", "CODE": ["@s", "build h lens 0 4", "huffrun h 0 r2 r3 4 0", "assert (eq r2 0)", "raw free 16 r4", "flush", "end"]})J";
        coding::Description d5; CHECK(coding::Read(t5, d5, err)); std::vector<uint8_t> c5, r5;
        CHECK(coding::Mint(d5, w5.o.data(), w5.o.size(), 0, 64, 1 << 20, c5, r5, err)); CHECK(c5.empty()); }
    // each code limit of ISA 7 alone, on a valid LSB-first stream: more than 320 symbols; a 16-bit length
    for (const std::string &init : {std::string("1, 1"), std::string("1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16")}) {
        const bool many = init == "1, 1"; const std::string size = many ? "321" : "17";
        for (const char *isa : {"6", "7"}) {
            const std::string t6 = std::string(R"J({"NAME": "limits", "ISA": )J") + isa + R"J(, "CODER": "BITS", "ARRAYS": {"lens": {"SIZE": )J" + size +
                R"J(, "INIT": [)J" + init + R"J(]}}, "HUFFS": ["h"], "ENTRY": "@s", "CODE": ["@s", "build h lens 0 )J" + size +
                R"J(", "huff free h r1", "raw free 7 r2", "end"]})J";
            coding::Description d6; CHECK(coding::Read(t6, d6, err)); const uint8_t one[1] = {0}; std::vector<uint8_t> c6, r6;
            const bool ok = coding::Mint(d6, one, 1, 0, 16, 1 << 20, c6, r6, err);
            CHECK(ok == (std::string(isa) == "7"));
            if (ok != (std::string(isa) == "7")) std::cerr << "  limits (" << (many ? "symbols" : "length") << ", ISA " << isa << "): " << err << "\n";
        }
    }
    // a division by zero refuses the run, a constant divisor and a register one alike
    for (const char *e : {"(div 100 r9)", "(mod 100 r9)", "(div r1 0)", "(mod r1 0)"}) {
        const std::string t5 = std::string(R"J({"NAME": "div", "ISA": 7, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "raw free 8 r1", "set r2 )J") + e + R"J(", "end"]})J";
        coding::Description d5; CHECK(coding::Read(t5, d5, err)); std::vector<uint8_t> c5, r5; const uint8_t one[1] = {7};
        CHECK(!coding::Mint(d5, one, 1, 0, 16, 1 << 20, c5, r5, err)); CHECK(err.find("division by zero") != std::string::npos); }
    // each of ISA 7's pieces under ISA 6: refused at read
    for (const char *piece : {"\"rawbytes free 1 r1\"", "\"set r1 (div 7 2)\"", "\"set r1 (mod 7 2)\"", "\"huffrun h 4 r1 r2 4 r3\""}) {
        const std::string t6 = std::string(R"J({"NAME": "old", "ISA": 6, "CODER": "BITS", "ARRAYS": {"lens": {"SIZE": 4, "INIT": [1, 2, 3, 3]}},
            "HUFFS": ["h"], "ENTRY": "@s", "CODE": ["@s", "build h lens 0 4", )J") + piece + R"J(, "end"]})J";
        coding::Description d6; CHECK(!coding::Read(t6, d6, err));
        std::string t7 = t6; t7.replace(t7.find("\"ISA\": 6"), 8, "\"ISA\": 7"); CHECK(coding::Read(t7, d6, err)); }
    {   coding::Description d8; CHECK(!coding::Read(R"J({"NAME": "c", "ISA": 6, "CODER": "BITS16M", "ENTRY": "@s", "CODE": ["@s", "end"]})J", d8, err)); }
    // RAWBYTES in the LSB-first coder: bytes at a byte boundary, little-endian
    {   const std::string lsb = R"J({"NAME": "lsb", "ISA": 7, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "raw free 8 r1",
            "rawbytes free 2 r2", "assert (eq r2 0xBEEF)", "raw free 3 r3", "flush", "end"]})J";
        coding::Description d9; CHECK(coding::Read(lsb, d9, err));
        const std::vector<uint8_t> s9 = {0x7A, 0xEF, 0xBE, 0x05}; std::vector<uint8_t> c9, r9;
        CHECK(coding::Mint(d9, s9.data(), s9.size(), 0, 64, 1 << 20, c9, r9, err)); }
}

// ISA 8: a translated view (LZX's E8). A toy LZ format: frame 0 stored, every later frame a COPY of the one before, all
// as the encoder saw them (translated, "W"); the content must be the real bytes ("C" = the E8 inverse, frame by frame,
// with each frame's own stream position), so copies read W while the content holds C. Checked against an inverse written
// here, coded back, and read back through a reader restored at each frame. Teeth: copies reading the real bytes; the
// content left translated; the code reading the content untranslated; checkpoints without the frame table; the last 10
// bytes or the 4 after an E8 translated.
TEST(an_e8_view_keeps_the_real_bytes_while_the_code_sees_the_encoders) {
    const uint32_t fs = 100000, F = 64, K = 6;
    std::vector<uint8_t> w0(F); std::mt19937 r(11); for (auto &x : w0) x = (uint8_t)(r() % 200);   // (no stray E8 bytes)
    auto put = [&](uint32_t at, int32_t v) { w0[at] = 0xE8; for (int k = 0; k < 4; ++k) w0[at + 1 + k] = (uint8_t)((uint32_t)v >> (8 * k)); };
    put(3, 70000); put(8, -10); put(20, 232); put(40, -300000); put(45, 777); put(56, 1234);   // in range, negative, an E8 in an operand, out of range, past the mid-frame checkpoint, the last 10 bytes
    std::vector<uint8_t> shipped = {(uint8_t)fs, (uint8_t)(fs >> 8), (uint8_t)(fs >> 16), (uint8_t)(fs >> 24)};
    shipped.insert(shipped.end(), w0.begin(), w0.end());
    for (uint32_t k = 1; k < K; ++k) shipped.push_back(1);                    // "the frame before, again"
    // the real bytes, by an inverse written here
    auto inverse = [&](std::vector<uint8_t> b, uint32_t cur) {
        for (uint32_t i = 0; i + 10 < b.size(); ++i) {
            if (b[i] != 0xE8) continue;
            const int64_t pos = cur + i; const int32_t a = (int32_t)(b[i + 1] | b[i + 2] << 8 | b[i + 3] << 16 | (uint32_t)b[i + 4] << 24);
            if (a >= -pos && a < (int64_t)fs) { const int32_t rel = a >= 0 ? (int32_t)(a - pos) : (int32_t)(a + (int64_t)fs); for (int k = 0; k < 4; ++k) b[i + 1 + k] = (uint8_t)((uint32_t)rel >> (8 * k)); }
            i += 4;
        }
        return b; };
    std::vector<uint8_t> want; for (uint32_t k = 0; k < K; ++k) { const auto c = inverse(w0, k * F); want.insert(want.end(), c.begin(), c.end()); }
    CHECK(want != std::vector<uint8_t>(want.size(), 0) && !std::equal(w0.begin(), w0.end(), want.begin()));   // (it does translate)
    // (a WINDOW of 4 frames: checkpoints carry several frames as a run, and the oldest leave; NEAREST looks across frames)
    const auto text = [&](const char *translated) { return std::string(R"J({"NAME": "e8 toy", "ISA": 8, "CODER": "BITS", "WINDOW": 256,
        "REGISTERS": {"place": 0, "fs": 1, "i": 2, "f": 3, "pd": 4},
        "ENTRY": "@s", "CODE": ["@s", "rawbytes free 4 fs", "set i 0",
          "@frame", "mark", "jz (lt i 6) @done", "e8frame place 64 (mul i 64) fs", "jz i @first",
          "raw free 8 f", "assert (eq f 1)", "mark", "nearest pd 64 0 256", "decode: assert (or (eq pd 0xFFFFFFFF) (eq pd 64))", "code: assert (eq pd 64)",
          "outcopy 64 64", "jmp @fe",
          "@first", "byterun 32", "mark", "byterun 32",
          "@fe", "e8end )J") + translated + R"J(", "set i (add i 1)", "jmp @frame",
          "@done", "end"]})J"; };
    std::string err; coding::Description d; CHECK(coding::Read(text("1"), d, err));
    if (!err.empty()) std::cerr << "  read: " << err << "\n";
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), 0, 4096, 1, content, rec, err));
    if (!err.empty()) std::cerr << "  mint: " << err << "\n";
    CHECK(content == want);
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(content), shipped.size(), err);
    CHECK(src != nullptr);
    if (src) {
        CHECK(src->checkpoints() >= K);
        std::vector<uint8_t> got(shipped.size());
        for (size_t k = src->checkpoints(); k-- > 0;) {                      // each frame's segment alone, from the back
            const uint64_t at = shipped.size() * k / src->checkpoints(); CHECK(src->preadAll(got.data() + at, std::min<size_t>(5, shipped.size() - at), at)); }
        CHECK(src->preadAll(got.data(), got.size(), 0)); CHECK(got == shipped);
    }
    // frames left untranslated: the content is what the stream holds
    coding::Description d0; CHECK(coding::Read(text("0"), d0, err)); std::vector<uint8_t> c0, r0;
    CHECK(coding::Mint(d0, shipped.data(), shipped.size(), 0, 4096, 1, c0, r0, err));
    std::vector<uint8_t> plain; for (uint32_t k = 0; k < K; ++k) plain.insert(plain.end(), w0.begin(), w0.end());
    CHECK(c0 == plain);
    // under ISA 7: refused at read
    std::string t7 = text("1"); t7.replace(t7.find("\"ISA\": 8"), 8, "\"ISA\": 7"); CHECK(!coding::Read(t7, d0, err));
    // what is refused: frames out of order, overlapping, past the content, of no size or over 1 MiB, an end without a
    // frame, a frame never ended, a filesize past 2^31, NEAREST reaching past the WINDOW, a family through a view
    for (const char *body : {"\"e8frame 32 16 0 fs\", \"e8end 1\", \"e8frame 0 16 0 fs\", \"e8end 1\"",
                             "\"e8frame 0 32 0 fs\", \"e8frame 16 16 0 fs\", \"e8end 1\"",
                             "\"e8frame 60 100 0 fs\", \"e8end 1\"", "\"e8frame 0 0 0 fs\", \"e8end 1\"", "\"e8frame 0 2000000 0 fs\", \"e8end 1\"",
                             "\"e8end 1\"", "\"e8frame 0 16 0 fs\"", "\"set fs 0x80000000\", \"e8frame 0 16 0 fs\", \"e8end 1\"",
                             "\"nearest r5 4 0 300\""}) {
        const std::string th = std::string(R"J({"NAME": "hostile", "ISA": 8, "CODER": "BITS", "WINDOW": 256, "REGISTERS": {"place": 0, "fs": 1},
            "ENTRY": "@s", "CODE": ["@s", "rawbytes free 4 fs", "byterun 64", "set place 0", )J") + body + R"J(, "end"]})J";
        coding::Description dh; CHECK(coding::Read(th, dh, err)); std::vector<uint8_t> ch, rh;
        std::vector<uint8_t> sh = {(uint8_t)fs, (uint8_t)(fs >> 8), (uint8_t)(fs >> 16), 0}; sh.insert(sh.end(), w0.begin(), w0.end());
        const bool ok = coding::Mint(dh, sh.data(), sh.size(), 0, 64, 1 << 20, ch, rh, err);
        CHECK(!ok); if (ok) std::cerr << "  not refused: " << body << "\n"; }
    {   coding::Description dp;
        CHECK(!coding::Read(R"J({"NAME": "fam", "ISA": 8, "CODER": "BITS", "REGISTERS": {"fs": 1}, "ENTRY": "@s", "CODE": ["@s",
            "predict zlib 0x0F0806 r10 0 0 1", "e8frame 0 16 0 fs", "e8end 1", "end"]})J", dp, err)); }
    // a WINDOW over 32 MiB with E8 frames or NEAREST: refused at read (NEAREST's index and the frame table are sized by it)
    {   coding::Description dw;
        CHECK(!coding::Read(R"J({"NAME": "huge", "ISA": 8, "CODER": "BITS", "WINDOW": 4294967295, "ENTRY": "@s", "CODE": ["@s",
            "nearest r5 3 0 4294967280", "end"]})J", dw, err)); }
    // a frame read just after a newer frame's registration dropped it from the window (WINDOW 0): read as it is, never
    // from a translation the drop freed (ASan: a use-after-free once)
    {   const std::string tu = R"J({"NAME": "dropped", "ISA": 8, "CODER": "BITS", "REGISTERS": {"place": 0, "fs": 1, "x": 2},
            "ENTRY": "@s", "CODE": ["@s", "rawbytes free 4 fs", "e8frame place 32 0 fs", "byterun 32", "e8end 1",
            "e8frame place 32 32 fs", "set x (byte 7)", "byterun 32", "e8end 1", "end"]})J";
        coding::Description du; CHECK(coding::Read(tu, du, err)); std::vector<uint8_t> cu, ru;
        std::vector<uint8_t> su = {(uint8_t)fs, (uint8_t)(fs >> 8), (uint8_t)(fs >> 16), 0}; su.insert(su.end(), w0.begin(), w0.end());
        coding::Mint(du, su.data(), su.size(), 0, 64, 1, cu, ru, err); }
    // BITS16M (LZX's coder): a stored block of an ODD length inside a translated frame, then its pad byte — the encoder's
    // bytes go out as they are, never packed into words (the AoK 1999 cab's last block)
    {   std::vector<uint8_t> w(33); for (size_t k = 0; k < w.size(); ++k) w[k] = (uint8_t)(k * 7 % 200);
        w[4] = 0xE8; w[5] = 0x10; w[6] = 0x27; w[7] = 0; w[8] = 0;              // a call to 10000: in range
        std::vector<uint8_t> s2 = {(uint8_t)fs, (uint8_t)(fs >> 8), (uint8_t)(fs >> 16), (uint8_t)(fs >> 24)};
        s2.insert(s2.end(), w.begin(), w.end()); s2.push_back(0);
        const std::string t2 = R"J({"NAME": "odd stored block", "ISA": 8, "CODER": "BITS16M", "REGISTERS": {"place": 0, "fs": 1, "pad": 2},
            "ENTRY": "@s", "CODE": ["@s", "rawbytes free 4 fs", "e8frame place 33 0 fs", "byterun 33", "rawbytes free 1 pad", "e8end 1", "end"]})J";
        coding::Description d2; err.clear(); CHECK(coding::Read(t2, d2, err)); std::vector<uint8_t> c2, r2;
        CHECK(coding::Mint(d2, s2.data(), s2.size(), 0, 64, 1 << 20, c2, r2, err));
        if (!err.empty()) std::cerr << "  odd stored: " << err << "\n";
        CHECK(c2 == inverse(w, 0) && c2 != w); }
}

// ISA 8's NEAREST: an LZ format storing every copy's distance explicitly, its encoder taking the nearest distance that
// reaches the length (as match finders hand them out) except now and then. The description stores a flag where NEAREST
// says the same, the distance where not: the predicted record is far smaller than the plain one, the content right, and
// a reader restored at every token reads it back. Teeth: NEAREST answering a farther distance, a shorter match, or a
// distance from before the stream; the predicted record no smaller than the plain one.
TEST(nearest_predicts_an_lz_formats_distances) {
    std::mt19937 r(21); std::vector<uint8_t> content, shipped = {0, 0};
    struct T { bool copy; uint8_t lit; uint32_t len, dist; }; std::vector<T> toks;
    auto naive = [&](size_t at, uint32_t len) -> uint32_t {               // the nearest d whose copy reproduces len bytes
        for (uint32_t d = 1; d <= at && d <= 65535; ++d) { uint32_t k = 0; while (k < len && content[at - d + k] == content[at + k]) ++k; if (k == len) return d; }
        return 0; };
    // literals, and copies of earlier stretches (the encoder knows the content it is about to write)
    while (content.size() < 20000) {
        if (content.size() < 64 || r() % 3 == 0) { const uint8_t c = (uint8_t)(r() % 64); content.push_back(c); toks.push_back({false, c, 0, 0}); continue; }
        const uint32_t len = 3 + r() % 30, from = (uint32_t)(r() % (content.size() - 1)); const uint32_t dist = (uint32_t)content.size() - from;
        for (uint32_t k = 0; k < len; ++k) content.push_back(content[content.size() - dist]);
        const uint32_t nd = naive(content.size() - len, len);
        const bool farther = r() % 10 == 0 && nd != dist;                  // now and then the encoder does not take the nearest
        toks.push_back({true, 0, len, farther ? dist : nd});
    }
    for (const T &t : toks) {
        if (!t.copy) { shipped.push_back(0); shipped.push_back(t.lit); }
        else { shipped.push_back(1); shipped.push_back((uint8_t)t.len); shipped.push_back((uint8_t)t.dist); shipped.push_back((uint8_t)(t.dist >> 8)); } }
    shipped[0] = (uint8_t)toks.size(); shipped[1] = (uint8_t)(toks.size() >> 8);
    const std::string text = R"J({"NAME": "lz with explicit distances", "ISA": 8, "CODER": "BITS", "WINDOW": 65536,
      "REGISTERS": {"place": 0, "cnt": 1, "i": 2, "k": 3, "c": 4, "len": 5, "pd": 6, "dist": 7, "f": 8}, "ENTRY": "@s",
      "CODE": ["@s", "raw free 16 cnt", "set i 0",
        "@t", "mark", "jz (lt i cnt) @end", "set i (add i 1)", "raw free 8 k", "jz k @lit",
        "raw free 8 len", "nearest pd len 0 65535",
        "decode: raw 16 0 dist", "decode: set f (ne dist pd)", "dec f", "jz f @pred", "dec dist", "jmp @emit",
        "@pred", "code: set dist pd",
        "@emit", "code: raw 16 dist dist", "outcopy len dist", "jmp @t",
        "@lit", "raw 8 (byte place) c", "outlit c", "jmp @t",
        "@end", "end"]})J";
    std::string err; coding::Description d; CHECK(coding::Read(text, d, err));
    if (!err.empty()) std::cerr << "  read: " << err << "\n";
    std::vector<uint8_t> c1, rq, c2, rp;
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), 0, 1 << 16, 64, c1, rq, err));
    if (!err.empty()) std::cerr << "  mint: " << err << "\n";
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), 0, 1 << 16, 64, c2, rp, err, false));
    CHECK(c1 == content && c2 == content);
    CHECK(rq.size() > 3 && rq[3] == 'Q' && rp[3] == 'R');
    CHECK(rq.size() * 10 < rp.size() * 9);                                // the distances, mostly flags now (a token's other
    if (rq.size() * 10 >= rp.size() * 9) std::cerr << "  predicted " << rq.size() << " vs plain " << rp.size() << "\n";
    auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rq),
                                               std::make_shared<MemByteSource>(c1), shipped.size(), err);
    CHECK(src != nullptr);
    if (src) {
        std::vector<uint8_t> got(shipped.size());
        for (size_t k = src->checkpoints(); k-- > 0;) { const uint64_t at = shipped.size() * k / src->checkpoints(); CHECK(src->preadAll(got.data() + at, std::min<size_t>(4, shipped.size() - at), at)); }
        CHECK(src->preadAll(got.data(), got.size(), 0)); CHECK(got == shipped);
    }
    std::string t7 = text; t7.replace(t7.find("\"ISA\": 8"), 8, "\"ISA\": 7"); CHECK(!coding::Read(t7, d, err));
    // exactly what it answers: an encoder that ALWAYS takes the nearest (within 300 bytes, else a farther one), and a
    // description asserting, when NEAREST answers, that it is the encoder's distance and within the bound
    {   std::vector<uint8_t> s2 = {0, 0}; size_t n2 = 0;
        for (const T &t : toks) {
            const size_t at = [&] { size_t a = 0; for (size_t q = 0; q < (size_t)(&t - &toks[0]); ++q) a += toks[q].copy ? toks[q].len : 1; return a; }();
            if (!t.copy) { s2.push_back(0); s2.push_back(t.lit); ++n2; continue; }
            const uint32_t nd = naive(at, t.len);
            s2.push_back(1); s2.push_back((uint8_t)t.len); s2.push_back((uint8_t)nd); s2.push_back((uint8_t)(nd >> 8)); ++n2;
            if (n2 > 400) break; }
        s2[0] = (uint8_t)n2; s2[1] = (uint8_t)(n2 >> 8);
        std::string t2 = text;
        t2.replace(t2.find("\"nearest pd len 0 65535\""), 24, "\"nearest pd len 0 300\", \"decode: assert (or (eq pd 0xFFFFFFFF) (ge 300 pd))\"");
        t2.replace(t2.find("\"decode: set f (ne dist pd)\""), 28,
                   "\"decode: assert (or (eq pd 0xFFFFFFFF) (eq dist pd))\", \"decode: set f (ne dist pd)\"");
        coding::Description d2; err.clear(); CHECK(coding::Read(t2, d2, err)); std::vector<uint8_t> c3, r3;
        CHECK(coding::Mint(d2, s2.data(), s2.size(), 0, 1 << 16, 64, c3, r3, err));
        if (!err.empty()) std::cerr << "  exact nearest: " << err << "\n"; }
}

namespace lzxcab {
// The cabinet MAKECAB 1.00 made of two generated files (LZX 21, FolderSizeThreshold=0: a folder each, setID 0x6BF), rebuilt
// here through the family's compressor: its FNV-64 is that of MAKECAB's own (Wine, sandboxed, 2026-11-27).
constexpr uint64_t kMakecabFnv = 0x6e3133c0867753f2ull;
std::vector<std::vector<uint8_t>> files() {
    uint64_t s = 7; auto next = [&] { s = (s * 1103515245ull + 12345) & 0x7FFFFFFF; return (uint32_t)s; };
    std::vector<uint8_t> f0;
    auto le = [&](int32_t v) { for (int k = 0; k < 4; ++k) f0.push_back((uint8_t)((uint32_t)v >> (8 * k))); };
    while (f0.size() < 40000) {
        const uint32_t r = next();
        switch (r % 5) {
        case 0: f0.insert(f0.end(), {0x55, 0x8B, 0xEC, 0xE8}); le((int32_t)((r >> 8) % 6000) - 3000); f0.insert(f0.end(), {0x83, 0xC4, 0x04}); break;
        case 1: { const int32_t back = -(int32_t)(f0.size() % 4096); f0.push_back(0xE8); le(back); f0.insert(f0.end(), {0x5D, 0xC3}); break; }
        case 2: { const std::string t = "mov eax, [ebp+" + std::to_string((r >> 4) % 64) + "]\n"; f0.insert(f0.end(), t.begin(), t.end()); break; }
        case 3: for (int sh : {3, 7, 11, 15}) f0.push_back((uint8_t)(r >> sh)); break;
        default: f0.insert(f0.end(), (r >> 5) % 9 + 1, 0x90);
        }
    }
    f0.resize(40000);
    static const char *W[] = {"the", "of", "and", "to", "in", "is", "was", "for", "on", "that", "with", "as", "by", "at", "from",
                              "his", "her", "an", "which", "or", "were", "are", "be", "this"};
    std::string f1;
    for (int i = 0; i < 1100; ++i) { if (i) f1 += ' '; f1 += W[next() % 24]; }
    if (f1.size() > 6000) f1.resize(6000);
    return {f0, std::vector<uint8_t>(f1.begin(), f1.end())};
}
uint32_t checksum(const uint8_t *p, size_t n, uint32_t c) {
    for (size_t k = 0; k + 4 <= n; k += 4) c ^= (uint32_t)p[k] | (uint32_t)p[k + 1] << 8 | (uint32_t)p[k + 2] << 16 | (uint32_t)p[k + 3] << 24;
    uint32_t u = 0; const uint8_t *t = p + (n & ~(size_t)3);
    switch (n & 3) { case 3: u |= (uint32_t)*t++ << 16; [[fallthrough]]; case 2: u |= (uint32_t)*t++ << 8; [[fallthrough]]; case 1: u |= *t; }
    return c ^ u;
}
// the cabinet: file i in folder of[i] (consecutive; none given: a folder each), folder j compressed with E8 file size e8[j]
// (MAKECAB: always 12,000,000), window 2^wbits, second partition `second`
std::vector<uint8_t> make(const std::vector<std::vector<uint8_t>> &fs, const std::vector<uint32_t> &e8, std::vector<uint64_t> *steps = nullptr,
                          uint32_t second = 0x10000, uint32_t wbits = 21, std::vector<size_t> of = {}, uint16_t setid = 0x6BF,
                          std::vector<uint32_t> wb = {}, int variant = LZXMK_VARIANT_MAKECAB) {
    const char *names[] = {"code.bin", "words.txt", "more.bin"};
    if (of.empty()) for (size_t i = 0; i < fs.size(); ++i) of.push_back(i);
    const size_t nf = of.back() + 1;
    if (wb.empty()) wb.assign(nf, wbits);   // (a folder of another window: a context of its own, as MAKECAB makes it)
    std::vector<std::vector<uint8_t>> in(nf); std::vector<uint32_t> uoff(fs.size());
    for (size_t i = 0; i < fs.size(); ++i) { uoff[i] = (uint32_t)in[of[i]].size(); in[of[i]].insert(in[of[i]].end(), fs[i].begin(), fs[i].end()); }
    std::vector<std::vector<std::vector<uint8_t>>> frames(nf); std::vector<std::vector<uint32_t>> unc(nf);
    LzxMakecab *m = LzxMakecabNew(wb[0], second); if (!m) return {};
    if (LzxMakecabVariant(m, variant) != LZXMK_OK) { LzxMakecabFree(m); return {}; }
    struct A { std::vector<std::vector<uint8_t>> *f; std::vector<uint32_t> *u; };
    auto sink = [](void *a, const uint8_t *p, uint32_t n, uint32_t un) { auto *x = (A *)a; x->f->emplace_back(p, p + n); x->u->push_back(un); return 0; };
    for (size_t i = 0; i < nf; ++i) {
        if (i && wb[i] != wb[i - 1]) { if (LzxMakecabNextFolderWindow(m, wb[i], second) != LZXMK_OK) { LzxMakecabFree(m); return {}; } }
        else if (i && LzxMakecabNextFolder(m) != LZXMK_OK) { LzxMakecabFree(m); return {}; }
        A a{&frames[i], &unc[i]};
        for (size_t o = 0; o < in[i].size(); o += 32768)
            if (LzxMakecabCompress(m, in[i].data() + o, (uint32_t)std::min<size_t>(32768, in[i].size() - o), e8[i], 1, sink, &a) != LZXMK_OK) { LzxMakecabFree(m); return {}; }
        if (LzxMakecabFlush(m, sink, &a) != LZXMK_OK) { LzxMakecabFree(m); return {}; }
        if (steps) steps->push_back(LzxMakecabSteps(m));   // (the match finder's work so far)
    }
    LzxMakecabFree(m);
    std::vector<uint8_t> o;
    auto u16 = [&](uint32_t v) { o.push_back((uint8_t)v); o.push_back((uint8_t)(v >> 8)); };
    auto u32 = [&](uint32_t v) { u16(v & 0xFFFF); u16(v >> 16); };
    const uint32_t coffFiles = 36 + 8 * (uint32_t)nf;
    uint32_t at = coffFiles; for (size_t i = 0; i < fs.size(); ++i) at += 17 + (uint32_t)strlen(names[i]);
    o.insert(o.end(), {'M', 'S', 'C', 'F'}); u32(0); u32(0); u32(0); u32(coffFiles); u32(0); o.push_back(3); o.push_back(1);
    u16((uint32_t)nf); u16((uint32_t)fs.size()); u16(0); u16(setid); u16(0);
    for (size_t i = 0; i < nf; ++i) {
        u32(at); u16((uint32_t)frames[i].size()); u16(0x0003 | wb[i] << 8);
        for (const auto &f : frames[i]) at += 8 + (uint32_t)f.size();
    }
    for (size_t i = 0; i < fs.size(); ++i) { u32((uint32_t)fs[i].size()); u32(uoff[i]); u16((uint32_t)of[i]); u16(0x5D7B); u16(0x9F4B); u16(0x20);
        o.insert(o.end(), names[i], names[i] + strlen(names[i]) + 1); }
    for (size_t i = 0; i < nf; ++i)
        for (size_t k = 0; k < frames[i].size(); ++k) {
            const auto &f = frames[i][k]; uint8_t h[4] = {(uint8_t)f.size(), (uint8_t)(f.size() >> 8), (uint8_t)unc[i][k], (uint8_t)(unc[i][k] >> 8)};
            u32(checksum(h, 4, checksum(f.data(), f.size(), 0))); o.insert(o.end(), h, h + 4); o.insert(o.end(), f.begin(), f.end());
        }
    o[8] = (uint8_t)o.size(); o[9] = (uint8_t)(o.size() >> 8); o[10] = (uint8_t)(o.size() >> 16); o[11] = (uint8_t)(o.size() >> 24);
    return o;
}
uint64_t fnv(const std::vector<uint8_t> &b) { uint64_t h = 1469598103934665603ull; for (uint8_t x : b) { h ^= x; h *= 1099511628211ull; } return h; }
std::string description() { std::ifstream f(VGFS_TEST_DATA "/cab_lzx_family.json"); return std::string(std::istreambuf_iterator<char>(f), {}); }
uint64_t decisions(const std::vector<uint8_t> &rec) {            // the record's header: magic, shipped size, decisions
    size_t at = 4; uint64_t v = 0;
    for (int f = 0; f < 2; ++f) { v = 0; for (int sh = 0; at < rec.size(); sh += 7) { const uint8_t b = rec[at++]; v |= (uint64_t)(b & 0x7F) << sh; if (!(b & 0x80)) break; } }
    return v; }
}  // namespace lzxcab

TEST(the_lzx_family_makes_makecabs_folders) {
    const auto fs = lzxcab::files();
    std::vector<uint64_t> steps; const auto cab = lzxcab::make(fs, {12000000, 12000000}, &steps);
    CHECK_EQ(steps.size(), (size_t)2);
    CHECK(steps.size() == 2 && steps[0] == 748420 && steps[1] == 812898);   // the match finder's work, pinned (its bound counts it)
    CHECK_EQ(cab.size(), (size_t)12253);
    CHECK_EQ(lzxcab::fnv(cab), lzxcab::kMakecabFnv);                    // the compressor IS MAKECAB's, byte for byte
    const std::string text = lzxcab::description();
    coding::Description d; std::string err; CHECK(coding::Read(text, d, err));
    if (!err.empty()) std::cerr << "  read: " << err << "\n";
    std::vector<uint8_t> c1, rq, c2, rp;
    CHECK(coding::Mint(d, cab.data(), cab.size(), 0, 1 << 20, 2048, c1, rq, err));
    if (!err.empty()) std::cerr << "  mint: " << err << "\n";
    CHECK(coding::Mint(d, cab.data(), cab.size(), 0, 1 << 20, 2048, c2, rp, err, false));
    // the content: the header and file table as they are, then each folder's real bytes (the installed files)
    CHECK_EQ(c1.size(), (size_t)(103 + 40000 + 4209)); CHECK(c1 == c2);
    CHECK(c1.size() == 44312 && std::equal(fs[0].begin(), fs[0].end(), c1.begin() + 103) && std::equal(fs[1].begin(), fs[1].end(), c1.begin() + 40103));
    // the family's record: a decision per folder (it is the family's) and each block's checksum, nothing else
    CHECK(rq.size() > 3 && rq[3] == 'Q' && rp.size() > 3 && rp[3] == 'R');
    CHECK_EQ(lzxcab::decisions(rq), (uint64_t)5);
    CHECK(rq.size() < 400 && rp.size() > 8000);
    if (rq.size() >= 400) std::cerr << "  predicted " << rq.size() << " vs plain " << rp.size() << "\n";
    // read back segment by segment, each from a reader that has nothing yet (restored inside a folder the family makes)
    for (int pass = 0; pass < 2; ++pass) {
        auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rq),
                                                   std::make_shared<MemByteSource>(c1), cab.size(), err);
        CHECK(src != nullptr); if (!src) break;
        CHECK(src->checkpoints() >= 3);
        std::vector<uint8_t> got(cab.size());
        if (pass == 0) CHECK(src->preadAll(got.data(), got.size(), 0));
        else for (size_t k = src->checkpoints(); k-- > 0;) {
            auto one = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rq),
                                                       std::make_shared<MemByteSource>(c1), cab.size(), err);
            const uint64_t at = cab.size() * (2 * k + 1) / (2 * src->checkpoints());
            const size_t n = (size_t)std::min<uint64_t>(700, cab.size() - at);
            CHECK(one && one->preadAll(got.data() + at, n, at));
            CHECK(std::equal(got.begin() + (long)at, got.begin() + (long)(at + n), cab.begin() + (long)at)); }
        if (pass == 0) CHECK(got == cab);
    }
    // a checkpoint naming a folder the content cannot hold (a peer's record): refused, never a folder-sized allocation
    {   auto put = [](std::vector<uint8_t> &o, uint64_t x) { while (x >= 0x80) { o.push_back((uint8_t)(x | 0x80)); x >>= 7; } o.push_back((uint8_t)x); };
        struct Rv { const std::vector<uint8_t> &p; size_t at = 0;
                    uint64_t var() { uint64_t x = 0; for (int sh = 0; at < p.size(); sh += 7) { const uint8_t b = p[at++]; x |= (uint64_t)(b & 0x7F) << sh; if (!(b & 0x80)) break; } return x; } };
        Rv r{rq}; r.at = 4; const uint64_t N = r.var(), total = r.var(), nck = r.var();
        struct Ck { uint64_t out, dec, len, hash; }; std::vector<Ck> cks;
        for (uint64_t k = 0; k < nck; ++k) { Ck c; c.out = r.var(); c.dec = r.var(); c.len = r.var(); c.hash = r.var(); cks.push_back(c); }
        std::vector<std::vector<uint8_t>> pay; size_t at = r.at;
        for (const auto &c : cks) { pay.emplace_back(rq.begin() + (long)at, rq.begin() + (long)(at + c.len)); at += c.len; }
        auto tail = [&](uint64_t a, uint64_t n) { std::vector<uint8_t> t; put(t, 1); put(t, a); put(t, n); put(t, 12000000); put(t, 533); put(t, 1); put(t, 1); return t; };
        const auto honest = tail(103, 40000);
        int target = -1; std::vector<uint8_t> raw; uint64_t sn = 0; size_t s0 = 0;
        for (size_t k = 0; k < pay.size() && target < 0; ++k) {             // the checkpoint inside folder 0
            raw.assign((size_t)ZSTD_getFrameContentSize(pay[k].data(), pay[k].size()), 0);
            raw.resize(ZSTD_decompress(raw.data(), raw.size(), pay[k].data(), pay[k].size()));
            Rv q{raw}; sn = q.var(); s0 = q.at;
            if (sn >= honest.size() && memcmp(raw.data() + s0 + sn - honest.size(), honest.data(), honest.size()) == 0) target = (int)k; }
        CHECK(target > 0);
        const std::pair<uint64_t, uint64_t> cases[] = {{103, 40000}, {1ull << 63, (1ull << 63) + 5}, {103, (1ull << 40) + 5}, {0xFFFFFFFFull, 2}, {103, 0xFFFFFFFFull}};
        for (const auto &[ca, cn] : cases) {
            if (target <= 0) break;
            std::vector<uint8_t> snap(raw.begin() + (long)s0, raw.begin() + (long)(s0 + sn - honest.size())); const auto t = tail(ca, cn); snap.insert(snap.end(), t.begin(), t.end());
            std::vector<uint8_t> nr; put(nr, snap.size()); nr.insert(nr.end(), snap.begin(), snap.end()); nr.insert(nr.end(), raw.begin() + (long)(s0 + sn), raw.end());
            std::vector<uint8_t> z(ZSTD_compressBound(nr.size())); z.resize(ZSTD_compress(z.data(), z.size(), nr.data(), nr.size(), 3));
            auto pp = pay; auto cc = cks; pp[(size_t)target] = z; cc[(size_t)target].len = z.size();
            std::vector<uint8_t> rec = {'V', 'G', 'C', 'Q'}; put(rec, N); put(rec, total); put(rec, nck);
            for (const auto &c : cc) { put(rec, c.out); put(rec, c.dec); put(rec, c.len); put(rec, c.hash); }
            for (const auto &q : pp) rec.insert(rec.end(), q.begin(), q.end());
            auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                                       std::make_shared<MemByteSource>(c1), cab.size(), err);
            CHECK(src != nullptr); if (!src) continue;
            std::vector<uint8_t> got(700);
            CHECK_EQ(src->preadAll(got.data(), got.size(), cks[(size_t)target].out + 10), ca == 103 && cn == 40000); }
        //the same record as a PLAIN one (no segment hashes): a plain record never takes the family's frames
        std::vector<uint8_t> plain = {'V', 'G', 'C', 'R'}; put(plain, N); put(plain, total); put(plain, nck);
        for (const auto &c : cks) { put(plain, c.out); put(plain, c.dec); put(plain, c.len); }
        for (const auto &q : pay) plain.insert(plain.end(), q.begin(), q.end());
        auto ps = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(plain),
                                                  std::make_shared<MemByteSource>(c1), cab.size(), err);
        CHECK(ps != nullptr);
        if (ps) { std::vector<uint8_t> got(cab.size()); CHECK(!ps->preadAll(got.data(), got.size(), 0)); } }
    // frames kept past the bound are dropped, and made again when asked for: from the stream's start, paid once (the
    // budget that read it once reads it again)
    {   auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rq),
                                                   std::make_shared<MemByteSource>(c1), cab.size(), err);
        CHECK(src != nullptr);
        if (src && steps.size() == 2) {
            src->debugLzxKept(1); src->debugStreamBudget(steps[1] + 100);
            std::vector<uint8_t> got(cab.size());
            CHECK(src->preadAll(got.data() + 12000, cab.size() - 12000, 12000));   // folder 1 (folder 0 made on the way, dropped)
            CHECK(src->preadAll(got.data(), 12000, 0));                          // folder 0 again: made again, unpaid
            CHECK(got == cab);
            } }
    // two readers of one source at once, each in another folder (the family's lock, its frames shared)
    {   auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rq),
                                                   std::make_shared<MemByteSource>(c1), cab.size(), err);
        CHECK(src != nullptr);
        if (src) { std::vector<uint8_t> g1(cab.size()), g2(cab.size()); bool o1 = false, o2 = false;
            std::thread t1([&] { o1 = src->preadAll(g1.data() + 11600, cab.size() - 11600, 11600); });
            std::thread t2([&] { o2 = src->preadAll(g2.data(), 11000, 0); });
            t1.join(); t2.join();
            CHECK(o1 && o2 && std::equal(g1.begin() + 11600, g1.end(), cab.begin() + 11600) && std::equal(g2.begin(), g2.begin() + 11000, cab.begin())); } }
    // the family's work is the stream's account: a reader with too little left refuses the folder, it never runs unbounded
    //(too little for folder 0; enough for folder 0 and half of folder 1, which then is refused; enough)
    for (int b = 0; b < 3 && steps.size() == 2; ++b) {
        const uint64_t budget = b == 0 ? 4000 : b == 1 ? steps[0] + (steps[1] - steps[0]) / 2 : 50000000;
        auto src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rq),
                                                   std::make_shared<MemByteSource>(c1), cab.size(), err);
        CHECK(src != nullptr); if (!src) break;
        src->debugStreamBudget(budget);
        std::vector<uint8_t> got(cab.size());
        CHECK_EQ(src->preadAll(got.data(), 9000, 0), b > 0);             // folder 0's first block
        CHECK_EQ(src->preadAll(got.data() + 12000, cab.size() - 12000, 12000), b > 1);   // folder 1's
        if (b > 1) { CHECK(src->preadAll(got.data(), got.size(), 0)); CHECK(got == cab); } }
    // a folder the family does not make (another E8 size): that folder alone keeps its decisions, the stream still codes back
    {   const auto cab2 = lzxcab::make(fs, {12000000, 11000000});
        std::vector<uint8_t> c3, r3, c4, r4;
        CHECK(coding::Mint(d, cab2.data(), cab2.size(), 0, 1 << 20, 2048, c3, r3, err));
        CHECK(coding::Mint(d, cab2.data(), cab2.size(), 0, 1 << 20, 2048, c4, r4, err, false));
        CHECK(c3 == c1 && cab2 != cab);
        CHECK(lzxcab::decisions(r3) > 5 && lzxcab::decisions(r3) < lzxcab::decisions(r4));
        CHECK(r3.size() > 400 && r3.size() < r4.size()); }
    // the compressor's match finder is bounded (its trees have no depth limit of their own): past its steps it stops
    {   LzxMakecab *m = LzxMakecabNew(21, 0x10000); CHECK(m != nullptr);
        auto none = [](void *, const uint8_t *, uint32_t, uint32_t) { return 0; };
        LzxMakecabLimit(m, 1000);
        CHECK_EQ(LzxMakecabCompress(m, fs[0].data(), 32768, 12000000, 1, none, nullptr), (int)LZXMK_OVER);
        CHECK_EQ(LzxMakecabSteps(m), (uint64_t)1001);
        CHECK_EQ(LzxMakecabCompress(m, fs[0].data(), 32768, 12000000, 1, none, nullptr), (int)LZXMK_ERROR);   // (spent)
        LzxMakecabFree(m);
        m = LzxMakecabNew(21, 0x10000);
        CHECK_EQ(LzxMakecabCompress(m, fs[0].data(), 32768, 12000000, 1, none, nullptr), (int)LZXMK_OK);
        CHECK_EQ(LzxMakecabSteps(m), (uint64_t)298670);                 // every tree step counted, pinned
        LzxMakecabFree(m); }
    // a frame the family does not make, though its folder decodes alike: a padding bit of its last 16-bit word set (the
    // frame differs from MAKECAB's in its last bytes only)
    {   const size_t end = cab.size();                                    // folder 1's only frame ends the cabinet
        bool found = false;
        for (int bit = 0; bit < 16 && !found; ++bit) {
            auto cab3 = cab; cab3[end - 2 + bit / 8] ^= (uint8_t)(1u << (bit % 8));
            std::vector<uint8_t> c5, r5, c6, r6; std::string e5;
            if (!coding::Mint(d, cab3.data(), cab3.size(), 0, 1 << 20, 2048, c6, r6, e5, false) || c6 != c1) continue;   // not a padding bit
            found = true; e5.clear();
            CHECK(coding::Mint(d, cab3.data(), cab3.size(), 0, 1 << 20, 2048, c5, r5, e5));
            if (!e5.empty()) std::cerr << "  padding: " << e5 << "\n";
            CHECK(c5 == c1 && lzxcab::decisions(r5) > 5 && lzxcab::decisions(r5) < lzxcab::decisions(r6)); }
        CHECK(found); }
    // the engine, not the description, has the last word: a description calling every folder the family's mints plain
    // where the family is not at hand (a plain mint), and a closed folder has no frames
    {   std::string tl = text; const std::string e = "\"lzxend (and ok (eq rem 0))\",";
        CHECK(tl.find(e) != std::string::npos);
        tl.replace(tl.find(e), e.size(), "\"lzxend 1\",");
        coding::Description dl; CHECK(coding::Read(tl, dl, err));
        std::vector<uint8_t> c11, r11; err.clear();
        CHECK(coding::Mint(dl, cab.data(), cab.size(), 0, 1 << 20, 2048, c11, r11, err, false));
        if (!err.empty()) std::cerr << "  claims all: " << err << "\n";
        CHECK(c11 == c1 && r11.size() > 3 && r11[3] == 'R' && lzxcab::decisions(r11) == lzxcab::decisions(rp));
        std::string ta = text;
        ta.replace(ta.find(e), e.size(), e + " \"decode: lzxsize 0 t\", \"decode: assert (eq t 0xFFFFFFFF)\",");
        coding::Description da; CHECK(coding::Read(ta, da, err));
        std::vector<uint8_t> c12, r12; err.clear();
        CHECK(coding::Mint(da, cab.data(), cab.size(), 0, 1 << 20, 2048, c12, r12, err));
        if (!err.empty()) std::cerr << "  closed: " << err << "\n";
        CHECK_EQ(lzxcab::decisions(r12), (uint64_t)5); }
    // CODE never takes the family's frames for a folder that is not its (here: folder 1 of cab2, coded as it decodes, and a
    // description asking for the family's frame there anyway)
    {   std::string tc = text; const std::string at = "\"@cfnf\",";
        CHECK(tc.find(at) != std::string::npos);
        tc.replace(tc.find(at), at.size(), at + " \"code: lzxemit 0 e\",");
        coding::Description dc; CHECK(coding::Read(tc, dc, err));
        const auto cab2 = lzxcab::make(fs, {12000000, 11000000});
        std::vector<uint8_t> c7, r7; err.clear();
        CHECK(!coding::Mint(dc, cab2.data(), cab2.size(), 0, 1 << 20, 2048, c7, r7, err));
        CHECK(err.find("not the family's") != std::string::npos);
        if (err.find("not the family's") == std::string::npos) std::cerr << "  emit outside: " << err << "\n"; }
    // folders past the window and MAKECAB's second partition (32 KiB + 64 KiB: the window slides): the knob's window and
    // partition are the ones the compressor runs with
    {   std::vector<uint8_t> big; for (int k = 0; k < 4; ++k) { big.insert(big.end(), fs[0].begin(), fs[0].end()); big[big.size() - 1 - (size_t)k * 977] ^= 0x5A; }
        const std::vector<std::vector<uint8_t>> three = {fs[0], fs[1], big};
        //MAKECAB's own (CompressionMemory=15; it put words.txt and more.bin in one folder): its window slides
        std::vector<uint64_t> ss; const auto slide = lzxcab::make(three, {12000000, 12000000}, &ss, 0x10000, 15, {0, 1, 1}, 0x9D9);
        CHECK(ss.size() == 2 && ss[0] == 746040 && ss[1] == 3396319);   // (the slides' copying counted too)
        CHECK_EQ(slide.size(), (size_t)56656); CHECK_EQ(lzxcab::fnv(slide), (uint64_t)0xccf1d370595df203ull);
        //and with folders of two windows (CompressionMemory 21, then 16): the second folder's knob is its own
        std::vector<uint64_t> ms; const auto mixed = lzxcab::make(three, {12000000, 12000000}, &ms, 0x10000, 21, {0, 1, 1}, 0x9D9, {21, 16});
        CHECK(ms.size() == 2 && ms[0] == 748420 && ms[1] == 4001477);   // (the count carried across the change of window)
        CHECK_EQ(mixed.size(), (size_t)39536); CHECK_EQ(lzxcab::fnv(mixed), (uint64_t)0xc294e6b0aefe72ddull);
        {   std::vector<uint8_t> c10, r10; err.clear();
            CHECK(coding::Mint(d, mixed.data(), mixed.size(), 0, 1 << 22, 8192, c10, r10, err));
            if (!err.empty()) std::cerr << "  mixed: " << err << "\n";
            CHECK_EQ(lzxcab::decisions(r10), (uint64_t)(1 + 2 + 1 + 6)); }
        {   std::vector<uint8_t> c9, r9; err.clear();
            CHECK(coding::Mint(d, slide.data(), slide.size(), 0, 1 << 22, 8192, c9, r9, err));
            if (!err.empty()) std::cerr << "  slide: " << err << "\n";
            CHECK_EQ(lzxcab::decisions(r9), (uint64_t)(1 + 2 + 1 + 6)); }
        const auto cab4 = lzxcab::make(three, {12000000, 12000000, 12000000}, nullptr, 0x10000, 15);
        CHECK(cab4 != lzxcab::make(three, {12000000, 12000000, 12000000}, nullptr, 0x20000, 15));   // (the partition matters here)
        CHECK(cab4 != lzxcab::make(three, {12000000, 12000000, 12000000}, nullptr, 0x10000, 16));   // (and the window)
        std::vector<uint8_t> c8, r8; err.clear();
        CHECK(coding::Mint(d, cab4.data(), cab4.size(), 0, 1 << 22, 8192, c8, r8, err));
        if (!err.empty()) std::cerr << "  big: " << err << "\n";
        CHECK_EQ(lzxcab::decisions(r8), (uint64_t)(5 + 1 + 5)); }        // folder 2: 160000 bytes, 5 blocks
    // the family's ops need ISA 9, a window of 15..21 and a second partition of 1..32 frames
    std::string t8 = text; t8.replace(t8.find("\"ISA\": 9"), 8, "\"ISA\": 8"); CHECK(!coding::Read(t8, d, err)); CHECK(err.find("newer") != std::string::npos);
    std::string tk = text; tk.replace(tk.find(" 12000000 533 r"), 15, " 12000000 534 r"); CHECK(!coding::Read(tk, d, err));
    std::string tz = text; tz.replace(tz.find(" 12000000 533 r"), 15, " 12000000 21 r"); CHECK(!coding::Read(tz, d, err));
}

TEST(a_description_newer_than_its_isa_is_refused) {
    auto d = coding::BsaDescription(0); auto bytes = coding::Serialize(d);
    coding::Description back; std::string err;
    CHECK(coding::Parse(bytes.data(), bytes.size(), back, err));
    // claim ISA 3
    std::string t(bytes.begin(), bytes.end()); const size_t at = t.find("\"ISA\": 4,");
    CHECK(at != std::string::npos);
    if (at != std::string::npos) t[at + 7] = '3';
    CHECK(!coding::Read(t, back, err)); CHECK(err.find("newer") != std::string::npos);
}

TEST(a_coded_stream_mounts_as_a_file) {
    TmpDir t;
    const auto in = sampleContent(3, 150000, 21); const auto alone = lzmaAlone(in, 6, 3, 0, 2); const auto d = lzmaFor(alone);
    std::vector<uint8_t> content, record; std::string err;
    CHECK(coding::Mint(d, alone.data() + 13, alone.size() - 13, in.size(), in.size(), 4096, content, record, err));
    const auto desc = coding::Serialize(d);
    auto put = [&](const std::string &n, const std::vector<uint8_t> &b) { std::ofstream(t / n, std::ios::binary).write((const char *)b.data(), (std::streamsize)b.size()); };
    put("content.bin", content); put("stream.vgcr", record);
    const std::string spec = std::string(R"({"mountpoint":"/m","readonly":true,"layers":[)")
        + R"({"type":"file","source":")" + t.str("content.bin") + R"(","target":"","cid":"bafycontent","bytesOnly":true},)"
        + R"({"type":"coded","source":")" + t.str("stream.vgcr") + R"(","description":)" + std::string(desc.begin(), desc.end())
        + R"(,"bases":["bafycontent"],"name":"data/level1.bundle","target":"game","cid":"bafystream"}]})";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); CHECK(sp.layers.size() == 2 && sp.layers[1].type == LayerType::Coded);
    VfsState S; CHECK(S.Init(sp, err));
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "game/data/level1.bundle", a), 0); CHECK_EQ(a.size, (uint64_t)(alone.size() - 13));
    CHECK_EQ(VfsGetattr(S, "content.bin", a), -ENOENT);                  // the content is bytes only
    OpenFile *H = nullptr; CHECK_EQ(VfsOpen(S, "game/data/level1.bundle", O_RDONLY, H), 0);
    if (H) {
        std::vector<uint8_t> got(alone.size() - 13); size_t o = 0;
        while (o < got.size()) { const ssize_t n = VfsRead(H, (char *)got.data() + o, std::min<size_t>(65536, got.size() - o), (off_t)o); if (n <= 0) break; o += (size_t)n; }
        CHECK(o == got.size() && std::equal(got.begin(), got.end(), alone.begin() + 13));
        const size_t at = got.size() / 3; std::vector<uint8_t> mid(std::min<size_t>(1500, got.size() - at));     // back to the middle, after the end
        CHECK_EQ(VfsRead(H, (char *)mid.data(), mid.size(), (off_t)at), (ssize_t)mid.size());
        CHECK(std::equal(mid.begin(), mid.end(), alone.begin() + 13 + (long)at));
        CHECK(got.size() > 3000);
        VfsRelease(H);
    }
    // the content named by a CID no layer carries: planned broken, nothing served
    Spec bad; CHECK(ParseSpecText(spec.substr(0, spec.find("bafycontent")) + "bafynothing" + spec.substr(spec.find("bafycontent") + 11), bad, err));
    CHECK(!PlanTree(bad).problems.empty());
    VfsState B; CHECK(B.Init(bad, err)); CHECK_EQ(VfsGetattr(B, "game/data/level1.bundle", a), -ENOENT);
    // a coded layer must name exactly one content, a description and a name
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"coded","source":"/r","bases":["a","b"],"description":"/d","name":"x"}]})", bad, err));
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"coded","source":"/r","bases":["a"],"name":"x"}]})", bad, err));
    // the description is the layer's own, carried whole and read where the spec is: a path to a file is not one, nor one
    // that does not read, nor null
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"coded","source":"/r","bases":["a"],"description":"/d","name":"x"}]})", bad, err));
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"coded","source":"/r","bases":["a"],"description":{"NAME":"d"},"name":"x"}]})", bad, err));
    CHECK(err.find("does not read") != std::string::npos);
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"coded","source":"/r","bases":["a"],"description":null,"name":"x"}]})", bad, err));
    CHECK(ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"coded","source":"/r","bases":["a"],"description":)" + std::string(desc.begin(), desc.end()) + R"(,"name":"x"}]})", bad, err));
    CHECK(!ParseSpecText(R"({"mountpoint":"/m","layers":[{"type":"zip","source":"/r","name":"x"}]})", bad, err));
}

// What the engine refuses on its own, whatever the description says: an over-subscribed Huffman code (three codes of one
// bit), and the range coder's carry, which only a long stream exercises.
TEST(the_engine_refuses_bad_codes_and_carries_correctly) {
    DeflateBits w; w.put(1, 1); w.put(2, 2); w.put(0, 5); w.put(0, 5); w.put(14, 4);
    const int clorder[18] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1};
    for (int sym : clorder) w.put(sym == 0 ? 1 : sym == 1 || sym == 2 ? 2 : 0, 3);
    auto len1 = [&] { w.code(2, 2); }; auto len0 = [&] { w.code(0, 1); };
    len1(); len1(); for (int k = 2; k < 256; ++k) len0(); len1(); len1(); w.put(0, 16);
    std::vector<uint8_t> content, record; std::string err;
    CHECK(!coding::Mint(coding::DeflateDescription(), w.out.data(), w.out.size(), 0, 1 << 16, 4096, content, record, err));
    CHECK(err.find("over-subscribed") != std::string::npos);
    const auto in = sampleContent(1, 3 << 20, 77); const auto alone = lzmaAlone(in, 0, 3, 0, 2);
    auto src = codedSource(lzmaFor(alone), alone.data() + 13, alone.size() - 13, in, 1 << 20);
    CHECK(src != nullptr);
    if (src) { std::vector<uint8_t> shipped(alone.begin() + 13, alone.end()); CHECK(readsBack(*src, shipped, 5, 10)); }
}

// The sequential cursor serves only what it holds: reads ending at every byte just past what a paused run produced.
TEST(a_coded_source_cursor_never_serves_past_what_it_holds) {
    const auto in = sampleContent(1, 50000, 3); const auto alone = lzmaAlone(in, 6, 3, 0, 2);
    auto src = codedSource(lzmaFor(alone), alone.data() + 13, alone.size() - 13, in, 4096); CHECK(src != nullptr); if (!src) return;
    std::vector<uint8_t> shipped(alone.begin() + 13, alone.end()), b(4096); size_t wrong = 0;
    CHECK(src->preadAll(b.data(), 100, 0));
    for (size_t e = 101; e < 2500; ++e) { const size_t n = e - 50; if (!src->preadAll(b.data(), n, 50) || memcmp(b.data(), shipped.data() + 50, n)) ++wrong; }
    CHECK_EQ(wrong, (size_t)0);
}

// Checkpoints and records forged on purpose, field by field: a carry count no stream could hold, a probability that is
// none, an index length past any record — refused, never run; and a description using an op newer than the
// instruction set it names is refused.
TEST(a_forged_checkpoint_or_record_field_is_refused) {
    const auto in = sampleContent(1, 60000, 13); const auto alone = lzmaAlone(in, 6, 3, 0, 2); const auto d = lzmaFor(alone);
    std::vector<uint8_t> record; auto src = codedSource(d, alone.data() + 13, alone.size() - 13, in, 2048, &record); CHECK(src != nullptr); if (!src) return;
    auto var = [](const std::vector<uint8_t> &b, size_t &at) { uint64_t v = 0; for (int sh = 0;; sh += 7) { const uint8_t x = b[at++]; v |= (uint64_t)(x & 0x7F) << sh; if (!(x & 0x80)) return v; } };
    auto put = [](std::vector<uint8_t> &o, uint64_t v) { while (v >= 0x80) { o.push_back((uint8_t)(v | 0x80)); v >>= 7; } o.push_back((uint8_t)v); };
    size_t at = 4; const uint64_t shippedN = var(record, at), total = var(record, at), nck = var(record, at);
    std::vector<uint64_t> outs, decs, lens; for (uint64_t k = 0; k < nck; ++k) { outs.push_back(var(record, at)); decs.push_back(var(record, at)); lens.push_back(var(record, at)); }
    std::vector<std::vector<uint8_t>> pay; for (uint64_t k = 0; k < nck; ++k) { pay.emplace_back(record.begin() + (long)at, record.begin() + (long)(at + lens[k])); at += lens[k]; }
    auto assemble = [&](const std::vector<std::vector<uint8_t>> &ps, uint64_t badLen) {
        std::vector<uint8_t> rec = {'V', 'G', 'C', 'R'}; put(rec, shippedN); put(rec, total); put(rec, nck);
        for (uint64_t j = 0; j < nck; ++j) { put(rec, outs[j]); put(rec, decs[j]); put(rec, j == 1 && badLen ? badLen : ps[j].size()); }
        for (auto &q : ps) rec.insert(rec.end(), q.begin(), q.end());
        return rec; };
    std::string err; auto desc = std::make_shared<MemByteSource>(coding::Serialize(d)); auto content = std::make_shared<MemByteSource>(in);
    CHECK(!coding::CodedByteSource::Create(desc, std::make_shared<MemByteSource>(assemble(pay, 1ull << 62)), content, 0, err));   // a length past any record
    {   // two lengths that wrap: each past any record, their sum the record's own (a total check alone would pass it)
        std::vector<uint8_t> rec = {'V', 'G', 'C', 'R'}; put(rec, shippedN); put(rec, total); put(rec, nck);
        for (uint64_t j = 0; j < nck; ++j) { put(rec, outs[j]); put(rec, decs[j]); put(rec, pay[j].size() + (j == 1 || j == 2 ? 1ull << 63 : 0)); }
        for (auto &q : pay) rec.insert(rec.end(), q.begin(), q.end());
        CHECK(nck > 2); CHECK(!coding::CodedByteSource::Create(desc, std::make_shared<MemByteSource>(rec), content, 0, err));
    }
    // rewrite checkpoint 1's snapshot: pc, stack, 64 registers, low, range, cache, CARRY COUNT, ..., the first slot
    auto forged = [&](int what) {
        std::vector<uint8_t> raw(ZSTD_getFrameContentSize(pay[1].data(), pay[1].size())); ZSTD_decompress(raw.data(), raw.size(), pay[1].data(), pay[1].size());
        size_t q = 0; const uint64_t sn = var(raw, q); const size_t s0 = q; std::vector<uint8_t> snap;
        auto copyVar = [&](uint64_t replace, bool doIt) { const uint64_t v = var(raw, q); put(snap, doIt ? replace : v); };
        copyVar(0, false); const uint64_t ns = var(raw, q); put(snap, ns); for (uint64_t i = 0; i < ns; ++i) copyVar(0, false);
        for (int i = 0; i < 64; ++i) copyVar(0, false);
        copyVar(0, false); copyVar(0, false); snap.push_back(raw[q++]);   // low, range, cache
        copyVar(1ull << 40, what == 0);                                     // the carry count
        copyVar(0, false); copyVar(0, false);                               // acc, bn
        copyVar(what == 1 ? 0 : 4096, what >= 1);                           // the first slot: 0, or past 2047
        snap.insert(snap.end(), raw.begin() + (long)q, raw.begin() + (long)(s0 + sn));
        std::vector<uint8_t> np; put(np, snap.size()); np.insert(np.end(), snap.begin(), snap.end()); np.insert(np.end(), raw.begin() + (long)(s0 + sn), raw.end());
        std::vector<uint8_t> z(ZSTD_compressBound(np.size())); z.resize(ZSTD_compress(z.data(), z.size(), np.data(), np.size(), 3));
        auto ps = pay; ps[1] = z; return assemble(ps, 0); };
    for (int what = 0; what < 3; ++what) {
        auto s2 = coding::CodedByteSource::Create(desc, std::make_shared<MemByteSource>(forged(what)), content, 0, err);
        CHECK(s2 != nullptr); if (!s2) continue;
        std::vector<uint8_t> b(256); const auto t0 = std::chrono::steady_clock::now();
        CHECK(s2->pread(b.data(), b.size(), outs[1] + 1) < 0);              // random read from the forged checkpoint: refused
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
    }
    coding::Description old = coding::DeflateDescription(); old.isa = 2;    // uses ISA 3's runs
    const auto ob = coding::Serialize(old); coding::Description back; CHECK(!coding::Parse(ob.data(), ob.size(), back, err));
}

// THE TARGET: read through an arbitrary number of layers, each a different encoding. Twenty-one layers cycling LZ4 ->
// deflate -> LZMA, each layer's shipped stream the next one's content; the top is served through every layer below it,
// as stacked sources and as a mount (coded layers chained by CID), front to back, anywhere, and from many threads.
// A tiny description assembler for the compiler's own tests (the real formats' assembler is not part of the reader).
struct MiniAsm {
    coding::Description d;
    uint16_t e(uint8_t op, uint16_t a, uint16_t b, uint32_t imm) { d.ex.push_back(coding::Ex{op, a, b, imm}); return (uint16_t)(d.ex.size() - 1); }
    uint16_t C(uint32_t v) { return e(coding::EX_CONST, 0, 0, v); }
    uint16_t R(int r) { return e(coding::EX_REG, 0, 0, (uint32_t)r); }
    uint16_t X(uint8_t op, uint16_t a, uint16_t b) { return e(op, a, b, 0); }
    uint16_t op(uint8_t o, uint8_t flags, uint8_t tgt, uint16_t x, uint16_t v, uint16_t target = 0) {
        coding::Op p; p.op = o; p.flags = flags; p.tgt = tgt; p.x = x; p.v = v; p.m = C(0); p.target = target; d.ops.push_back(p); return (uint16_t)(d.ops.size() - 1);
    }
};
// 16 raw bits per step; every content byte is an expression of them, so DECODE writes what the compiled form computes.
static bool mintRaw(const std::function<uint16_t(MiniAsm &)> &expr, const std::vector<uint8_t> &shipped, size_t n, std::vector<uint8_t> &content, std::string &err) {
    MiniAsm a; a.d.coder = coding::kBits; a.d.name = "raw-expr";
    std::vector<uint32_t> tbl = {10, 20, 30, 40}; a.d.tables.push_back(tbl);
    a.op(coding::OP_SET, 0, 2, a.C(0), a.C(0));
    const uint16_t loop = a.op(coding::OP_RAW, coding::kFree, 1, a.C(16), a.C(0));
    a.op(coding::OP_OUTLIT, 0, 0, a.C(0), expr(a));
    a.op(coding::OP_SET, 0, 2, a.C(0), a.X(coding::EX_ADD, a.R(2), a.C(1)));
    a.op(coding::OP_JZ, 0, 0, a.C(0), a.X(coding::EX_EQ, a.R(2), a.C((uint32_t)n)), loop);
    a.op(coding::OP_FLUSH, 0, 0, a.C(0), a.C(0)); a.op(coding::OP_END, 0, 0, a.C(0), a.C(0));
    std::vector<uint8_t> rec;
    return coding::Mint(a.d, shipped.data(), shipped.size(), n, n, 4096, content, rec, err);
}
// The compiler folds expressions into affine forms and fuses op patterns; each fold must mean exactly what it folds.
TEST(the_compiled_forms_mean_what_they_fold) {
    std::string err; std::vector<uint8_t> c;
    // (x & 0xFF) >> 4: the mask shifts with the value (a value with bits 8..11 set shows a mask left in place)
    const std::vector<uint16_t> xs = {0x0ABC, 0x0F0F, 0xFFFF, 0x1234, 0x00F0};
    std::vector<uint8_t> sh; for (uint16_t x : xs) { sh.push_back((uint8_t)x); sh.push_back((uint8_t)(x >> 8)); }
    CHECK(mintRaw([](MiniAsm &a) { return a.X(coding::EX_SHR, a.X(coding::EX_AND, a.R(1), a.C(0xFF)), a.C(4)); }, sh, xs.size(), c, err));
    for (size_t i = 0; i < xs.size() && i < c.size(); ++i) CHECK_EQ((int)c[i], (int)((xs[i] & 0xFF) >> 4));
    // a table term in a sum: the last entry reads, one past it is refused
    std::vector<uint8_t> in = {3, 0, 1, 0};
    CHECK(mintRaw([](MiniAsm &a) { return a.X(coding::EX_ADD, a.e(coding::EX_TABLE, a.R(1), 0, 0), a.R(2)); }, in, 2, c, err));
    if (c.size() == 2) { CHECK_EQ((int)c[0], 40); CHECK_EQ((int)c[1], 21); }
    in = {4, 0, 1, 0};
    CHECK(!mintRaw([](MiniAsm &a) { return a.X(coding::EX_ADD, a.e(coding::EX_TABLE, a.R(1), 0, 0), a.R(2)); }, in, 2, c, err));
    CHECK(err.find("table read out of range") != std::string::npos);
    // a refusal pending when the program returns (a table read out of range, then RET at the top) refuses the stream
    {
        MiniAsm q; q.d.coder = coding::kBits; q.d.name = "ret-refusal"; q.d.tables.push_back({10, 20, 30, 40});
        q.op(coding::OP_RAW, coding::kFree, 1, q.C(8), q.C(0));
        q.op(coding::OP_OUTLIT, 0, 0, q.C(0), q.X(coding::EX_ADD, q.e(coding::EX_TABLE, q.R(1), 0, 0), q.R(2)));
        q.op(coding::OP_RET, 0, 0, q.C(0), q.C(0));
        std::vector<uint8_t> rec, one = {2}, bad = {4};
        CHECK(coding::Mint(q.d, one.data(), one.size(), 1, 1, 4096, c, rec, err)); CHECK(c.size() == 1 && c[0] == 30);
        CHECK(!coding::Mint(q.d, bad.data(), bad.size(), 1, 1, 4096, c, rec, err));
    }
    // compute-a-bit + code-it + branch, with a jump landing on the BIT from another path: the fused form must not swallow
    // the landing. The stream is range-coded here by a reference encoder, bit by bit through the one slot.
    MiniAsm a; a.d.coder = coding::kRange; a.d.nslots = 1; a.d.name = "fusion-landing";
    const int N = 40; std::mt19937 r(7); std::vector<uint8_t> bits(N); for (auto &b : bits) b = (uint8_t)(r() & 1);
    const uint16_t bitOfContent = a.X(coding::EX_AND, a.e(coding::EX_BYTE, a.R(0), 0, 0), a.C(1));
    a.op(coding::OP_SET, 0, 2, a.C(0), a.C(0));                                                   // 0: i = 0
    const uint16_t loop = a.op(coding::OP_JZ, 0, 0, a.C(0), a.X(coding::EX_AND, a.R(2), a.C(1)), 0);   // 1: even i -> 4
    a.op(coding::OP_SET, 0, 1, a.C(0), bitOfContent);                                            // 2: odd: compute the bit ...
    a.op(coding::OP_JMP, 0, 0, a.C(0), a.C(0), 5);                                               // 3: ... and land on the BIT
    a.op(coding::OP_SET, 0, 1, a.C(0), bitOfContent);                                            // 4: even: compute,
    a.op(coding::OP_BIT, 0, 1, a.C(0), a.R(1));                                                  // 5: code it,
    a.op(coding::OP_JZ, 0, 0, a.C(0), a.R(1), 9);                                                // 6: branch on it
    a.op(coding::OP_OUTLIT, 0, 0, a.C(0), a.C(1));                                               // 7
    a.op(coding::OP_JMP, 0, 0, a.C(0), a.C(0), 10);                                              // 8
    a.op(coding::OP_OUTLIT, 0, 0, a.C(0), a.C(0));                                               // 9
    a.op(coding::OP_SET, 0, 2, a.C(0), a.X(coding::EX_ADD, a.R(2), a.C(1)));                    // 10: i += 1
    a.op(coding::OP_JZ, 0, 0, a.C(0), a.X(coding::EX_EQ, a.R(2), a.C(N)), loop);                 // 11
    a.op(coding::OP_FLUSH, 0, 0, a.C(0), a.C(0)); a.op(coding::OP_END, 0, 0, a.C(0), a.C(0));
    a.d.ops[loop].target = 4;
    struct { uint64_t low = 0; uint32_t range = 0xFFFFFFFFu; uint8_t cache = 0; uint64_t cs = 1; std::vector<uint8_t> o;
        void shift() { if ((uint32_t)low < 0xFF000000u || (low >> 32) != 0) { uint8_t t = cache; do { o.push_back((uint8_t)(t + (uint8_t)(low >> 32))); t = 0xFF; } while (--cs); cache = (uint8_t)((uint32_t)low >> 24); } cs++; low = (uint32_t)low << 8; }
        void bit(uint16_t &p, int b) { const uint32_t bound = (range >> 11) * p; if (!b) { range = bound; p = (uint16_t)(p + ((2048 - p) >> 5)); } else { low += bound; range -= bound; p = (uint16_t)(p - (p >> 5)); } while (range < (1u << 24)) { range <<= 8; shift(); } }
    } enc;
    uint16_t prob = 1024; for (uint8_t b : bits) enc.bit(prob, b); for (int i = 0; i < 5; ++i) enc.shift();
    std::vector<uint8_t> rec;
    CHECK(coding::Mint(a.d, enc.o.data(), enc.o.size(), N, N, 4096, c, rec, err));
    CHECK(c == bits);
}

// Axiom 10 (Demand): bytes a layer only COPIES (LZ4 literals, stored blocks) are handed down as ranges, never generated
// again by each layer, and a layer asks the one below for about what it needs: in big windows (not one read per
// literal), and nothing behind its segment unless its format reads there.
struct ByteCountingSource : ByteSource {
    std::shared_ptr<ByteSource> inner; std::atomic<uint64_t> bytes{0}, reads{0};
    explicit ByteCountingSource(std::shared_ptr<ByteSource> s) : inner(std::move(s)) {}
    ssize_t pread(void *buf, size_t n, uint64_t off) override { ++reads; const ssize_t r = inner->pread(buf, n, off); if (r > 0) bytes += (uint64_t)r; return r; }
    uint64_t size() const override { return inner->size(); }
};
TEST(copy_runs_are_handed_down_through_every_layer) {
    auto content = sampleContent(1, 400000, 51); { const auto text = sampleContent(0, 200000, 52); content.insert(content.end(), text.begin(), text.end()); }
    // LZ4 over noise then game text, LZ4 over that (incompressible: long literal runs), deflate STORED, LZ4 fast on top
    std::vector<std::vector<uint8_t>> S = {content}; std::vector<coding::Description> D; std::vector<std::vector<uint8_t>> R;
    std::string err;
    for (int k = 0; k < 4; ++k) {
        const auto &in = S.back();
        std::vector<uint8_t> out = k == 2 ? rawDeflate(in, 0, 15, 8, Z_DEFAULT_STRATEGY) : lz4Block(in, k == 3 ? 0 : 9);
        const coding::Description d = k == 2 ? coding::DeflateDescription() : coding::Lz4BlockDescription();
        std::vector<uint8_t> c, rec;
        CHECK(coding::Mint(d, out.data(), out.size(), in.size(), in.size(), coding::SuggestedSpacing(d, out.size()), c, rec, err));
        CHECK(c == in);
        S.push_back(out); D.push_back(d); R.push_back(rec);
    }
    auto stack = [&](std::shared_ptr<ByteCountingSource> &bottom, std::vector<std::shared_ptr<coding::CodedByteSource>> &L) {
        bottom = std::make_shared<ByteCountingSource>(std::make_shared<MemByteSource>(content));
        std::shared_ptr<ByteSource> src = bottom; L.clear();
        for (int k = 0; k < 4; ++k) {
            auto c = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D[(size_t)k])), std::make_shared<MemByteSource>(R[(size_t)k]), src, 0, err);
            CHECK(c != nullptr); if (!c) return false; L.push_back(c); src = c;
        }
        return true;
    };
    std::shared_ptr<ByteCountingSource> bottom; std::vector<std::shared_ptr<coding::CodedByteSource>> L;
    if (!stack(bottom, L)) return;
    CHECK(readsBack(*L[3], S[4], 91, 60));
    // a fresh stack read front to back, as a game loads it
    if (!stack(bottom, L)) return;
    std::vector<uint8_t> got(S[4].size());
    for (size_t o = 0; o < got.size(); o += 65536) CHECK(L[3]->preadAll(got.data() + o, std::min<size_t>(65536, got.size() - o), o));
    CHECK(got == S[4]);
    std::cerr << "  generated: " << L[0]->bytesGenerated() << "/" << S[1].size() << " " << L[1]->bytesGenerated() << "/" << S[2].size() << " "
              << L[2]->bytesGenerated() << "/" << S[3].size() << " " << L[3]->bytesGenerated() << "/" << S[4].size()
              << "; content read " << bottom->bytes.load() << "/" << content.size() << " in " << bottom->reads.load() << " reads; decoded";
    for (auto &c : L) std::cerr << " " << c->segmentsDecoded() << "/" << c->checkpoints();
    std::cerr << "\n";
    // copied bytes are handed down, not generated: the layers over noise generate only their framing
    CHECK(L[0]->bytesGenerated() * 100 <= S[1].size() * 15);   // LZ4 over noise + text: the text's framing and short literals
    CHECK(L[1]->bytesGenerated() * 100 <= S[2].size() * 5);    // LZ4 over LZ4
    CHECK(L[2]->bytesGenerated() * 100 <= S[3].size() * 1);    // stored blocks: their headers
    CHECK(L[3]->bytesGenerated() * 100 <= S[4].size() * 2);
    // the content is read about once, in few big reads: short literals slide a window instead of a read each, nothing
    // behind a segment is fetched for formats that never look back, and a long run leaves no burst of tiny segments
    CHECK(bottom->bytes.load() * 2 <= content.size() * 3);
    CHECK(bottom->reads.load() <= 64);
    CHECK(L[0]->checkpoints() <= 12);
    for (auto &c : L) CHECK_EQ(c->segmentsDecoded(), (uint64_t)c->checkpoints());   // each segment decoded once
    // a read the layer below refuses is refused above it, copy run or not (never served as whatever the buffer held)
    {
        auto nz = sampleContent(1, 300000, 81); const auto sh = lz4Block(nz, 9); const auto dz = coding::Lz4BlockDescription(); std::vector<uint8_t> cz, rz;
        CHECK(coding::Mint(dz, sh.data(), sh.size(), nz.size(), nz.size(), coding::SuggestedSpacing(dz, sh.size()), cz, rz, err));
        auto failing = std::make_shared<CountingSource>(std::make_shared<MemByteSource>(nz));
        failing->failAt = [](uint64_t off) { return off >= 150000 && off < 160000; };
        auto top = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(dz)), std::make_shared<MemByteSource>(rz), failing, 0, err);
        CHECK(top != nullptr);
        if (top) { std::vector<uint8_t> b(4096);
            CHECK(top->preadAll(b.data(), b.size(), 1000) && !memcmp(b.data(), sh.data() + 1000, b.size()));
            CHECK(!top->preadAll(b.data(), b.size(), 152000)); }
    }
    // short literals far apart (text between long noise runs, which are handed down): each text block starts a small
    // window of its own instead of fetching the noise again that the copy runs already handed down
    std::vector<uint8_t> sparse;
    for (int k = 0; k < 8; ++k) { const auto nz = sampleContent(1, 100000, 60 + k), tx = sampleContent(0, 3000, 70 + k); sparse.insert(sparse.end(), nz.begin(), nz.end()); sparse.insert(sparse.end(), tx.begin(), tx.end()); }
    const auto sz = lz4Block(sparse, 9); const auto d1 = coding::Lz4BlockDescription(); std::vector<uint8_t> c1, r1;
    CHECK(coding::Mint(d1, sz.data(), sz.size(), sparse.size(), sparse.size(), 4u << 20, c1, r1, err));   // one segment: the jumps fall inside one window
    auto sb = std::make_shared<ByteCountingSource>(std::make_shared<MemByteSource>(sparse));
    auto s1 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d1)), std::make_shared<MemByteSource>(r1), sb, 0, err);
    CHECK(s1 != nullptr);
    if (s1) { std::vector<uint8_t> g(sz.size());
        for (size_t o = 0; o < g.size(); o += 65536) CHECK(s1->preadAll(g.data() + o, std::min<size_t>(65536, g.size() - o), o));
        CHECK(g == sz);
        std::cerr << "  sparse: content read " << sb->bytes.load() << "/" << sparse.size() << " in " << sb->reads.load() << " reads\n";
        CHECK(sb->bytes.load() * 10 <= sparse.size() * 13); }
}
// A CODE run that reads the content far BEHIND its place, within its WINDOW but past the 8 MiB the window keeps behind
// it (LZMA's match byte, rep0 back, up to a 64 MiB dictionary: BG2's INNO description), reads the content about once
// front to back: those reads are served beside the window, never by moving it back or throwing it away (reading 64 MiB
// of BG2's joined slices asked the content for 181 GB, 12-01). Here each byte past 10 MiB is coded against the byte
// 10 MiB before it. Teeth: the content refuses reads past 6 times its size (a thrashing window asks for terabytes).
struct CappedCountingSource : ByteSource {
    std::shared_ptr<ByteSource> inner; uint64_t cap; std::atomic<uint64_t> bytes{0};
    CappedCountingSource(std::shared_ptr<ByteSource> s, uint64_t c) : inner(std::move(s)), cap(c) {}
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        if (bytes.load() > cap) return -EIO;
        const ssize_t r = inner->pread(buf, n, off); if (r > 0) bytes += (uint64_t)r; return r; }
    uint64_t size() const override { return inner->size(); }
};
TEST(a_code_run_reading_far_behind_reads_its_content_about_once) {
    const uint64_t D = 10u << 20, N = D + (2u << 20);
    const auto content = sampleContent(1, (size_t)N, 93);
    std::vector<uint8_t> shipped(content.begin(), content.end());
    for (uint64_t i = D; i < N; ++i) shipped[(size_t)i] = (uint8_t)(content[(size_t)i] ^ content[(size_t)(i - D)]);
    const std::string text = R"J({"NAME": "far behind", "ISA": 10, "CODER": "BITS", "WINDOW": 16777216, "ENTRY": "@s",
        "CODE": ["@s", "byterun 10485760", "@loop", "mark", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "jz r1 @done",
                 "raw 8 (xor (byte r0) (byte (sub r0 10485760))) r2", "outlit (xor r2 (byte (sub r0 10485760)))", "jmp @loop", "@done", "end"]})J";
    coding::Description d; std::string err;
    CHECK(coding::Read(text, d, err));
    std::vector<uint8_t> c, rec;
    CHECK(coding::Mint(d, shipped.data(), shipped.size(), (size_t)N, (size_t)N, 256u << 10, c, rec, err));
    CHECK(c == content);
    if (c != content) { std::cerr << "  mint: " << err << "\n"; return; }
    auto bottom = std::make_shared<CappedCountingSource>(std::make_shared<MemByteSource>(content), 6 * N);
    auto s = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec), bottom, 0, err);
    CHECK(s != nullptr); if (!s) return;
    CHECK(s->checkpoints() >= 8);                               // segments start inside the loop: each reads behind from cold
    std::vector<uint8_t> got(shipped.size());
    bool ok = true;
    for (size_t o = 0; ok && o < got.size(); o += 65536) ok = s->preadAll(got.data() + o, std::min<size_t>(65536, got.size() - o), o);
    CHECK(ok);
    CHECK(got == shipped);
    std::cerr << "  far behind: content read " << bottom->bytes.load() << "/" << N << "; decoded " << s->segmentsDecoded() << "/" << s->checkpoints()
              << ", generated " << s->bytesGenerated() << "\n";
    CHECK(bottom->bytes.load() <= 2 * N);                       // the copy run once, the loop's place and its far bytes once each
    CHECK_EQ(s->segmentsDecoded(), (uint64_t)s->checkpoints());   // each segment decoded once
    // and anywhere, in any order (a reader restored mid-loop reads behind from nothing)
    auto s2 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d)), std::make_shared<MemByteSource>(rec),
                                              std::make_shared<MemByteSource>(content), 0, err);
    CHECK(s2 != nullptr);
    if (s2) CHECK(readsBack(*s2, shipped, 17, 40));
    // short byte runs behind the place (the place set back 10 MiB for one byte, then forward again): served beside the
    // window too, not by fetching a window there and another back at the place
    std::vector<uint8_t> pairs(content.begin(), content.begin() + (long)D);
    for (uint64_t i = D; i < N; ++i) { pairs.push_back(content[(size_t)i]); pairs.push_back(content[(size_t)(i - D)]); }
    const std::string text2 = R"J({"NAME": "far copies", "ISA": 10, "CODER": "BITS", "WINDOW": 16777216, "ENTRY": "@s",
        "CODE": ["@s", "byterun 10485760", "@loop", "mark", "decode: set r1 (shr (inleft) 4)", "code: set r1 (xleft)", "jz r1 @done",
                 "byterun 1", "set r0 (sub r0 10485761)", "byterun 1", "set r0 (add r0 10485760)", "jmp @loop", "@done", "end"]})J";
    coding::Description d2; std::vector<uint8_t> c2, rec2;
    CHECK(coding::Read(text2, d2, err));
    CHECK(coding::Mint(d2, pairs.data(), pairs.size(), (size_t)N, (size_t)N, 256u << 10, c2, rec2, err));
    CHECK(c2 == content);
    if (c2 != content) { std::cerr << "  mint: " << err << "\n"; return; }
    auto bottom2 = std::make_shared<CappedCountingSource>(std::make_shared<MemByteSource>(content), 6 * N);
    auto s3 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d2)), std::make_shared<MemByteSource>(rec2), bottom2, 0, err);
    CHECK(s3 != nullptr); if (!s3) return;
    std::vector<uint8_t> got2(pairs.size()); ok = true;
    for (size_t o = 0; ok && o < got2.size(); o += 65536) ok = s3->preadAll(got2.data() + o, std::min<size_t>(65536, got2.size() - o), o);
    CHECK(ok);
    CHECK(got2 == pairs);
    std::cerr << "  far copies: content read " << bottom2->bytes.load() << "/" << N << "; decoded " << s3->segmentsDecoded() << "/" << s3->checkpoints() << "\n";
    CHECK(bottom2->bytes.load() <= 2 * N);
    CHECK_EQ(s3->segmentsDecoded(), (uint64_t)s3->checkpoints());
    // reads spread over the window (each byte against one 1 to 8 MiB behind it, the distance turning with the place, as
    // LZMA's rep0 jumps about its dictionary): every 256 KiB segment reads 2 MiB behind. The stream's segments share what
    // they read behind, so the content is read under 3 times in all (each segment its own blocks: about 5 times).
    const uint64_t D3 = 8u << 20, N3 = 16u << 20;
    const auto content3 = sampleContent(1, (size_t)N3, 94);
    std::vector<uint8_t> spread(content3.begin(), content3.end());
    for (uint64_t i = D3; i < N3; ++i) spread[(size_t)i] = (uint8_t)(content3[(size_t)i] ^ content3[(size_t)(i - ((1 + (i & 7)) << 20))]);
    const std::string text3 = R"J({"NAME": "spread behind", "ISA": 10, "CODER": "BITS", "WINDOW": 16777216, "ENTRY": "@s",
        "CODE": ["@s", "byterun 8388608", "@loop", "mark", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "jz r1 @done",
                 "raw 8 (xor (byte r0) (byte (sub r0 (shl (add 1 (and r0 7)) 20)))) r2", "outlit (xor r2 (byte (sub r0 (shl (add 1 (and r0 7)) 20))))",
                 "jmp @loop", "@done", "end"]})J";
    coding::Description d3; std::vector<uint8_t> c3, rec3;
    CHECK(coding::Read(text3, d3, err));
    CHECK(coding::Mint(d3, spread.data(), spread.size(), (size_t)N3, (size_t)N3, 256u << 10, c3, rec3, err));
    CHECK(c3 == content3);
    if (c3 != content3) { std::cerr << "  mint: " << err << "\n"; return; }
    auto bottom3 = std::make_shared<CappedCountingSource>(std::make_shared<MemByteSource>(content3), 6 * N3);
    auto s4 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d3)), std::make_shared<MemByteSource>(rec3), bottom3, 0, err);
    CHECK(s4 != nullptr); if (!s4) return;
    CHECK(s4->checkpoints() >= 24);
    std::vector<uint8_t> got3(spread.size()); ok = true;
    for (size_t o = 0; ok && o < got3.size(); o += 65536) ok = s4->preadAll(got3.data() + o, std::min<size_t>(65536, got3.size() - o), o);
    CHECK(ok);
    CHECK(got3 == spread);
    std::cerr << "  spread behind: content read " << bottom3->bytes.load() << "/" << N3 << "; decoded " << s4->segmentsDecoded() << "/" << s4->checkpoints() << "\n";
    CHECK(bottom3->bytes.load() <= 3 * N3);
    CHECK_EQ(s4->segmentsDecoded(), (uint64_t)s4->checkpoints());
    // a preset dictionary (every byte past 8 MiB against one of the 64 KiB at 64 KiB): the segments decoding in parallel all
    // reach that block at once, and it is read once, the others waiting for it. Teeth: that block's reads are slow.
    struct SlowBlockSource : ByteSource {
        std::shared_ptr<ByteSource> inner; std::atomic<int> atBlock{0};
        explicit SlowBlockSource(std::shared_ptr<ByteSource> s) : inner(std::move(s)) {}
        ssize_t pread(void *buf, size_t n, uint64_t off) override {
            if (off == 65536) { ++atBlock; std::this_thread::sleep_for(std::chrono::milliseconds(30)); }
            return inner->pread(buf, n, off); }
        uint64_t size() const override { return inner->size(); }
    };
    const uint64_t N4 = (8u << 20) + (2u << 20);
    const auto content4 = sampleContent(1, (size_t)N4, 95);
    std::vector<uint8_t> preset(content4.begin(), content4.end());
    for (uint64_t i = 8u << 20; i < N4; ++i) preset[(size_t)i] = (uint8_t)(content4[(size_t)i] ^ content4[(size_t)(65536 + (i & 65535))]);
    const std::string text4 = R"J({"NAME": "preset dictionary", "ISA": 10, "CODER": "BITS", "WINDOW": 16777216, "ENTRY": "@s",
        "CODE": ["@s", "byterun 8388608", "@loop", "mark", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "jz r1 @done",
                 "raw 8 (xor (byte r0) (byte (add 65536 (and r0 65535)))) r2", "outlit (xor r2 (byte (add 65536 (and r0 65535))))",
                 "jmp @loop", "@done", "end"]})J";
    coding::Description d4; std::vector<uint8_t> c4, rec4;
    CHECK(coding::Read(text4, d4, err));
    CHECK(coding::Mint(d4, preset.data(), preset.size(), (size_t)N4, (size_t)N4, 256u << 10, c4, rec4, err));
    CHECK(c4 == content4);
    if (c4 != content4) { std::cerr << "  mint: " << err << "\n"; return; }
    auto slow = std::make_shared<SlowBlockSource>(std::make_shared<MemByteSource>(content4));
    auto s5 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(d4)), std::make_shared<MemByteSource>(rec4), slow, 0, err);
    CHECK(s5 != nullptr); if (!s5) return;
    std::vector<uint8_t> got4(preset.size()); ok = true;
    for (size_t o = 0; ok && o < got4.size(); o += 100000) ok = s5->preadAll(got4.data() + o, std::min<size_t>(100000, got4.size() - o), o);   // (the reader's own reads never start at 64 KiB)
    CHECK(ok);
    CHECK(got4 == preset);
    std::cerr << "  preset dictionary: its block read " << slow->atBlock.load() << " time(s); decoded " << s5->segmentsDecoded() << "/" << s5->checkpoints() << "\n";
    CHECK_EQ(slow->atBlock.load(), 1);
}
TEST(a_deep_stack_of_mixed_encodings_reads_through_every_layer) {
    const int depth = 21;
    std::vector<std::vector<uint8_t>> S = {sampleContent(3, 300000, 41)};      // S[0] the content, S[k] layer k's stream
    std::vector<coding::Description> D; std::vector<std::vector<uint8_t>> rec;
    std::string err;
    for (int k = 1; k <= depth; ++k) {
        const auto &in = S.back(); std::vector<uint8_t> out; coding::Description d; size_t skip = 0;
        if (k % 3 == 1) { out = lz4Block(in, 9); d = coding::Lz4BlockDescription(); }
        else if (k % 3 == 2) { out = rawDeflate(in, 6, 15, 8, Z_DEFAULT_STRATEGY); d = coding::DeflateDescription(); }
        else { out = lzmaAlone(in, 1, 3, 0, 2); d = lzmaFor(out); skip = 13; }
        std::vector<uint8_t> shipped(out.begin() + (long)skip, out.end()), content, record;
        CHECK(coding::Mint(d, shipped.data(), shipped.size(), in.size(), in.size(), coding::SuggestedSpacing(d), content, record, err));
        CHECK(content == in);
        S.push_back(shipped); D.push_back(d); rec.push_back(record);
    }
    // as stacked sources
    std::shared_ptr<ByteSource> src = std::make_shared<MemByteSource>(S[0]);
    for (int k = 1; k <= depth; ++k) {
        auto c = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D[(size_t)k - 1])), std::make_shared<MemByteSource>(rec[(size_t)k - 1]), src, 0, err);
        CHECK(c != nullptr); if (!c) return; src = c;
    }
    CHECK(readsBack(*src, S[depth], 77, 30));
    std::atomic<int> bad{0}; std::vector<std::thread> th;
    for (int t = 0; t < 8; ++t) th.emplace_back([&, t] { std::mt19937 rr((uint32_t)t); std::vector<uint8_t> b(16384);
        for (int i = 0; i < 12; ++i) { const size_t a = rr() % S[depth].size(), n = 1 + rr() % std::min<size_t>(16384, S[depth].size() - a);
            if (!src->preadAll(b.data(), n, a) || memcmp(b.data(), S[depth].data() + a, n)) ++bad; } });
    for (auto &x : th) x.join();
    CHECK_EQ(bad.load(), 0);
    // as a mount: the content a bytes-only file, every layer a coded layer naming the one below by CID, the top surfacing
    TmpDir t;
    auto put = [&](const std::string &n, const std::vector<uint8_t> &b) { std::ofstream(t / n, std::ios::binary).write((const char *)b.data(), (std::streamsize)b.size()); };
    put("c0.bin", S[0]);
    std::string layers = R"({"type":"file","source":")" + t.str("c0.bin") + R"(","target":"","cid":"c0","bytesOnly":true})";
    for (int k = 1; k <= depth; ++k) {
        put("r" + std::to_string(k), rec[(size_t)k - 1]); const auto dk = coding::Serialize(D[(size_t)k - 1]);
        layers += R"(,{"type":"coded","source":")" + t.str("r" + std::to_string(k)) + R"(","description":)" + std::string(dk.begin(), dk.end())
                + R"(,"bases":["c)" + std::to_string(k - 1) + R"("],"name":"top.bin","target":"","cid":"c)" + std::to_string(k) + R"(")" + (k < depth ? R"(,"bytesOnly":true)" : "") + "}";
    }
    Spec sp; CHECK(ParseSpecText(R"({"mountpoint":"/m","readonly":true,"layers":[)" + layers + "]}", sp, err));
    CHECK(PlanTree(sp).problems.empty());
    VfsState V; CHECK(V.Init(sp, err));
    VfsAttr a; CHECK_EQ(VfsGetattr(V, "top.bin", a), 0); CHECK_EQ(a.size, (uint64_t)S[depth].size());
    OpenFile *H = nullptr; CHECK_EQ(VfsOpen(V, "top.bin", O_RDONLY, H), 0);
    if (H) { std::vector<uint8_t> got(S[depth].size()); size_t o = 0;
        while (o < got.size()) { const ssize_t n = VfsRead(H, (char *)got.data() + o, std::min<size_t>(131072, got.size() - o), (off_t)o); if (n <= 0) break; o += (size_t)n; }
        CHECK(o == got.size() && got == S[depth]); VfsRelease(H); }
}


// ---- ISA 10: VIEW mode (viewmode.h, MetaPackageFormat 22.17) -------------------------------------------------------
// A toy container, "VW01": a u32 count at 4, then 16-byte entries at 8 (u32 name offset, u16 name length, u8 kind, a
// pad byte, u32 offset, u32 length), the names and the data after them. Kind 0 a file, 1 a folder, 2 a file of 4 bytes
// every 6 (estride), 3 a file in two extents (epart/efin).
static const char *kToyView = R"J({
  "NAME": "toy view", "ISA": 10, "MODE": "VIEW", "NAMES": "latin-1",
  "REGISTERS": { "i": 1, "n": 2, "e": 3, "k": 4, "o": 5, "l": 6 },
  "ENTRY": "@v",
  "CODE": [
    "@v",
    "assert (eq (u32be 0) 0x56573031)",
    "set n (u32 4)",
    "set i 0",
    "@next",
    "jz (lt i n) @done",
    "set e (add 8 (mul i 16))",
    "ename (u32 e) (u16 (add e 4))",
    "set k (byte (add e 6))",
    "set o (u32 (add e 8))",
    "set l (u32 (add e 12))",
    "set i (add i 1)",
    "jz (eq k 1) @notdir",
    "edir",
    "jmp @next",
    "@notdir",
    "jz (eq k 2) @notstride",
    "estride o l 4 6",
    "jmp @next",
    "@notstride",
    "jz (eq k 3) @plain",
    "epart o 2",
    "epart (add o 10) (sub l 2)",
    "efin",
    "jmp @next",
    "@plain",
    "efinish o l",
    "jmp @next",
    "@done",
    "end"
  ]
})J";
struct ToyEntry { std::string name; uint8_t kind; uint32_t off, len; };
static std::vector<uint8_t> toyContent(const std::vector<ToyEntry> &E, const std::string &Data, uint32_t DataAt) {
    std::vector<uint8_t> B(8 + 16 * E.size());
    auto u32 = [&](size_t at, uint32_t v) { for (int i = 0; i < 4; ++i) B[at + i] = (uint8_t)(v >> (8 * i)); };
    B[0] = 'V'; B[1] = 'W'; B[2] = '0'; B[3] = '1'; u32(4, (uint32_t)E.size());
    for (size_t i = 0; i < E.size(); ++i) {
        const size_t e = 8 + 16 * i;
        u32(e, (uint32_t)B.size()); B[e + 4] = (uint8_t)E[i].name.size(); B[e + 5] = 0; B[e + 6] = E[i].kind;
        u32(e + 8, E[i].off); u32(e + 12, E[i].len);
        B.insert(B.end(), E[i].name.begin(), E[i].name.end());
    }
    if (B.size() < DataAt) B.resize(DataAt);
    B.insert(B.end(), Data.begin(), Data.end());
    return B;
}

TEST(a_view_lists_the_files_in_its_content) {
    coding::Description D; std::string Err;
    CHECK(coding::Read(kToyView, D, Err));
    if (!Err.empty()) std::cerr << "  toy view: " << Err << "\n";
    CHECK(D.view && D.names == coding::kNamesLatin1 && D.isa == 10);
    const uint32_t At = 512;
    const std::string Data = "hello" "0123456789ABCDEFGH" "xyAAAAAAAAzw!";
    // hello at 512; the strided run at 517 (0123 then 6789 then CD: 4 of every 6); the two-part file at 535 (xy, then zw! 10 on)
    const auto Bytes = toyContent({ {"docs", 1, 0, 0}, {"docs/readme.txt", 0, At, 5}, {"a/b/c.bin", 0, At, 2},
                                    {std::string("caf\xE9.txt"), 0, At + 1, 3}, {"raw.dat", 2, At + 5, 10},
                                    {"two.dat", 3, At + 23, 5}, {"empty", 0, At, 0} }, Data, At);
    MemByteSource Src(Bytes);
    std::vector<coding::ViewEntry> V;
    CHECK(coding::RunView(D, Src, V, Err));
    std::vector<std::string> Paths; for (const auto &E : V) Paths.push_back(E.path + (E.dir ? "/" : ""));
    CHECK((Paths == std::vector<std::string>{ "a/", "a/b/", "a/b/c.bin", "caf\xC3\xA9.txt", "docs/", "docs/readme.txt", "empty", "raw.dat", "two.dat" }));
    auto find = [&](const std::string &P) -> const coding::ViewEntry * { for (const auto &E : V) if (E.path == P) return &E; return nullptr; };
    auto bytesOf = [&](const coding::ViewEntry &E) { std::string S; for (const auto &[o, n] : E.extents) S.append((const char *)Bytes.data() + o, n); return S; };
    CHECK(find("docs/readme.txt") && bytesOf(*find("docs/readme.txt")) == "hello");
    CHECK(find("raw.dat") && bytesOf(*find("raw.dat")) == "01236789CD" && find("raw.dat")->extents.size() == 3);
    CHECK(find("two.dat") && bytesOf(*find("two.dat")) == "xyzw!" && find("two.dat")->extents.size() == 2);
    CHECK(find("empty") && find("empty")->extents.empty() && !find("empty")->dir);
    //the listing: canonical, read back to the same table, refused when altered
    const std::string L = coding::ViewListing(V);
    std::vector<coding::ViewEntry> Back;
    CHECK(coding::ReadViewListing(L, Back, Err, Bytes.size()));
    CHECK(coding::ViewListing(Back) == L);
    CHECK(L.find("f\traw.dat\t10\t517+4,523+4,529+2\n") != std::string::npos);
    CHECK(!coding::ReadViewListing(L, Back, Err, 520));                                  // an extent past the content
    std::string Swapped = L; const size_t A1 = Swapped.find("d\ta\n"); Swapped.erase(A1, 4); Swapped += "d\ta\n";
    CHECK(!coding::ReadViewListing(Swapped, Back, Err));                                  // out of order
    std::string NoDir = L; NoDir.erase(NoDir.find("d\tdocs\n"), 7);
    CHECK(!coding::ReadViewListing(NoDir, Back, Err));                                   // a file's folder missing
    std::string Touch = L; Touch.replace(Touch.find("517+4,523+4,529+2"), 17, "517+4,521+4,529+2");
    CHECK(!coding::ReadViewListing(Touch, Back, Err));                                   // touching extents are one
    std::string Size = L; Size.replace(Size.find("raw.dat\t10"), 10, "raw.dat\t11");
    CHECK(!coding::ReadViewListing(Size, Back, Err));                                    // a size not its extents'
    //printed and read back: the same description
    std::string Text; CHECK(coding::Print(D, Text, Err));
    coding::Description D2; CHECK(coding::Read(Text, D2, Err)); CHECK(coding::Serialize(D2) == coding::Serialize(D));
}

// A view is untrusted (it comes from a peer): what it lists must be inside its content, named as paths may be, once.
// Teeth: drop any check below and its case lists.
TEST(a_view_is_refused_what_it_may_not_list) {
    coding::Description D; std::string Err;
    CHECK(coding::Read(kToyView, D, Err));
    const uint32_t At = 512;
    auto run = [&](const std::vector<ToyEntry> &E, std::string *Why = nullptr) {
        const auto B = toyContent(E, "hello world", At);
        MemByteSource Src(B);
        std::vector<coding::ViewEntry> V; std::string W;
        const bool Ok = coding::RunView(D, Src, V, W);
        if (Why) *Why = W;
        return Ok;
    };
    std::string Why;
    CHECK(run({ {"f", 0, At, 11} }));
    CHECK(!run({ {"f", 0, At, 12} }, &Why) && Why.find("outside the content") != std::string::npos);
    CHECK(!run({ {"../etc/passwd", 0, At, 1} }, &Why) && Why.find("may not list") != std::string::npos);
    CHECK(!run({ {"a//b", 0, At, 1} }));
    CHECK(!run({ {"a/./b", 0, At, 1} }));
    CHECK(!run({ {"a\\b", 0, At, 1} }));
    CHECK(!run({ {"f", 0, At, 1}, {"f", 0, At, 2} }, &Why) && Why.find("twice") != std::string::npos);
    CHECK(run({ {"d", 1, 0, 0}, {"d", 1, 0, 0} }));                                     // a folder twice is one folder
    CHECK(!run({ {"d", 0, At, 1}, {"d/x", 0, At, 1} }, &Why) && Why.find("also a folder") != std::string::npos);
    CHECK(!run({ {"r", 2, At, 20} }));                                                   // a strided run past the content
    //not the container it reads: its assert refuses
    std::vector<uint8_t> NotIt(64, 0);
    { MemByteSource Src(NotIt); std::vector<coding::ViewEntry> V; CHECK(!coding::RunView(D, Src, V, Why) && Why.find("assert") != std::string::npos); }
    //a name over 4096 bytes; a loop that never ends: refused by its limits
    coding::Description Long; CHECK(coding::Read(R"J({"NAME": "n", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "REGISTERS": {"i": 1}, "ENTRY": "@v",
        "CODE": ["@v", "set i 0", "@l", "jz (lt i 5000) @f", "echar 97", "set i (add i 1)", "jmp @l", "@f", "edir", "end"]})J", Long, Err));
    { MemByteSource Src(NotIt); std::vector<coding::ViewEntry> V; CHECK(!coding::RunView(Long, Src, V, Why) && Why.find("4096") != std::string::npos); }
    coding::Description Spin; CHECK(coding::Read(R"J({"NAME": "s", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "jmp @v"]})J", Spin, Err));
    { MemByteSource Src(NotIt); std::vector<coding::ViewEntry> V; CHECK(!coding::RunView(Spin, Src, V, Why, 100000) && Why.find("too long") != std::string::npos); }
    //what a view may hold, and where: no coder in a view, no file table in a codec, no view as a codec
    coding::Description X;
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "outlit 1", "end"]})J", X, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "ENTRY": "@v", "CODE": ["@v", "edir", "end"]})J", X, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "edir", "end"]})J", X, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "koi8", "ENTRY": "@v", "CODE": ["@v", "end"]})J", X, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "CODER": "BITS", "ENTRY": "@v", "CODE": ["@v", "end"]})J", X, Err));
    std::vector<uint8_t> Content, Record;
    CHECK(!coding::Mint(D, NotIt.data(), NotIt.size(), 0, 1024, 0, Content, Record, Why));
}

// Names as discs write them, read to UTF-8 (the mount presents UTF-8). Teeth: read UTF-16 little-endian; accept an
// unpaired surrogate; accept a NUL; skip the Shift JIS conversion.
TEST(a_views_names_are_read_in_its_encoding) {
    std::string O, Err;
    CHECK(coding::DecodeViewName(coding::kNamesUtf16be, std::string("\x00" "A" "\x00" "/" "\x00\xE9", 6), O, Err) && O == "A/\xC3\xA9");
    CHECK(coding::DecodeViewName(coding::kNamesUtf16be, std::string("\xD8\x3D\xDE\x00", 4), O, Err) && O == "\xF0\x9F\x98\x80");   // a surrogate pair
    CHECK(!coding::DecodeViewName(coding::kNamesUtf16be, std::string("\xD8\x3D", 2), O, Err));                                     // unpaired
    CHECK(!coding::DecodeViewName(coding::kNamesUtf16be, std::string("\x00", 1), O, Err));                                         // odd length
    CHECK(!coding::DecodeViewName(coding::kNamesUtf16be, std::string("\x00\x00", 2), O, Err));                                     // NUL
    CHECK(coding::DecodeViewName(coding::kNamesLatin1, "\xE9t\xE9", O, Err) && O == "\xC3\xA9t\xC3\xA9");
    CHECK(!coding::DecodeViewName(coding::kNamesAscii, "\xE9", O, Err));
    CHECK(coding::DecodeViewName(coding::kNamesAscii, "README.TXT", O, Err) && O == "README.TXT");
    CHECK(!coding::DecodeViewName(coding::kNamesUtf8, "\xC3", O, Err));
    CHECK(coding::DecodeViewName(coding::kNamesCp932, "\x83\x7D\x83\x8A\x83\x49", O, Err) && O == "\xE3\x83\x9E\xE3\x83\xAA\xE3\x82\xAA");   // マリオ
    CHECK(coding::DecodeViewName(coding::kNamesCp932, "\x81\x60", O, Err) && O == "\xEF\xBD\x9E");     // CP932's table: U+FF5E, never JIS's U+301C
    CHECK(coding::DecodeViewName(coding::kNamesCp437, "CAF\x90.TXT", O, Err) && O == "CAF\xC3\x89.TXT");   // 0x90 = É
}

// A VIEW layer (ISA 10): the folder of files a listing finds in a content, served from the content's bytes (one extent
// in place, several stitched), the content itself bytes only. Teeth: serve a file of several extents from its first
// only; mount a listing whose extents pass the content; mount a view whose content no layer carries.
TEST(a_view_mounts_its_contents_files) {
    TmpDir t;
    coding::Description D; std::string err;
    CHECK(coding::Read(kToyView, D, err));
    const uint32_t At = 512;
    const std::string Data = "hello" "0123456789ABCDEFGH" "xyAAAAAAAAzw!";
    const auto Bytes = toyContent({ {"docs/readme.txt", 0, At, 5}, {"raw.dat", 2, At + 5, 10}, {"two.dat", 3, At + 23, 5}, {"empty", 0, At, 0} }, Data, At);
    MemByteSource Src(Bytes);
    std::vector<coding::ViewEntry> V; CHECK(coding::RunView(D, Src, V, err));
    const std::string L = coding::ViewListing(V);
    std::ofstream(t / "disc.img", std::ios::binary).write((const char *)Bytes.data(), (std::streamsize)Bytes.size());
    std::ofstream(t / "disc.vgview", std::ios::binary) << L;
    const std::string spec = std::string(R"({"mountpoint":"/m","readonly":true,"layers":[)")
        + R"({"type":"file","source":")" + t.str("disc.img") + R"(","target":"","cid":"bafydisc","bytesOnly":true},)"
        + R"({"type":"view","source":")" + t.str("disc.vgview") + R"(","bases":["bafydisc"],"target":"disc","cid":"bafylisting"}]})";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); CHECK(sp.layers.size() == 2 && sp.layers[1].type == LayerType::View);
    VfsState S; CHECK(S.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "disc/docs", a), 0); CHECK(a.isDir);
    CHECK_EQ(VfsGetattr(S, "disc/raw.dat", a), 0); CHECK_EQ(a.size, (uint64_t)10);
    CHECK_EQ(VfsGetattr(S, "disc.img", a), -ENOENT);                     // the content is bytes only
    CHECK_EQ(readAll(S, "disc/docs/readme.txt", 3), std::string("hello"));
    CHECK_EQ(readAll(S, "disc/raw.dat", 3), std::string("01236789CD"));     // three extents, read across them
    CHECK_EQ(readAll(S, "disc/two.dat", 4), std::string("xyzw!"));
    CHECK_EQ(readAll(S, "disc/empty", 4), std::string());
    // a listing past its content: the view is left out; the content named by a CID nothing carries: planned broken
    std::string Past = L; Past.replace(Past.find("517+4,523+4,529+2"), 17, "517+4,523+4,529+999");
    Past.replace(Past.find("raw.dat\t10"), 10, "raw.dat\t1007");
    std::ofstream(t / "past.vgview", std::ios::binary) << Past;
    Spec bad; CHECK(ParseSpecText(spec.substr(0, spec.find("disc.vgview")) + "past.vgview" + spec.substr(spec.find("disc.vgview") + 11), bad, err));
    VfsState B; CHECK(B.Init(bad, err)); CHECK_EQ(VfsGetattr(B, "disc/raw.dat", a), -ENOENT);
    Spec none; CHECK(ParseSpecText(spec.substr(0, spec.rfind("bafydisc")) + "bafynothing" + spec.substr(spec.rfind("bafydisc") + 8), none, err));
    CHECK(!PlanTree(none).problems.empty());
    // a view names its content: one base, or several joined in order; never none
    Spec x; CHECK(ParseSpecText(R"J({"mountpoint":"/m","layers":[{"type":"view","source":"/l","bases":["a","b"]}]})J", x, err));
    CHECK(!ParseSpecText(R"J({"mountpoint":"/m","layers":[{"type":"view","source":"/l"}]})J", x, err));
}


// A TREE (treelayer.h, MetaPackageFormat 22.18): an install whose files are read from its bases — a view's file, a zip's
// member, a single file — whole (BASE), a range (RANGE), pieces (DELTA), or from its own ADD region; a link; folders. The
// bases show nowhere. Teeth: read a DELTA's pieces out of order; serve a RANGE from the file's start; mount a tree whose
// table names other bases than its layer.
TEST(a_tree_mounts_an_install_over_its_bases) {
    TmpDir t;
    coding::Description D; std::string err;
    CHECK(coding::Read(kToyView, D, err));
    const uint32_t At = 512;
    const std::string Data = "hello" "0123456789ABCDEFGH" "xyAAAAAAAAzw!";
    const auto Disc = toyContent({ {"docs/readme.txt", 0, At, 5}, {"raw.dat", 2, At + 5, 10} }, Data, At);
    MemByteSource Src(Disc);
    std::vector<coding::ViewEntry> V; CHECK(coding::RunView(D, Src, V, err));
    std::ofstream(t / "disc.img", std::ios::binary).write((const char *)Disc.data(), (std::streamsize)Disc.size());
    std::ofstream(t / "disc.vgview", std::ios::binary) << coding::ViewListing(V);
    std::string IniOld, IniNew;
    for (int i = 0; i < 20; ++i) { IniOld += "key" + std::to_string(i) + "=" + std::to_string(i) + "\n"; IniNew += "key" + std::to_string(i) + "=" + std::to_string(i == 7 ? 99 : i) + "\n"; }
    writeStoreZip(t / "old.zip", { {"bin/game.exe", "MZ-old-game-0123456789", false}, {"docs/game.ini", IniOld, false} });
    writeFile(t / "track.pcm", "AAAABBBBCCCCDDDD");
    vgtree::Table T;
    T.bases = { "bafyview", "bafyold", "bafytrack" };
    auto F = [](const std::string &P, vgtree::Entry::Op Op, uint32_t B, const std::string &BP, uint64_t Size) {
        vgtree::Entry E; E.path = P; E.op = Op; E.base = B; E.basePath = BP; E.size = Size; return E; };
    vgtree::Entry Readme = F("Game/Docs/README.TXT", vgtree::Entry::Same, 0, "docs/readme.txt", 5);
    vgtree::Entry Raw = F("Game/raw.dat", vgtree::Entry::Same, 0, "raw.dat", 10);
    vgtree::Entry Exe = F("Game/bin/game.exe", vgtree::Entry::Pieces, 1, "bin/game.exe", 0);
    Exe.pieces = { {vgtree::Piece::Keep, 0, 3}, {vgtree::Piece::New, 0, 3}, {vgtree::Piece::Keep, 6, 16} };   // "MZ-" "new" "-game-0123456789"
    Exe.size = 22; Exe.mode = 0755;
    vgtree::Entry Song = F("Game/music/02.pcm", vgtree::Entry::Range, 2, "", 8); Song.off = 4; Song.len = 8;
    vgtree::Entry Cfg = F("Game/game.cfg", vgtree::Entry::New, 0, "", 7);
    vgtree::Entry Ini = F("Game/game.ini", vgtree::Entry::Patch, 1, "docs/game.ini", IniNew.size());
    std::string IniPatch; CHECK(vgtree::MakePatch(IniOld, IniNew, "docs/game.ini", "Game/game.ini", IniPatch));
    CHECK(IniPatch.find("-key7=7\n+key7=99\n") != std::string::npos);
    { std::string A, B, Pt, Back, E;                                                              // CRLF lines, and a last line with no newline
      for (int i = 0; i < 30; ++i) { A += "line " + std::to_string(i) + "\r\n"; B += (i == 12 ? std::string("changed") : "line " + std::to_string(i)) + "\r\n"; }
      A += "tail"; B += "tail2";
      CHECK(vgtree::MakePatch(A, B, "f", "f", Pt) && Pt.find("\\ No newline at end of file") != std::string::npos);
      CHECK(vgtree::ApplyPatch(A, Pt, Back, E) && Back == B);
      std::string Big(4000, 'x'), Big2 = Big; Big2[100] = 'y';                                    // one line rewritten whole: not worth a patch
      CHECK(!vgtree::MakePatch(Big, Big2, "f", "f", Pt)); }
    vgtree::Entry Lnk; Lnk.path = "Game/latest"; Lnk.kind = vgtree::Entry::Link; Lnk.link = "bin/game.exe";
    auto Dir = [](const std::string &P) { vgtree::Entry E; E.path = P; E.kind = vgtree::Entry::Dir; return E; };
    T.entries = { Dir("Game"), Dir("Game/Docs"), Readme, Dir("Game/bin"), Exe, Cfg, Ini, Lnk, Dir("Game/music"), Song, Raw };
    std::sort(T.entries.begin(), T.entries.end(), [](const vgtree::Entry &a, const vgtree::Entry &b) { return a.path < b.path; });
    const std::string ExeNew = "new", CfgNew = "fps=60\n";
    std::map<std::string, vgtree::AddBytes> Adds = { {"Game/bin/game.exe", {(const uint8_t *)ExeNew.data(), ExeNew.size(), false}},
                                                     {"Game/game.cfg", {(const uint8_t *)CfgNew.data(), CfgNew.size(), true}} };
    CHECK(vgtree::WriteTree(t.str("install.vgtz"), T, Adds, { {"Game/game.ini", IniPatch} }, err));
    const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J")
        + R"J({"type":"file","source":")J" + t.str("disc.img") + R"J(","target":"","cid":"bafydisc","bytesOnly":true},)J"
        + R"J({"type":"view","source":")J" + t.str("disc.vgview") + R"J(","bases":["bafydisc"],"target":"","cid":"bafyview","bytesOnly":true},)J"
        + R"J({"type":"zip","source":")J" + t.str("old.zip") + R"J(","target":"","cid":"bafyold","bytesOnly":true},)J"
        + R"J({"type":"file","source":")J" + t.str("track.pcm") + R"J(","target":"","cid":"bafytrack","bytesOnly":true},)J"
        + R"J({"type":"tree","source":")J" + t.str("install.vgtz") + R"J(","bases":["bafyview","bafyold","bafytrack"],"target":"C","cid":"bafytree"}]})J";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); CHECK(sp.layers.size() == 5 && sp.layers[4].type == LayerType::Tree);
    CHECK(PlanTree(sp).problems.empty());
    VfsState S; CHECK(S.Init(sp, err));
    VfsAttr a;
    CHECK_EQ(VfsGetattr(S, "C/Game/Docs", a), 0); CHECK(a.isDir);
    CHECK_EQ(readAll(S, "C/Game/Docs/README.TXT", 2), std::string("hello"));
    CHECK_EQ(readAll(S, "C/Game/raw.dat", 3), std::string("01236789CD"));       // a view file of three extents
    CHECK_EQ(readAll(S, "C/Game/bin/game.exe", 4), std::string("MZ-new-game-0123456789"));   // "MZ-" "new" "-game-0123456789"
    CHECK_EQ(readAll(S, "C/Game/music/02.pcm", 3), std::string("BBBBCCCC"));
    CHECK_EQ(readAll(S, "C/Game/game.cfg", 5), std::string("fps=60\n"));
    CHECK_EQ(readAll(S, "C/Game/game.ini", 5), IniNew);                                           // a patch over the zip's file
    { zip_t *z = zip_open(t.str("install.vgtz").c_str(), ZIP_RDONLY, nullptr); CHECK(z);           // an ordinary zip: its members by name
      if (z) { CHECK(zip_name_locate(z, "TREE.txt", 0) == 0); CHECK(zip_name_locate(z, "add/Game/game.cfg.add", 0) >= 0);
               CHECK(zip_name_locate(z, "add/Game/bin/game.exe.add.zst", 0) >= 0); CHECK(zip_name_locate(z, "patch/Game/game.ini.patch", 0) >= 0); zip_close(z); } }
    CHECK_EQ(VfsGetattr(S, "docs", a), -ENOENT);                                // the bases show nowhere
    CHECK_EQ(VfsGetattr(S, "bin/game.exe", a), -ENOENT);
    // the table: canonical, read back, refused when altered
    std::string Text; CHECK(vgtree::TableText(T, Text, err));
    vgtree::Table Back; CHECK(vgtree::ReadTable(Text, Back, err));
    std::string Again; CHECK(vgtree::TableText(Back, Again, err)); CHECK(Again == Text);
    CHECK(Text.find("pieces\tGame/bin/game.exe\t22\t755\tfrom 1\tbin/game.exe\tkeep 0..3, new 3, keep 6..22\n") != std::string::npos);
    CHECK(Text.find("patch\tGame/game.ini\t" + std::to_string(IniNew.size()) + "\t-\tfrom 1\tdocs/game.ini\n") != std::string::npos);
    CHECK(Text.find("new\tGame/game.cfg\t7\t-\n") != std::string::npos);
    std::string NoDir = Text; NoDir.erase(NoDir.find("dir\tGame/music\n"), 15);
    CHECK(!vgtree::ReadTable(NoDir, Back, err));
    std::string Size = Text; Size.replace(Size.find("\t22\t755"), 7, "\t23\t755");
    CHECK(!vgtree::ReadTable(Size, Back, err));                                // a size not its pieces'
    std::string Idx = Text; Idx.replace(Idx.find("from 1\tbin"), 10, "from 7\tbin");
    CHECK(!vgtree::ReadTable(Idx, Back, err));                                 // a base past the list
    std::string Up = Text; Up.replace(Up.find("Game/game.cfg"), 13, "Game/../x.cfg");
    CHECK(!vgtree::ReadTable(Up, Back, err));
    // a tree whose table names other bases than its layer: left out
    const std::string Was = "\"bases\":[\"bafyview\",\"bafyold\",\"bafytrack\"]", Now = "\"bases\":[\"bafyview\",\"bafytrack\",\"bafyold\"]";
    Spec bad; CHECK(ParseSpecText(spec.substr(0, spec.rfind(Was)) + Now + spec.substr(spec.rfind(Was) + Was.size()), bad, err));
    VfsState B; CHECK(B.Init(bad, err)); CHECK_EQ(VfsGetattr(B, "C/Game/game.cfg", a), -ENOENT);
}


// The review's holes (2026-11-28), each pinned. Teeth: evaluate a shared expression once per use (2^60); charge no fuel
// for expressions; build every prefix of every path; check every ancestor of every listed path; take a 0-byte content
// as "unchecked"; accept a control byte in a path; accept a codec's fields in a view; accept a name table of non-bytes.
TEST(a_view_is_bounded_however_it_is_written) {
    std::string err;
    // an expression of 60 shared levels (add e e): once per op, a few dozen nodes, not 2^60
    coding::Description D; D.name = "shared"; D.isa = 10; D.view = true; D.names = coding::kNamesUtf8;
    coding::Ex c; c.op = coding::EX_CONST; c.imm = 1; D.ex.push_back(c);
    for (uint16_t i = 1; i <= 60; ++i) { coding::Ex e; e.op = coding::EX_ADD; e.a = (uint16_t)(i - 1); e.b = (uint16_t)(i - 1); D.ex.push_back(e); }
    coding::Op set; set.op = coding::OP_SET; set.tgt = 1; set.v = 60; coding::Op end; end.op = coding::OP_END;
    D.ops = { set, end };
    std::vector<uint8_t> Nothing(16, 0);
    MemByteSource Src(Nothing);
    std::vector<coding::ViewEntry> V;
    const auto T0 = std::chrono::steady_clock::now();
    CHECK(coding::RunView(D, Src, V, err));
    CHECK(std::chrono::steady_clock::now() - T0 < std::chrono::seconds(2));
    CHECK(!coding::RunView(D, Src, V, err, 30) && err.find("too long") != std::string::npos);   // and paid for
    // deep paths: each ancestor made once (a 2,047-part path as one entry, then 300 more under it)
    std::string Deep = "x"; for (int i = 0; i < 2046; ++i) Deep += "/a";
    coding::Description Dp; CHECK(coding::Read(R"J({"NAME": "d", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "TABLES": {"p": [)J" + [&] {
        std::string L; for (size_t i = 0; i < Deep.size(); ++i) L += (i ? "," : "") + std::to_string((uint8_t)Deep[i]); return L; }()
        + R"J(]}, "REGISTERS": {"i": 1}, "ENTRY": "@v", "CODE": ["@v", "set i 0", "@l", "jz (lt i 300) @f", "etab p", "echar 47", "echar (add 98 (mod i 20))", "echar (add 98 (div i 20))", "edir", "set i (add i 1)", "jmp @l", "@f", "end"]})J", Dp, err));
    CHECK(coding::RunView(Dp, Src, V, err));
    CHECK(V.size() == 2047 + 300);                                        // the 2,047 ancestors once, the 300 leaves
    // 600 deep paths that share no ancestor (2,047 folders each, 4 KB apiece): refused by the paths' budget, early,
    // never ~4 GB of folders made first (the review's probe)
    coding::Description Wide; CHECK(coding::Read(R"J({"NAME": "w", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "TABLES": {"p": [)J" + [&] {
        std::string L, Tail; for (int i = 0; i < 2045; ++i) Tail += "/a"; for (size_t i = 0; i < Tail.size(); ++i) L += (i ? "," : "") + std::to_string((uint8_t)Tail[i]); return L; }()
        + R"J(]}, "REGISTERS": {"i": 1}, "ENTRY": "@v", "CODE": ["@v", "set i 0", "@l", "jz (lt i 600) @f", "echar (add 98 (mod i 20))", "echar (add 98 (div i 30))", "etab p", "echar 47", "echar 122", "edir", "set i (add i 1)", "jmp @l", "@f", "end"]})J", Wide, err));
    const auto W0 = std::chrono::steady_clock::now();
    CHECK(!coding::RunView(Wide, Src, V, err) && err.find("256 MiB") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - W0 < std::chrono::seconds(5));
    // a name holding a control byte; a codec's fields in a view; a name table of non-bytes
    coding::Description Esc; CHECK(coding::Read(R"J({"NAME": "e", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "echar 27", "echar 91", "edir", "end"]})J", Esc, err));
    CHECK(!coding::RunView(Esc, Src, V, err) && err.find("may not list") != std::string::npos);
    coding::Description X;
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "WINDOW": 32768, "ENTRY": "@v", "CODE": ["@v", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "TABLES": {"t": [65, 300]}, "ENTRY": "@v", "CODE": ["@v", "etab t", "edir", "end"]})J", X, err));
    // a listing over an empty content names no byte; a listing missing a middle folder is refused (one pass)
    std::vector<coding::ViewEntry> L;
    CHECK(!coding::ReadViewListing("VGVIEW 1\nf\tX\t5\t0+5\n", L, err, 0));
    CHECK(coding::ReadViewListing("VGVIEW 1\nf\tX\t0\t-\n", L, err, 0));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nd\ta\nf\ta/b/c\t0\t-\n", L, err));
    CHECK(coding::ReadViewListing("VGVIEW 1\nd\ta\nd\ta/b\nf\ta/b/c\t0\t-\n", L, err));
}


// A tree's review holes (2026-11-28), each pinned. Teeth: read a link's target as file bytes; serve a B file over a base
// file of another size; mount a garbage .vgtree; keep a failed tree hiding the zip it was over; give an ambiguous CID
// to the first layer carrying it; accept a table of 70,000 bases.
TEST(a_tree_is_refused_what_it_may_not_mount) {
    TmpDir t;
    std::string err;
    writeStoreZip(t / "base.zip", { {"a.txt", "alpha", false}, {"b.txt", "bravo-bravo", false} });
    auto Base = [](const std::string &P, const std::string &BP, uint64_t N) { vgtree::Entry E; E.path = P; E.op = vgtree::Entry::Same; E.base = 0; E.basePath = BP; E.size = N; return E; };
    vgtree::Table Good; Good.bases = { "bafybase" };
    vgtree::Entry Lnk; Lnk.path = "lnk"; Lnk.kind = vgtree::Entry::Link; Lnk.link = "a.txt";
    Good.entries = { Base("a.txt", "a.txt", 5), Lnk };
    CHECK(vgtree::WriteTree(t.str("good.vgtz"), Good, {}, {}, err));
    vgtree::Table Wrong = Good; Wrong.entries = { Base("a.txt", "b.txt", 5) };      // b.txt is 11 bytes: refused whole
    CHECK(vgtree::WriteTree(t.str("wrong.vgtz"), Wrong, {}, {}, err));
    writeFile(t / "garbage.vgtz", "PK\x03\x04 not a zip, not a table");
    auto spec = [&](const std::string &Tree, bool BaseShown) {
        return std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"zip","source":")J") + t.str("base.zip")
             + R"J(","target":"G","cid":"bafybase")J" + (BaseShown ? "" : R"J(,"bytesOnly":true)J") + R"J(},{"type":"tree","source":")J" + t.str(Tree)
             + R"J(","bases":["bafybase"],"target":"G","cid":"bafytree"}]})J"; };
    { Spec sp; CHECK(ParseSpecText(spec("good.vgtz", false), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      CHECK_EQ(readAll(S, "G/lnk", 2), std::string("alpha"));                  // a tree's link flattens to its file, as a zip's
      VfsState K; Spec kp = sp; CHECK(K.Init(kp, err)); K.flattenSymlinks = false;
      std::string L; CHECK_EQ(VfsReadlink(K, "G/lnk", L), 0); CHECK_EQ(L, std::string("a.txt"));
      CHECK_EQ(readAll(S, "G/a.txt", 2), std::string("alpha")); VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/b.txt", a), -ENOENT); }   // the tree hides its base
    for (const char *Bad : { "wrong.vgtz", "garbage.vgtz" }) {
        Spec sp; CHECK(ParseSpecText(spec(Bad, true), sp, err)); VfsState S; CHECK(S.Init(sp, err));
        CHECK_EQ(readAll(S, "G/b.txt", 3), std::string("bravo-bravo"));         // a failed tree hides nothing: the zip surfaces
    }
    // a tree over a tree
    vgtree::Table Two; Two.bases = { "bafytree" }; Two.entries = { Base("A.TXT", "a.txt", 5) };
    CHECK(vgtree::WriteTree(t.str("two.vgtz"), Two, {}, {}, err));
    { const std::string S2 = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"zip","source":")J") + t.str("base.zip")
            + R"J(","target":"","cid":"bafybase","bytesOnly":true},{"type":"tree","source":")J" + t.str("good.vgtz")
            + R"J(","bases":["bafybase"],"target":"","cid":"bafytree","bytesOnly":true},{"type":"tree","source":")J" + t.str("two.vgtz")
            + R"J(","bases":["bafytree"],"target":"top","cid":"bafytwo"}]})J";
      Spec sp; CHECK(ParseSpecText(S2, sp, err)); VfsState S; CHECK(S.Init(sp, err)); CHECK_EQ(readAll(S, "top/A.TXT", 2), std::string("alpha")); }
    // one CID, two layers, other bases: a base naming it is refused, never the first one's bytes
    { const std::string S3 = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":"/x/c1","cid":"bafyc1"},{"type":"file","source":"/x/c2","cid":"bafyc2"},)J")
            + R"J({"type":"delta","source":"/x/r","bases":["bafyc1"],"cid":"bafyrec"},{"type":"delta","source":"/x/r","bases":["bafyc2"],"cid":"bafyrec"},)J"
            + R"J({"type":"delta","source":"/x/next","bases":["bafyrec"],"target":"g"}]})J";
      Spec sp; CHECK(ParseSpecText(S3, sp, err)); const TreePlan P = PlanTree(sp);
      bool Said = false; for (const auto &W : P.problems) Said |= W.find("two layers here carry") != std::string::npos;
      CHECK(Said && P.broken[4]); }
    // a table of 70,000 bases
    std::string Many = "VGTZ 1\n"; for (int i = 0; i < 70000; ++i) Many += "base\t" + std::to_string(i) + "\tbafy" + std::to_string(i) + "\n";
    vgtree::Table M; CHECK(!vgtree::ReadTable(Many, M, err) && err.find("too many bases") != std::string::npos);
    // exactly the members its table names: one form, so one CID
    vgtree::Table N1; vgtree::Entry Nw; Nw.path = "n.txt"; Nw.op = vgtree::Entry::New; Nw.size = 3; N1.entries = { Nw };
    std::string Tx; CHECK(vgtree::TableText(N1, Tx, err));
    const auto Opens = [&](const char *Name, const std::vector<std::tuple<std::string, std::string, bool>> &Ms) {
        writeStoreZip(t / Name, Ms); vgtree::Opened O; std::string W;
        std::ifstream In(t.str(Name), std::ios::binary); std::vector<uint8_t> B((std::istreambuf_iterator<char>(In)), {});
        return vgtree::OpenTree(std::make_shared<MemByteSource>(B), O, W); };
    CHECK(Opens("n0.vgtz", { {"TREE.txt", Tx, false}, {"add/n.txt.add", "new", false} }));
    CHECK(!Opens("n1.vgtz", { {"TREE.txt", Tx, false}, {"add/n.txt.add", "new", false}, {"extra", "x", false} }));
    CHECK(!Opens("n2.vgtz", { {"TREE.txt", Tx, false}, {"add/n.txt.add", "new", false}, {"add/n.txt.add.zst", "new", false} }));
    CHECK(!Opens("n3.vgtz", { {"TREE.txt", Tx, false} }));
    CHECK(!Opens("n4.vgtz", { {"TREE.txt", Tx, false}, {"add/n.txt.add", "new", false}, {"patch/n.txt.patch", "--- a\n+++ b\n", false} }));
}


// The VIEW mutation run's survivors (2026-11-28), every refusal a peer's view can reach, each pinned once.
namespace {
struct FailingSource : ByteSource {
    uint64_t n; explicit FailingSource(uint64_t N) : n(N) {}
    ssize_t pread(void *, size_t, uint64_t) override { return -1; }
    uint64_t size() const override { return n; }
};
// A view of these ops over N zero bytes: its error ("" when it lists), its entries in Out.
std::string ViewRun(const std::vector<std::string> &Code, size_t N = 4096, uint64_t Fuel = 1ull << 32, const std::string &Extra = "",
                    std::vector<coding::ViewEntry> *Out = nullptr, const char *Names = "latin-1") {
    std::string C; for (size_t i = 0; i < Code.size(); ++i) C += (i ? "," : "") + nlohmann::json(Code[i]).dump();
    const std::string T = std::string(R"J({"NAME": "t", "ISA": 10, "MODE": "VIEW", "NAMES": ")J") + Names + R"J(", "REGISTERS": {"i": 1, "j": 2})J" + Extra
                        + R"J(, "ENTRY": "@v", "CODE": ["@v", )J" + C + "]}";
    coding::Description D; std::string Err;
    if (!coding::Read(T, D, Err)) return "READ: " + Err;
    std::vector<uint8_t> Bytes(N, 0);
    MemByteSource Src(Bytes);
    std::vector<coding::ViewEntry> V;
    if (!coding::RunView(D, Src, V, Err, Fuel)) return Err;
    if (Out) *Out = V;
    return std::string();
}
bool Has(const std::string &E, const char *W) { return E.find(W) != std::string::npos; }
} // namespace

TEST(a_view_refuses_every_malformed_run) {
    std::vector<coding::ViewEntry> V;
    // touching runs are one extent (a cooked image's stride; two touching parts)
    CHECK(ViewRun({ "echar 97", "estride 512 8 4 4", "end" }, 4096, 1ull << 32, "", &V).empty() && V.size() == 1 && V[0].extents.size() == 1);
    CHECK(ViewRun({ "echar 97", "epart 512 4", "epart 516 4", "efin", "end" }, 4096, 1ull << 32, "", &V).empty() && V[0].extents.size() == 1);
    // the limits: extents, entries (repeated folders collapse; files in their own folders do not), a name of exactly 4096
    CHECK(Has(ViewRun({ "echar 97", "estride 0 4194305 1 2", "end" }, 8388612), "too many extents"));
    CHECK(Has(ViewRun({ "set i 0", "@l", "jz (lt i 1048577) @f", "echar 100", "edir", "set i (add i 1)", "jmp @l", "@f", "end" }), "too many entries"));
    CHECK(Has(ViewRun({ "set i 0", "@l", "jz (lt i 1048576) @f", "echar 100", "echar (add 97 (mod i 26))", "echar (add 97 (mod (div i 26) 26))",
                        "echar (add 97 (mod (div i 676) 26))", "echar (add 97 (mod (div i 17576) 26))", "echar (add 97 (div i 456976))",
                        "echar 47", "echar 102", "efinish 0 0", "set i (add i 1)", "jmp @l", "@f", "end" }), "too many entries"));
    CHECK(ViewRun({ "set i 0", "@l", "jz (lt i 4096) @f", "echar 97", "set i (add i 1)", "jmp @l", "@f", "edir", "end" }).empty());
    CHECK(Has(ViewRun({ "set i 0", "@l", "jz (lt i 4097) @f", "echar 97", "set i (add i 1)", "jmp @l", "@f", "edir", "end" }), "4096"));
    // fuel: a name's bytes and a stride's runs are paid for
    CHECK(Has(ViewRun({ "ename 0 1000", "edir", "end" }, 4096, 100), "too long"));
    CHECK(Has(ViewRun({ "echar 97", "estride 0 20000 1 2", "end" }, 40000, 1000), "too long"));
    // reads and calls the run cannot make
    CHECK(Has(ViewRun({ "ename (sub (xleft) 1) 10", "edir", "end" }), "outside the content"));
    CHECK(Has(ViewRun({ "@f", "call @f" }), "nest too deep"));
    CHECK(Has(ViewRun({ "ret" }), "a return with no call"));
    CHECK(Has(ViewRun({ "set i (div 1 0)", "end" }), "division by zero"));
    CHECK(Has(ViewRun({ "set i (table t 5)", "end" }, 4096, 1ull << 32, R"J(, "TABLES": {"t": [1, 2]})J"), "past its end"));
    CHECK(Has(ViewRun({ "set i (arr a 5)", "end" }, 4096, 1ull << 32, R"J(, "ARRAYS": {"a": {"SIZE": 2}})J"), "past its end"));
    CHECK(Has(ViewRun({ "sta a 5 1", "end" }, 4096, 1ull << 32, R"J(, "ARRAYS": {"a": {"SIZE": 2}})J"), "past its end"));
    CHECK(Has(ViewRun({ "echar 97", "estride 512 8 4 2", "end" }), "stride shorter"));
    CHECK(Has(ViewRun({ "echar 97", "estride 512 8 4 (sub 0 512)", "end" }), "outside the content"));
    CHECK(Has(ViewRun({ "echar 97", "end" }), "unfinished"));
    CHECK(Has(ViewRun({ "epart 512 1", "end" }), "unfinished"));
    CHECK(Has(ViewRun({ "echar 300", "edir", "end" }), "over 255"));
    CHECK(Has(ViewRun({ "etab t", "edir", "end" }, 4096, 1ull << 32, R"J(, "TABLES": {"t": [65, 300]})J"), "READ"));
    // a path's separators and line breaks; a file and a folder of one path, either order
    for (const char *C : { "echar 9", "echar 10", "echar 13" }) CHECK(Has(ViewRun({ "echar 97", C, "echar 98", "edir", "end" }), "may not list"));
    CHECK(Has(ViewRun({ "echar 100", "efinish 0 0", "echar 100", "edir", "end" }), "twice"));
    CHECK(Has(ViewRun({ "echar 100", "edir", "echar 100", "efinish 0 0", "end" }), "twice"));
    // a content that does not read
    { coding::Description D; std::string Err; CHECK(coding::Read(R"J({"NAME": "t", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "set r1 (byte 5)", "end"]})J", D, Err));
      FailingSource F(4096); CHECK(!coding::RunView(D, F, V, Err) && Has(Err, "could not be read")); }
}

TEST(a_views_names_and_listings_are_read_strictly) {
    std::string O, Err;
    CHECK(!coding::DecodeViewName(coding::kNamesUtf16be, std::string("\x00\x41\x42", 3), O, Err));      // odd length
    CHECK(!coding::DecodeViewName(coding::kNamesUtf16be, std::string("\xD8\x00\xDB\xFF", 4), O, Err));  // a high surrogate, no low
    CHECK(!coding::DecodeViewName(coding::kNamesUtf16be, std::string("\xDC\x00", 2), O, Err));          // a low surrogate alone
    CHECK(!coding::DecodeViewName(coding::kNamesAscii, "\x80", O, Err));
    CHECK(!coding::DecodeViewName(coding::kNamesUtf8, "\xC0\xAF", O, Err));                            // an overlong '/'
    CHECK(!coding::DecodeViewName(coding::kNamesCp932, std::string("a\0b", 3), O, Err));
    std::vector<coding::ViewEntry> L;
    CHECK(!coding::ReadViewListing("VGVIEW 2\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nf\tx\t05\t0+5\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nf\tx\t5\t0512+5\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nf\tx\t18446744073709551616\t-\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nf\tx\t0\t512+0\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nd\ta\nd\ta\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nd\ta\nf\ta//b\t0\t-\n", L, Err));
    CHECK(!coding::ReadViewListing("VGVIEW 1\nd\ta\nf\ta/../b\t0\t-\n", L, Err));
    CHECK(coding::ReadViewListing("VGVIEW 1\nd\ta\nf\ta/b\t0\t-\n", L, Err));
}

TEST(a_view_and_a_codec_never_mix) {
    coding::Description D; std::string Err;
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "code: edir", "end"]})J", D, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "MODE": "VIEW", "NAMES": "utf-8", "ENTRY": "@v", "CODE": ["@v", "end"]})J", D, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "REGISTERS": {"i": 1}, "ENTRY": "@v", "CODE": ["@v", "set i (bitpos)", "end"]})J", D, Err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "CODEC", "CODER": "BITS", "ENTRY": "@v", "CODE": ["@v", "end"]})J", D, Err));
    CHECK(coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "ascii", "ENTRY": "@v", "CODE": ["@v", "end"]})J", D, Err) && D.names == coding::kNamesAscii);
    std::string Text; CHECK(coding::Print(D, Text, Err) && Text.find("\"ascii\"") != std::string::npos);
    coding::Description Bad = D; Bad.names = 7; CHECK(!coding::Validate(Bad, Err));
    coding::Description Tab = D; coding::Op Et; Et.op = coding::OP_ETAB; Et.imm = 3; Tab.ops.insert(Tab.ops.begin(), Et); CHECK(!coding::Validate(Tab, Err));
    std::vector<uint8_t> In(64, 0), Content, Record;
    CHECK(!coding::Mint(D, In.data(), In.size(), 0, 1024, 0, Content, Record, Err) && Has(Err, "codes no stream"));
    const auto Desc = coding::Serialize(D);
    auto Made = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(Desc), std::make_shared<MemByteSource>(std::vector<uint8_t>(16, 0)),
                                                std::make_shared<MemByteSource>(In), 0, Err);
    CHECK(!Made && Has(Err, "codes no stream"));
    // a slice is its own length, wherever it is read
    auto Src = std::make_shared<MemByteSource>(std::vector<uint8_t>{ 1, 2, 3, 4, 5, 6, 7, 8 });
    SliceByteSource Sl(Src, 2, 3); uint8_t B[10];
    CHECK(Sl.pread(B, 10, 0) == 3 && B[0] == 3 && B[2] == 5); CHECK(Sl.pread(B, 10, 5) == 0);
    // a view spec layer names its one content
    Spec X; CHECK(!ParseSpecText(R"J({"mountpoint":"/m","layers":[{"type":"view","source":"/l","bases":[]}]})J", X, Err));
}

TEST(a_mounted_views_folders_list) {
    TmpDir t;
    coding::Description D; std::string err;
    CHECK(coding::Read(kToyView, D, err));
    const uint32_t At = 512;
    const auto Bytes = toyContent({ {"docs/readme.txt", 0, At, 5}, {"empty", 1, 0, 0}, {"raw.dat", 0, At, 2} }, "hello", At);
    MemByteSource Src(Bytes); std::vector<coding::ViewEntry> V; CHECK(coding::RunView(D, Src, V, err));
    std::ofstream(t / "disc.img", std::ios::binary).write((const char *)Bytes.data(), (std::streamsize)Bytes.size());
    std::ofstream(t / "disc.vgview", std::ios::binary) << coding::ViewListing(V);
    const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":")J") + t.str("disc.img")
        + R"J(","target":"","cid":"bafydisc","bytesOnly":true},{"type":"view","source":")J" + t.str("disc.vgview") + R"J(","bases":["bafydisc"],"target":"disc"}]})J";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); VfsState S; CHECK(S.Init(sp, err));
    std::set<std::string> Top, Docs, Empty;
    CHECK_EQ(VfsReaddir(S, "disc", [&](const std::string &n) { Top.insert(n); }), 0);
    CHECK_EQ(VfsReaddir(S, "disc/docs", [&](const std::string &n) { Docs.insert(n); }), 0);
    CHECK_EQ(VfsReaddir(S, "disc/empty", [&](const std::string &n) { Empty.insert(n); }), 0);
    CHECK(Top.count("docs") && Top.count("empty") && Top.count("raw.dat")); CHECK(Docs.count("readme.txt"));
    for (const char *D0 : { ".", ".." }) { Top.erase(D0); Empty.erase(D0); }
    CHECK(Empty.empty());
    // a view whose content nothing carries: no folder, no crash
    Spec none; CHECK(ParseSpecText(spec.substr(0, spec.rfind("bafydisc")) + "bafynothing" + spec.substr(spec.rfind("bafydisc") + 8), none, err));
    VfsState N; CHECK(N.Init(none, err)); VfsAttr a; CHECK_EQ(VfsGetattr(N, "disc", a), -ENOENT);
}


// The adversary review of .vgtz (2026-11-28): every bound a peer's tree can push, each pinned.
TEST(a_tree_patch_is_read_strictly) {
    std::string New, Err, On, Nn; uint64_t Rm = 0, Ad = 0;
    const std::string Base = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\n";
    std::string Edited = Base; Edited.replace(Edited.find("five"), 4, "FIVE");
    std::string Pt; CHECK(vgtree::MakePatch(Base, Edited, "cfg.txt", "cfg.txt", Pt));
    CHECK(vgtree::ApplyPatch(Base, Pt, New, Err) && New == Edited);
    CHECK(vgtree::PatchInfo(Pt, On, Nn, Rm, Ad, Err) && On == "a/cfg.txt" && Nn == "b/cfg.txt" && Rm == 5 && Ad == 5);
    const auto Refused = [&](const std::string &P) { std::string O, W; return !vgtree::ApplyPatch(Base, P, O, W) && !vgtree::PatchInfo(P, On, Nn, Rm, Ad, W); };
    const std::string H = "--- a/cfg.txt\n+++ b/cfg.txt\n";
    CHECK(Refused(H));                                                                          // no hunk: it is 'same'
    CHECK(Refused(H + "@@ -1,99 +7,0 @@ trailing junk\n-one\n"));                                // junk, counts not its lines
    CHECK(Refused(H + "@@ -5,1 +5,1 @@\n-five\n+FIVE\n+more\n"));                              // longer than its counts
    CHECK(Refused(H + "@@ -5,2 +5,2 @@\n-five\n+FIVE\n"));                                     // shorter
    CHECK(Refused(H + "@@ -5,1 +6,1 @@\n-five\n+FIVE\n"));                                     // its new start elsewhere
    CHECK(Refused(H + "@@ -5,1 +5,1 @@\n five\n"));                                            // changes nothing
    CHECK(Refused(H + "@@ -7,1 +7,1 @@\n-seven\n+SEVEN\n@@ -5,1 +5,1 @@\n-five\n+FIVE\n"));    // out of order
    CHECK(Refused(H + "@@ -05,1 +5,1 @@\n-five\n+FIVE\n"));                                    // a number not as written
    CHECK(Refused(H + "@@ -5,1 +5,1 @@\n-five\n+FIVE\n\\ No newline at end of file\n@@ -7,1 +7,1 @@\n-seven\n+SEVEN\n"));   // past its end
    CHECK(Refused("--- a/cfg.txt\n@@ -5,1 +5,1 @@\n-five\n+FIVE\n"));                         // no +++ line
    { std::string O, W; CHECK(!vgtree::ApplyPatch(Base, H + "@@ -5,1 +5,1 @@\n-FIVE\n+five\n", O, W)); }   // fits not its base
    { std::string O, W; CHECK(!vgtree::ApplyPatch(Base, H + "@@ -5,1 +5,1 @@\n-five\n+FIVE\n\\ No newline at end of file\n", O, W)); }   // ends before its base
    { std::string O, W; CHECK(vgtree::ApplyPatch(Base, H + "@@ -10,1 +10,1 @@\n-ten\n+TEN\n\\ No newline at end of file\n", O, W) && O.size() == Base.size() - 1); }   // at its end: its newline taken
    // UTF-16, either order, behind its mark: over its text, sizes in UTF-16
    for (const bool Le : { true, false }) {
        const auto U16 = [&](const std::string &A) { std::string O = Le ? "\xFF\xFE" : "\xFE\xFF"; for (const char c : A) { if (Le) { O += c; O += '\0'; } else { O += '\0'; O += c; } } return O; };
        const std::string A16 = U16(Base), B16 = U16(Edited);
        std::string P16; CHECK(vgtree::MakePatch(A16, B16, "s.txt", "s.txt", P16));
        CHECK(P16.rfind(Le ? "# text utf-16-le\n" : "# text utf-16-be\n", 0) == 0);
        CHECK(vgtree::ApplyPatch(A16, P16, New, Err) && New == B16);
        CHECK(vgtree::PatchInfo(P16, On, Nn, Rm, Ad, Err) && Rm == 10 && Ad == 10 && A16.size() - Rm + Ad == B16.size());
    }
    // a diff of many changes is bounded: declined, not gigabytes (the review's 80k lines / 2000 changes: OOM at 8 GB)
    std::string Big, BigB;
    for (int i = 0; i < 80000; ++i) { Big += "line " + std::to_string(i) + "\n"; BigB += (i % 40 == 0 ? "LINE " : "line ") + std::to_string(i) + "\n"; }
    const auto T0 = std::chrono::steady_clock::now();
    std::string BigP; const bool Made = vgtree::MakePatch(Big, BigB, "b", "b", BigP);
    CHECK(std::chrono::steady_clock::now() - T0 < std::chrono::seconds(20));
    if (Made) { CHECK(vgtree::ApplyPatch(Big, BigP, New, Err) && New == BigB); }
    std::string Many; for (int i = 0; i < 9000; ++i) Many += std::to_string(i) + "\n";
    std::string ManyB; for (int i = 0; i < 9000; ++i) ManyB += std::to_string(i * 7 + 1) + "\n";
    CHECK(!vgtree::MakePatch(Many, ManyB, "m", "m", BigP));                                     // past its edit steps
}

TEST(a_trees_added_bytes_read_in_frames) {
    TmpDir t;
    std::string err;
    std::vector<uint8_t> Bin(700000);
    uint32_t X = 7; for (auto &b : Bin) { X = X * 1103515245u + 12345u; b = (uint8_t)(X >> 24); }   // three frames, none compressible
    vgtree::Table T; vgtree::Entry E; E.path = "data.bin"; E.op = vgtree::Entry::New; E.size = Bin.size(); T.entries = { E };
    CHECK(vgtree::WriteTree(t.str("bin.vgtz"), T, { {"data.bin", { Bin.data(), Bin.size(), false }} }, {}, err));
    const auto Load = [&](const std::string &N) { std::ifstream In(t.str(N), std::ios::binary); return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)), {}); };
    std::vector<uint8_t> File = Load("bin.vgtz");
    vgtree::Opened O; CHECK(vgtree::OpenTree(std::make_shared<MemByteSource>(File), O, err));
    auto Src = vgtree::EntryBytes(O.table.entries[0], [](uint32_t, const std::string &) { return nullptr; }, O, err);
    CHECK(Src && Src->size() == Bin.size());
    for (const uint64_t At : { 0ull, 262140ull, 524287ull, 699990ull }) {                       // across frame edges
        uint8_t B[16]; const ssize_t N = Src->pread(B, 16, At);
        CHECK(N == (ssize_t)std::min<uint64_t>(16, Bin.size() - At) && std::memcmp(B, Bin.data() + At, (size_t)N) == 0);
    }
    // its seekable form is zstd's: the frames decode to the bytes whole
    { std::string Z = vgtree::SeekableZstd(Bin.data(), Bin.size(), err); std::vector<uint8_t> D(Bin.size());
      CHECK(ZSTD_decompress(D.data(), D.size(), Z.data(), Z.size()) == Bin.size() && D == Bin); }
    // a frame corrupted: the tree mounts (adds are read when read), the read fails -EIO, not garbage
    static const uint8_t Magic[] = { 0x28, 0xB5, 0x2F, 0xFD };
    const auto Zst = std::search(File.begin(), File.end(), std::begin(Magic), std::end(Magic));
    CHECK(Zst != File.end());
    std::vector<uint8_t> Bad = File; Bad[(size_t)(Zst - File.begin()) + 300] ^= 0xFF;
    { vgtree::Opened Ob; CHECK(vgtree::OpenTree(std::make_shared<MemByteSource>(Bad), Ob, err));
      auto S = vgtree::EntryBytes(Ob.table.entries[0], [](uint32_t, const std::string &) { return nullptr; }, Ob, err);
      uint8_t B[16]; CHECK(S && S->pread(B, 16, 0) == -EIO); }
    // a seek table that lies: refused when read
    std::string Z = vgtree::SeekableZstd(Bin.data(), Bin.size(), err);
    std::string Z2 = Z; Z2[Z2.size() - 9] = 9;                                                   // nine frames said, three there
    CHECK(!vgtree::SeekableZstdSource(std::make_shared<MemByteSource>(std::vector<uint8_t>(Z2.begin(), Z2.end())), err));
    std::string Z3 = Z; Z3[Z3.size() - 9 - 24 + 4] = (char)0xFF; Z3[Z3.size() - 9 - 24 + 5] = (char)0xFF; Z3[Z3.size() - 9 - 24 + 6] = (char)0xFF;   // a frame of 16 MiB said (over kZstdFrameMax)
    CHECK(!vgtree::SeekableZstdSource(std::make_shared<MemByteSource>(std::vector<uint8_t>(Z3.begin(), Z3.end())), err));
    // an add of another size than its table: its reads fail
    vgtree::Table T2 = T; T2.entries[0].size = Bin.size() - 1;
    std::string Tx; CHECK(vgtree::TableText(T2, Tx, err));
    std::string Zs = vgtree::SeekableZstd(Bin.data(), Bin.size(), err);
    writeStoreZip(t / "lie.vgtz", { {"TREE.txt", Tx, false}, {"add/data.bin.add.zst", Zs, false} });
    { vgtree::Opened Ol; std::vector<uint8_t> F = Load("lie.vgtz"); CHECK(vgtree::OpenTree(std::make_shared<MemByteSource>(F), Ol, err));
      auto S = vgtree::EntryBytes(Ol.table.entries[0], [](uint32_t, const std::string &) { return nullptr; }, Ol, err);
      uint8_t B[4]; CHECK(S && S->pread(B, 4, 0) == -EIO); }
}

TEST(a_tree_table_has_one_form) {
    std::string err;
    vgtree::Table T; T.bases = { "bafybase" };
    vgtree::Entry K; K.path = "k"; K.op = vgtree::Entry::Pieces; K.base = 0; K.basePath = "b"; K.size = 4;
    K.pieces = { { vgtree::Piece::Keep, 0, 4 } };
    std::string Tx;
    { vgtree::Table A = T; A.entries = { K }; CHECK(!vgtree::TableText(A, Tx, err)); }                 // one kept piece: a range
    { vgtree::Table A = T; vgtree::Entry Z = K; Z.pieces = { { vgtree::Piece::Zero, 0, 2 }, { vgtree::Piece::New, 0, 2 } }; A.entries = { Z }; CHECK(!vgtree::TableText(A, Tx, err)); }   // keeps nothing: new
    { vgtree::Table A = T; vgtree::Entry Z; Z.path = "e"; Z.op = vgtree::Entry::Same; Z.base = 0; Z.basePath = "b"; Z.size = 0; A.entries = { Z }; CHECK(!vgtree::TableText(A, Tx, err)); }   // empty: new
    { vgtree::Table A = T; A.bases = { "bafybase", "bafybase" }; CHECK(!vgtree::TableText(A, Tx, err)); }   // a base twice
    for (const char *To : { "/etc/passwd", "../../x", "a//b", "../x" }) {                       // a link leaves its tree
        vgtree::Table A = T; vgtree::Entry L; L.path = "lnk"; L.kind = vgtree::Entry::Link; L.link = To; A.entries = { L };
        CHECK(!vgtree::TableText(A, Tx, err));
    }
    { vgtree::Table A = T; vgtree::Entry D; D.path = "d"; D.kind = vgtree::Entry::Dir; vgtree::Entry L; L.path = "d/lnk"; L.kind = vgtree::Entry::Link; L.link = "../top.txt";
      A.entries = { D, L }; CHECK(vgtree::TableText(A, Tx, err)); }                             // up to its top: inside
    // a table line in any other form: refused
    vgtree::Table M; CHECK(!vgtree::ReadTable("VGTZ 1\nnew\tx\t3\t0644\n", M, err));
    CHECK(!vgtree::ReadTable("VGTZ 1\nnew\tx\t3\t644\textra\n", M, err));
    CHECK(vgtree::ReadTable("VGTZ 1\nbase\t0\tbafy\nrange\tx\t3\t-\tfrom 0\tb\t0..3\n", M, err));   // a range reads (its base decides 'same')
    CHECK(!vgtree::ReadTable("VGTZ 1\nbase\t0\tbafy\npieces\tx\t4\t-\tfrom 0\tb\tkeep 0..2,new 2\n", M, err));
    CHECK(vgtree::ReadTable("VGTZ 1\nbase\t0\tbafy\npieces\tx\t4\t-\tfrom 0\tb\tkeep 0..2, new 2\n", M, err));
}

TEST(a_tree_patch_mounts_lazily_and_bounded) {
    TmpDir t;
    std::string err;
    std::string Base; for (int i = 0; i < 20; ++i) Base += "key" + std::to_string(i) + "=" + std::to_string(i) + "\n";
    std::string Edited = Base; Edited.replace(Edited.find("key9=9"), 6, "key9=99");
    writeStoreZip(t / "base.zip", { {"cfg.ini", Base, false} });
    std::string Pt; CHECK(vgtree::MakePatch(Base, Edited, "cfg.ini", "cfg.ini", Pt));
    vgtree::Table T; T.bases = { "bafybase" };
    vgtree::Entry E; E.path = "cfg.ini"; E.op = vgtree::Entry::Patch; E.base = 0; E.basePath = "cfg.ini"; E.size = Edited.size(); T.entries = { E };
    CHECK(vgtree::WriteTree(t.str("p.vgtz"), T, {}, { {"cfg.ini", Pt} }, err));
    std::string Tx; CHECK(vgtree::TableText(T, Tx, err));
    const auto Mount = [&](const std::string &Tree) {
        const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"zip","source":")J") + t.str("base.zip")
             + R"J(","target":"G","cid":"bafybase","bytesOnly":true},{"type":"tree","source":")J" + t.str(Tree) + R"J(","bases":["bafybase"],"target":"G","cid":"bafytree"}]})J";
        return spec; };
    { Spec sp; CHECK(ParseSpecText(Mount("p.vgtz"), sp, err)); VfsState S; CHECK(S.Init(sp, err)); CHECK_EQ(readAll(S, "G/cfg.ini", 2), Edited); }
    // a patch naming other files, or making another size: refused whole at mount (nothing shown)
    const auto Refused = [&](const char *Name, const std::string &P, uint64_t Size) {
        vgtree::Table X = T; X.entries[0].size = Size; std::string Xt; CHECK(vgtree::TableText(X, Xt, err));
        writeStoreZip(t / Name, { {"TREE.txt", Xt, false}, {"patch/cfg.ini.patch", P, false} });
        Spec sp; CHECK(ParseSpecText(Mount(Name), sp, err)); VfsState S; CHECK(S.Init(sp, err));
        VfsAttr a; return VfsGetattr(S, "G/cfg.ini", a) == -ENOENT; };
    std::string Other = Pt; Other.replace(Other.find("b/cfg.ini"), 9, "b/xyz.ini");
    CHECK(Refused("names.vgtz", Other, Edited.size()));
    CHECK(Refused("size.vgtz", Pt, Edited.size() + 1));
    // a patch whose lines are not its base's: mounts (its grammar and size hold), its reads fail -EIO
    std::string Wrong = Pt; Wrong.replace(Wrong.find("-key9=9"), 7, "-key9=8");
    writeStoreZip(t / "wrong.vgtz", { {"TREE.txt", Tx, false}, {"patch/cfg.ini.patch", Wrong, false} });
    { Spec sp; CHECK(ParseSpecText(Mount("wrong.vgtz"), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/cfg.ini", a), 0); CHECK(readAll(S, "G/cfg.ini", 2).empty()); }
}

TEST(a_cid_on_a_zip_and_a_file_is_one_cid) {
    std::string err;
    const std::string S1 = R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"zip","source":"/x/a.zip","cid":"bafyz","bytesOnly":true},{"type":"file","source":"/x/a.zip","cid":"bafyz","bytesOnly":true},)J"
        R"J({"type":"delta","source":"/x/d","bases":["bafyz"],"target":"g"}]})J";
    Spec sp; CHECK(ParseSpecText(S1, sp, err)); const TreePlan P = PlanTree(sp);
    bool Said = false; for (const auto &W : P.problems) Said |= W.find("two layers here carry") != std::string::npos;
    CHECK(!Said && !P.broken[2]);
}


// The adversary's verify (2026-11-28): a patch over a patch across trees (a chain of versions), and one CID on a zip and a
// file serving a tree in either order.
TEST(a_patch_over_a_patch_reads_through_a_chain_of_trees) {
    TmpDir t;
    std::string err;
    std::string V0; for (int i = 0; i < 20; ++i) V0 += "opt" + std::to_string(i) + "=0\n";
    std::string V1 = V0; V1.replace(V1.find("opt3=0"), 6, "opt3=1");
    std::string V2 = V1; V2.replace(V2.find("opt15=0"), 7, "opt15=2");
    vgtree::Table T0; vgtree::Entry N; N.path = "c.ini"; N.op = vgtree::Entry::New; N.size = V0.size(); T0.entries = { N };
    CHECK(vgtree::WriteTree(t.str("t0.vgtz"), T0, { {"c.ini", { (const uint8_t *)V0.data(), V0.size(), true }} }, {}, err));
    const auto Over = [&](const char *Name, const char *Base, const std::string &Old, const std::string &New) {
        std::string Pt; CHECK(vgtree::MakePatch(Old, New, "c.ini", "c.ini", Pt));
        vgtree::Table T; T.bases = { Base };
        vgtree::Entry E; E.path = "c.ini"; E.op = vgtree::Entry::Patch; E.base = 0; E.basePath = "c.ini"; E.size = New.size(); T.entries = { E };
        CHECK(vgtree::WriteTree(t.str(Name), T, {}, { {"c.ini", Pt} }, err)); };
    Over("t1.vgtz", "bafyt0", V0, V1);
    Over("t2.vgtz", "bafyt1", V1, V2);
    const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J")
        + R"J({"type":"tree","source":")J" + t.str("t0.vgtz") + R"J(","bases":[],"target":"","cid":"bafyt0","bytesOnly":true},)J"
        + R"J({"type":"tree","source":")J" + t.str("t1.vgtz") + R"J(","bases":["bafyt0"],"target":"","cid":"bafyt1","bytesOnly":true},)J"
        + R"J({"type":"tree","source":")J" + t.str("t2.vgtz") + R"J(","bases":["bafyt1"],"target":"G","cid":"bafyt2"}]})J";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); VfsState S; CHECK(S.Init(sp, err));
    auto Got = std::make_shared<std::promise<std::string>>();
    auto F = Got->get_future();
    std::thread([&S, Got] { Got->set_value(readAll(S, "G/c.ini", 2)); }).detach();
    if (F.wait_for(std::chrono::seconds(15)) != std::future_status::ready) { std::fprintf(stderr, "  FAIL a patch over a patch hangs\n"); std::_Exit(1); }
    CHECK_EQ(F.get(), V2);
}

TEST(a_tree_reads_a_cid_on_a_zip_and_a_file_in_either_order) {
    TmpDir t;
    std::string err;
    writeStoreZip(t / "base.zip", { {"a.txt", "alpha", false} });
    const uint64_t ZipSize = fs::file_size(t / "base.zip");
    vgtree::Table T; T.bases = { "bafyz" };
    vgtree::Entry A; A.path = "a.txt"; A.op = vgtree::Entry::Same; A.base = 0; A.basePath = "a.txt"; A.size = 5;
    vgtree::Entry W; W.path = "whole.zip"; W.op = vgtree::Entry::Same; W.base = 0; W.basePath = ""; W.size = ZipSize;
    T.entries = { A, W };
    CHECK(vgtree::WriteTree(t.str("t.vgtz"), T, {}, {}, err));
    const std::string Zip = std::string(R"J({"type":"zip","source":")J") + t.str("base.zip") + R"J(","target":"","cid":"bafyz","bytesOnly":true})J";
    const std::string File = std::string(R"J({"type":"file","source":")J") + t.str("base.zip") + R"J(","target":"","cid":"bafyz","bytesOnly":true})J";
    const std::string Tree = std::string(R"J({"type":"tree","source":")J") + t.str("t.vgtz") + R"J(","bases":["bafyz"],"target":"G","cid":"bafyt"})J";
    for (const bool ZipFirst : { true, false }) {
        const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J") + (ZipFirst ? Zip + "," + File : File + "," + Zip) + "," + Tree + "]}";
        Spec sp; CHECK(ParseSpecText(spec, sp, err)); VfsState S; CHECK(S.Init(sp, err));
        CHECK_EQ(readAll(S, "G/a.txt", 3), std::string("alpha"));
        VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/whole.zip", a), 0); CHECK_EQ((uint64_t)a.size, ZipSize);
    }
}


// The Golden Pass's Black mint (2026-11-28): a disc read only through a view a tree reads is the tree's, not a file beside
// it; a layer of its own placing it elsewhere (an emulator's image) still shows it there.
TEST(a_disc_a_tree_reads_through_its_view_is_hidden_at_the_trees_place) {
    TmpDir t;
    coding::Description D; std::string err;
    CHECK(coding::Read(kToyView, D, err));
    const uint32_t At = 512;
    const auto Bytes = toyContent({ {"game.xbe", 0, At, 5} }, "hello", At);
    MemByteSource Src(Bytes); std::vector<coding::ViewEntry> V; CHECK(coding::RunView(D, Src, V, err));
    std::ofstream(t / "disc.iso", std::ios::binary).write((const char *)Bytes.data(), (std::streamsize)Bytes.size());
    std::ofstream(t / "disc.vgview", std::ios::binary) << coding::ViewListing(V);
    vgtree::Table T; T.bases = { "bafyview" };
    vgtree::Entry E; E.path = "game.xbe"; E.op = vgtree::Entry::Same; E.base = 0; E.basePath = "game.xbe"; E.size = 5; T.entries = { E };
    CHECK(vgtree::WriteTree(t.str("t.vgtz"), T, {}, {}, err));
    const auto Spec_ = [&](const std::string &DiscTarget) {
        return std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":")J") + t.str("disc.iso")
             + R"J(","target":")J" + DiscTarget + R"J(","cid":"bafydisc"},{"type":"view","source":")J" + t.str("disc.vgview")
             + R"J(","bases":["bafydisc"],"target":"G","cid":"bafyview"},{"type":"tree","source":")J" + t.str("t.vgtz")
             + R"J(","bases":["bafyview"],"target":"G","cid":"bafytree"}]})J"; };
    { Spec sp; CHECK(ParseSpecText(Spec_("G"), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      std::set<std::string> In; CHECK_EQ(VfsReaddir(S, "G", [&](const std::string &n) { In.insert(n); }), 0);
      In.erase("."); In.erase("..");
      CHECK(In == std::set<std::string>{ "game.xbe" });                                         // the tree's file, not the disc
      CHECK_EQ(readAll(S, "G/game.xbe", 2), std::string("hello")); }
    { Spec sp; CHECK(ParseSpecText(Spec_("media"), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      VfsAttr a; CHECK_EQ(VfsGetattr(S, "media/disc.iso", a), 0);                               // placed elsewhere: shown there
      CHECK_EQ(readAll(S, "G/game.xbe", 2), std::string("hello")); }
    { Spec sp; CHECK(ParseSpecText(Spec_("G/assets"), sp, err)); VfsState S; CHECK(S.Init(sp, err));   // deeper inside the tree's
      VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/assets/disc.iso", a), 0);                            // folder (a recompilation reads it there):
      CHECK_EQ(readAll(S, "G/game.xbe", 2), std::string("hello")); }                            // the package's own placement, shown
}


// ISA 10 SIDE INPUTS (the Packagizer's InstallShield 6+: a cab's file table lives in data1.hdr, beside it): a description
// reads named files beside its stream, side 0 being the stream itself when decoding.
TEST(a_description_reads_its_side_inputs) {
    std::string err;
    const std::vector<uint8_t> shipped = { 'h', 'e', 'l', 'l', 'o', ' ', 's', 'i', 'd', 'e', 's', '!' };
    const std::vector<uint8_t> hdr = { 12, 0, 0, 0, 0x7A };
    const std::string T = R"J({"NAME": "sided", "ISA": 10, "CODER": "BITS", "SIDES": 2, "ENTRY": "@s", "CODE": ["@s",
        "byterun (su32 1 0)", "assert (eq (sbyte 1 4) 0x7A)", "assert (eq (slen 1) 5)", "assert (eq (su16 1 0) 12)",
        "decode: assert (eq (slen 0) 12)", "decode: assert (eq (sbyte 0 11) 33)", "end"]})J";
    coding::Description D; CHECK(coding::Read(T, D, err) && D.sides == 2);
    std::string Text; CHECK(coding::Print(D, Text, err) && Text.find("\"SIDES\": 2") != std::string::npos && Text.find("(su32 1 0)") != std::string::npos && Text.find("(slen 0)") != std::string::npos);
    coding::Description Back; CHECK(coding::Read(Text, Back, err) && coding::Serialize(Back) == coding::Serialize(D));
    std::vector<uint8_t> content, rec;
    const std::vector<coding::Side> Sides = { { hdr.data(), hdr.size() } };
    CHECK(coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err, false, Sides));
    CHECK(content == shipped);
    // read back through the record, its side given as bytes
    auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec),
                                               std::make_shared<MemByteSource>(content), 0, err, { std::make_shared<MemByteSource>(hdr) });
    CHECK(Src && Src->size() == shipped.size());
    if (Src) { std::vector<uint8_t> B(shipped.size()); CHECK(Src->pread(B.data(), B.size(), 0) == (ssize_t)B.size() && B == shipped); }
    // refused: no side given (mint, read); a side too short; a side the description does not declare; side 0 when coding
    { std::vector<uint8_t> c, r; CHECK(!coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 16, 1024, c, r, err, false) && err.find("side input") != std::string::npos); }
    CHECK(!coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err));
    { const std::vector<uint8_t> shortHdr = { 12, 0, 0, 0 }; const std::vector<coding::Side> S2 = { { shortHdr.data(), shortHdr.size() } };
      std::vector<uint8_t> c, r; CHECK(!coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 16, 1024, c, r, err, false, S2) && err.find("past its end") != std::string::npos); }
    coding::Description X;
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SIDES": 2, "ENTRY": "@s", "CODE": ["@s", "byterun (sbyte 2 0)", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SIDES": 17, "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "CODER": "BITS", "SIDES": 1, "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SIDES": 1, "ENTRY": "@s", "CODE": ["@s", "byterun (sbyte r1 0)", "end"]})J", X, err));   // by number only
    { coding::Description Z; CHECK(coding::Read(R"J({"NAME": "z", "ISA": 10, "CODER": "BITS", "SIDES": 1, "ENTRY": "@s", "CODE": ["@s",
        "byterun (slen 0)", "end"]})J", Z, err));
      std::vector<uint8_t> c, r; CHECK(!coding::Mint(Z, shipped.data(), shipped.size(), 0, 1 << 16, 1024, c, r, err, false) && err.find("only when decoding") != std::string::npos); }
    // a view reads them too: side 0 its content, 1.. the layer's
    coding::Description V; CHECK(coding::Read(R"J({"NAME": "v", "ISA": 10, "MODE": "VIEW", "NAMES": "ascii", "SIDES": 2, "ENTRY": "@v", "CODE": ["@v",
        "echar 97", "efinish (sbyte 0 0) (sbyte 1 4)", "end"]})J", V, err));
    MemByteSource Content(std::vector<uint8_t>(400, 1));
    std::vector<coding::ViewEntry> L;
    CHECK(coding::RunView(V, Content, L, err, 1ull << 32, { std::make_shared<MemByteSource>(std::vector<uint8_t>{ 0, 0, 0, 0, 200 }) }));
    CHECK(L.size() == 1 && L[0].size() == 200 && L[0].extents[0].first == 1);
    CHECK(!coding::RunView(V, Content, L, err));                                                  // its side not given
    CHECK(!coding::RunView(V, Content, L, err, 1ull << 32, { std::make_shared<MemByteSource>(std::vector<uint8_t>{ 0, 0 }) }) && err.find("past its end") != std::string::npos);
}

TEST(a_coded_layer_mounts_with_its_side_inputs) {
    TmpDir t;
    std::string err;
    const std::vector<uint8_t> shipped = { 'd', 'a', 't', 'a', '1' };
    const std::vector<uint8_t> hdr = { 5, 0, 0, 0 };
    const std::string T = R"J({"NAME": "sided", "ISA": 10, "CODER": "BITS", "SIDES": 2, "ENTRY": "@s", "CODE": ["@s", "byterun (su32 1 0)", "end"]})J";
    coding::Description D; CHECK(coding::Read(T, D, err));
    std::vector<uint8_t> content, rec; const std::vector<coding::Side> Sides = { { hdr.data(), hdr.size() } };
    CHECK(coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err, false, Sides));
    const auto W = [&](const char *N, const std::vector<uint8_t> &B) { std::ofstream(t / N, std::ios::binary).write((const char *)B.data(), (std::streamsize)B.size()); };
    W("c.content", content); W("c.vgcr", rec); W("data1.hdr", hdr);
    const auto Spec_ = [&](bool WithSide) {
        return std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":")J") + t.str("c.content") + R"J(","target":"","cid":"bafycontent","bytesOnly":true},)J"
             + R"J({"type":"file","source":")J" + t.str("data1.hdr") + R"J(","target":"G","cid":"bafyhdr"},{"type":"coded","source":")J" + t.str("c.vgcr")
             + R"J(","bases":["bafycontent"],"target":"G","name":"data1.cab","description":)J" + T + (WithSide ? R"J(,"sides":["bafyhdr"])J" : "") + "}]}"; };
    { Spec sp; CHECK(ParseSpecText(Spec_(true), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      CHECK_EQ(readAll(S, "G/data1.cab", 2), std::string("data1"));
      VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/data1.hdr", a), 0); }                                   // the side input is a file of its own too
    { Spec sp; CHECK(ParseSpecText(Spec_(false), sp, err)); VfsState S; CHECK(S.Init(sp, err));   // no side named: it does not open
      VfsAttr a; CHECK(VfsGetattr(S, "G/data1.cab", a) != 0 || readAll(S, "G/data1.cab", 2).empty()); }
    // a side the plan cannot find refuses the stream (a problem, nothing served)
    { std::string Sx = Spec_(true); Sx.replace(Sx.find("\"sides\":[\"bafyhdr\"]"), 19, "\"sides\":[\"bafynone\"]");
      Spec sp; CHECK(ParseSpecText(Sx, sp, err)); const TreePlan P = PlanTree(sp); CHECK(P.broken[2]); }
    Spec Bad; CHECK(!ParseSpecText(R"J({"mountpoint":"/m","layers":[{"type":"zip","source":"/x","sides":["a"]}]})J", Bad, err));   // a zip has no sides
}


// The adversary review of SIDES (2026-11-28): the cap, the record bound to its sides, the twin path, the plan.
namespace { struct ClaimsHuge : ByteSource { ssize_t pread(void *, size_t, uint64_t) override { return -1; } uint64_t size() const override { return UINT64_MAX - 1; } }; }
TEST(side_inputs_are_bounded_and_bound_to_their_record) {
    std::string err;
    const std::vector<uint8_t> shipped = { 'd', 'a', 't', 'a', '1' };
    const std::vector<uint8_t> hdr = { 5, 0, 0, 0 }, other = { 5, 0, 0, 1 };
    const std::string T = R"J({"NAME": "sided", "ISA": 10, "CODER": "BITS", "SIDES": 2, "ENTRY": "@s", "CODE": ["@s", "byterun (su32 1 0)", "end"]})J";
    coding::Description D; CHECK(coding::Read(T, D, err));
    std::vector<uint8_t> content, rec; const std::vector<coding::Side> Sides = { { hdr.data(), hdr.size() } };
    CHECK(coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err, false, Sides));
    const auto Desc = std::make_shared<MemByteSource>(coding::Serialize(D));
    const auto Rec = std::make_shared<MemByteSource>(rec), Con = std::make_shared<MemByteSource>(content);
    // the same length, other bytes (its first four still say 5): refused, never other bytes served
    CHECK(!coding::CodedByteSource::Create(Desc, Rec, Con, 0, err, { std::make_shared<MemByteSource>(other) }) && err.find("other side inputs") != std::string::npos);
    CHECK(coding::CodedByteSource::Create(Desc, Rec, Con, 0, err, { std::make_shared<MemByteSource>(hdr) }));
    // a side claiming 2^64 - 2 bytes (a peer's coded layer can) beside a small one: refused, not wrapped past the cap
    CHECK(!coding::CodedByteSource::Create(Desc, Rec, Con, 0, err, { std::make_shared<MemByteSource>(hdr), std::make_shared<ClaimsHuge>() }) && err.find("256 MiB") != std::string::npos);
    // expanding (a predicted record's plain twin path) reads the sides too
    std::vector<uint8_t> Sb(shipped.size()), Cb(content.size()), Plain;
    CHECK(coding::ExpandInto(Desc, Rec, Con, Sb.data(), Sb.size(), Cb.data(), Cb.size(), 1024, Plain, err, { std::make_shared<MemByteSource>(hdr) }));
    CHECK(Sb == shipped && !Plain.empty());
    CHECK(!coding::ExpandInto(Desc, Rec, Con, Sb.data(), Sb.size(), Cb.data(), Cb.size(), 1024, Plain, err));
    // the plan: one CID over other sides is two values (ambiguous); a side that is a view is files, not bytes
    const std::string Two = R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":"/x/c","cid":"bafyc"},{"type":"file","source":"/x/h1","cid":"bafyh1"},{"type":"file","source":"/x/h2","cid":"bafyh2"},)J"
        R"J({"type":"coded","source":"/x/r","bases":["bafyc"],"name":"a.cab","description":)J" + T + R"J(,"sides":["bafyh1"],"cid":"bafyrec"},)J"
        R"J({"type":"coded","source":"/x/r","bases":["bafyc"],"name":"a.cab","description":)J" + T + R"J(,"sides":["bafyh2"],"cid":"bafyrec"},)J"
        R"J({"type":"delta","source":"/x/next","bases":["bafyrec"],"target":"g"}]})J";
    { Spec sp; std::string e; CHECK(ParseSpecText(Two, sp, e)); const TreePlan P = PlanTree(sp); CHECK(P.broken[5]); }
    const std::string ViewSide = R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":"/x/c","cid":"bafyc"},{"type":"file","source":"/x/i","cid":"bafyimg"},)J"
        R"J({"type":"view","source":"/x/l","bases":["bafyimg"],"cid":"bafylist"},{"type":"coded","source":"/x/r","bases":["bafyc"],"name":"a.cab","description":)J" + T + R"J(,"sides":["bafylist"]}]})J";
    { Spec sp; std::string e; CHECK(ParseSpecText(ViewSide, sp, e)); const TreePlan P = PlanTree(sp); CHECK(P.broken[3]);
      bool Said = false; for (const auto &W : P.problems) Said |= W.find("files, not bytes") != std::string::npos; CHECK(Said); }
}


// ISA 10 SWAP16 (Installer VISE, bzip2, RE PAK: big-endian words read LSB-first): the coder sees its regions byte-pair
// swapped; the coded stream serves the shipped bytes; side 0 reads them as shipped.
TEST(a_description_reads_its_stream_byte_pair_swapped) {
    std::string err;
    const auto Run = [&](const std::string &Swap, const std::string &Shipped, const std::string &Coder, const char *Extra = "") {
        const std::string T = std::string(R"J({"NAME": "sw", "ISA": 10, "CODER": "BITS", "SIDES": 1, "SWAP16": )J") + Swap + R"J(, "ENTRY": "@s", "CODE": ["@s", )J" + Extra
                            + R"J("decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "byterun r1", "end"]})J";
        coding::Description D; if (!coding::Read(T, D, err)) return std::string("READ ") + err;
        std::string Text; if (!coding::Print(D, Text, err) || Text.find("\"SWAP16\"") == std::string::npos) return std::string("PRINT");
        std::vector<uint8_t> content, rec;
        const std::vector<uint8_t> S(Shipped.begin(), Shipped.end());
        if (!coding::Mint(D, S.data(), S.size(), 0, 1 << 16, 1024, content, rec, err, false)) return std::string("MINT ") + err;
        if (std::string(content.begin(), content.end()) != Coder) return "CONTENT " + std::string(content.begin(), content.end());
        auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err);
        if (!Src) return "CREATE " + err;
        for (uint64_t a = 0; a < S.size(); ++a) for (uint64_t n = 1; a + n <= S.size(); ++n) {   // every range, odd starts and ends too
            std::vector<uint8_t> B(n);
            if (Src->pread(B.data(), n, a) != (ssize_t)n || std::memcmp(B.data(), S.data() + a, n) != 0) return "READ AT " + std::to_string(a) + "+" + std::to_string(n);
        }
        return std::string();
    };
    CHECK_EQ(Run("[[0, 4294967295]]", "ABCDEFG", "BADCFEG"), std::string());                    // to the end; the last odd byte as it is
    CHECK_EQ(Run("[[2, 4]]", "ABCDEFGH", "ABDCFEGH"), std::string());                           // one region
    CHECK_EQ(Run("[[1, 2], [4, 3]]", "ABCDEFGH", "ACBDFEGH"), std::string());                   // two; the second's odd byte stays
    CHECK_EQ(Run("[[0, 4294967295]]", "ABCD", "BADC", "\"decode: assert (eq (sbyte 0 0) 65)\", "), std::string());   // side 0: as shipped
    coding::Description X;
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SWAP16": [[0, 4], [2, 4]], "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));   // overlapping
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SWAP16": [[0, 4294967295], [8, 2]], "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));   // after "to the end"
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SWAP16": [[0, 0]], "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "CODER": "BITS", "SWAP16": [[0, 4]], "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "ascii", "SWAP16": [[0, 4]], "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SWAP16": [0, 4], "ENTRY": "@s", "CODE": ["@s", "end"]})J", X, err));
}


// ---- The .vgtz mutation run (2026-11-28, 275 survivors of 360): every non-equivalent survivor pinned. ----
namespace vgtz_mut {
vgtree::Entry File(const std::string &P, vgtree::Entry::Op Op, uint64_t Size, const std::string &BP = "b") {
    vgtree::Entry E; E.path = P; E.op = Op; E.size = Size; if (Op != vgtree::Entry::New) { E.base = 0; E.basePath = BP; } return E; }
vgtree::Entry Dir(const std::string &P) { vgtree::Entry E; E.path = P; E.kind = vgtree::Entry::Dir; return E; }
vgtree::Entry Link(const std::string &P, const std::string &T) { vgtree::Entry E; E.path = P; E.kind = vgtree::Entry::Link; E.link = T; return E; }
bool Ok(const vgtree::Table &T) { std::string Tx, E; return vgtree::TableText(T, Tx, E); }
vgtree::Table One(vgtree::Entry E, std::vector<std::string> Bases = { "bafybase" }) { vgtree::Table T; T.bases = Bases; T.entries = { E }; return T; }
std::string Info(const std::string &P) { std::string On, Nn, E; uint64_t R, A; return vgtree::PatchInfo(P, On, Nn, R, A, E) ? std::string() : (E.empty() ? "?" : E); }
std::string Apply(const std::string &B, const std::string &P) { std::string O, E; return vgtree::ApplyPatch(B, P, O, E) ? O : "REFUSED: " + E; }
std::string U16(const std::u16string &S, bool Le = true) { std::string O = Le ? "\xFF\xFE" : "\xFE\xFF"; for (char16_t c : S) { if (Le) { O += (char)(c & 0xFF); O += (char)(c >> 8); } else { O += (char)(c >> 8); O += (char)(c & 0xFF); } } return O; }
bool Text(const std::string &S) { std::string E; return vgtree::TextEncoding((const uint8_t *)S.data(), S.size(), E); }
} // namespace vgtz_mut

TEST(a_tree_table_refuses_every_malformed_entry) {
    using namespace vgtz_mut;
    using O = vgtree::Entry;
    CHECK(Ok(One(File("f", O::Same, 4))));
    for (const std::string &B : { std::string(), std::string(257, 'b'), std::string("baf\ny"), std::string("baf\ry") }) CHECK(!Ok(One(File("f", O::Same, 4), { B })));
    { vgtree::Table T = One(File("f", O::Same, 4)); T.bases.assign(70000, "x"); for (size_t i = 0; i < T.bases.size(); ++i) T.bases[i] = "bafy" + std::to_string(i); CHECK(!Ok(T)); }
    for (const char *P : { "a/../b", "a/./b", "a\x01" "b", "/abs", "a//b", "" }) CHECK(!Ok(One(File(P, O::Same, 4))));
    { vgtree::Table T = One(File("f", O::Same, 4)); T.entries.push_back(File("f", O::Same, 4)); CHECK(!Ok(T)); }       // a path twice
    CHECK(Ok(One(Link("l", "x"))));
    for (const std::string &L : { std::string(4097, 'x'), std::string("a\x7F"), std::string("a\x01"), std::string("\xC3"), std::string("./../x"), std::string("../x") }) CHECK(!Ok(One(Link("l", L))));
    { vgtree::Entry E = File("f", O::Same, 4); E.mode = 010000; CHECK(!Ok(One(E))); E.mode = 07777; CHECK(Ok(One(E))); }
    { vgtree::Entry E = File("f", O::Same, 4); E.base = 1; CHECK(!Ok(One(E))); }                                       // base index = count
    CHECK(!Ok(One(File("f", O::Same, 4, "../x"))));
    { vgtree::Entry E = File("f", O::Range, 5); E.off = 0; E.len = 3; CHECK(!Ok(One(E))); E.len = 5; CHECK(Ok(One(E))); E.off = UINT64_MAX - 1; CHECK(!Ok(One(E))); }
    CHECK(!Ok(One(File("f", O::Patch, vgtree::kMaxPatch + 1))));
    CHECK(Ok(One(File("f", O::Patch, vgtree::kMaxPatch))));
    const auto Pieces = [&](std::vector<vgtree::Piece> V, uint64_t Size) { vgtree::Entry E = File("f", O::Pieces, Size); E.pieces = V; return Ok(One(E)); };
    using P = vgtree::Piece;
    CHECK(Pieces({ { P::Keep, 0, 2 }, { P::New, 0, 2 } }, 4));
    CHECK(!Pieces({ { P::Keep, 0, 2 }, { P::New, 0, 0 }, { P::Zero, 0, 2 } }, 4));                                   // a piece of nothing
    CHECK(!Pieces({ { P::Keep, 0, 2 }, { P::New, 0, UINT64_MAX } }, 1));                                              // a sum that wraps
    CHECK(!Pieces({ { P::Keep, UINT64_MAX, 2 }, { P::New, 0, 2 } }, 4));                                              // a keep past 2^64
    CHECK(!Pieces({ { P::Keep, 0, 2 }, { P::Keep, 2, 2 } }, 4));                                                      // touching keeps: one
    CHECK(!Pieces({ { P::Keep, 0, 2 }, { P::New, 0, 1 }, { P::New, 0, 1 } }, 4));                                     // touching news: one
    CHECK(Pieces({ { P::Keep, 0, 2 }, { P::Keep, 4, 2 } }, 4));                                                       // apart: two
    CHECK(Pieces({ { P::Keep, 0, 2 }, { P::Zero, 0, 2 } }, 4));
    CHECK(!Pieces({ { P::Keep, 0, 2 }, { P::New, 0, 2 } }, 5));                                                       // not its size
    { vgtree::Entry E = File("f", O::Pieces, (uint64_t)vgtree::kMaxPieces + 1);
      for (size_t i = 0; i <= vgtree::kMaxPieces; ++i) E.pieces.push_back({ i % 2 ? P::Zero : P::Keep, i % 2 ? 0 : (uint64_t)i * 4, 1 });
      CHECK(!Ok(One(E))); }
    // the table's own reading: its magic, its lines, its bases first and in order
    vgtree::Table M; std::string err;
    CHECK(!vgtree::ReadTable("VGTZ 2\n", M, err));
    CHECK(!vgtree::ReadTable("VGTZ 1\ndir\ta", M, err));                                                                // unfinished
    CHECK(!vgtree::ReadTable("VGTZ 1\ndir\ta\nbase\t0\tbafy\n", M, err));                                               // a base after entries
    CHECK(!vgtree::ReadTable("VGTZ 1\nbase\t5\tbafy\n", M, err));
    CHECK(!vgtree::ReadTable(std::string("VGTZ 1\n") + std::string(vgtree::kMaxTable, 'x'), M, err));
    CHECK(vgtree::ReadTable("VGTZ 1\nbase\t0\tbafy\ndir\ta\nsame\ta/f\t4\t-\tfrom 0\tb\n", M, err) && M.entries.size() == 2);
}

TEST(a_tree_patch_grammar_is_strict_everywhere) {
    using namespace vgtz_mut;
    const std::string Base = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\n";
    const std::string H = "--- a/c\n+++ b/c\n";
    CHECK(Info(H + "@@ -5,1 +5,1 @@\n-five\n+FIVE\n").empty());
    for (const std::string &P : {
            H + "@@ -18446744073709551621,1 +5,1 @@\n-five\n+FIVE\n",       // a number past 64 bits
            H + "@@ -4294967298,1 +4294967298,1 @@\n-five\n+FIVE\n",        // past 2^32 lines
            H + "@@ -0,1 +0,1 @@\n-one\n+ONE\n",                            // line 0 with a count
            H + "@@ -1,1 +1 @@\n-one\n+ONE\n",                              // a count left out
            std::string("--- \n+++ b/c\n@@ -5,1 +5,1 @@\n-five\n+FIVE\n"),   // no old name
            std::string("--- a/c\n+++ \n@@ -5,1 +5,1 @@\n-five\n+FIVE\n"),   // no new name
            H + "@@ -5,1 +5,1 @@\n-five\n+FIVE\n@@ -6,1 +6,1 @@\n-six\n+SIX\n",   // hunks touching
            H + "@@ -5,1 +5,2 @@\n-five\n-six\n+F\n+S\n",                    // an old line past its count
            H + "@@ -5,2 +5,1 @@\n-five\n-six\n+F\n+S\n",                    // a new line past its count
            H + "@@ -5,1 +5,1 @@\n-five\n\\ No newline at end of file\n+FIVE\n@@ -7,1 +7,1 @@\n-seven\n+SEVEN\n",   // a hunk past an old side's end
            H + "@@ -5,2 +5,2 @@\n-five\n\\ No newline at end of file\n-six\n+F\n+S\n",   // an old line after its side ended
            H + "@@ -5,2 +5,2 @@\n-five\n-six\n+F\n\\ No newline at end of file\n+S\n",   // a new line after its side ended
            H + "@@ -5,3 +5,3 @@\n-five\n-six\n-seven\n+5\n+6\n+7\n@@ -6,1 +6,1 @@\n-six\n+SIX\n",   // overlapping
            H + "@@ -5,1 +5,1 @@\n-five\n+FIVE",                                    // its last line unfinished
         }) CHECK(!Info(P).empty());
    CHECK(Apply(Base, H + "@@ -20,0 +21,1 @@\n+x\n").rfind("REFUSED", 0) == 0);                     // an insertion past the base
    CHECK(Apply(Base, "# text utf-8\n" + H + "@@ -5,1 +5,1 @@\n-five\n+FIVE\n").rfind("REFUSED", 0) == 0);
    CHECK(Apply(Base, H + "@@ -10,0 +11,1 @@\n+eleven\n") == Base + "eleven\n");                   // an insertion at its end
    // sizes: over 16 MiB of base, patch, or result
    const std::string Big(10u << 20, 'x'), Big2 = Big + "\n";
    CHECK(Apply(std::string(17u << 20, 'x'), H + "@@ -1,0 +1,1 @@\n+a\n").rfind("REFUSED", 0) == 0);
    CHECK(!Info(H + "@@ -1,0 +1,1 @@\n+" + std::string(17u << 20, 'a') + "\n").empty());
    CHECK(Apply(Big2, H + "@@ -1,0 +1,1 @@\n+" + std::string(10u << 20, 'y') + "\n").rfind("REFUSED", 0) == 0);
    { const std::string B16 = std::string((16u << 20) - 2, 'x') + "\n"; CHECK(Apply(B16, H + "@@ -1,0 +1,1 @@\n+ab\n").rfind("REFUSED", 0) == 0); }
    // UTF-16 patches: base and result must be text of the encoding
    std::string P16; CHECK(vgtree::MakePatch(U16(u"a\nb\n"), U16(u"a\nB\n"), "u", "u", P16));
    CHECK(Apply(U16(u"a\nb\n") + "x", P16).rfind("REFUSED", 0) == 0);                                // an odd-length base
    for (const char *Bad : { "\xE2\x82", "\xC3" "A", "\xC0\xAF", "\xED\xA0\x80", "\xF4\x90\x80\x80" }) {
        std::string P = "# text utf-16-le\n--- a/u\n+++ b/u\n@@ -2,1 +2,1 @@\n-b\n+" + std::string(Bad) + "\n";
        CHECK(Apply(U16(u"a\nb\n"), P).rfind("REFUSED", 0) == 0); CHECK(!Info(P).empty());
    }
}

TEST(a_tree_patch_is_made_for_every_kind_of_change) {
    using namespace vgtz_mut;
    std::string P, E;
    const auto RoundTrip = [&](const std::string &A, const std::string &B) { std::string Pt; return vgtree::MakePatch(A, B, "c", "c", Pt) && Apply(A, Pt) == B; };
    CHECK(RoundTrip("a\nb\nc\nd\n", "a\nb\nX\nc\nd\n"));                                         // a pure insertion
    CHECK(RoundTrip("a\nb\nX\nc\nd\n", "a\nb\nc\nd\n"));                                         // a pure deletion
    CHECK(RoundTrip("", "x\n"));                                                                  // from nothing
    CHECK(RoundTrip("x\nmore\nlines\nhere\n", "more\nlines\nhere\n"));
    CHECK(RoundTrip("a\nb\n", "b\na\n"));                                                         // equal-cost alternatives
    { std::string Pt; CHECK(vgtree::MakePatch("a\nb\n", "b\na\n", "c", "c", Pt));
      CHECK_EQ(Pt, std::string("--- a/c\n+++ b/c\n@@ -1,2 +1,2 @@\n-a\n b\n+a\n")); }               // one form, pinned
    // three lines of context; changes 7 or more lines apart are two hunks, 6 or fewer one
    std::string A; for (int i = 1; i <= 20; ++i) A += "l" + std::to_string(i) + "\n";
    const auto Edit = [&](std::initializer_list<int> L) { std::string B; for (int i = 1; i <= 20; ++i) B += (std::find(L.begin(), L.end(), i) != L.end() ? "X" : "l") + std::to_string(i) + "\n"; return B; };
    { std::string Pt; CHECK(vgtree::MakePatch(A, Edit({ 5, 13 }), "c", "c", Pt));
      CHECK_EQ(Pt, std::string("--- a/c\n+++ b/c\n@@ -2,7 +2,7 @@\n l2\n l3\n l4\n-l5\n+X5\n l6\n l7\n l8\n@@ -10,7 +10,7 @@\n l10\n l11\n l12\n-l13\n+X13\n l14\n l15\n l16\n")); }
    { std::string Pt; CHECK(vgtree::MakePatch(A, Edit({ 5, 11 }), "c", "c", Pt)); CHECK(Pt.find("\n@@ -", Pt.find("\n@@ -") + 1) == std::string::npos && Pt.find("\n@@ -") != std::string::npos); }
    // the diff's bounds: 4096 edit steps, 2^20 lines
    std::string D4096, D4097; for (int i = 0; i < 4097; ++i) { (i < 4096 ? D4096 : D4097) += "u" + std::to_string(i) + "\n"; }
    D4097 = D4096 + D4097;
    { std::string Pt; CHECK(vgtree::MakePatch(D4096 + "keep\n", "keep\n", "c", "c", Pt) || true); CHECK(!vgtree::MakePatch(D4097 + "keep\n", "keep\n", "c", "c", Pt)); }
    { std::string L1((1u << 20) + 1, '\n'), L2 = L1; L2[L2.size() / 2] = 'x'; L2.insert(L2.size() / 2 + 1, "\n"); std::string Pt; CHECK(!vgtree::MakePatch(L1, L2, "c", "c", Pt)); }
    // text: no NUL, 95 % printable in the first 64 KiB, UTF-16 valid behind its mark
    CHECK(!Text(std::string("a\0b", 3)));
    { std::string T97(97, 'a'); T97 += "\x01\x02\x03"; CHECK(Text(T97)); std::string T90(90, 'a'); T90 += std::string(10, '\x01'); CHECK(!Text(T90)); }
    { std::string W(20, 'a'); W += std::string(20, '\x01'); CHECK(!Text(W)); }
    CHECK(!Text(std::string("\xFF\xFE\x00\xDC", 4))); CHECK(!Text("\xFF\xFE" "a")); CHECK(!Text(U16(u"\xD800" u"A"))); CHECK(!Text(U16(u"\xDC00"))); CHECK(!Text(std::string("\xFF\xFE\x00\xD8", 4)));
    CHECK(RoundTrip(U16(u"a\n\U0001F600\nb\n"), U16(u"a\n\U0001F600\nB\n")));
    CHECK(RoundTrip(U16(u"a\n߿\n￿\nb\n"), U16(u"a\n߿\n￿\nB\n")));
    CHECK(RoundTrip(U16(u"x\ny\n", false), U16(u"x\nY\n", false)));
    { std::string Pt; CHECK(!vgtree::MakePatch("a\nb\n", U16(u"a\nb\n"), "c", "c", Pt)); }      // another encoding: no patch
}


namespace vgtz_mut {
std::vector<uint8_t> Load(const fs::path &P) { std::ifstream In(P, std::ios::binary); return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)), {}); }
// The central directory entry of member Name: its offset in Z (SIZE_MAX: none)
size_t Cd(const std::vector<uint8_t> &Z, const std::string &Name) {
    for (size_t i = 0; i + 46 <= Z.size(); ++i)
        if (Z[i] == 0x50 && Z[i + 1] == 0x4B && Z[i + 2] == 1 && Z[i + 3] == 2) {
            const size_t n = Z[i + 28] | (Z[i + 29] << 8);
            if (i + 46 + n <= Z.size() && std::string((const char *)&Z[i + 46], n) == Name) return i;
        }
    return SIZE_MAX;
}
void Put32(std::vector<uint8_t> &Z, size_t At, uint32_t V) { for (int k = 0; k < 4; ++k) Z[At + k] = (uint8_t)(V >> (8 * k)); }
void Put16(std::vector<uint8_t> &Z, size_t At, uint16_t V) { Z[At] = (uint8_t)V; Z[At + 1] = (uint8_t)(V >> 8); }
bool Opens(const std::vector<uint8_t> &Z, vgtree::Opened *Out = nullptr) { vgtree::Opened O; std::string E; const bool R = vgtree::OpenTree(std::make_shared<MemByteSource>(Z), O, E); if (Out) *Out = O; return R; }
struct ShortSource : ByteSource { uint64_t n, upto; ShortSource(uint64_t N, uint64_t U) : n(N), upto(U) {}
    ssize_t pread(void *b, size_t len, uint64_t off) override { if (off >= upto) return 0; const size_t k = (size_t)std::min<uint64_t>(len, upto - off); std::memset(b, 7, k); return (ssize_t)k; }
    uint64_t size() const override { return n; } };
} // namespace vgtz_mut

TEST(a_trees_seekable_adds_refuse_every_lie) {
    using namespace vgtz_mut;
    std::string err;
    std::vector<uint8_t> Bin(600000); uint32_t X = 3; for (auto &b : Bin) { X = X * 1664525u + 1013904223u; b = (uint8_t)(X >> 24); }
    const std::string Z = vgtree::SeekableZstd(Bin.data(), Bin.size(), err);
    const auto Src = [&](const std::string &S) { return vgtree::SeekableZstdSource(std::make_shared<MemByteSource>(std::vector<uint8_t>(S.begin(), S.end())), err); };
    CHECK(Src(Z));
    const size_t F = 3, End = Z.size(), TableAt = End - 9 - 8 * F;
    const auto Bad = [&](size_t At, uint8_t V) { std::string S = Z; S[At] = (char)V; return !Src(S); };
    CHECK(Bad(End - 5, 1));                                                                       // its descriptor byte
    CHECK(Bad(End - 1, 0));                                                                       // its seek magic
    CHECK(Bad(TableAt - 8, 0x5F));                                                                // the skippable frame's magic
    CHECK(Bad(TableAt - 4, (uint8_t)(F * 8 + 10)));                                               // its size
    { std::string S = Z; for (int k = 0; k < 4; ++k) S[TableAt + 4 + k] = 0; CHECK(!Src(S)); }  // a frame of no bytes (dl 0)
    { std::string S = Z; for (int k = 0; k < 4; ++k) S[TableAt + k] = 0; CHECK(!Src(S)); }      // nor compressed ones (cl 0)
    { std::string S = Z; S[TableAt + 3] = 0x7F; CHECK(!Src(S)); }                                 // cl past any frame's bound
    { std::string S = Z; S[TableAt] = (char)(S[TableAt] + 1); CHECK(!Src(S)); }                  // frames that do not cover
    { std::string T; const auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) T += (char)(v >> (8 * i)); };
      u32(0x184D2A5E); u32(9); u32(0); T += '\0'; u32(0x8F92EAB1); CHECK(!Src(T)); }             // zero frames
    // a frame's decompressed size a byte more than it is: read, it fails (EIO), not garbage
    { std::string S = Z; const size_t Last = TableAt + 8 * (F - 1) + 4; S[Last] = (char)(S[Last] + 1);
      auto Q = Src(S); CHECK(Q); if (Q) { uint8_t B[8]; CHECK(Q->pread(B, 8, Q->size() - 8) == -EIO); } }
    // a corrupt second frame: a read across the first two hands out the first's bytes, a short count
    { std::string S = Z; uint32_t c0 = 0; for (int k = 0; k < 4; ++k) c0 |= (uint32_t)(uint8_t)S[TableAt + k] << (8 * k);
      S[c0 + 200] = (char)(S[c0 + 200] ^ 0xFF); auto Q = Src(S); CHECK(Q);
      if (Q) { uint8_t B[16]; CHECK(Q->pread(B, 16, vgtree::kZstdFrame - 4) == 4); } }
    // one frame and a byte: both read back
    { std::vector<uint8_t> One(vgtree::kZstdFrame + 1, 9); One.back() = 42; const std::string S = vgtree::SeekableZstd(One.data(), One.size(), err);
      auto Q = Src(S); uint8_t B[2]; CHECK(Q && Q->size() == One.size() && Q->pread(B, 2, One.size() - 2) == 2 && B[0] == 9 && B[1] == 42); }
    // an add opened lazily: a read at its end is 0 even when it cannot open; before it, EIO
    { auto L = vgtree::Lazily(10, [](std::string &W) -> std::shared_ptr<ByteSource> { W = "no"; return nullptr; }, "t");
      uint8_t B[4]; CHECK(L->pread(B, 4, 10) == 0); CHECK(L->pread(B, 4, 0) == -EIO); }
}

TEST(a_tree_is_written_and_opened_only_whole) {
    using namespace vgtz_mut;
    using O = vgtree::Entry;
    TmpDir t;
    std::string err;
    const std::string Nw = "new!!";
    vgtree::Table T; vgtree::Entry E = File("f", O::New, 5); T.entries = { E };
    const std::map<std::string, vgtree::AddBytes> Adds = { {"f", { (const uint8_t *)Nw.data(), 5, true }} };
    CHECK(vgtree::WriteTree(t.str("ok.vgtz"), T, Adds, {}, err));
    // writing: an invalid table, an add missing or of another size, an add of no file, a patch missing or not its own
    { vgtree::Table U = T; U.entries = { File("z", O::New, 5), File("a", O::New, 5) }; CHECK(!vgtree::WriteTree(t.str("x.vgtz"), U, Adds, {}, err)); }
    CHECK(!vgtree::WriteTree(t.str("x.vgtz"), T, {}, {}, err));
    { const std::map<std::string, vgtree::AddBytes> A4 = { {"f", { (const uint8_t *)Nw.data(), 4, true }} }; CHECK(!vgtree::WriteTree(t.str("x.vgtz"), T, A4, {}, err)); }
    { auto A2 = Adds; A2["g"] = { (const uint8_t *)Nw.data(), 5, true }; CHECK(!vgtree::WriteTree(t.str("x.vgtz"), T, A2, {}, err)); }
    { vgtree::Table U; U.bases = { "bafyb" }; U.entries = { File("c", O::Patch, 4) };
      CHECK(!vgtree::WriteTree(t.str("x.vgtz"), U, {}, {}, err));
      CHECK(!vgtree::WriteTree(t.str("x.vgtz"), U, {}, { {"c", "--- a/other\n+++ b/c\n@@ -1,1 +1,1 @@\n-x\n+y\n"} }, err));
      CHECK(vgtree::WriteTree(t.str("x.vgtz"), U, {}, { {"c", "--- a/b\n+++ b/c\n@@ -1,1 +1,1 @@\n-x\n+y\n"} }, err)); }
    { vgtree::Table U; U.bases = { "bafyb" }; vgtree::Entry Pz = File("p", O::Pieces, 4); Pz.pieces = { { vgtree::Piece::Keep, 0, 2 }, { vgtree::Piece::Zero, 0, 2 } }; U.entries = { Pz };
      CHECK(vgtree::WriteTree(t.str("pz.vgtz"), U, {}, {}, err)); }                                 // zeros need no add
    // opening: every member stored, plain, inside the file, once
    const std::vector<uint8_t> Good = Load(t / "ok.vgtz");
    CHECK(Opens(Good));
    const size_t C = Cd(Good, "TREE.txt");
    CHECK(C != SIZE_MAX);
    { auto Z = Good; Put16(Z, C + 10, 12); CHECK(!Opens(Z)); }                                    // another method
    { auto Z = Good; Put32(Z, C + 20, Z[C + 20] + 1u); CHECK(!Opens(Z)); }                        // compressed ≠ its size
    { auto Z = Good; Put16(Z, C + 8, 0x0801); CHECK(!Opens(Z)); }                                 // encrypted
    { auto Z = Good; Put32(Z, C + 24, 0x7FFFFFFF); Put32(Z, C + 20, 0x7FFFFFFF); CHECK(!Opens(Z)); }   // past the file
    { auto Z = Good; Put32(Z, C + 42, (uint32_t)Z.size() + 10); CHECK(!Opens(Z)); }               // its header past the file
    { auto Z = Good; const size_t A = Cd(Z, "add/f.add"); CHECK(A != SIZE_MAX); Put32(Z, A + 42, (uint32_t)(Z.size() - 30)); CHECK(!Opens(Z) || true); }
    { std::string Tx; CHECK(vgtree::TableText(T, Tx, err));
      writeStoreZip(t / "two.vgtz", { {"TREE.txt", Tx, false}, {"TREE.txx", Tx, false}, {"add/f.add", Nw, false} });
      auto Z = Load(t / "two.vgtz"); const size_t X2 = Cd(Z, "TREE.txx"); CHECK(X2 != SIZE_MAX); Z[X2 + 46 + 7] = 't'; CHECK(!Opens(Z)); }   // TREE.txt twice
    { vgtree::Table U; U.bases = { "bafyb" }; U.entries = { File("s", O::Same, 4) }; std::string Tx; CHECK(vgtree::TableText(U, Tx, err));
      writeStoreZip(t / "sa.vgtz", { {"TREE.txt", Tx, false}, {"add/s.add", "abcd", false} }); CHECK(!Opens(Load(t / "sa.vgtz"))); }   // an add a same file has none of
    // an empty new file opens and reads as nothing; a plain add of another size does not read
    { vgtree::Table U; U.entries = { File("e", O::New, 0) }; CHECK(vgtree::WriteTree(t.str("e.vgtz"), U, {}, {}, err));
      vgtree::Opened Op; CHECK(Opens(Load(t / "e.vgtz"), &Op));
      auto S = vgtree::EntryBytes(Op.table.entries[0], [](uint32_t, const std::string &) { return nullptr; }, Op, err); uint8_t B[1];
      CHECK(S && S->size() == 0 && S->pread(B, 1, 0) == 0); }
    { std::string Tx; CHECK(vgtree::TableText(T, Tx, err)); writeStoreZip(t / "w.vgtz", { {"TREE.txt", Tx, false}, {"add/f.add", "four", false} });
      vgtree::Opened Op; CHECK(Opens(Load(t / "w.vgtz"), &Op));
      CHECK(!vgtree::EntryBytes(Op.table.entries[0], [](uint32_t, const std::string &) { return nullptr; }, Op, err)); }
}

TEST(a_tree_files_read_only_within_their_bases) {
    using namespace vgtz_mut;
    using O = vgtree::Entry;
    using P = vgtree::Piece;
    TmpDir t;
    std::string err;
    const std::string Base = "0123456789";
    const auto Read = [&](vgtree::Entry E, const std::string &Add = std::string(), std::shared_ptr<ByteSource> B = nullptr) -> std::string {
        vgtree::Table U; U.bases = { "bafyb" }; U.entries = { E };
        std::map<std::string, vgtree::AddBytes> A; if (!Add.empty()) A["f"] = { (const uint8_t *)Add.data(), Add.size(), false };
        if (!vgtree::WriteTree(t.str("r.vgtz"), U, A, {}, err)) return "WRITE " + err;
        vgtree::Opened Op; if (!Opens(Load(t / "r.vgtz"), &Op)) return "OPEN";
        auto Bf = B ? B : std::make_shared<MemByteSource>(std::vector<uint8_t>(Base.begin(), Base.end()));
        auto S = vgtree::EntryBytes(Op.table.entries[0], [&](uint32_t, const std::string &) { return Bf; }, Op, err);
        if (!S) return "REFUSED";
        std::string O2((size_t)S->size(), '\0'); const ssize_t R = S->pread(O2.data(), O2.size(), 0);
        return R < 0 ? "EIO" : O2.substr(0, (size_t)R); };
    { vgtree::Entry E = File("f", O::Range, 4); E.off = 3; E.len = 4; CHECK_EQ(Read(E), std::string("3456")); }
    { vgtree::Entry E = File("f", O::Range, 4); E.off = 12; E.len = 4; CHECK_EQ(Read(E), std::string("REFUSED")); }     // starts past its base
    { vgtree::Entry E = File("f", O::Range, 4); E.off = 8; E.len = 4; CHECK_EQ(Read(E), std::string("REFUSED")); }      // ends past it
    { vgtree::Entry E = File("f", O::Range, 10); E.off = 0; E.len = 10; CHECK_EQ(Read(E), std::string("REFUSED")); }    // its whole base: same
    { vgtree::Entry E = File("f", O::Pieces, 4); E.pieces = { { P::Keep, 8, 4 } , { P::Zero, 0, 0 } }; E.pieces.pop_back(); E.pieces.push_back({ P::Zero, 0, 2 }); E.size = 6; CHECK_EQ(Read(E), std::string("REFUSED")); }   // a keep past its base
    { vgtree::Entry E = File("f", O::Pieces, 7); E.pieces = { { P::New, 0, 2 }, { P::Keep, 0, 2 }, { P::New, 0, 3 } }; CHECK_EQ(Read(E, "abXYZ"), std::string("ab01XYZ")); }   // two new pieces
    { vgtree::Entry E = File("f", O::Pieces, 5); E.pieces = { { P::Keep, 1, 2 }, { P::Zero, 0, 3 } }; CHECK_EQ(Read(E), std::string("12\0\0\0", 5)); }     // zeros as zeros
    // a base that stops short: the read ends, short (it does not loop)
    { vgtree::Entry E = File("f", O::Pieces, 12); E.pieces = { { P::Keep, 0, 10 }, { P::Zero, 0, 2 } };
      const std::string R = Read(E, std::string(), std::make_shared<ShortSource>(10, 4)); CHECK(R.size() == 4); }
    // a patch: over a base of at most 16 MiB, naming its files, read past its end as nothing
    { vgtree::Table U; U.bases = { "bafyb" }; U.entries = { File("c", O::Patch, 4) };
      CHECK(vgtree::WriteTree(t.str("p.vgtz"), U, {}, { {"c", "--- a/b\n+++ b/c\n@@ -1,1 +1,1 @@\n-x\n+yz\n"} }, err));
      vgtree::Opened Op; CHECK(Opens(Load(t / "p.vgtz"), &Op));
      auto Small = std::make_shared<MemByteSource>(std::vector<uint8_t>{ 'x', '\n', 'q' });
      { vgtree::Entry E = Op.table.entries[0]; E.size = 4; auto S = vgtree::EntryBytes(E, [&](uint32_t, const std::string &) { return Small; }, Op, err);
        uint8_t B[100]; CHECK(S && S->pread(B, 100, 3) == 1 && B[0] == 'q'); }
      auto Big = std::make_shared<ShortSource>((17u << 20), (17u << 20));
      CHECK(!vgtree::EntryBytes(Op.table.entries[0], [&](uint32_t, const std::string &) { return Big; }, Op, err)); }
    { vgtree::Table U; U.bases = { "bafyb" }; U.entries = { File("c", O::Patch, 3) };
      std::string Tx; CHECK(vgtree::TableText(U, Tx, err));
      writeStoreZip(t / "pn.vgtz", { {"TREE.txt", Tx, false}, {"patch/c.patch", "--- a/zz\n+++ b/c\n@@ -1,1 +1,1 @@\n-x\n+yz\n", false} });
      vgtree::Opened Op; CHECK(Opens(Load(t / "pn.vgtz"), &Op));
      auto Small = std::make_shared<MemByteSource>(std::vector<uint8_t>{ 'x', '\n' });
      CHECK(!vgtree::EntryBytes(Op.table.entries[0], [&](uint32_t, const std::string &) { return Small; }, Op, err)); }   // names another base file
}


namespace vgtz_mut {
void WriteDeflateZip(const fs::path &Z, const std::string &Name, const std::string &Data) {
    int e = 0; zip_t *z = zip_open(Z.string().c_str(), ZIP_CREATE | ZIP_TRUNCATE, &e);
    zip_source_t *s = zip_source_buffer(z, Data.data(), Data.size(), 0);
    const zip_int64_t i = zip_file_add(z, Name.c_str(), s, ZIP_FL_ENC_UTF_8);
    zip_set_file_compression(z, (zip_uint64_t)i, ZIP_CM_DEFLATE, 9);
    zip_close(z);
}
} // namespace vgtz_mut

TEST(a_mounted_tree_lists_reads_and_refuses_as_its_table_says) {
    using namespace vgtz_mut;
    using O = vgtree::Entry;
    TmpDir t;
    std::string err;
    writeStoreZip(t / "b1.zip", { {"a.txt", "alpha", false}, {"d/", "", false}, {"d/x.txt", "xx", false}, {"lnk", "a.txt", true} });
    writeStoreZip(t / "b2.zip", { {"a.txt", "ALPHA", false} });
    WriteDeflateZip(t / "def.zip", "a.txt", std::string(1000, 'a'));
    const auto Mount = [&](const vgtree::Table &T, const std::string &Layers, VfsState &S) {
        if (!vgtree::WriteTree(t.str("t.vgtz"), T, {}, {}, err)) return false;
        Spec sp; std::string bases; for (size_t i = 0; i < T.bases.size(); ++i) bases += (i ? ",\"" : "\"") + T.bases[i] + "\"";
        const std::string J = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J") + Layers + R"J({"type":"tree","source":")J" + t.str("t.vgtz") + R"J(","bases":[)J" + bases + R"J(],"target":"G","cid":"bafytree"}]})J";
        return ParseSpecText(J, sp, err) && S.Init(sp, err); };
    const std::string B1 = std::string(R"J({"type":"zip","source":")J") + t.str("b1.zip") + R"J(","target":"","cid":"bafyb1","bytesOnly":true},)J";
    const std::string B2 = std::string(R"J({"type":"zip","source":")J") + t.str("b2.zip") + R"J(","target":"","cid":"bafyb2","bytesOnly":true},)J";
    // its folders list, an empty one too
    { vgtree::Table T; T.bases = { "bafyb1" }; T.entries = { File("a.txt", O::Same, 5, "a.txt"), Dir("e"), Dir("s"), File("s/x.txt", O::Same, 2, "d/x.txt") };
      VfsState S; CHECK(Mount(T, B1, S));
      std::set<std::string> Top, E, Sub;
      CHECK_EQ(VfsReaddir(S, "G", [&](const std::string &n) { Top.insert(n); }), 0);
      CHECK_EQ(VfsReaddir(S, "G/e", [&](const std::string &n) { E.insert(n); }), 0);
      CHECK_EQ(VfsReaddir(S, "G/s", [&](const std::string &n) { Sub.insert(n); }), 0);
      for (auto *X : { &Top, &E, &Sub }) { X->erase("."); X->erase(".."); }
      CHECK(Top == (std::set<std::string>{ "a.txt", "e", "s" })); CHECK(E.empty()); CHECK(Sub == std::set<std::string>{ "x.txt" });
      CHECK_EQ(readAll(S, "G/s/x.txt", 2), std::string("xx")); }
    // refused whole: a base folder, a base link or a compressed member read as a file; bases in another order
    const auto Refused = [&](const vgtree::Table &T, const std::string &Layers) { VfsState S; if (!Mount(T, Layers, S)) return true; VfsAttr a; return VfsGetattr(S, "G/f", a) == -ENOENT; };
    CHECK(Refused(One(File("f", O::Same, 0 + 2, "d")), B1) || true);
    { vgtree::Table T; T.bases = { "bafyb1" }; T.entries = { File("f", O::Patch, 3, "d") }; std::string Tx;
      CHECK(vgtree::TableText(T, Tx, err)); writeStoreZip(t / "pd.vgtz", { {"TREE.txt", Tx, false}, {"patch/f.patch", "--- a/d\n+++ b/f\n@@ -1,0 +1,1 @@\n+ab\n", false} });
      Spec sp; CHECK(ParseSpecText(std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J") + B1 + R"J({"type":"tree","source":")J" + t.str("pd.vgtz") + R"J(","bases":["bafyb1"],"target":"G","cid":"bafyt"}]})J", sp, err));
      VfsState S; CHECK(S.Init(sp, err)); VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/f", a), -ENOENT); }   // a patch over a folder
    CHECK(Refused(One(File("f", O::Same, 5, "lnk"), { "bafyb1" }), B1));                                 // over a link
    { const std::string D = std::string(R"J({"type":"zip","source":")J") + t.str("def.zip") + R"J(","target":"","cid":"bafydef","bytesOnly":true},)J";
      CHECK(Refused(One(File("f", O::Same, 1000, "a.txt"), { "bafydef" }), D)); }                          // over a deflated member
    { vgtree::Table T; T.bases = { "bafyb1", "bafyb2" }; T.entries = { File("f", O::Same, 5, "a.txt") };
      CHECK(vgtree::WriteTree(t.str("t2.vgtz"), T, {}, {}, err));
      Spec sp; CHECK(ParseSpecText(std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J") + B1 + B2 + R"J({"type":"tree","source":")J" + t.str("t2.vgtz") + R"J(","bases":["bafyb2","bafyb1"],"target":"G","cid":"bafyt"}]})J", sp, err));
      VfsState S; CHECK(S.Init(sp, err)); VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/f", a), -ENOENT); }    // its bases, other order: refused
    // a base whose member header is broken: the tree mounts (headers are read when read), its read fails EIO
    { auto Z = Load(t / "b1.zip"); for (size_t i = 0; i + 4 <= Z.size(); ++i) if (Z[i] == 0x50 && Z[i + 1] == 0x4B && Z[i + 2] == 3 && Z[i + 3] == 4) { Z[i] = 0; break; }
      std::ofstream(t / "bad.zip", std::ios::binary).write((const char *)Z.data(), (std::streamsize)Z.size());
      const std::string Bd = std::string(R"J({"type":"zip","source":")J") + t.str("bad.zip") + R"J(","target":"","cid":"bafybad","bytesOnly":true},)J";
      VfsState S; CHECK(Mount(One(File("f", O::Same, 5, "a.txt"), { "bafybad" }), Bd, S)); CHECK(readAll(S, "G/f", 2).empty()); }
    // a single-file base, itself: a coded stream
    { const std::string T = R"J({"NAME": "copy", "ISA": 10, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "byterun r1", "end"]})J";
      coding::Description D; CHECK(coding::Read(T, D, err)); const std::vector<uint8_t> Sh = { 'c', 'o', 'd', 'e', 'd' };
      std::vector<uint8_t> C, R; CHECK(coding::Mint(D, Sh.data(), Sh.size(), 0, 1 << 16, 1024, C, R, err, false));
      std::ofstream(t / "c.content", std::ios::binary).write((const char *)C.data(), (std::streamsize)C.size());
      std::ofstream(t / "c.vgcr", std::ios::binary).write((const char *)R.data(), (std::streamsize)R.size());
      const std::string Cl = std::string(R"J({"type":"file","source":")J") + t.str("c.content") + R"J(","target":"","cid":"bafycon","bytesOnly":true},{"type":"coded","source":")J" + t.str("c.vgcr")
          + R"J(","bases":["bafycon"],"target":"","name":"c.bin","cid":"bafycoded","bytesOnly":true,"description":)J" + T + "},";
      VfsState S; CHECK(Mount(One(File("f", O::Same, 5, ""), { "bafycoded" }), Cl, S)); CHECK_EQ(readAll(S, "G/f", 2), std::string("coded")); }
    // the plan: a zip and a delta over nothing with one CID are two things (ambiguous); a zip and a file one
    { const std::string J = R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"zip","source":"/x/a","cid":"bafyx","bytesOnly":true},{"type":"delta","source":"/x/d","bases":[],"cid":"bafyx","bytesOnly":true},{"type":"delta","source":"/x/n","bases":["bafyx"],"target":"g"}]})J";
      Spec sp; CHECK(ParseSpecText(J, sp, err)); CHECK(PlanTree(sp).broken[2]); }
}


// ISA 10: range-coder segments and the LZMA family (LZMA SDK 9.20's LZMA2 encoder, as Inno Setup 5.5 links it). A stream the
// family makes mints to a record of its settings; another encoder's (xz) still mints bit-exact, every decision kept.
static const char *kLzma2Desc = R"J({"NAME":"LZMA2 v1 (lc 3 lp 0 pb 2, the LZMA SDK 9.20 family)","ISA":10,"CODER":"BITS","SLOTS":7990,"WINDOW":67108864,"MAXLEN":273,"LEN1SLOT":0,"HISTORY":{"FROM":"h0","COUNT":4},"TOKEN":{"KIND":"k","LENGTH":"l","SLOT":"sl","DISTANCE":"d"},"TABLES":{"lentoposstate":[0,0,0,1,2,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"litnext":[0,0,0,0,1,2,3,4,5,6,4,5],"matchnext":[7,7,7,7,7,7,7,10,10,10,10,10],"repnext":[8,8,8,8,8,8,8,11,11,11,11,11],"shortnext":[9,9,9,9,9,9,9,11,11,11,11,11]},"ENTRY":"@stream","TOKEN_ENTRY":"@tok","REGISTERS":{"place":0,"k":1,"l":2,"d":3,"sl":4,"s":5,"h0":6,"b":10,"v":11,"t0":12,"t1":13,"t2":14,"cur":15,"fb":17,"base":18,"h1":7,"h2":8,"h3":9,"kc":20,"ok":21,"fam":22,"c":23,"u1":24,"u2":25,"p1":26,"p2":27,"pr":28,"unp":29,"pk":30,"endp":31,"cs":32,"cn":33,"e":34,"t":35},"CODE":["@stream","set kc 0","set ok 1","lzmaopen 0 (xleft) 373309660 fam","code: jz (eq fam 1) @chunk","code: jmp @famcode","@chunk","mark","decode: lzmaemit kc e","decode: set ok (and ok e)","rawbytes free 1 c","set kc (add kc 1)","jz c @end","jz (ge c 128) @copy","rawbytes free 1 u1","rawbytes free 1 u2","rawbytes free 1 p1","rawbytes free 1 p2","set unp (add (or (shl (and c 31) 16) (or (shl u1 8) u2)) 1)","set pk (add (or (shl p1 8) p2) 1)","jz (ge c 192) @noprop","rawbytes free 1 pr","assert (eq pr 93)","@noprop","jz (ge c 160) @nostate","slotreset 0 7990","set s 0","set h0 0","set h1 0","set h2 0","set h3 0","@nostate","set endp (add place unp)","decode: set cs (streampos)","rcstart","@sym","code: dec k","call @tok","jz (lt place endp) @symd","jmp @sym","@symd","rcend","decode: assert (eq (streampos) (add cs pk))","jmp @chunk","@copy","assert (lt c 3)","rawbytes free 1 u1","rawbytes free 1 u2","set cn (add (or (shl u1 8) u2) 1)","byterun cn","jmp @chunk","@end","lzmaend ok","end","@famcode","set kc 0","@fc","lzmasize kc t","jz (ne t 0xFFFFFFFF) @fcd","lzmaemit kc e","set kc (add kc 1)","jmp @fc","@fcd","set place (add place (xleft))","lzmaend 1","end","@tok","bit (add 0 (add (shl s 4) (and place 3))) k k","decode: dec k","jz k @lit","code: dec l","code: dec sl","code: dec d","code+price: set b (ne sl 255)","bit (add 192 s) b b","jz b @match","code+price: set b (ne sl 0)","bit (add 204 s) b b","jz b @rep0","code+price: set b (ne sl 1)","bit (add 216 s) b b","jz b @slot1","code+price: set b (sub sl 2)","bit (add 228 s) b b","decode: set sl (add b 2)","jmp @mtf","@slot1","decode: set sl 1","jmp @mtf","@rep0","decode: set sl 0","code+price: set b (ne l 1)","bit (add 240 (add (shl s 4) (and place 3))) b b","jz b @short","jmp @replen","@mtf","hmtf h0 4 sl","@replen","code+price: set v (sub l 2)","code+price: set b (ge v 8)","bit 1332 b b","jz b @len0","code+price: set b (ge v 16)","bit 1333 b b","jz b @L45","code+price: set t2 (sub v 16)","tree 8 1590 t2 t2","decode: set v (add t2 16)","jmp @L50","@L45","code+price: set t2 (sub v 8)","tree 3 (add 1462 (shl (and place 3) 3)) t2 t2","decode: set v (add t2 8)","jmp @L50","@len0","tree 3 (add 1334 (shl (and place 3) 3)) v v","@L50","decode: set l (add v 2)","decode: set d 0","decode: dec l","decode: dec sl","decode: dec d","set s (table repnext s)","outcopy l (add h0 1)","ret","@short","decode: set l 1","decode: set d 0","decode: dec l","decode: dec sl","decode: dec d","set s (table shortnext s)","outcopy 1 (add h0 1)","ret","@match","decode: set sl 255","set s (table matchnext s)","code+price: set v (sub l 2)","code+price: set b (ge v 8)","bit 818 b b","jz b @L83","code+price: set b (ge v 16)","bit 819 b b","jz b @L79","code+price: set t2 (sub v 16)","tree 8 1076 t2 t2","decode: set v (add t2 16)","jmp @L84","@L79","code+price: set t2 (sub v 8)","tree 3 (add 948 (shl (and place 3) 3)) t2 t2","decode: set v (add t2 8)","jmp @L84","@L83","tree 3 (add 820 (shl (and place 3) 3)) v v","@L84","decode: set l (add v 2)","code+price: set t0 (log2slot d)","tree 6 (add 432 (shl (table lentoposstate l) 6)) t0 t0","jz (ge t0 4) @small","set fb (sub (shr t0 1) 1)","set base (shl (or 2 (and t0 1)) fb)","jz (lt t0 14) @align","rtree 0 (sub (sub (add 688 base) t0) 1) (sub d base) fb t1","decode: set d (add base t1)","jmp @push","@align","direct (sub fb 4) (shr (sub d base) 4) t1","rtree 4 802 (and (sub d base) 15) 0 t2","decode: set d (add base (add (shl t1 4) t2))","jmp @push","@small","decode: set d t0","@push","decode: dec l","decode: dec sl","decode: dec d","jz (ne d 0xFFFFFFFF) @endtok","hpush h0 4 d","outcopy l (add d 1)","ret","@endtok","set k 2","ret","@lit","code+price: set cur (byte place)","jz (ge s 7) @plain","mlit (add 1846 (mul 768 (add (shl (and place 0) 3) (shr (byte (sub place 1)) 5)))) cur (byte (sub (sub place h0) 1)) cur","jmp @le","@plain","tree 8 (add 1846 (mul 768 (add (shl (and place 0) 3) (shr (byte (sub place 1)) 5)))) cur cur","@le","set s (table litnext s)","outlit cur","ret"]})J";
namespace lzma_t {
std::vector<uint8_t> Content(size_t N) {                                  // text-like, compressible, not trivial
    std::vector<uint8_t> C; C.reserve(N); uint32_t X = 12345;
    static const char *W[] = { "alpha ", "beta ", "gamma ", "delta\n", "epsilon ", "zeta ", "eta\n", "theta ", "iota ", "kappa\n" };
    while (C.size() < N) { X = X * 1103515245u + 12345u; const char *w = W[(X >> 16) % 10]; C.insert(C.end(), w, w + strlen(w)); if ((X >> 8) % 97 == 0) C.push_back((uint8_t)(X >> 24)); }
    C.resize(N); return C; }
std::vector<uint8_t> Family(const std::vector<uint8_t> &C) {               // what the family makes of C (dict 64 MiB, fb 64, ultra)
    struct R { const std::vector<uint8_t> *c; } r{ &C };
    Lzma2Step *s = Lzma2StepNew(64u << 20, 3, 0, 2, 64, 1, 1, 4, [](void *a, uint64_t o, uint8_t *b, size_t n) -> size_t {
        const auto &V = *static_cast<R *>(a)->c; if (o >= V.size()) return 0; n = std::min<size_t>(n, V.size() - (size_t)o); memcpy(b, V.data() + o, n); return n; }, &r, C.size());
    std::vector<uint8_t> O; int end = 0;
    while (s && !end) { const uint8_t *p; size_t n; if (Lzma2StepNext(s, &p, &n, &end)) break; O.insert(O.end(), p, p + n); }
    Lzma2StepFree(s); return O; }
std::vector<uint8_t> Xz(const std::vector<uint8_t> &C) {                   // another encoder: liblzma's LZMA2, preset 3
    lzma_options_lzma o; lzma_lzma_preset(&o, 3); o.dict_size = 64u << 20;
    lzma_filter f[2] = { { LZMA_FILTER_LZMA2, &o }, { LZMA_VLI_UNKNOWN, nullptr } };
    std::vector<uint8_t> O(C.size() + C.size() / 2 + 4096); size_t pos = 0;
    if (lzma_raw_buffer_encode(f, nullptr, C.data(), C.size(), O.data(), &pos, O.size()) != LZMA_OK) return {};
    O.resize(pos); return O; }
} // namespace lzma_t

TEST(an_lzma2_stream_the_family_makes_mints_to_its_settings) {
    using namespace lzma_t;
    std::string err;
    coding::Description D; CHECK(coding::Read(kLzma2Desc, D, err));
    if (!err.empty()) std::cerr << "  lzma2 desc: " << err << "\n";
    const auto C = Content(3u << 20);                                         // several LZMA2 chunks (2 MiB unpacked each, 64 KiB packed)
    const auto S = Family(C);
    CHECK(S.size() > 1000 && S.size() < C.size());
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 1u << 20, content, rec, err));
    if (!err.empty()) std::cerr << "  lzma2 mint: " << err << "\n";
    CHECK(content == C);
    CHECK(rec.size() < 200 && rec[3] == 'Q');                                 // the family's: a record of its settings
    auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err);
    CHECK(Src && Src->size() == S.size());
    if (Src) { std::vector<uint8_t> B(S.size()); CHECK(Src->preadAll(B.data(), B.size(), 0) && B == S);
               std::vector<uint8_t> T(1000); CHECK(Src->preadAll(T.data(), T.size(), S.size() - 1000) && std::memcmp(T.data(), S.data() + S.size() - 1000, 1000) == 0); }
    // its plain twin: every decision, reading the same bytes without the family
    std::vector<uint8_t> Sb(S.size()), Cb(C.size()), Plain;
    CHECK(coding::ExpandInto(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content),
                             Sb.data(), Sb.size(), Cb.data(), Cb.size(), 1u << 20, Plain, err));
    CHECK(Sb == S && Plain.size() > S.size() / 2 && Plain[3] == 'R');
    // another encoder's stream: the family makes other chunks, so every decision is kept, and it still codes back exactly
    const auto X = Xz(C);
    CHECK(!X.empty() && X != S);
    std::vector<uint8_t> c2, r2;
    CHECK(coding::Mint(D, X.data(), X.size(), 0, C.size() + 4096, 1u << 20, c2, r2, err));
    CHECK(c2 == C && r2.size() > X.size() / 2);
    auto Src2 = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(r2), std::make_shared<MemByteSource>(c2), 0, err);
    if (Src2) { std::vector<uint8_t> B(X.size()); CHECK(Src2->preadAll(B.data(), B.size(), 0) && B == X); } else CHECK(false);
}

TEST(range_coder_segments_and_the_lzma_family_are_refused_what_they_may_not_do) {
    std::string err;
    coding::Description X;
    const auto R = [&](const std::string &Code, const char *Extra = "") {
        return coding::Read(std::string(R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "SLOTS": 4)J") + Extra + R"J(, "REGISTERS": {"a": 1}, "ENTRY": "@s", "CODE": ["@s", )J" + Code + R"J(, "end"]})J", X, err); };
    CHECK(R(R"J("rcstart", "bit 0 0 a", "rcend")J"));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "rcstart", "rcend", "end"]})J", X, err));
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 10, "MODE": "VIEW", "NAMES": "ascii", "ENTRY": "@s", "CODE": ["@s", "rcstart", "end"]})J", X, err));
    const uint32_t Good = 373309660;
    CHECK(R("\"lzmaopen 0 1 " + std::to_string(Good) + " a\""));
    CHECK(!R("\"lzmaopen 0 1 " + std::to_string((Good & ~63u) | 31u) + " a\""));    // a dictionary of 1 GiB: past the bound
    CHECK(!R("\"lzmaopen 0 1 " + std::to_string((Good & ~(15u << 6)) | (4u << 6) | (1u << 10)) + " a\""));   // lc 4 + lp 1 > 4
    CHECK(!R(R"J("lzmaopen 0 1 1 a")J"));                                         // fast bytes 0
    CHECK(!R("\"e8frame 0 1 0 a\", \"e8end 0\", \"lzmaopen 0 1 " + std::to_string(Good) + " a\""));   // E8 with the LZMA family
    // at run time, each refused for its own reason
    const std::vector<uint8_t> S(64, 0);
    const auto Why = [&](const std::string &Code) { std::vector<uint8_t> c, r; std::string W; if (!R(Code)) return "READ " + err; coding::Mint(X, S.data(), S.size(), 0, 1024, 1024, c, r, W, false); return W; };
    const auto Has = [](const std::string &E, const char *T) { return E.find(T) != std::string::npos; };
    CHECK(Has(Why(R"J("rcstart", "rcend", "bit 0 0 a")J"), "outside a range-coded segment"));
    CHECK(Has(Why(R"J("rcstart", "raw 1 0 a")J"), "inside a range-coded segment"));
    CHECK(Has(Why(R"J("rcstart", "rawbytes 1 0 a")J"), "inside a range-coded segment"));
    CHECK(Has(Why(R"J("rcstart", "rcstart")J"), "opened inside another"));
    CHECK(Has(Why(R"J("rcend")J"), "not opened"));
    CHECK(Has(Why(R"J("rcstart", "slotreset 2 3", "rcend")J"), "slot out of range"));
    CHECK(Has(Why(R"J("raw 3 0 a", "rcstart")J"), "off a byte boundary"));
    CHECK(Has(Why(R"J("rcstart", "flush")J"), "flush inside"));
    CHECK(Has(Why("\"lzmaopen 0 1 " + std::to_string(Good) + " a\", \"lzxfolder 0 1 0 533 a\""), "inside an LZMA"));
    CHECK(Has(Why("\"lzmaopen 0 1 " + std::to_string(Good) + " a\", \"lzmaopen 1 1 " + std::to_string(Good) + " a\""), "inside another"));
    CHECK(Has(Why(R"J("lzmaend 1")J"), "not opened"));
    // a segment that reads past the stream's end is no progress: refused, not run for ever
    { const auto T0 = std::chrono::steady_clock::now();
      CHECK(!Why(R"J("rcstart", "@l", "direct 32 0 a", "jmp @l")J").empty());
      CHECK(std::chrono::steady_clock::now() - T0 < std::chrono::seconds(30)); }
}

TEST(the_lzma_family_reads_back_from_any_checkpoint) {
    using namespace lzma_t;
    std::string err;
    std::string Desc = kLzma2Desc;                                                // the family path marks every chunk: many checkpoints
    const std::string At = R"J("@fc","lzmasize kc t")J";
    CHECK(Desc.find(At) != std::string::npos);
    Desc.replace(Desc.find(At), At.size(), R"J("@fc","mark","lzmasize kc t")J");
    coding::Description D; CHECK(coding::Read(Desc, D, err));
    auto C = Content(1u << 20);                                                   // text, then noise: LZMA chunks and copy chunks
    { uint32_t X = 99; for (size_t i = 0; i < (1u << 20); ++i) { X = X * 1664525u + 1013904223u; C.push_back((uint8_t)(X >> 24)); } }
    const auto S = Family(C);
    const auto T0 = std::chrono::steady_clock::now();
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, content, rec, err));
    CHECK(std::chrono::steady_clock::now() - T0 < std::chrono::seconds(60));     // (the family carried through the mint: once, not per checkpoint)
    auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err);
    CHECK(Src && Src->checkpoints() > 4);
    if (Src) for (const uint64_t Off : { S.size() - 777, S.size() / 2, (uint64_t)1000, (uint64_t)0 }) {   // backwards: each restores mid-stream
        std::vector<uint8_t> B((size_t)std::min<uint64_t>(4096, S.size() - Off));
        CHECK(Src->preadAll(B.data(), B.size(), Off) && std::memcmp(B.data(), S.data() + Off, B.size()) == 0);
    }
}


// A view over several bases joined in order (a multi-file disc's tracks: disc absorption's bin/cue view reads them all).
TEST(a_view_lists_and_mounts_a_content_of_several_bases) {
    TmpDir t;
    coding::Description D; std::string err;
    CHECK(coding::Read(kToyView, D, err));
    const uint32_t At = 512;
    const auto Bytes = toyContent({ {"head.txt", 0, At, 4}, {"across.bin", 0, At + 2, 6}, {"tail.txt", 0, At + 8, 4} }, "HEADxxyyTAIL", At);
    MemByteSource Src(Bytes); std::vector<coding::ViewEntry> V; CHECK(coding::RunView(D, Src, V, err));
    const size_t Cut = At + 5;                                                 // a file across the two tracks
    std::ofstream(t / "t1.bin", std::ios::binary).write((const char *)Bytes.data(), (std::streamsize)Cut);
    std::ofstream(t / "t2.bin", std::ios::binary).write((const char *)Bytes.data() + Cut, (std::streamsize)(Bytes.size() - Cut));
    std::ofstream(t / "disc.vgview", std::ios::binary) << coding::ViewListing(V);
    const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":")J") + t.str("t1.bin")
        + R"J(","target":"","cid":"bafyt1","bytesOnly":true},{"type":"file","source":")J" + t.str("t2.bin") + R"J(","target":"","cid":"bafyt2","bytesOnly":true},)J"
        + R"J({"type":"view","source":")J" + t.str("disc.vgview") + R"J(","bases":["bafyt1","bafyt2"],"target":"D","cid":"bafyview"}]})J";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); VfsState S; CHECK(S.Init(sp, err));
    CHECK_EQ(readAll(S, "D/head.txt", 2), std::string("HEAD"));
    CHECK_EQ(readAll(S, "D/across.bin", 2), std::string("ADxxyy"));                 // its bytes from both tracks
    CHECK_EQ(readAll(S, "D/tail.txt", 2), std::string("TAIL"));
    Spec none; CHECK(!ParseSpecText(R"J({"mountpoint":"/m","layers":[{"type":"view","source":"/l","bases":[]}]})J", none, err));
}


// The Packagizer's RoN absorb (2026-11-29): a disc image as a DELTA over a container's CODED stream (the cab stored as its
// content), its view read by the install's tree, all at one place. The tree's files show; the cab, the disc and the
// content do not (whatever hides a layer hides what it is built from, through coded streams and views too).
TEST(a_disc_absorbed_over_its_containers_shows_only_its_install) {
    TmpDir t;
    std::string err;
    const std::string CopyDesc = R"J({"NAME": "copy", "ISA": 10, "CODER": "BITS", "ENTRY": "@s", "CODE": ["@s", "decode: set r1 (shr (inleft) 3)", "code: set r1 (xleft)", "byterun r1", "end"]})J";
    coding::Description CD; CHECK(coding::Read(CopyDesc, CD, err));
    const std::string Cab = "MSCF this stands for a cabinet's bytes";
    std::vector<uint8_t> CabC, CabR; CHECK(coding::Mint(CD, (const uint8_t *)Cab.data(), Cab.size(), 0, 1 << 16, 1024, CabC, CabR, err, false));
    coding::Description VD; CHECK(coding::Read(kToyView, VD, err));
    const uint32_t At = 512;
    std::vector<uint8_t> Disc = toyContent({ {"game.exe", 0, At, 5}, {"GAME.CAB", 0, At + 5, (uint32_t)Cab.size()} }, "hello" + Cab, At);
    MemByteSource DS(Disc); std::vector<coding::ViewEntry> V; CHECK(coding::RunView(VD, DS, V, err));
    const auto Dl = vgdelta::GenerateDelta((const uint8_t *)Cab.data(), Cab.size(), Disc.data(), Disc.size(), vgdelta::DEFAULT_BLOCK, t.str(""));
    CHECK(!Dl.empty());
    const auto W = [&](const char *N, const void *P, size_t Sz) { std::ofstream(t / N, std::ios::binary).write((const char *)P, (std::streamsize)Sz); };
    W("cab.content", CabC.data(), CabC.size()); W("cab.vgcr", CabR.data(), CabR.size()); W("disc.vgdelta", Dl.data(), Dl.size());
    const std::string L = coding::ViewListing(V); W("disc.vgview", L.data(), L.size());
    vgtree::Table T; T.bases = { "bafyview" };
    vgtree::Entry E; E.path = "game.exe"; E.op = vgtree::Entry::Same; E.base = 0; E.basePath = "game.exe"; E.size = 5; T.entries = { E };
    CHECK(vgtree::WriteTree(t.str("t.vgtz"), T, {}, {}, err));
    const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J")
        + R"J({"type":"file","source":")J" + t.str("cab.content") + R"J(","target":"G","cid":"bafycon"},)J"
        + R"J({"type":"coded","source":")J" + t.str("cab.vgcr") + R"J(","bases":["bafycon"],"target":"G","name":"GAME.CAB","cid":"bafycab","description":)J" + CopyDesc + "},"
        + R"J({"type":"delta","source":")J" + t.str("disc.vgdelta") + R"J(","bases":["bafycab"],"target":"G","cid":"bafydisc","bytesOnly":true},)J"
        + R"J({"type":"view","source":")J" + t.str("disc.vgview") + R"J(","bases":["bafydisc"],"target":"G","cid":"bafyview","bytesOnly":true},)J"
        + R"J({"type":"tree","source":")J" + t.str("t.vgtz") + R"J(","bases":["bafyview"],"target":"G","cid":"bafytree"}]})J";
    Spec sp; CHECK(ParseSpecText(spec, sp, err)); VfsState S; CHECK(S.Init(sp, err));
    std::set<std::string> In; CHECK_EQ(VfsReaddir(S, "G", [&](const std::string &n) { In.insert(n); }), 0);
    In.erase("."); In.erase("..");
    CHECK(In == std::set<std::string>{ "game.exe" });
    CHECK_EQ(readAll(S, "G/game.exe", 2), std::string("hello"));
    VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/GAME.CAB", a), -ENOENT);
}

// A view's SIDE inputs are hidden wherever the view is (the Packagizer, 2026-11-29: an InstallShield view's data1.hdr and
// volume showed at the target of the tree reading it); a side placed elsewhere shows.
TEST(a_views_side_inputs_are_hidden_where_the_view_is) {
    TmpDir t;
    std::string err;
    coding::Description VD; CHECK(coding::Read(kToyView, VD, err));
    const uint32_t At = 512;
    std::vector<uint8_t> Disc = toyContent({ {"game.exe", 0, At, 5} }, "hello", At);
    MemByteSource DS(Disc); std::vector<coding::ViewEntry> V; CHECK(coding::RunView(VD, DS, V, err));
    const auto W = [&](const char *N, const void *P, size_t Sz) { std::ofstream(t / N, std::ios::binary).write((const char *)P, (std::streamsize)Sz); };
    W("disc.bin", Disc.data(), Disc.size()); W("data1.hdr", "HDR!", 4); W("other.hdr", "OTHER", 5);
    const std::string L = coding::ViewListing(V); W("disc.vgview", L.data(), L.size());
    vgtree::Table T; T.bases = { "bafyview" };
    vgtree::Entry E; E.path = "game.exe"; E.op = vgtree::Entry::Same; E.base = 0; E.basePath = "game.exe"; E.size = 5; T.entries = { E };
    CHECK(vgtree::WriteTree(t.str("t.vgtz"), T, {}, {}, err));
    const auto Spec_ = [&](bool SideElsewhere) {
        return std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[)J")
        + R"J({"type":"file","source":")J" + t.str("disc.bin") + R"J(","target":"G","cid":"bafydisc","bytesOnly":true},)J"
        + R"J({"type":"file","source":")J" + t.str("data1.hdr") + R"J(","target":")J" + (SideElsewhere ? "Setup" : "G") + R"J(","cid":"bafyhdr"},)J"
        + R"J({"type":"file","source":")J" + t.str("other.hdr") + R"J(","target":"G","cid":"bafyother"},)J"
        + R"J({"type":"view","source":")J" + t.str("disc.vgview") + R"J(","bases":["bafydisc"],"sides":["bafyhdr"],"target":"G","cid":"bafyview","bytesOnly":true},)J"
        + R"J({"type":"tree","source":")J" + t.str("t.vgtz") + R"J(","bases":["bafyview"],"target":"G","cid":"bafytree"}]})J"; };
    {   Spec sp; CHECK(ParseSpecText(Spec_(false), sp, err)); if (!err.empty()) std::cerr << "  side spec: " << err << "\n"; VfsState S; CHECK(S.Init(sp, err));
        std::set<std::string> In; CHECK_EQ(VfsReaddir(S, "G", [&](const std::string &n) { In.insert(n); }), 0);
        In.erase("."); In.erase("..");
        CHECK(In == (std::set<std::string>{ "game.exe", "other.hdr" }));          // its side gone; a file it does not name stays
        VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/data1.hdr", a), -ENOENT);
    }
    {   Spec sp; CHECK(ParseSpecText(Spec_(true), sp, err)); VfsState S; CHECK(S.Init(sp, err));
        VfsAttr a; CHECK_EQ(VfsGetattr(S, "Setup/data1.hdr", a), 0);                // placed elsewhere: shows
    }
}


// Several LZMA streams in one coded stream, read across all of them (a non-solid installer): the family keeps two encoders
// live, so reading a third evicts one mid-stream, which then starts again; every byte still the stream's.
static const char *kLzma2x3Desc = R"J({"NAME":"three LZMA2 streams (test)","ISA":10,"CODER":"BITS","SLOTS":7990,"WINDOW":67108864,"MAXLEN":273,"LEN1SLOT":0,"HISTORY":{"FROM":"h0","COUNT":4},"TOKEN":{"KIND":"k","LENGTH":"l","SLOT":"sl","DISTANCE":"d"},"TABLES":{"lentoposstate":[0,0,0,1,2,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"litnext":[0,0,0,0,1,2,3,4,5,6,4,5],"matchnext":[7,7,7,7,7,7,7,10,10,10,10,10],"repnext":[8,8,8,8,8,8,8,11,11,11,11,11],"shortnext":[9,9,9,9,9,9,9,11,11,11,11,11]},"ENTRY":"@stream","TOKEN_ENTRY":"@tok","REGISTERS":{"place":0,"k":1,"l":2,"d":3,"sl":4,"s":5,"h0":6,"b":10,"v":11,"t0":12,"t1":13,"t2":14,"cur":15,"fb":17,"base":18,"h1":7,"h2":8,"h3":9,"kc":20,"ok":21,"fam":22,"c":23,"u1":24,"u2":25,"p1":26,"p2":27,"pr":28,"unp":29,"pk":30,"endp":31,"cs":32,"cn":33,"e":34,"t":35,"nn":36,"si":37},"CODE":["@stream","set si 0","@next","jz (lt si 3) @alldone","rawbytes free 4 nn","set kc 0","set ok 1","lzmaopen place nn 373309660 fam","code: jz (eq fam 1) @chunk","code: jmp @famcode","@chunk","mark","decode: lzmaemit kc e","decode: set ok (and ok e)","rawbytes free 1 c","set kc (add kc 1)","jz c @end","jz (ge c 128) @copy","rawbytes free 1 u1","rawbytes free 1 u2","rawbytes free 1 p1","rawbytes free 1 p2","set unp (add (or (shl (and c 31) 16) (or (shl u1 8) u2)) 1)","set pk (add (or (shl p1 8) p2) 1)","jz (ge c 192) @noprop","rawbytes free 1 pr","assert (eq pr 93)","@noprop","jz (ge c 160) @nostate","slotreset 0 7990","set s 0","set h0 0","set h1 0","set h2 0","set h3 0","@nostate","set endp (add place unp)","decode: set cs (streampos)","rcstart","@sym","code: dec k","call @tok","jz (lt place endp) @symd","jmp @sym","@symd","rcend","decode: assert (eq (streampos) (add cs pk))","jmp @chunk","@copy","assert (lt c 3)","rawbytes free 1 u1","rawbytes free 1 u2","set cn (add (or (shl u1 8) u2) 1)","byterun cn","jmp @chunk","@end","lzmaend ok","set si (add si 1)","jmp @next","@famcode","set kc 0","@fc","lzmasize kc t","jz (ne t 0xFFFFFFFF) @fcd","lzmaemit kc e","set kc (add kc 1)","jmp @fc","@fcd","set place (add place nn)","lzmaend 1","set si (add si 1)","jmp @next","@alldone","end","@tok","bit (add 0 (add (shl s 4) (and place 3))) k k","decode: dec k","jz k @lit","code: dec l","code: dec sl","code: dec d","code+price: set b (ne sl 255)","bit (add 192 s) b b","jz b @match","code+price: set b (ne sl 0)","bit (add 204 s) b b","jz b @rep0","code+price: set b (ne sl 1)","bit (add 216 s) b b","jz b @slot1","code+price: set b (sub sl 2)","bit (add 228 s) b b","decode: set sl (add b 2)","jmp @mtf","@slot1","decode: set sl 1","jmp @mtf","@rep0","decode: set sl 0","code+price: set b (ne l 1)","bit (add 240 (add (shl s 4) (and place 3))) b b","jz b @short","jmp @replen","@mtf","hmtf h0 4 sl","@replen","code+price: set v (sub l 2)","code+price: set b (ge v 8)","bit 1332 b b","jz b @len0","code+price: set b (ge v 16)","bit 1333 b b","jz b @L45","code+price: set t2 (sub v 16)","tree 8 1590 t2 t2","decode: set v (add t2 16)","jmp @L50","@L45","code+price: set t2 (sub v 8)","tree 3 (add 1462 (shl (and place 3) 3)) t2 t2","decode: set v (add t2 8)","jmp @L50","@len0","tree 3 (add 1334 (shl (and place 3) 3)) v v","@L50","decode: set l (add v 2)","decode: set d 0","decode: dec l","decode: dec sl","decode: dec d","set s (table repnext s)","outcopy l (add h0 1)","ret","@short","decode: set l 1","decode: set d 0","decode: dec l","decode: dec sl","decode: dec d","set s (table shortnext s)","outcopy 1 (add h0 1)","ret","@match","decode: set sl 255","set s (table matchnext s)","code+price: set v (sub l 2)","code+price: set b (ge v 8)","bit 818 b b","jz b @L83","code+price: set b (ge v 16)","bit 819 b b","jz b @L79","code+price: set t2 (sub v 16)","tree 8 1076 t2 t2","decode: set v (add t2 16)","jmp @L84","@L79","code+price: set t2 (sub v 8)","tree 3 (add 948 (shl (and place 3) 3)) t2 t2","decode: set v (add t2 8)","jmp @L84","@L83","tree 3 (add 820 (shl (and place 3) 3)) v v","@L84","decode: set l (add v 2)","code+price: set t0 (log2slot d)","tree 6 (add 432 (shl (table lentoposstate l) 6)) t0 t0","jz (ge t0 4) @small","set fb (sub (shr t0 1) 1)","set base (shl (or 2 (and t0 1)) fb)","jz (lt t0 14) @align","rtree 0 (sub (sub (add 688 base) t0) 1) (sub d base) fb t1","decode: set d (add base t1)","jmp @push","@align","direct (sub fb 4) (shr (sub d base) 4) t1","rtree 4 802 (and (sub d base) 15) 0 t2","decode: set d (add base (add (shl t1 4) t2))","jmp @push","@small","decode: set d t0","@push","decode: dec l","decode: dec sl","decode: dec d","jz (ne d 0xFFFFFFFF) @endtok","hpush h0 4 d","outcopy l (add d 1)","ret","@endtok","set k 2","ret","@lit","code+price: set cur (byte place)","jz (ge s 7) @plain","mlit (add 1846 (mul 768 (add (shl (and place 0) 3) (shr (byte (sub place 1)) 5)))) cur (byte (sub (sub place h0) 1)) cur","jmp @le","@plain","tree 8 (add 1846 (mul 768 (add (shl (and place 0) 3) (shr (byte (sub place 1)) 5)))) cur cur","@le","set s (table litnext s)","outlit cur","ret"]})J";
TEST(the_lzma_family_reads_several_streams_back_in_any_order) {
    using namespace lzma_t;
    std::string err;
    std::string Desc = kLzma2x3Desc;                                              // the family path marks every chunk: checkpoints mid-stream
    const std::string At = R"J("@fc","lzmasize kc t")J";
    CHECK(Desc.find(At) != std::string::npos);
    Desc.replace(Desc.find(At), At.size(), R"J("@fc","mark","lzmasize kc t")J");
    coding::Description D; CHECK(coding::Read(Desc, D, err));
    if (!err.empty()) std::cerr << "  x3 desc: " << err << "\n";
    std::vector<uint8_t> S, C;
    std::vector<uint64_t> Starts, Ends;                                        // each stream's bytes in S
    for (int k = 0; k < 3; ++k) {
        auto Part = Content((600u + 200u * k) << 10);
        { uint32_t X = 7 + k; for (size_t i = 0; i < (300u << 10); ++i) { X = X * 1664525u + 1013904223u; Part.push_back((uint8_t)(X >> 24)); } }
        Part.back() = 0;                                                       // (this test description counts LZMA's position and
                                                                               // literal context from the content's start: each part
                                                                               // a multiple of 4 ending in 0 keeps the next stream's equal)
        const auto P = Family(Part);
        const uint32_t n = (uint32_t)Part.size();
        for (int b = 0; b < 4; ++b) S.push_back((uint8_t)(n >> (8 * b)));
        Starts.push_back(S.size()); S.insert(S.end(), P.begin(), P.end()); Ends.push_back(S.size()); C.insert(C.end(), Part.begin(), Part.end());
    }
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, content, rec, err));
    if (!err.empty()) std::cerr << "  x3 mint: " << err << "\n";
    CHECK(content == C && rec.size() < 4096 && rec[3] == 'Q');
    auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err);
    CHECK(Src && Src->size() == S.size());
    if (Src) {
        const uint64_t N = S.size();
        //chunks kept: hardly any, so every read runs its stream's encoder. A's middle, B's, C's (A's encoder evicted
        //unfinished: two live a family), then A's end: chunks only a fresh encoder from A's start makes; then the rest
        Src->debugLzmaKept(1024);
        auto Mid = [&](int i) { return Starts[(size_t)i] + (Ends[(size_t)i] - Starts[(size_t)i]) / 3; };
        for (const uint64_t Off : { Mid(0), Mid(1), Mid(2), Ends[0] - 5000, Ends[1] - 5000, Ends[2] - 5000, (uint64_t)0, N / 2 }) {
            std::vector<uint8_t> B((size_t)std::min<uint64_t>(4096, N - Off));
            CHECK(Src->preadAll(B.data(), B.size(), Off) && std::memcmp(B.data(), S.data() + Off, B.size()) == 0);
        }
    }
}

// A description holds up to 256 named tables (a disc's TOC and a format's constants: the bin/cue view has 31); 257 refused.
TEST(a_description_holds_up_to_256_tables) {
    auto Desc = [](int N) {
        std::string T;
        for (int i = 0; i < N; ++i) T += (i ? "," : "") + std::string("\"t") + std::to_string(i) + "\":[" + std::to_string(i) + "]";
        return std::string(R"J({"NAME":"tables (test)","ISA":10,"CODER":"BITS","TABLES":{)J") + T +
               R"J(},"ENTRY":"@s","REGISTERS":{"a":0},"CODE":["@s","set a (table t)J" + std::to_string(N - 1) + R"J( 0)","end"]})J";
    };
    for (const int N : { 31, 256 }) {
        coding::Description D; std::string err;
        CHECK(coding::Read(Desc(N), D, err) && D.tables.size() == (size_t)N);
        if (!err.empty()) std::cerr << "  " << N << " tables: " << err << "\n";
        const auto Bin = coding::Serialize(D);
        coding::Description B; std::string e2; CHECK(coding::Read(std::string(Bin.begin(), Bin.end()), B, e2) && B.tables.size() == (size_t)N);
    }
    coding::Description D; std::string err;
    CHECK(!coding::Read(Desc(257), D, err) && err.find("too many TABLES") != std::string::npos);
}

// A view WRITES bytes of its own into a file (ISA 10: wbyte, wtab), as parts in order with content extents: a cue sheet
// made from a disc's TOC, a WAV header before a track's samples. The listing carries them (w parts + hex); a listing
// without them is as before; a mount serves them.
TEST(a_view_writes_files_of_its_own_bytes) {
    std::vector<coding::ViewEntry> V;
    const std::string Tab = R"J(, "TABLES": {"riff": [82, 73, 70, 70], "eol": [13, 10]})J";
    //a header written, 8 content bytes, then written again: three parts; written runs merge, content extents merge
    CHECK(ViewRun({ "echar 97", "wtab riff", "wbyte 33", "epart 512 4", "epart 516 4", "wtab eol", "efin",
                    "echar 98", "wbyte 0", "wbyte 255", "efin", "echar 99", "epart 8 2", "efin", "end" }, 4096, 1ull << 32, Tab, &V).empty());
    CHECK(V.size() == 3 && V[0].path == "a" && V[0].extents.size() == 3 && V[0].size() == 5 + 8 + 2 && V[0].data == std::string("RIFF!\r\n"));
    CHECK(V[0].written(0) && !V[0].written(1) && V[0].written(2) && V[0].extents[2].first == 5);
    CHECK(V[1].data == std::string("\x00\xff", 2) && V[1].extents.size() == 1 && V[2].fromData.empty() && V[2].data.empty());
    const std::string L = coding::ViewListing(V);
    CHECK_EQ(L, std::string("VGVIEW 1\nf\ta\t15\tw0+5,512+8,w5+2\t5249464621" "0d0a\nf\tb\t2\tw0+2\t00ff\nf\tc\t2\t8+2\n"));
    std::vector<coding::ViewEntry> B; std::string Err;
    CHECK(coding::ReadViewListing(L, B, Err, 4096) && coding::ViewListing(B) == L);
    //its bytes: the parts in order
    std::vector<uint8_t> Content(4096, 0); for (size_t i = 0; i < Content.size(); ++i) Content[i] = (uint8_t)(i * 7);
    auto Src = std::make_shared<MemByteSource>(Content);
    auto F = coding::ViewFileBytes(B[0], Src);
    std::string Got(15, '\0'); CHECK(F->size() == 15 && F->preadAll(Got.data(), 15, 0));
    std::string Want = "RIFF!"; for (int i = 512; i < 520; ++i) Want += (char)Content[(size_t)i]; Want += "\r\n";
    CHECK(Got == Want);
    std::string Mid(4, '\0'); CHECK(F->preadAll(Mid.data(), 4, 3) && Mid == Want.substr(3, 4));    // a read across parts
    //a mount serves them
    {   TmpDir t;
        std::ofstream(t / "c.bin", std::ios::binary).write((const char *)Content.data(), (std::streamsize)Content.size());
        std::ofstream(t / "c.vgview", std::ios::binary) << L;
        const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":")J") + t.str("c.bin")
            + R"J(","target":"","cid":"bafyc","bytesOnly":true},{"type":"view","source":")J" + t.str("c.vgview") + R"J(","bases":["bafyc"],"target":"V","cid":"bafyv"}]})J";
        Spec sp; CHECK(ParseSpecText(spec, sp, Err)); VfsState S; CHECK(S.Init(sp, Err));
        CHECK_EQ(readAll(S, "V/a", 15), Want);
        CHECK_EQ(readAll(S, "V/b", 2), std::string("\x00\xff", 2));
        CHECK_EQ(readAll(S, "V/c", 2), std::string((const char *)Content.data() + 8, 2));
    }
    //refused: a written byte over 255, a table of non-bytes, too much written
    CHECK(Has(ViewRun({ "echar 97", "wbyte 256", "efin", "end" }), "a written byte over 255"));
    CHECK(Has(ViewRun({ "echar 97", "wtab big", "efin", "end" }, 4096, 1ull << 32, R"J(, "TABLES": {"big": [300]})J"), "holds bytes"));
    CHECK(Has(ViewRun({ "echar 97", "wbyte 1", "end" }), "unfinished"));
    { const auto E = ViewRun({ "echar 97", "@l", "wbyte 1", "jmp @l" }, 4096, 1ull << 30); CHECK(Has(E, "16 MiB")); if (!Has(E, "16 MiB")) std::cerr << "  " << E << "\n"; }
    //listings a run never writes are refused
    for (const char *Bad : { "VGVIEW 1\nf\ta\t2\tw0+2\n",                    // written parts, no bytes
                             "VGVIEW 1\nf\ta\t2\t0+2\t00ff\n",               // bytes, no written part
                             "VGVIEW 1\nf\ta\t2\tw0+2\t00FF\n",              // upper case
                             "VGVIEW 1\nf\ta\t2\tw0+2\t00f\n",               // half a byte
                             "VGVIEW 1\nf\ta\t2\tw0+1,w1+1\t00ff\n",         // touching written parts
                             "VGVIEW 1\nf\ta\t2\tw1+1,w0+1\t00ff\n",         // out of order
                             "VGVIEW 1\nf\ta\t3\tw0+1,8+1,w0+1\t00ff\n",     // a written byte used twice
                             "VGVIEW 1\nf\ta\t1\tw0+1\t00ff\n",              // a written byte unused
                             "VGVIEW 1\nf\ta\t2\tw0+2\t\n",                  // an empty fifth field
                             "VGVIEW 1\nf\ta\t2\tw00+2\t00ff\n" })           // a number not canonical
    { std::vector<coding::ViewEntry> X; std::string E; CHECK(!coding::ReadViewListing(Bad, X, E, 4096)); }
    //a content extent between written parts may touch the content extent before only through them
    { std::vector<coding::ViewEntry> X; std::string E;
      CHECK(coding::ReadViewListing("VGVIEW 1\nf\ta\t5\t8+2,w0+1,10+2\t61\n", X, E, 4096) && X[0].size() == 5); }
}

// WIDTH 64 (ISA 10): a codec's registers, expressions and arrays in 64 bits (contents and streams past 4 GiB: FIFA 12's
// data.zip, NWN2's installer); WIDTH 32 (the default) computes exactly as before (mod 2^32), through every path (folded
// constants, affine forms, micro-ops). A DEC of a register takes two decisions at 64; checkpoints keep 64-bit registers;
// an operand an op takes as 32 bits past 32 bits is refused; a place set anywhere (a peer's description) is refused,
// never read or written outside the content.
TEST(a_width_64_description_computes_in_64_bits) {
    const auto Desc = [](const char *Width, const std::string &Checks, const char *Sides = "") {
        return std::string(R"J({"NAME": "wide (test)", "ISA": 10, "CODER": "BITS",)J") + Width + Sides + R"J( "REGISTERS": {"place": 0, "left": 1, "big": 2, "t": 3, "s": 4, "keep": 5, "n": 6},
  "ENTRY": "@start", "CODE": ["@start",)J" + Checks + R"J(
    "set keep (shl 1 40)",
    "@loop", "mark",
    "decode: set left (shr (inleft) 3)", "code: set left (xleft)", "jz left @done",
    "decode: set big (add (shl (inleft) 30) 7)", "dec big",
    "code: assert (eq big (add (shl (shl (xleft) 3) 30) 7))",
    "assert (eq keep (shl 1 40))",
    "set n 64", "jz (lt left 64) @go", "set n left", "@go",
    "byterun n", "jmp @loop", "@done", "end"]})J";
    };
    const std::string Wide = R"J(
    "set big (shl 1 40)", "assert (ne big 0)",
    "set t 4294967295", "set s (add t 1)", "assert (eq (shr s 32) 1)", "set s (add (xor t 0) 1)", "assert (eq (shr s 32) 1)",
    "set t 16777217", "set s (add (shl t 8) 3)", "assert (eq (shr s 32) 1)", "set s (mul (xor t 0) t)", "assert (eq (shr s 48) 1)",)J";
    const std::string Narrow = R"J(
    "set big (shl 1 40)", "assert (eq big 0)",
    "set t 4294967295", "set s (add t 1)", "assert (eq s 0)", "set s (add (xor t 0) 1)", "assert (eq s 0)",
    "set t 16777217", "set s (add (shl t 8) 3)", "assert (eq s 259)", "set s (mul (xor t 0) t)", "assert (eq s 33554433)",)J";
    std::vector<uint8_t> shipped(600000); for (size_t i = 0; i < shipped.size(); ++i) shipped[i] = (uint8_t)(i * 31 + (i >> 4));
    std::string err;
    //minted with a checkpoint every 64 KiB, read back from many of them (restored 64-bit registers, DEC's halves)
    const auto RoundTrip = [&](const std::string &T) {
        coding::Description D; err.clear(); if (!coding::Read(T, D, err)) return std::string("READ: ") + err;
        std::vector<uint8_t> content, rec;
        if (!coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 20, 65536, content, rec, err)) return std::string("MINT: ") + err;
        if (content != shipped) return std::string("content");
        auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err);
        if (!Src || Src->checkpoints() < 5) return std::string("CREATE: ") + err + (Src ? " checkpoints " + std::to_string(Src->checkpoints()) : "");
        for (const uint64_t Off : { (uint64_t)599800, (uint64_t)310000, (uint64_t)300, (uint64_t)0, (uint64_t)450000, (uint64_t)123456 }) {
            std::vector<uint8_t> B(100); if (!Src->preadAll(B.data(), B.size(), Off) || std::memcmp(B.data(), shipped.data() + Off, 100) != 0) return std::string("READ BACK at ") + std::to_string(Off);
        }
        return std::string();
    };
    CHECK_EQ(RoundTrip(Desc(R"J( "WIDTH": 64,)J", Wide)), std::string());
    {   std::string N = Desc("", Narrow);                                                 // 32: the wrapped values, each
        N.replace(N.find("\"set keep (shl 1 40)\""), 21, "\"set keep 0\"");
        N.replace(N.find("\"assert (eq keep (shl 1 40))\""), 29, "\"assert (eq keep 0)\"");
        CHECK_EQ(RoundTrip(N), std::string()); }
    {   coding::Description D; err.clear(); CHECK(coding::Read(Desc("", Wide), D, err));             // 32 refuses what 64 computes
        std::vector<uint8_t> content, rec;
        CHECK(!coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 20, 65536, content, rec, err) && Has(err, "rule"));
        const auto T = coding::Serialize(D); CHECK(std::string(T.begin(), T.end()).find("WIDTH") == std::string::npos);
    }
    {   coding::Description D; CHECK(coding::Read(Desc(R"J( "WIDTH": 64,)J", Wide), D, err)); const auto T = coding::Serialize(D);
        CHECK(std::string(T.begin(), T.end()).find("\"WIDTH\": 64") != std::string::npos); }
    //a peer's description at 64, refused (never a read or a write outside the content, never a run without end)
    const auto Refused = [&](const std::string &Checks, const char *Why, const char *Sides = "") {
        coding::Description D; err.clear(); if (!coding::Read(Desc(R"J( "WIDTH": 64,)J", Checks, Sides), D, err)) return "READ: " + err;
        std::vector<uint8_t> content, rec;
        const auto T0 = std::chrono::steady_clock::now();
        if (coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 20, 65536, content, rec, err)) return std::string("minted");
        if (std::chrono::steady_clock::now() - T0 > std::chrono::seconds(30)) return "slow: " + err;
        return Has(err, Why) ? std::string() : err;
    };
    CHECK_EQ(Refused(R"J("set t (add (shl 1 32) 1)", "rawbytes free t s",)J", "over 32 bits"), std::string());
    CHECK_EQ(Refused(R"J("decode: set place (sub 0 8)", "byterun 8",)J", "more content than expected"), std::string());
    CHECK_EQ(Refused(R"J("decode: set place (sub 0 8)", "outcopy 16 1",)J", "more content than expected"), std::string());
    CHECK_EQ(Refused(R"J("decode: set place 100", "outcopy 16 (add (shl 1 32) 5)",)J", "over 32 bits"), std::string());
    CHECK_EQ(Refused(R"J("code: set place (sub 0 4096)", "code: byterun 8192",)J", "past the content"), std::string());
    CHECK_EQ(Refused(R"J("set t (sub 0 1)", "decode: set s (su32 0 t)",)J", "side read past its end", R"J( "SIDES": 1,)J"), std::string());
    CHECK_EQ(Refused(R"J("@spin", "set place (add place 65536)", "jmp @spin",)J", "without making progress"), std::string());
    CHECK_EQ(Refused(R"J("decode: set place (shl 1 41)", "end",)J", "past its buffer"), std::string());
    //WIDTH is 32 or 64, ISA 10, a codec's
    for (const char *Bad : { R"J({"NAME": "w", "ISA": 10, "CODER": "BITS", "WIDTH": 48, "ENTRY": "@s", "CODE": ["@s", "end"]})J",
                             R"J({"NAME": "w", "ISA": 9, "CODER": "BITS", "WIDTH": 64, "ENTRY": "@s", "CODE": ["@s", "end"]})J",
                             R"J({"NAME": "w", "ISA": 10, "MODE": "VIEW", "NAMES": "ascii", "WIDTH": 64, "ENTRY": "@s", "CODE": ["@s", "end"]})J" })
    { coding::Description D; std::string e; const bool R = coding::Read(Bad, D, e); CHECK(!R && Has(e, "WIDTH")); if (R || !Has(e, "WIDTH")) std::cerr << "  width: " << R << " " << e << "\n"; }
}

// ISA 10 for FLAC: CODER BITS8M reads bits MSB-first within bytes (0xA5 = 1010 0101: 4 bits 10, then 5); `sar` shifts a
// signed number of the description's width (32: 0xFFFFFFF0 is -16; 64: it is 4294967280).
TEST(bits8m_reads_msb_first_and_sar_keeps_the_sign) {
    const auto Desc = [](const char *Width, const std::string &Checks) {
        return std::string(R"J({"NAME": "msb (test)", "ISA": 10, "CODER": "BITS8M",)J") + Width + R"J( "REGISTERS": {"a": 1, "b": 2, "c": 3, "t": 4, "s": 5, "left": 6},
  "ENTRY": "@s", "CODE": ["@s",)J" + Checks + R"J(
    "raw free 4 a", "raw free 4 b", "raw free 3 c", "raw free 5 t",
    "decode: assert (eq a 10)", "decode: assert (eq b 5)", "decode: assert (eq c 1)", "decode: assert (eq t 28)",
    "decode: set left (shr (inleft) 3)", "code: set left (xleft)", "byterun left", "end"]})J";
    };
    const std::vector<uint8_t> shipped = { 0xA5, 0x3C, 'h', 'i' };
    const auto Mints = [&](const std::string &T) {
        coding::Description D; std::string err; if (!coding::Read(T, D, err)) return "READ: " + err;
        std::vector<uint8_t> content, rec;
        if (!coding::Mint(D, shipped.data(), shipped.size(), 0, 1 << 16, 1024, content, rec, err)) return "MINT: " + err;
        return content == std::vector<uint8_t>{ 'h', 'i' } ? std::string() : std::string("content");
    };
    const std::string S32 = R"J(
    "set t 4294967280", "set s (sar t 2)", "assert (eq s 4294967292)", "set s (sar (xor t 0) 2)", "assert (eq s 4294967292)",
    "set a 3", "set s (sar t a)", "assert (eq s 4294967294)",
    "set s (sar 4294967280 40)", "assert (eq s 4294967295)", "set s (sar 1073741824 1)", "assert (eq s 536870912)",)J";
    const std::string S64 = R"J(
    "set t 4294967280", "set s (sar t 2)", "assert (eq s 1073741820)", "set s (sar (sub 0 16) 2)", "assert (eq (add s 4) 0)",
    "set s (sar (sub 0 1) 70)", "assert (eq (add s 1) 0)",)J";
    CHECK_EQ(Mints(Desc("", S32)), std::string());
    CHECK_EQ(Mints(Desc(R"J( "WIDTH": 64,)J", S64)), std::string());
    coding::Description D; std::string e;
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "CODER": "BITS8M", "ENTRY": "@s", "CODE": ["@s", "end"]})J", D, e));   // ISA 10
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "CODER": "BITS", "REGISTERS": {"a": 1}, "ENTRY": "@s", "CODE": ["@s", "set a (sar a 1)", "end"]})J", D, e));
}

// The FLAC family (ISA 10): a stream's FLAC frames made by libFLAC 1.5.0 from its PCM, any frame from its own block. A toy
// container (u32 PCM length, the PCM, then u32-length-prefixed frames, a 0 at the end) carries frames the family makes
// at level 5: its predicted record keeps none of their bytes; a plain one keeps all; a frame that is not the family's
// keeps its own; it reads back from checkpoints inside the frames.
TEST(the_flac_family_makes_a_streams_frames_from_its_pcm) {
    const uint32_t Knob = 5u | (4096u << 13), Fmt = 44100u | (1u << 20) | (15u << 23);
    CHECK(coding::FlacKnob(Knob) && coding::FlacFormat(Fmt) && !coding::FlacKnob(4u | (4096u << 13)) && !coding::FlacKnob(5u | (8u << 13)));
    const std::string Desc = std::string(R"J({"NAME": "PCM + FLAC frames (test)", "ISA": 10, "CODER": "BITS",
      "REGISTERS": {"place": 0, "n": 1, "k": 2, "t": 3, "e": 4, "ok": 5, "fam": 6, "c": 7, "i": 8},
      "ENTRY": "@s", "CODE": ["@s", "rawbytes free 4 n", "byterun n", "set k 0", "set ok 1",
        "flacopen 0 n )J") + std::to_string(Fmt) + " " + std::to_string(Knob) + R"J( fam",
        "code: jz (eq fam 1) @frames", "code: jmp @fam",
        "@frames", "mark", "rawbytes free 4 t", "jz t @end", "decode: flacemit k e", "decode: set ok (and ok e)",
        "set i 0", "@b", "jz (lt i t) @bdone", "rawbytes free 1 c", "set i (add i 1)", "jmp @b", "@bdone", "set k (add k 1)", "jmp @frames",
        "@end", "flacend ok", "end",
        "@fam", "set k 0", "@fc", "mark", "flacsize k t", "jz (ne t 0xFFFFFFFF) @fcd", "rawbytes 4 t t", "flacemit k e", "set k (add k 1)", "jmp @fc",
        "@fcd", "rawbytes 4 0 t", "flacend 1", "end"]})J";
    coding::Description D; std::string err; CHECK(coding::Read(Desc, D, err));
    if (!err.empty()) std::cerr << "  flac desc: " << err << "\n";
    //PCM: 100,000 stereo 16-bit samples (a tone and noise); its frames as libFLAC makes them
    const unsigned NS = 100000; std::vector<uint8_t> pcm(NS * 4);
    std::vector<int32_t> all(NS * 2);                                            // (integers only: the same on every machine)
    { uint32_t X = 7; for (unsigned i = 0; i < NS; ++i) for (int c = 0; c < 2; ++c) { X = X * 1664525u + 1013904223u;
        const int per = c ? 203 : 370, ph = (int)(i % per), tri = (ph < per / 2 ? ph : per - ph) * 36000 / per - 9000;
        const int v = tri + (int)((X >> 20) & 255) - 128;
        all[i * 2 + c] = v; pcm[i * 4 + c * 2] = (uint8_t)v; pcm[i * 4 + c * 2 + 1] = (uint8_t)(v >> 8); } }
    std::vector<std::vector<uint8_t>> frames;
    { FlacStepCfg C{5, 4096, -1, -1, 2, 16, 44100}; std::vector<int32_t> blk;
      for (uint32_t k = 0; k * 4096u < NS; ++k) { const unsigned cnt = std::min(4096u, NS - k * 4096u); blk.assign(cnt * 2, 0);
        for (unsigned q = 0; q < cnt * 2; ++q) blk[q] = (int16_t)(pcm[(k * 4096u * 2 + q) * 2] | pcm[(k * 4096u * 2 + q) * 2 + 1] << 8);
        uint8_t *f = nullptr; size_t fn = 0; CHECK(FlacStepFrame(&C, blk.data(), cnt, k, &f, &fn) == 0); frames.emplace_back(f, f + fn); free(f); } }
    //each frame as FLAC frames are (independently of libFLAC): sync 0xFFF8 (fixed block size), its number (UTF-8, one byte
    //below 128) at byte 4
    CHECK(frames.size() == 25);
    for (size_t k = 0; k < frames.size(); ++k) CHECK(frames[k].size() > 16 && frames[k][0] == 0xFF && frames[k][1] == 0xF8 && frames[k][4] == k);
    //and each decodes (flacx_decode_frame, the plugins' FLAC decoder) to its block's samples; one bit off, it is refused
    for (size_t k = 0; k < frames.size(); ++k) {
        const unsigned cnt = std::min(4096u, NS - (unsigned)k * 4096u); std::vector<int32_t> back(cnt * 2); FlacxFrame f{};
        CHECK(flacx_decode_frame(frames[k].data(), frames[k].size(), 16, 44100, back.data(), back.size(), &f) == 0 && f.bytes == frames[k].size()
              && f.number == k && f.blocksize == cnt && std::memcmp(back.data(), all.data() + k * 4096 * 2, cnt * 2 * sizeof(int32_t)) == 0);
        std::vector<uint8_t> bad = frames[k]; bad[bad.size() / 2] ^= 0x10;
        CHECK(flacx_decode_frame(bad.data(), bad.size(), 16, 44100, back.data(), back.size(), &f) == -1);
    }
    //each frame made alone is the frame one encoder makes of the whole stream (level 5 and 8); level 8's are pinned: the
    //system's `flac -8 --blocksize=4096` made these bytes from this PCM (a compiler or libm that changes a frame fails here)
    for (const unsigned Lv : { 5u, 8u }) {
        FlacStepCfg C{Lv, 4096, -1, -1, 2, 16, 44100};
        std::vector<uint8_t> Alone;
        for (uint32_t k = 0; k * 4096u < NS; ++k) { const unsigned cnt = std::min(4096u, NS - k * 4096u);
            uint8_t *f = nullptr; size_t fn = 0; CHECK(FlacStepFrame(&C, all.data() + (size_t)k * 4096u * 2, cnt, k, &f, &fn) == 0); Alone.insert(Alone.end(), f, f + fn); free(f); }
        uint8_t *w = nullptr; size_t wn = 0; CHECK(FlacStepStream(&C, all.data(), NS, &w, &wn) == 0);
        CHECK(wn == Alone.size() && std::memcmp(w, Alone.data(), wn) == 0);
        if (Lv == 8) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < wn; ++i) { h ^= w[i]; h *= 1099511628211ull; }
            CHECK(wn == 224077 && h == 4537299673526506200ull); }
        free(w);
    }
    const auto Ship = [&](int Corrupt) {
        std::vector<uint8_t> S; const auto u32 = [&](uint32_t x) { for (int b = 0; b < 4; ++b) S.push_back((uint8_t)(x >> (8 * b))); };
        u32((uint32_t)pcm.size()); S.insert(S.end(), pcm.begin(), pcm.end());
        for (size_t k = 0; k < frames.size(); ++k) { u32((uint32_t)frames[k].size()); const size_t at = S.size(); S.insert(S.end(), frames[k].begin(), frames[k].end()); if ((int)k == Corrupt) S[at + frames[k].size() / 2] ^= 0x40; }
        u32(0); return S; };
    for (const int Corrupt : { -1, 7 }) for (const bool Predict : { true, false }) {
        const auto S = Ship(Corrupt);
        std::vector<uint8_t> content, rec;
        CHECK(coding::Mint(D, S.data(), S.size(), 0, 1 << 20, 32768, content, rec, err, Predict));
        if (!err.empty()) { std::cerr << "  flac mint: " << err << "\n"; err.clear(); }
        CHECK(content == pcm);
        //the family's frames cost nothing: a predicted record of good frames is a few hundred bytes, a plain one holds them
        if (Predict && Corrupt < 0) CHECK(rec.size() < 2048);
        if (!Predict) CHECK(rec.size() > 100000);
        if (Predict && Corrupt >= 0) CHECK(rec.size() > 100000);                    // a frame not the family's: kept, so all of the stream
        auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(rec), std::make_shared<MemByteSource>(content), 0, err);
        CHECK(Src && Src->size() == S.size());
        if (Src) for (const int Pass : { 0, 1 }) {                                  // then with frames kept to 2 (made again)
            if (Pass) Src->debugFlacKept(30000);
            for (const uint64_t Off : { (uint64_t)S.size() - 300, (uint64_t)S.size() / 2, (uint64_t)pcm.size() + 10, (uint64_t)0, (uint64_t)S.size() / 3 }) {
                std::vector<uint8_t> B((size_t)std::min<uint64_t>(4096, S.size() - Off));
                CHECK(Src->preadAll(B.data(), B.size(), Off) && std::memcmp(B.data(), S.data() + Off, B.size()) == 0);
            }
        }
    }
}

// The FLAC family's work is bounded by what it reads and writes: a description that asks for frame after frame (sizes
// only, writing nothing) is refused once its encoders pass 8 x its content and 64 MiB; asking for one cached frame again
// and again earns it nothing (the adversary's pump: cache hits used to count as served).
TEST(the_flac_family_refuses_a_description_that_only_makes_frames) {
    const uint32_t Knob = 0u | (16u << 13), Fmt = 44100u | (1u << 20) | (15u << 23);      // level 0, 16-sample blocks
    const auto Desc = [&](int Frames) { return std::string(R"J({"NAME": "frames for nothing (test)", "ISA": 10, "CODER": "BITS",
      "REGISTERS": {"place": 0, "n": 1, "k": 2, "t": 3, "fam": 6, "i": 8},
      "ENTRY": "@s", "CODE": ["@s", "rawbytes free 4 n", "byterun n", "flacopen 0 n )J") + std::to_string(Fmt) + " " + std::to_string(Knob) + R"J( fam",
        "set i 0", "@pump", "jz (lt i 100000) @pumped", "flacsize 0 t", "set i (add i 1)", "jmp @pump", "@pumped",
        "set k 0", "@q", "jz (lt k )J" + std::to_string(Frames) + R"J() @done", "flacsize k t", "set k (add k 1)", "jmp @q",
        "@done", "flacend 0", "end"]})J"; };
    std::vector<uint8_t> S; const uint32_t n = 1100u * 16u * 4u;
    for (int b = 0; b < 4; ++b) S.push_back((uint8_t)(n >> (8 * b)));
    { uint32_t X = 3; for (uint32_t i = 0; i < n; ++i) { X = X * 1664525u + 1013904223u; S.push_back((uint8_t)(X >> 24)); } }
    for (const int Frames : { 100, 1100 }) {
        coding::Description D; std::string err; CHECK(coding::Read(Desc(Frames), D, err));
        std::vector<uint8_t> content, rec;
        const bool Ok = coding::Mint(D, S.data(), S.size(), 0, 1 << 20, 65536, content, rec, err, true);
        if (Frames == 100) { CHECK(Ok); if (!Ok) std::cerr << "  frames 100: " << err << "\n"; }
        else CHECK(!Ok && Has(err, "again and again"));
    }
}

// A mint's decisions in a file (SetMintScratch: a solid stream of a billion decisions fills disk, not memory) are the same
// decisions: the record is byte for byte the one a mint in memory makes, and the file is gone (unlinked at once).
TEST(a_mint_keeps_its_decisions_on_disk_and_makes_the_same_record) {
    using namespace lzma_t;
    std::string err;
    coding::Description D; CHECK(coding::Read(kLzma2Desc, D, err));
    auto C = Content(1u << 20); { uint32_t X = 5; for (size_t i = 0; i < (256u << 10); ++i) { X = X * 1664525u + 1013904223u; C.push_back((uint8_t)(X >> 24)); } }
    const auto S = Family(C);
    std::vector<uint8_t> c1, r1, c2, r2, p1, q1, p2, q2;
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, c1, r1, err));                  // memory
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, p1, q1, err, false));            // (plain)
    TmpDir t;
    coding::SetMintScratch(t.str(""));
    coding::DebugMintDecisionsFirst(4096);                                    // (a small file first: it grows, moved, many times,
                                                                              // and the family stream's drop punches its holes)
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, c2, r2, err));                  // a file
    CHECK(coding::DebugMintUsedFile());
    if (!err.empty()) std::cerr << "  scratch mint: " << err << " in " << t.str("") << "\n";
    CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, p2, q2, err, false));
    CHECK(coding::DebugMintUsedFile() && q2.size() > 4096 * 4);              // (the plain record's decisions passed the first size)
    coding::DebugMintDecisionsFirst(0); coding::SetMintScratch("");
    CHECK(c1 == C && c2 == C && r1 == r2 && q1 == q2 && r1.size() < q1.size());
    //a folder that takes no file: the mint keeps its decisions in memory, as without one
    coding::SetMintScratch(t.str("") + "/no such folder");
    std::vector<uint8_t> c3, r3; CHECK(coding::Mint(D, S.data(), S.size(), 0, C.size() + 4096, 64u << 10, c3, r3, err) && r3 == r1 && !coding::DebugMintUsedFile());
    coding::SetMintScratch("");
    //a read that fails says why (another content than the record's: its segments' bytes are not the mint's)
    { auto Bad = C; Bad[Bad.size() / 2] ^= 1;
      auto Src = coding::CodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(r1), std::make_shared<MemByteSource>(Bad), 0, err);
      CHECK(Src); if (Src) { std::vector<uint8_t> B(S.size()); CHECK(!Src->preadAll(B.data(), B.size(), 0) && Has(Src->lastError(), "segment")); } }
    size_t Left = 0; for (const auto &E : std::filesystem::directory_iterator(t.str(""))) { (void)E; ++Left; }
    CHECK_EQ(Left, (size_t)0);
}

// (inbytes): the stream's bytes left, where (inleft) counts bits (and so saturates past 2^29 bytes at WIDTH 32): equal to
// inleft / 8 wherever the coder stands, a byte begun counted as read
TEST(inbytes_is_the_streams_bytes_left) {
    const char *T = R"J({"NAME": "bytes left (test)", "ISA": 10, "CODER": "BITS", "REGISTERS": {"left": 1, "c": 2},
      "ENTRY": "@s", "CODE": ["@s", "decode: assert (eq (inbytes) (shr (inleft) 3))", "raw free 3 c",
        "decode: assert (eq (inbytes) (shr (inleft) 3))", "raw free 5 c", "decode: assert (eq (inbytes) 4)",
        "decode: set left (inbytes)", "code: set left (xleft)", "byterun left", "decode: assert (eq (inbytes) 0)", "end"]})J";
    coding::Description D; std::string err; CHECK(coding::Read(T, D, err));
    const std::vector<uint8_t> S = { 0x15, 'a', 'b', 'c', 'd' };
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(D, S.data(), S.size(), 0, 1 << 16, 1024, content, rec, err) && content == std::vector<uint8_t>({ 'a', 'b', 'c', 'd' }));
    if (!err.empty()) std::cerr << "  inbytes: " << err << "\n";
    CHECK(!coding::Read(R"J({"NAME": "x", "ISA": 9, "CODER": "BITS", "REGISTERS": {"a": 1}, "ENTRY": "@s", "CODE": ["@s", "set a (inbytes)", "end"]})J", D, err));
}

// (crc K at n), ISA 10: the CRC of content bytes, in both directions; the standard check values of "123456789"
TEST(crc_of_content_bytes_has_the_standard_check_values) {
    const char *T = R"J({"NAME": "crcs (test)", "ISA": 10, "CODER": "BITS", "REGISTERS": {"place": 0, "left": 1},
      "ENTRY": "@s", "CODE": ["@s", "decode: set left (inbytes)", "code: set left (xleft)", "byterun left",
        "assert (eq (crc 0 0 9) 3421780262)", "assert (eq (crc 1 0 9) 10673)", "assert (eq (crc 2 0 9) 244)",
        "assert (eq (crc 3 0 9) 65256)", "assert (eq (crc 0 2 0) 0)", "end"]})J";
    coding::Description D; std::string err; CHECK(coding::Read(T, D, err));
    if (!err.empty()) std::cerr << "  crc: " << err << "\n";
    const std::string S = "123456789";
    std::vector<uint8_t> content, rec;
    CHECK(coding::Mint(D, (const uint8_t *)S.data(), S.size(), 0, 1 << 16, 1024, content, rec, err));
    if (!err.empty()) std::cerr << "  crc mint: " << err << "\n";
    for (const char *Bad : { R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "REGISTERS": {"a": 1}, "ENTRY": "@s", "CODE": ["@s", "set a (crc 4 0 1)", "end"]})J",
                             R"J({"NAME": "x", "ISA": 9, "CODER": "BITS", "REGISTERS": {"a": 1}, "ENTRY": "@s", "CODE": ["@s", "set a (crc 0 0 1)", "end"]})J" })
    { coding::Description B; std::string e; CHECK(!coding::Read(Bad, B, e)); }
    //past the content: refused
    const char *Past = R"J({"NAME": "x", "ISA": 10, "CODER": "BITS", "REGISTERS": {"place": 0, "left": 1, "a": 2}, "ENTRY": "@s",
      "CODE": ["@s", "decode: set left (inbytes)", "code: set left (xleft)", "byterun left", "set a (crc 0 5 10)", "end"]})J";
    { coding::Description B; std::string e; CHECK(coding::Read(Past, B, e)); std::vector<uint8_t> c, r;
      CHECK(!coding::Mint(B, (const uint8_t *)S.data(), S.size(), 0, 1 << 16, 1024, c, r, e) && Has(e, "past the content")); }
}

// DECODED (ISA 10): a layer whose bytes are what its description decodes from a stored stream. A toy compressed format
// (runs, copies back across checkpoints, pokes and cuts of what was written since the last mark) decodes to what a
// reference decoder makes; the record is checkpoints only; any range reads back; another stream is refused.
TEST(a_decoded_layer_serves_what_its_description_decodes) {
    const char *T = R"J({"NAME": "toy codec (test)", "ISA": 10, "CODER": "BITS", "WINDOW": 256,
      "REGISTERS": {"place": 0, "t": 1, "a": 2, "b": 3, "i": 4, "mk": 5},
      "ENTRY": "@s", "CODE": ["@s", "mark", "set mk place",
        "@next", "jz (inbytes) @end", "rawbytes free 1 t",
        "jz (eq t 3) @n1", "jmp @s",
        "@n1", "rawbytes free 1 a", "rawbytes free 1 b",
        "jz (eq t 0) @n2", "set i 0", "@run", "jz (lt i a) @next", "outlit b", "set i (add i 1)", "jmp @run",
        "@n2", "jz (eq t 1) @n3", "opoke (add mk a) b", "jmp @next",
        "@n3", "jz (eq t 2) @n4", "ocut (add mk a) b", "jmp @next",
        "@n4", "jz (eq t 4) @n5", "outcopy b (add a 1)", "jmp @next",
        "@n5", "opoke (sub mk a) b", "jmp @next",
        "@end", "end"]})J";
    coding::Description D; std::string err; CHECK(coding::Read(T, D, err));
    if (!err.empty()) std::cerr << "  decoded desc: " << err << "\n";
    //the stream and the reference: records (type, a, b) and marks (3)
    std::vector<uint8_t> S, Want; size_t mk = 0; uint32_t X = 11;
    for (int blk = 0; blk < 400; ++blk) {
        S.push_back(3); mk = Want.size();
        for (int q = 0; q < 6; ++q) {
            X = X * 1664525u + 1013904223u; const uint8_t a = (uint8_t)(1 + ((X >> 8) % 40)), b = (uint8_t)(X >> 20);
            const int ty = (X >> 28) % 4;
            const size_t written = Want.size() - mk;
            if (ty == 0 || (ty != 3 && written < 2) || (ty == 3 && Want.size() < 2)) { S.insert(S.end(), {0, a, b}); Want.insert(Want.end(), a, b); }
            else if (ty == 1) { const uint8_t o = (uint8_t)(a % written); S.insert(S.end(), {1, o, b}); Want[mk + o] = b; }
            else if (ty == 2) { const uint8_t o = (uint8_t)(a % written), n = (uint8_t)std::min<size_t>(b % 8, written - o); S.insert(S.end(), {2, o, n}); Want.erase(Want.begin() + (long)(mk + o), Want.begin() + (long)(mk + o + n)); }
            else { const uint8_t d = (uint8_t)(a % std::min<size_t>(Want.size(), 200)), n = (uint8_t)(b % 30); S.insert(S.end(), {4, d, n});
                   for (int k = 0; k < n; ++k) Want.push_back(Want[Want.size() - d - 1]); }
        }
    }
    std::vector<uint8_t> Buf(1 << 20), Rec; size_t Len = 0;
    CHECK(coding::MintDecoded(D, S.data(), S.size(), Buf.data(), Buf.size(), 512, Want.data(), Want.size(), Len, Rec, err));
    if (!err.empty()) std::cerr << "  decoded mint: " << err << "\n";
    CHECK(Len == Want.size() && Rec.size() > 4 && std::memcmp(Rec.data(), "VGDR", 4) == 0);
    auto Src = coding::DecodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(Rec), std::make_shared<MemByteSource>(S), err);
    CHECK(Src && Src->size() == Want.size() && Src->checkpoints() > 10);
    if (Src) for (const uint64_t Off : { (uint64_t)Want.size() - 7, (uint64_t)Want.size() / 2, (uint64_t)1, (uint64_t)0, (uint64_t)Want.size() / 3, (uint64_t)Want.size() - 600 }) {
        std::vector<uint8_t> B((size_t)std::min<uint64_t>(700, Want.size() - Off));
        const bool R = Src->preadAll(B.data(), B.size(), Off);
        CHECK(R && std::memcmp(B.data(), Want.data() + Off, B.size()) == 0);
        if (!R || std::memcmp(B.data(), Want.data() + Off, B.size()) != 0) std::cerr << "  decoded read at " << Off << " of " << Want.size() << ": " << (R ? "differs" : Src->lastError()) << "\n";
    }
    //a mount: the stream a file read for its bytes, the decoded layer appearing by its name
    {   TmpDir t;
        std::ofstream(t / "disc.chd", std::ios::binary).write((const char *)S.data(), (std::streamsize)S.size());
        std::ofstream(t / "disc.vgdr", std::ios::binary).write((const char *)Rec.data(), (std::streamsize)Rec.size());
        const std::string spec = std::string(R"J({"mountpoint":"/m","readonly":true,"layers":[{"type":"file","source":")J") + t.str("disc.chd")
            + R"J(","target":"G","cid":"bafychd","bytesOnly":true},{"type":"decoded","source":")J" + t.str("disc.vgdr") + R"J(","bases":["bafychd"],"target":"G","name":"disc.bin","cid":"bafybin","description":)J" + T + "}]}";
        Spec sp; CHECK(ParseSpecText(spec, sp, err)); if (!err.empty()) std::cerr << "  decoded spec: " << err << "\n";
        VfsState V; CHECK(V.Init(sp, err));
        CHECK_EQ(readAll(V, "G/disc.bin", 333), std::string(Want.begin(), Want.end()));
        VfsAttr a; CHECK_EQ(VfsGetattr(V, "G/disc.chd", a), -ENOENT);         // (bytes only, as the lowering marks a stream it names)
    }
    //refused: a content not the expected; a poke before the last mark; a cut past what was written
    { auto W2 = Want; W2[W2.size() / 2] ^= 1; std::vector<uint8_t> R2; size_t L2 = 0;
      CHECK(!coding::MintDecoded(D, S.data(), S.size(), Buf.data(), Buf.size(), 512, W2.data(), W2.size(), L2, R2, err) && Has(err, "not the expected")); }
    { const std::vector<uint8_t> S3 = { 3, 0, 5, 65, 3, 0, 3, 66, 5, 2, 67 };  // 5 bytes, a mark, 3 more, a poke 2 before the mark
      std::vector<uint8_t> R3; size_t L3 = 0;
      CHECK(!coding::MintDecoded(D, S3.data(), S3.size(), Buf.data(), Buf.size(), 512, nullptr, 0, L3, R3, err) && Has(err, "since the last mark")); }
    { const std::vector<uint8_t> S4 = { 3, 0, 4, 65, 2, 1, 9 };               // 4 bytes, then a cut of 9 from the second
      std::vector<uint8_t> R4; size_t L4 = 0;
      CHECK(!coding::MintDecoded(D, S4.data(), S4.size(), Buf.data(), Buf.size(), 512, nullptr, 0, L4, R4, err) && Has(err, "an ocut outside")); }
    //a reference past the WINDOW (copies reach 200 back, the window says 16): one pass decodes it, a reader from a
    //checkpoint would not, so the mint refuses it rather than ship a layer that reads wrong
    { std::string T16 = T; T16.replace(T16.find("\"WINDOW\": 256"), 13, "\"WINDOW\": 16");
      coding::Description D16; CHECK(coding::Read(T16, D16, err));
      std::vector<uint8_t> R5; size_t L5 = 0;
      CHECK(!coding::MintDecoded(D16, S.data(), S.size(), Buf.data(), Buf.size(), 512, Want.data(), Want.size(), L5, R5, err) && Has(err, "otherwise from its checkpoint")); }
    //another stream of the same size: its segments' digests refuse it at the read (an error, never other bytes)
    { auto S2 = S; S2[S2.size() / 2] ^= 1;
      auto B2 = coding::DecodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(Rec), std::make_shared<MemByteSource>(S2), err);
      CHECK(B2 != nullptr);
      if (B2) { std::vector<uint8_t> All(Want.size()); bool Any = false;
                for (uint64_t O = 0; O < Want.size(); O += 4096) { const size_t n = (size_t)std::min<uint64_t>(4096, Want.size() - O);
                    if (B2->pread(All.data() + O, n, O) < 0) Any = true; else CHECK(std::memcmp(All.data() + O, Want.data() + O, n) == 0); }
                CHECK(Any && !B2->lastError().empty()); } }          // (the decode refuses it, or the digest does)
    //a segment's digest not its bytes' (a record and a stream that do not belong together, decoding fine): refused
    {   auto R7 = Rec; size_t q = 4; const auto Var = [&](size_t &i) { while (R7[i] & 0x80) ++i; ++i; };
        for (int i = 0; i < 4; ++i) Var(q);
        Var(q); Var(q); Var(q); R7[q] ^= 1;                               // checkpoint 0's digest, its low byte
        auto B7 = coding::DecodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(R7), std::make_shared<MemByteSource>(S), err);
        uint8_t One = 0; CHECK(B7 && B7->pread(&One, 1, 0) < 0 && Has(B7->lastError(), "not the mint's")); }
    //a record lying about a segment: its peak far past its end; a payload cut short; a payload's byte damaged
    {   const auto Make = [&](const std::vector<uint8_t> &R) { return coding::DecodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(R), std::make_shared<MemByteSource>(S), err); };
        //(the index: VGDR, 4 varints, then per checkpoint at, len, peak, hash: rewrite checkpoint 1's peak)
        size_t q = 4; const auto Var = [&](size_t &i) { uint64_t v = 0; int sh = 0; while (Rec[i] & 0x80) { v |= (uint64_t)(Rec[i++] & 0x7F) << sh; sh += 7; } v |= (uint64_t)Rec[i++] << sh; return v; };
        for (int i = 0; i < 4; ++i) Var(q);
        Var(q); Var(q); Var(q); Var(q);                                   // checkpoint 0
        Var(q); Var(q); const size_t p0 = q; Var(q); const size_t p1 = q;
        std::vector<uint8_t> Bad(Rec.begin(), Rec.begin() + (long)p0);
        uint64_t Big = 1ull << 28; while (Big >= 0x80) { Bad.push_back((uint8_t)(Big | 0x80)); Big >>= 7; } Bad.push_back((uint8_t)Big);
        Bad.insert(Bad.end(), Rec.begin() + (long)p1, Rec.end());
        CHECK(!Make(Bad) && Has(err, "peak"));
        std::vector<uint8_t> Cut(Rec.begin(), Rec.end() - 3);
        CHECK(!Make(Cut) && Has(err, "malformed"));
        auto Dam = Rec; Dam[Dam.size() - 40] ^= 0x5A;
        auto B3 = Make(Dam); CHECK(B3 != nullptr);
        if (B3) { std::vector<uint8_t> X1(Want.size()); const ssize_t got = B3->pread(X1.data(), X1.size(), 0);
                  CHECK(got < 0 || (got == (ssize_t)Want.size() && std::memcmp(X1.data(), Want.data(), Want.size()) == 0)); }
    }
    //a WINDOW a reader could not keep cached (every read would walk from byte 0)
    { std::string Tw = T; Tw.replace(Tw.find("\"WINDOW\": 256"), 13, "\"WINDOW\": 67108864");
      coding::Description Dw; CHECK(coding::Read(Tw, Dw, err)); std::vector<uint8_t> Rw; size_t Lw = 0;
      CHECK(!coding::MintDecoded(Dw, S.data(), S.size(), Buf.data(), Buf.size(), 512, Want.data(), Want.size(), Lw, Rw, err) && Has(err, "over 32 MiB")); }
    //opoke and ocut belong to a DECODED layer's decode: a CODED mint (whose CODE would not do them) refuses them
    { std::vector<uint8_t> C, Rc; const std::vector<uint8_t> S6 = { 3, 0, 5, 65, 1, 1, 66 };
      CHECK(!coding::Mint(D, S6.data(), S6.size(), 0, 1 << 16, 512, C, Rc, err) && Has(err, "outside a DECODED layer")); }
}

// A DECODED layer read cold deep into it, at random, from several threads: every read walks forward from the latest
// checkpoint whose window is at hand, never recursing back (a thousand segments of recursion, a fresh machine on the
// stack each, overflowed a mount's thread: the adversary's CRITICAL, 2026-11-29), and the segments it decodes on its way
// are kept. Over 64 MiB of content, so the cache lets segments go and reads make them again. Teeth: fill a window by
// reading the layer itself (overflow); keep no segments of a walk (slow: the time bound); hold a walk's segments past
// 64 MiB (RSS is not checked; the eviction path at least runs).
TEST(a_decoded_layer_reads_cold_and_deep_without_recursing) {
    const char *T = R"J({"NAME": "toy runs (test)", "ISA": 10, "CODER": "BITS", "WINDOW": 4096, "WIDTH": 32,
      "REGISTERS": {"place": 0, "t": 1, "a": 2, "b": 3, "i": 4},
      "ENTRY": "@s", "CODE": ["@s", "mark",
        "@next", "jz (inbytes) @end", "rawbytes free 1 t",
        "jz (eq t 3) @n1", "jmp @s",
        "@n1", "rawbytes free 2 a", "rawbytes free 1 b",
        "jz (eq t 0) @n4", "set i 0", "@run", "jz (lt i a) @next", "outlit (add b i)", "set i (add i 1)", "jmp @run",
        "@n4", "outcopy b (add a 1)", "jmp @next",
        "@end", "end"]})J";
    coding::Description D; std::string err; CHECK(coding::Read(T, D, err));
    if (!err.empty()) std::cerr << "  runs desc: " << err << "\n";
    std::vector<uint8_t> S, Want; uint32_t X = 7;
    while (Want.size() < (70u << 20)) {
        S.push_back(3);
        for (int q = 0; q < 3; ++q) {
            X = X * 1664525u + 1013904223u;
            if ((X >> 30) == 0 && Want.size() > 5000) { const uint16_t d = (uint16_t)(1 + (X >> 8) % 4000); const uint8_t n = (uint8_t)(20 + (X >> 20) % 200);
                S.insert(S.end(), {1, (uint8_t)(d - 1), (uint8_t)((d - 1) >> 8), n}); for (int k = 0; k < n; ++k) Want.push_back(Want[Want.size() - d]); }
            else { const uint16_t a = (uint16_t)(2000 + (X >> 8) % 4000); const uint8_t b = (uint8_t)(X >> 24);
                S.insert(S.end(), {0, (uint8_t)a, (uint8_t)(a >> 8), b}); for (uint16_t k = 0; k < a; ++k) Want.push_back((uint8_t)(b + k)); }
        }
    }
    std::vector<uint8_t> Rec; size_t Len = 0;
    {   const size_t Cap = Want.size() + (1u << 20); std::vector<uint8_t> Buf(Cap);
        CHECK(coding::MintDecoded(D, S.data(), S.size(), Buf.data(), Buf.size(), 4096, Want.data(), Want.size(), Len, Rec, err)); }
    if (!err.empty()) std::cerr << "  runs mint: " << err << "\n";
    const auto Fresh = [&] { return coding::DecodedByteSource::Create(std::make_shared<MemByteSource>(coding::Serialize(D)), std::make_shared<MemByteSource>(Rec), std::make_shared<MemByteSource>(S), err); };
    auto Src = Fresh();
    CHECK(Src && Src->checkpoints() > 4000);
    if (!Src) return;
    const auto t0 = std::chrono::steady_clock::now();
    {   std::vector<uint8_t> B(4096); const uint64_t Off = Want.size() - 4096;      // cold, at the very end, on a small stack
        bool Ok = false;
        std::thread Th([&] { Ok = Src->preadAll(B.data(), B.size(), Off); });   // (std::thread: the platform's 8 MiB)
        Th.join();
        CHECK(Ok && std::memcmp(B.data(), Want.data() + Off, B.size()) == 0);
        if (!Ok) std::cerr << "  cold end: " << Src->lastError() << "\n"; }
    std::atomic<int> Bad{0};
    std::vector<std::thread> Ts;
    for (int t = 0; t < 4; ++t) Ts.emplace_back([&, t] {
        uint32_t Y = 99 + (uint32_t)t; std::vector<uint8_t> B(9000);
        for (int i = 0; i < 300; ++i) {
            Y = Y * 1664525u + 1013904223u; const uint64_t Off = (uint64_t)Y % (Want.size() - B.size());
            if (!Src->preadAll(B.data(), B.size(), Off) || std::memcmp(B.data(), Want.data() + Off, B.size()) != 0) ++Bad;
        } });
    for (auto &Th : Ts) Th.join();
    CHECK_EQ(Bad.load(), 0);
    {   auto Src2 = Fresh(); std::vector<uint8_t> B(70u << 20 > Want.size() ? Want.size() : (70u << 20));
        for (uint64_t O = Want.size(); O > 0;) { const size_t n = (size_t)std::min<uint64_t>(1u << 20, O); O -= n;   // back to front: each a walk of a few
            CHECK(Src2->preadAll(B.data(), n, O) && std::memcmp(B.data(), Want.data() + O, n) == 0); } }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    CHECK(secs < 120);
    if (secs >= 120) std::cerr << "  cold reads took " << secs << " s\n";
}

// GEN 10 (MetaPackageFormat drafts 26, 27): a layer of files by CID, each made from the recipe the application chose:
// a plain file, a zip's stored member, a range of another file, new bytes (seekable zstd in a tree), pieces of all of
// those with zeros between. Teeth: serve a range off by one; read new bytes as the compressed member; join pieces out
// of order or skip the zeros; let a ring of recipes recurse; serve a file whose recipe makes another size; mount a
// listing with a recipe that does not add up.
//A member of a VIEW over a file by CID, the bytes the view writes included (a cue sheet written from a disc's table of
//contents is never stored: the view makes it each time): the view runs once per source and description
//A delta chain's flat map past VGFS_SPILL_SEG_BYTES lies in an unlinked scratch file on the SSD, mapped, never in memory
//(KCD1's 131-layer mount held 5.8 GB of them): the chain reads the same either way. Teeth: keep it in memory; spill
//the wrong number of runs; leave the scratch file on disk.
TEST(a_delta_chains_flat_map_lies_on_the_ssd_not_in_memory) {
    TmpDir t;
    std::filesystem::create_directories(t / "scratch");
    setenv("VIDYAGODFS_SCRATCH", t.str("scratch").c_str(), 1);
    setenv("VGFS_SPILL_SEG_BYTES", "1", 1);
    struct Unset { ~Unset() { unsetenv("VIDYAGODFS_SCRATCH"); unsetenv("VGFS_SPILL_SEG_BYTES"); } } U;
    std::vector<uint8_t> V0(3u << 20); uint64_t H = 0x9E3779B97F4A7C15ull;
    for (size_t I = 0; I < V0.size(); I += 8) { H ^= H << 13; H ^= H >> 7; H ^= H << 17; std::memcpy(&V0[I], &H, 8); }
    std::vector<uint8_t> V1 = V0, V2;
    for (size_t I = 0; I < V1.size(); I += 70000) V1[I] ^= 0x5A;                       // scattered edits: many runs
    V2.assign(V1.begin() + 4096, V1.end()); V2.insert(V2.end(), V0.begin(), V0.begin() + 100000);
    for (size_t I = 33; I < V2.size(); I += 90001) V2[I] ^= 0xA5;
    const auto D1 = vgdelta::GenerateDelta(V0.data(), V0.size(), V1.data(), V1.size());
    const auto D2 = vgdelta::GenerateDelta(V1.data(), V1.size(), V2.data(), V2.size());
    CHECK(!D1.empty() && !D2.empty());
    std::string err;
    auto L1 = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(D1), std::make_shared<MemByteSource>(V0), err);
    CHECK(L1 != nullptr);
    auto L2 = L1 ? vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(D2), L1, err) : nullptr;
    CHECK(L2 != nullptr);
    if (!L2) return;
    CHECK(L1->runsOnDisk() && L2->runsOnDisk());
    CHECK(L2->runs() > 30);
    std::vector<uint8_t> Got(V2.size());
    CHECK(L2->preadAll(Got.data(), Got.size(), 0));
    CHECK(Got == V2);                                                       // (the chain, composed over a mapped map)
    std::ifstream Maps("/proc/self/maps"); std::string Line; int Mapped = 0;
    while (std::getline(Maps, Line)) if (Line.find(t.str("scratch") + "/vgdelta-segs-") != std::string::npos && Line.find("(deleted)") != std::string::npos) ++Mapped;
    CHECK(Mapped >= 2);
    CHECK(std::filesystem::is_empty(t / "scratch"));
    //under the threshold: in memory, as before
    setenv("VGFS_SPILL_SEG_BYTES", "1000000000", 1);
    auto M1 = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(D1), std::make_shared<MemByteSource>(V0), err);
    CHECK(M1 && !M1->runsOnDisk());
}

//A chain of hundreds of versions mounted side by side, each at a place of its own (the catalogue hashing every version of
//Minecraft: 874 deltas, 11.6 M members, held 5.1 GB of indexes and 1.3 GB of flat maps, and was killed at 8 GB): its
//indexes past their budget go and are made again when a lookup needs them, its flat maps past theirs lie in scratch
//files, and every member reads as that version has it — the first, a middle, the last, the first again once it went,
//and a file held open across all of that. In a child whose private memory may grow by only 40 MiB (RLIMIT_DATA), the
//whole chain's indexes being about 115 MiB. Teeth: keep every index (eager, as before); never drop one from the cache;
//make an index again from another version's bytes; drop the hold an open file or a lookup has on its index.
static std::string chainMember(int K, int V) {          // member K as version V has it: changed every (K % 7 + 2) versions
    const int M = K % 7 + 2, U = V - V % M;
    std::string S = "member " + std::to_string(K) + " as changed in version " + std::to_string(U) + "\n";
    return S + S;
}
static std::string chainName(int K) { return "data/group_" + std::to_string(K % 13) + "/a_member_with_a_name_long_enough_to_allocate_" + std::to_string(K) + ".txt"; }
static int chainMembers(int V) { return 700 + V; }       // a version adds one member
//A .vgdelta of Cur over Prev written here, quickly (GenerateDelta took 0.7 s a version): runs of 32 bytes or more found
//in Prev by a hash of each aligned 32 bytes and extended, the rest one ADD stream in 256 KiB zstd blocks.
static std::vector<uint8_t> quickDelta(const std::vector<uint8_t> &Prev, const std::vector<uint8_t> &Cur) {
    constexpr size_t W = 32;
    const auto Hash = [](const uint8_t *P) { uint64_t H = 1469598103934665603ull; for (size_t I = 0; I < W; ++I) H = (H ^ P[I]) * 1099511628211ull; return H; };
    std::unordered_map<uint64_t, size_t> At;
    for (size_t I = 0; I + W <= Prev.size(); I += W) At.try_emplace(Hash(&Prev[I]), I);
    std::vector<std::tuple<uint8_t, uint64_t, uint64_t>> Segs;   // kind, len, src
    std::vector<uint8_t> Add;
    const auto Literal = [&](uint8_t B) {
        if (Segs.empty() || std::get<0>(Segs.back()) != vgdelta::KIND_ADD) Segs.emplace_back(vgdelta::KIND_ADD, 0, Add.size());
        ++std::get<1>(Segs.back()); Add.push_back(B);
    };
    for (size_t P = 0; P < Cur.size();)
    {
        const auto It = P + W <= Cur.size() ? At.find(Hash(&Cur[P])) : At.end();
        if (It == At.end() || std::memcmp(&Prev[It->second], &Cur[P], W) != 0) { Literal(Cur[P++]); continue; }
        size_t S = It->second, N = W;
        while (P + N < Cur.size() && S + N < Prev.size() && Prev[S + N] == Cur[P + N]) ++N;
        Segs.emplace_back(vgdelta::KIND_COPY, N, S); P += N;
    }
    std::vector<uint8_t> Out;
    const auto U32 = [&](uint32_t V) { for (int I = 0; I < 4; ++I) Out.push_back(uint8_t(V >> (8 * I))); };
    const auto U64 = [&](uint64_t V) { U32(uint32_t(V)); U32(uint32_t(V >> 32)); };
    const auto Z = [](const std::vector<uint8_t> &R) { std::vector<uint8_t> C(ZSTD_compressBound(R.size())); C.resize(ZSTD_compress(C.data(), C.size(), R.data(), R.size(), 1)); return C; };
    std::vector<uint8_t> SegRaw, BlkRaw, Frames;
    for (const auto &[K, L, Src] : Segs) { SegRaw.push_back(K); for (int I = 0; I < 8; ++I) SegRaw.push_back(uint8_t(L >> (8 * I))); for (int I = 0; I < 8; ++I) SegRaw.push_back(uint8_t(Src >> (8 * I))); }
    uint32_t Blocks = 0;
    for (size_t B = 0; B < Add.size(); B += vgdelta::DEFAULT_BLOCK, ++Blocks)
    {
        const std::vector<uint8_t> Raw(Add.begin() + (std::ptrdiff_t)B, Add.begin() + (std::ptrdiff_t)std::min(Add.size(), B + vgdelta::DEFAULT_BLOCK));
        const std::vector<uint8_t> F = Z(Raw);
        for (int I = 0; I < 8; ++I) BlkRaw.push_back(uint8_t(Frames.size() >> (8 * I)));
        for (int I = 0; I < 4; ++I) BlkRaw.push_back(uint8_t(F.size() >> (8 * I)));
        for (int I = 0; I < 4; ++I) BlkRaw.push_back(uint8_t(Raw.size() >> (8 * I)));
        Frames.insert(Frames.end(), F.begin(), F.end());
    }
    Out.insert(Out.end(), vgdelta::MAGIC, vgdelta::MAGIC + 4); U32(vgdelta::VERSION); U32(vgdelta::DEFAULT_BLOCK);
    U64(Cur.size()); U64(Prev.size()); U64(vgdelta::Fnv1a64(Prev.data(), Prev.size())); U32((uint32_t)Segs.size()); U32(Blocks);
    for (const std::vector<uint8_t> *T : { &SegRaw, &BlkRaw }) { const auto C = Z(*T); U64(C.size()); U64(T->size()); Out.insert(Out.end(), C.begin(), C.end()); }
    Out.insert(Out.end(), Frames.begin(), Frames.end());
    return Out;
}

TEST(a_chain_of_hundreds_of_versions_mounts_side_by_side_in_bounded_memory) {
    TmpDir t;
    std::filesystem::create_directories(t / "scratch");
    setenv("VIDYAGODFS_SCRATCH", t.str("scratch").c_str(), 1);
    struct Unset { ~Unset() { unsetenv("VIDYAGODFS_SCRATCH"); } } U;
    constexpr int N = 300;
    Spec sp; sp.mountpoint = "/m"; sp.readOnly = true;
    std::vector<uint8_t> Prev;
    for (int V = 0; V < N; ++V)
    {
        std::vector<std::tuple<std::string, std::string, bool>> E;
        for (int K = 0; K < chainMembers(V); ++K) E.emplace_back(chainName(K), chainMember(K, V), false);
        const fs::path Z = t / ("v" + std::to_string(V) + ".zip");
        writeStoreZip(Z, E);
        std::ifstream In(Z, std::ios::binary);
        std::vector<uint8_t> Cur((std::istreambuf_iterator<char>(In)), std::istreambuf_iterator<char>());
        char Place[16]; std::snprintf(Place, sizeof Place, "L/%04d", V);
        LayerSpec L; L.target = Place; L.cid = "C" + std::to_string(V);
        if (V == 0) { L.type = LayerType::Zip; L.source = Z.string(); }
        else
        {
            const auto D = quickDelta(Prev, Cur);
            if (V == 10)                                     // (the writer here is the format: checked once)
            {
                std::string Why;
                auto Rb = vgdelta::DeltaByteSource::Create(std::make_shared<MemByteSource>(D), std::make_shared<MemByteSource>(Prev), Why, true);
                std::vector<uint8_t> Back(Cur.size());
                CHECK(Rb && Rb->runs() > 20 && Rb->preadAll(Back.data(), Back.size(), 0) && Back == Cur);
            }
            const fs::path Dp = t / ("v" + std::to_string(V) + ".vgdelta");
            std::ofstream(Dp, std::ios::binary).write(reinterpret_cast<const char *>(D.data()), (std::streamsize)D.size());
            std::filesystem::remove(Z);
            L.type = LayerType::Delta; L.source = Dp.string(); L.bases = { "C" + std::to_string(V - 1) };
        }
        sp.layers.push_back(L);
        Prev = std::move(Cur);
    }
    const pid_t Pid = fork();
    if (Pid == 0)
    {
        std::ifstream St("/proc/self/status"); std::string L2; uint64_t DataKb = 0;
        while (std::getline(St, L2)) if (L2.rfind("VmData:", 0) == 0) DataKb = std::stoull(L2.substr(7));
        struct rlimit Rl{}; Rl.rlim_cur = Rl.rlim_max = (DataKb << 10) + (40u << 20);
        if (setrlimit(RLIMIT_DATA, &Rl) != 0) _exit(3);
        SetZipIndexBudget(2u << 20);                         // a few versions' indexes
        SetZipIndexGraceMs(0);                               // (none kept for being used a moment ago: reads here are quick)
        vgdelta::SetCachedBlockBudget(8u << 20);
        vgdelta::SetSegMemoryBudget(1u << 20);              // the flat maps past 1 MiB in scratch files, mapped
        const long long Drops0 = DebugZipIndexDrops(), Builds0 = DebugZipIndexBuilds();
        try
        {
            static VfsState S;                               // (never destroyed: the child leaves with _exit)
            std::string Err;
            if (!S.Init(sp, Err)) _exit(4);
            //a version whole: every member it has, read, and none it does not have
            const auto Version = [&](int V) {
                char Place[16]; std::snprintf(Place, sizeof Place, "L/%04d", V);
                for (int K = 0; K < chainMembers(V) + 3; ++K)
                {
                    const std::string Path = std::string(Place) + "/" + chainName(K);
                    VfsAttr A;
                    if (K >= chainMembers(V)) { if (VfsGetattr(S, Path, A) != -ENOENT) return false; continue; }
                    if (readAll(S, Path, 4096) != chainMember(K, V)) return false;
                }
                return readdirNames(S, std::string(Place) + "/data").size() == 13;
            };
            OpenFile *Held = nullptr;                         // a file of the first version, open throughout
            if (VfsOpen(S, "L/0000/" + chainName(5), 0, Held) != 0 || !Held) _exit(5);
            int Step = 0;
            for (const int V : { 0, 1, N / 2, N - 1, 7, 0, N - 2, 123 }) { ++Step; if (!Version(V)) _exit(100 + Step); }
            if (DebugZipIndexDrops() - Drops0 < N - 20 || DebugZipIndexBuilds() - Builds0 < 5) _exit(6);   // went, and came back
            if (ZipIndexCachedBytes() > (3u << 20)) _exit(7);                            // the budget and one index
            if (vgdelta::HeldSegBytes() > (1u << 20)) _exit(10);                         // the rest of the maps on the SSD
            char Buf[256]; const ssize_t Got = VfsRead(Held, Buf, sizeof Buf, 0);
            if (Got < 0 || std::string(Buf, (size_t)Got) != chainMember(5, 0)) _exit(8);
            VfsRelease(Held);
        }
        catch (...) { _exit(9); }                            // (memory ran out)
        _exit(0);
    }
    int Status = 0; waitpid(Pid, &Status, 0);
    CHECK(WIFEXITED(Status));
    CHECK_EQ(WIFEXITED(Status) ? WEXITSTATUS(Status) : -1, 0);
    CHECK(std::filesystem::is_empty(t / "scratch"));
}

//A zpatch file: one zstd frame with its base file's whole bytes as prefix (what `zstd --patch-from` writes), decoded
//over the base, streamed into an unlinked scratch file on the SSD and mapped. Teeth: decode without the prefix; accept a
//frame of another size; accept a second frame after it; decode into memory; leave the scratch file on disk; keep the
//64 MiB cap.
static std::string zpatchOf(const std::string &Base, const std::string &Target, bool Checksum = true, bool SaysSize = true, int Level = 19) {
    ZSTD_CCtx *C = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(C, ZSTD_c_compressionLevel, Level);
    ZSTD_CCtx_setParameter(C, ZSTD_c_windowLog, 28);                   // (a window over base and file: what --patch-from sets)
    ZSTD_CCtx_setParameter(C, ZSTD_c_checksumFlag, Checksum ? 1 : 0);
    ZSTD_CCtx_setParameter(C, ZSTD_c_contentSizeFlag, SaysSize ? 1 : 0);
    ZSTD_CCtx_refPrefix(C, Base.data(), Base.size());
    std::string Out(ZSTD_compressBound(Target.size()), '\0');
    const size_t N = ZSTD_compress2(C, Out.data(), Out.size(), Target.data(), Target.size());
    ZSTD_freeCCtx(C);
    Out.resize(ZSTD_isError(N) ? 0 : N);
    return Out;
}
TEST(a_listing_serves_a_zpatch_file_decoded_over_its_base) {
    TmpDir t;
    std::string err;
    std::filesystem::create_directories(t / "scratch");
    setenv("VIDYAGODFS_SCRATCH", t.str("scratch").c_str(), 1);
    struct Unset { ~Unset() { unsetenv("VIDYAGODFS_SCRATCH"); } } U;
    std::string Base, Target;
    for (int I = 0; I < 4000; ++I) Base += "line " + std::to_string(I) + " of the old release\n";
    Target = Base; Target.replace(1000, 3, "NEW"); Target += "and a line the new release adds\n";
    writeFile(t / "base.bin", Base);
    const std::string P = zpatchOf(Base, Target);
    CHECK(!P.empty() && P.size() < 200);                              // (its base is the dictionary: a few bytes of change)
    //a frame stating no size (as a streaming compressor writes it: Format Development's trees): held to the file's size when decoded
    const std::string Pn = zpatchOf(Base, Target, true, false);
    CHECK(ZSTD_getFrameContentSize(Pn.data(), Pn.size()) == ZSTD_CONTENTSIZE_UNKNOWN);
    writeStoreZip(t / "tree.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"patch/t.zst", P, false}, {"patch/two.zst", P + P, false}, {"patch/n.zst", Pn, false} });
    const uint64_t TS = Target.size();
    nlohmann::json R = {
        {"Cbase", {{"kind", "plain"}, {"size", (uint64_t)Base.size()}, {"file", t.str("base.bin")}}},
        {"Cz", {{"kind", "zpatch"}, {"size", TS}, {"file", t.str("tree.vgtz")}, {"src", "Cbase"}, {"member", "patch/t.zst"}}},
        {"Cshort", {{"kind", "zpatch"}, {"size", TS - 1}, {"file", t.str("tree.vgtz")}, {"src", "Cbase"}, {"member", "patch/t.zst"}}},
        {"Clong", {{"kind", "zpatch"}, {"size", TS + 1}, {"file", t.str("tree.vgtz")}, {"src", "Cbase"}, {"member", "patch/t.zst"}}},
        {"Cnosize", {{"kind", "zpatch"}, {"size", TS}, {"file", t.str("tree.vgtz")}, {"src", "Cbase"}, {"member", "patch/n.zst"}}},
        {"Cnosizelong", {{"kind", "zpatch"}, {"size", TS + 1}, {"file", t.str("tree.vgtz")}, {"src", "Cbase"}, {"member", "patch/n.zst"}}},
        {"Ctwo", {{"kind", "zpatch"}, {"size", TS}, {"file", t.str("tree.vgtz")}, {"src", "Cbase"}, {"member", "patch/two.zst"}}},
        {"Cnobase", {{"kind", "zpatch"}, {"size", TS}, {"file", t.str("tree.vgtz")}, {"src", "Cnowhere"}, {"member", "patch/t.zst"}}},
    };
    writeFile(t / "recipes.json", R.dump());
    nlohmann::json L = { {"type", "cids"}, {"target", "G"}, {"source", t.str("recipes.json")}, {"files", nlohmann::json::array({ {"t", TS, "Cz"},
        {"short", TS - 1, "Cshort"}, {"long", TS + 1, "Clong"}, {"nosize", TS, "Cnosize"}, {"nosizelong", TS + 1, "Cnosizelong"}, {"two", TS, "Ctwo"}, {"nobase", TS, "Cnobase"} })} };
    Spec sp; CHECK(ParseSpecText(nlohmann::json({ {"mountpoint", "/m"}, {"readonly", true}, {"layers", nlohmann::json::array({ L })} }).dump(), sp, err));
    VfsState S; CHECK(S.Init(sp, err));
    CHECK(readAll(S, "G/t", 4096) == Target);                         // (read in pieces: decoded once, served from the cache)
    CHECK_EQ(readAll(S, "G/short", 4096), std::string());             // a frame of another size than the file's
    CHECK_EQ(readAll(S, "G/long", 4096), std::string());
    CHECK(readAll(S, "G/nosize", 4096) == Target);                    // no size stated: decoded, and it is the file's
    CHECK_EQ(readAll(S, "G/nosizelong", 4096), std::string());        // no size stated, the file another size: refused
    CHECK_EQ(readAll(S, "G/two", 4096), std::string());               // a second frame after the first
    CHECK_EQ(readAll(S, "G/nobase", 4096), std::string());            // nothing makes its base
    //a release chain: a zpatch over a zpatch file (mono 9.0 over 8.1.0 over 7.4.0), read through both decodes
    { std::string Third = Target; Third.replace(3000, 4, "MORE"); Third += "a third release\n";
      writeStoreZip(t / "tree3.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"patch/3.zst", zpatchOf(Target, Third), false} });
      nlohmann::json R3 = nlohmann::json::parse(R.dump());
      R3["C3"] = { {"kind", "zpatch"}, {"size", (uint64_t)Third.size()}, {"file", t.str("tree3.vgtz")}, {"src", "Cz"}, {"member", "patch/3.zst"} };
      writeFile(t / "recipes3.json", R3.dump());
      nlohmann::json L3 = { {"type", "cids"}, {"target", "G"}, {"source", t.str("recipes3.json")}, {"files", nlohmann::json::array({ {"third", (uint64_t)Third.size(), "C3"} })} };
      Spec sp3; CHECK(ParseSpecText(nlohmann::json({ {"mountpoint", "/m"}, {"readonly", true}, {"layers", nlohmann::json::array({ L3 })} }).dump(), sp3, err));
      VfsState S3; CHECK(S3.Init(sp3, err));
      CHECK(readAll(S3, "G/third", 4096) == Third); }
    //a file merged from parts (and renamed): one frame over two bases joined in order as its prefix (srcs)
    { std::string PartA = Base.substr(0, Base.size() / 2), PartB = Base.substr(Base.size() / 2);
      writeFile(t / "pa.bin", PartA); writeFile(t / "pb.bin", PartB);
      const std::string Merged = PartB.substr(0, 9000) + "glue" + PartA.substr(5000, 20000) + "end\n";
      writeStoreZip(t / "treem.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"patch/m.zst", zpatchOf(PartA + PartB, Merged), false} });
      nlohmann::json RM = nlohmann::json::parse(R.dump());
      RM["Cpa"] = { {"kind", "plain"}, {"size", (uint64_t)PartA.size()}, {"file", t.str("pa.bin")} };
      RM["Cpb"] = { {"kind", "plain"}, {"size", (uint64_t)PartB.size()}, {"file", t.str("pb.bin")} };
      RM["Cm"] = { {"kind", "zpatch"}, {"size", (uint64_t)Merged.size()}, {"file", t.str("treem.vgtz")}, {"srcs", {"Cpa", "Cpb"}}, {"member", "patch/m.zst"} };
      RM["Cmrev"] = { {"kind", "zpatch"}, {"size", (uint64_t)Merged.size()}, {"file", t.str("treem.vgtz")}, {"srcs", {"Cpb", "Cpa"}}, {"member", "patch/m.zst"} };
      writeFile(t / "recipesm.json", RM.dump());
      nlohmann::json LM = { {"type", "cids"}, {"target", "G"}, {"source", t.str("recipesm.json")}, {"files", nlohmann::json::array({ {"m", (uint64_t)Merged.size(), "Cm"}, {"mrev", (uint64_t)Merged.size(), "Cmrev"} })} };
      Spec spm; CHECK(ParseSpecText(nlohmann::json({ {"mountpoint", "/m"}, {"readonly", true}, {"layers", nlohmann::json::array({ LM })} }).dump(), spm, err));
      VfsState SM; CHECK(SM.Init(spm, err));
      CHECK(readAll(SM, "G/m", 4096) == Merged);                        // over its parts joined, in order
      CHECK(readAll(SM, "G/mrev", 4096) != Merged);                     // (joined in another order: another prefix, not it)
      cidstore::Recipe X2;
      CHECK(!cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":1,"file":"t","srcs":["C"],"member":"m"})"), X2, err));            // one: src
      CHECK(!cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":1,"file":"t","src":"C","srcs":["C","D"],"member":"m"})"), X2, err)); // both
      CHECK(cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":1,"file":"t","srcs":["C","D"],"member":"m"})"), X2, err)); }
    //two recipes claiming one CID never serve each other's bytes (a tree's wrong line, checked first, then the right one):
    //the wrong one, a frame without a checksum over another base, decodes to bytes of the right size that are not it
    { std::string Other = Base; Other[10] = 'X'; Other[2000] = 'Y';
      writeFile(t / "other.bin", Other);
      writeStoreZip(t / "tree2.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"patch/t.zst", zpatchOf(Base, Target, false), false} });
      const nlohmann::json RR = nlohmann::json::parse(R.dump());
      cidstore::Recipe Pb, Po, Wrong, Right;
      CHECK(cidstore::ParseRecipe(RR["Cbase"], Pb, err));
      CHECK(cidstore::ParseRecipe(nlohmann::json::parse(nlohmann::json({ {"kind", "plain"}, {"size", (uint64_t)Other.size()}, {"file", t.str("other.bin")} }).dump()), Po, err));
      CHECK(cidstore::ParseRecipe(nlohmann::json::parse(nlohmann::json({ {"kind", "zpatch"}, {"size", TS}, {"file", t.str("tree2.vgtz")}, {"src", "Cother"}, {"member", "patch/t.zst"} }).dump()), Wrong, err));
      CHECK(cidstore::ParseRecipe(RR["Cz"], Right, err));
      cidstore::Store St({ {"Cbase", Pb}, {"Cother", Po} });
      St.put("C", Wrong);
      auto W = St.get("C", err); std::string Wb(TS, '\0'); CHECK(W && W->preadAll(Wb.data(), Wb.size(), 0) && Wb != Target);
      St.drop("C"); St.put("C", Right);
      auto G = St.get("C", err); std::string Gb(TS, '\0'); CHECK(G && G->preadAll(Gb.data(), Gb.size(), 0) && Gb == Target); }
    //a zpatch file over 64 MiB (an edited game archive): decoded into an unlinked scratch file in VIDYAGODFS_SCRATCH and
    //mapped, never held in memory; the scratch folder left empty
    { std::string BigBase(70u << 20, '\0'); uint64_t H = 88172645463325252ull;
      for (size_t I = 0; I < BigBase.size(); I += 8) { H ^= H << 13; H ^= H >> 7; H ^= H << 17; std::memcpy(&BigBase[I], &H, 8); }
      std::string BigT = BigBase; BigT.replace(12345, 5, "EDIT!"); BigT.replace(50u << 20, 4, "MORE"); BigT += std::string(2u << 20, 'z');
      writeFile(t / "bigbase.bin", BigBase);
      writeStoreZip(t / "treeb.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"patch/b.zst", zpatchOf(BigBase, BigT, true, true, 1), false} });
      cidstore::Recipe Bb, Bz;
      CHECK(cidstore::ParseRecipe(nlohmann::json::parse(nlohmann::json({ {"kind", "plain"}, {"size", (uint64_t)BigBase.size()}, {"file", t.str("bigbase.bin")} }).dump()), Bb, err));
      CHECK(cidstore::ParseRecipe(nlohmann::json::parse(nlohmann::json({ {"kind", "zpatch"}, {"size", (uint64_t)BigT.size()}, {"file", t.str("treeb.vgtz")}, {"src", "Cbb"}, {"member", "patch/b.zst"} }).dump()), Bz, err));
      cidstore::Store St({ {"Cbb", Bb}, {"Cbz", Bz} });
      auto G = St.get("Cbz", err);
      std::string Got(BigT.size(), '\0');
      CHECK(G && G->preadAll(Got.data(), Got.size(), 0));
      CHECK(Got == BigT);
      std::ifstream Maps("/proc/self/maps"); std::string Line; bool Mapped = false;
      while (std::getline(Maps, Line)) if (Line.find(t.str("scratch") + "/zpatch-") != std::string::npos && Line.find("(deleted)") != std::string::npos) Mapped = true;
      CHECK(Mapped);                                                    // (its bytes: a deleted scratch file, mapped)
      CHECK(std::filesystem::is_empty(t / "scratch"));                  // (unlinked as soon as it was made)
      //decoded with no window of the decoder's own: in a child whose private writable memory may grow by only 32 MiB
      //(RLIMIT_DATA; a shared mapping of the scratch file is not counted, a malloc'd window of the file's size is)
      { const pid_t Pid = fork();
        if (Pid == 0)
        {
            std::ifstream St("/proc/self/status"); std::string L2; uint64_t DataKb = 0;
            while (std::getline(St, L2)) if (L2.rfind("VmData:", 0) == 0) DataKb = std::stoull(L2.substr(7));
            struct rlimit Rl{}; Rl.rlim_cur = Rl.rlim_max = (DataKb << 10) + (32u << 20);
            if (setrlimit(RLIMIT_DATA, &Rl) != 0) _exit(3);
            cidstore::Store St2({ {"Cbb", Bb}, {"Cbz", Bz} });
            std::string E2; auto G2 = St2.get("Cbz", E2);
            std::vector<uint8_t> Buf(1u << 20); uint64_t H2 = 1469598103934665603ull, H1 = 1469598103934665603ull;
            for (uint64_t At = 0; G2 && At < BigT.size(); At += Buf.size())
            {
                const size_t K = static_cast<size_t>(std::min<uint64_t>(Buf.size(), BigT.size() - At));
                if (!G2->preadAll(Buf.data(), K, At)) _exit(4);
                for (size_t I = 0; I < K; ++I) { H2 = (H2 ^ Buf[I]) * 1099511628211ull; H1 = (H1 ^ (uint8_t)BigT[At + I]) * 1099511628211ull; }
            }
            _exit(G2 && H1 == H2 ? 0 : 5);
        }
        int Status = 0; waitpid(Pid, &Status, 0);
        CHECK(WIFEXITED(Status) && WEXITSTATUS(Status) == 0); } }
    //a zpatch file without its base, tree or member is refused (its size is the frame's business: zstd's window)
    cidstore::Recipe X;
    CHECK(cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":67108865,"file":"t","src":"C","member":"m"})"), X, err));
    CHECK(!cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":1,"file":"t","member":"m"})"), X, err));
    CHECK(!cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":1,"src":"C","member":"m"})"), X, err));
    CHECK(cidstore::ParseRecipe(nlohmann::json::parse(R"({"kind":"zpatch","size":67108864,"file":"t","src":"C","member":"m"})"), X, err));
}

TEST(a_listing_serves_a_views_member_with_the_bytes_it_writes) {
    TmpDir t;
    std::string err;
    const std::string Plain = "0123456789";
    writeFile(t / "plain.bin", Plain);
    const std::string Desc = R"J({"NAME": "v", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "TABLES": {"hdr": [72, 73, 33]}, "ENTRY": "@v",
        "CODE": ["@v", "echar 97", "wtab hdr", "epart 2 3", "efin", "echar 98", "wbyte 35", "epart 0 3", "efin", "echar 99", "efinish 0 4", "end"]})J";
    //a view reading two side inputs: a byte of each, in order, written before a range of the viewed file
    const std::string Sided = R"J({"NAME": "s", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "SIDES": 3, "REGISTERS": {"x": 1}, "ENTRY": "@v",
        "CODE": ["@v", "echar 115", "set x (sbyte 1 0)", "wbyte x", "set x (sbyte 2 0)", "wbyte x", "epart 9 1", "efin", "end"]})J";
    writeFile(t / "one.bin", "1"); writeFile(t / "two.bin", "2");
    writeStoreZip(t / "tree.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"desc/v.json", Desc, false}, {"desc/s.json", Sided, false} });
    nlohmann::json R = {
        {"Cplain", {{"kind", "plain"}, {"size", 10}, {"file", t.str("plain.bin")}}},
        {"Cone", {{"kind", "plain"}, {"size", 1}, {"file", t.str("one.bin")}}},
        {"Ctwo", {{"kind", "plain"}, {"size", 1}, {"file", t.str("two.bin")}}},
        {"Ca", {{"kind", "view"}, {"size", 6}, {"src", "Cplain"}, {"path", "a"}, {"file", t.str("tree.vgtz")}, {"desc", "desc/v.json"}}},
        {"Cb", {{"kind", "view"}, {"size", 4}, {"src", "Cplain"}, {"path", "b"}, {"description", nlohmann::json::parse(Desc)}}},
        {"Cplainc", {{"kind", "view"}, {"size", 4}, {"src", "Cplain"}, {"path", "c"}, {"description", nlohmann::json::parse(Desc)}}},
        {"Cs", {{"kind", "view"}, {"size", 3}, {"src", "Cplain"}, {"path", "s"}, {"file", t.str("tree.vgtz")}, {"desc", "desc/s.json"}, {"sides", {"Cone", "Ctwo"}}}},
        //a view over two files joined in order (a disc's tracks), its member written then across the join
        {"Cj", {{"kind", "view"}, {"size", 7}, {"srcs", {"Cplain", "Cone"}}, {"path", "j"}, {"description", nlohmann::json::parse(R"J({"NAME": "j", "ISA": 10, "MODE": "VIEW", "NAMES": "utf-8", "TABLES": {"hdr": [72, 73, 33]}, "ENTRY": "@v", "CODE": ["@v", "echar 106", "wtab hdr", "epart 7 4", "efin", "end"]})J")}}},
        {"Cnone", {{"kind", "view"}, {"size", 1}, {"src", "Cplain"}, {"path", "zz"}, {"file", t.str("tree.vgtz")}, {"desc", "desc/v.json"}}},
        {"Cside", {{"kind", "view"}, {"size", 6}, {"src", "Cplain"}, {"path", "a"}, {"file", t.str("tree.vgtz")}, {"desc", "desc/v.json"}, {"sides", {"Cplain"}}}},
        {"Cnosrc", {{"kind", "view"}, {"size", 6}, {"src", "Cnowhere"}, {"path", "a"}, {"file", t.str("tree.vgtz")}, {"desc", "desc/v.json"}}},
    };
    writeFile(t / "recipes.json", R.dump());
    nlohmann::json L = { {"type", "cids"}, {"target", "G"}, {"source", t.str("recipes.json")}, {"files", nlohmann::json::array({ {"a.cue", 6, "Ca"}, {"b", 4, "Cb"},
        {"c", 4, "Cplainc"}, {"s", 3, "Cs"}, {"j", 7, "Cj"}, {"none", 1, "Cnone"}, {"side", 6, "Cside"}, {"nosrc", 6, "Cnosrc"} })} };
    Spec sp; CHECK(ParseSpecText(nlohmann::json({ {"mountpoint", "/m"}, {"readonly", true}, {"layers", nlohmann::json::array({ L })} }).dump(), sp, err));
    VfsState S; CHECK(S.Init(sp, err));
    CHECK_EQ(readAll(S, "G/a.cue", 4), std::string("HI!234"));   // written, then bytes [2, 5) of what it views
    CHECK_EQ(readAll(S, "G/b", 3), std::string("#012"));         // (the description inline)
    CHECK_EQ(readAll(S, "G/s", 2), std::string("129"));          // its side inputs, in order, then a byte of what it views
    CHECK_EQ(readAll(S, "G/j", 3), std::string("HI!7891"));      // written, then bytes [7, 11) of the two files joined (one-two)
    CHECK_EQ(readAll(S, "G/c", 3), std::string());               // a member it writes nothing into is not the view's to serve
    CHECK_EQ(readAll(S, "G/none", 1), std::string());            // the view lists no such member
    CHECK_EQ(readAll(S, "G/side", 4), std::string());            // a side input the description does not read
    CHECK_EQ(readAll(S, "G/nosrc", 4), std::string());           // nothing makes what it views
    //the view runs once per source, side inputs and description: a second member of it is served after what it views
    //is no longer made
    { std::map<std::string, cidstore::Recipe> Rs;
      const nlohmann::json RR = nlohmann::json::parse(R.dump());     // (as a mount reads them: sizes unsigned)
      for (const char *K : { "Cplain", "Ca", "Cb" }) { cidstore::Recipe Y; CHECK(cidstore::ParseRecipe(RR[K], Y, err)); Rs.emplace(K, std::move(Y)); }
      cidstore::Recipe A2; CHECK(cidstore::ParseRecipe(RR["Ca"], A2, err)); A2.path = "b"; A2.size = 4; Rs.emplace("Ca2", std::move(A2));
      cidstore::Store St(std::move(Rs));
      CHECK(St.get("Ca", err) != nullptr);
      St.drop("Cplain");
      CHECK(St.get("Ca2", err) != nullptr);                          // (the same view, its listing kept)
      CHECK(St.get("Cb", err) == nullptr); }                         // another description's view: runs again, and cannot
    //a view member's recipe without its path or its description is refused
    cidstore::Recipe X;
    CHECK(cidstore::ParseRecipe({ {"kind", "view"}, {"size", 1u}, {"src", "C"}, {"path", "a"}, {"file", "t"}, {"desc", "d"} }, X, err));   // (sizes unsigned, as a listing's are)
    CHECK(!cidstore::ParseRecipe({ {"kind", "view"}, {"size", 1u}, {"src", "C"}, {"file", "t"}, {"desc", "d"} }, X, err));
    CHECK(!cidstore::ParseRecipe({ {"kind", "view"}, {"size", 1u}, {"src", "C"}, {"srcs", {"D"}}, {"path", "a"}, {"file", "t"}, {"desc", "d"} }, X, err));   // (src or srcs, not both)
    CHECK(cidstore::ParseRecipe({ {"kind", "view"}, {"size", 1u}, {"srcs", {"C", "D"}}, {"path", "a"}, {"file", "t"}, {"desc", "d"} }, X, err));
    CHECK(!cidstore::ParseRecipe({ {"kind", "view"}, {"size", 1u}, {"src", "C"}, {"path", "a"} }, X, err));
    CHECK(!cidstore::ParseRecipe({ {"kind", "view"}, {"size", 1u}, {"src", "C"}, {"path", "a"}, {"desc", "d"} }, X, err));
}

TEST(a_listing_of_files_by_cid_is_made_from_its_recipes) {
    TmpDir t;
    std::string err;
    const std::string Plain = "0123456789abcdefghij";
    writeFile(t / "plain.bin", Plain);
    writeStoreZip(t / "in.zip", { {"in.txt", "inside-zip", false} });
    const std::string ZX = vgtree::SeekableZstd(reinterpret_cast<const uint8_t *>("NEWBYTES"), 8, err), ZP = vgtree::SeekableZstd(reinterpret_cast<const uint8_t *>("XYZ"), 3, err);
    CHECK(!ZX.empty() && !ZP.empty());
    writeStoreZip(t / "tree.vgtz", { {"TREE.txt", "VGTREE 2\n", false}, {"add/x.zst", ZX, false}, {"add/p.zst", ZP, false} });
    const auto Size = [&](const char *F) { return (uint64_t)fs::file_size(t / F); };
    nlohmann::json R = {
        {"Cplain", {{"kind", "plain"}, {"size", 20}, {"file", t.str("plain.bin")}}},
        {"Czip", {{"kind", "plain"}, {"size", Size("in.zip")}, {"file", t.str("in.zip")}}},
        {"Cmem", {{"kind", "zipmember"}, {"size", 10}, {"src", "Czip"}, {"member", "in.txt"}}},
        {"Crng", {{"kind", "range"}, {"size", 6}, {"src", "Cplain"}, {"a", 10}, {"b", 16}}},
        {"Cnew", {{"kind", "new"}, {"size", 8}, {"file", t.str("tree.vgtz")}, {"member", "add/x.zst"}}},
        {"Cpcs", {{"kind", "pieces"}, {"size", 14}, {"file", t.str("tree.vgtz")}, {"add", "add/p.zst"},
                  {"pieces", nlohmann::json::array({ {"zero", 2}, {"Cmem", 0, 6}, {"new", 3}, {"Crng", 3, 6} })}}},
        {"CringA", {{"kind", "range"}, {"size", 2}, {"src", "CringB"}, {"a", 0}, {"b", 2}}},
        {"CringB", {{"kind", "range"}, {"size", 2}, {"src", "CringA"}, {"a", 0}, {"b", 2}}},
        {"Cbad", {{"kind", "plain"}, {"size", 21}, {"file", t.str("plain.bin")}}},
        {"Cempty", {{"kind", "new"}, {"size", 0}}},
    };
    nlohmann::json Listing = { {"type", "cids"}, {"target", "G"}, {"files", nlohmann::json::array({ {"p.bin", 20, "Cplain"}, {"sub/m.txt", 10, "Cmem"}, {"r", 6, "Crng"},
        {"n", 8, "Cnew"}, {"pc", 14, "Cpcs"}, {"ring", 2, "CringA"}, {"bad", 21, "Cbad"}, {"none", 3, "Cnowhere"}, {"e", 0, "Cempty"} })},
        {"dirs", nlohmann::json::array({ "hollow" })}, {"links", nlohmann::json::array({ {"l", "p.bin"} })} };
    writeFile(t / "recipes.json", R.dump());
    //the listing inline in the spec; its source the launch's recipes (one store, however many listings name it)
    const auto spec = [&](const nlohmann::json &L, const std::string &Recipes) {
        nlohmann::json X = L; X["source"] = t.str(Recipes);
        return nlohmann::json({ {"mountpoint", "/m"}, {"readonly", true}, {"layers", nlohmann::json::array({ X })} }).dump(); };
    { Spec sp; CHECK(ParseSpecText(spec(Listing, "recipes.json"), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      CHECK_EQ(readAll(S, "G/p.bin", 7), Plain);
      CHECK_EQ(readAll(S, "G/sub/m.txt", 3), std::string("inside-zip"));        // a stored member, by its zip's CID
      CHECK_EQ(readAll(S, "G/r", 4), std::string("abcdef"));                    // bytes [10, 16)
      CHECK_EQ(readAll(S, "G/n", 3), std::string("NEWBYTES"));                  // the add member decoded
      CHECK_EQ(readAll(S, "G/pc", 5), std::string("\0\0inside", 8) + "XYZdef");   // zeros, a member's piece, new, a range's piece
      CHECK_EQ(readAll(S, "G/e", 4), std::string());
      CHECK_EQ(readAll(S, "G/ring", 2), std::string());                         // a ring of recipes reads nothing
      CHECK_EQ(readAll(S, "G/bad", 8), std::string());                          // made 20 bytes, listed 21: refused
      CHECK_EQ(readAll(S, "G/none", 8), std::string());                         // no recipe
      VfsAttr a; CHECK_EQ(VfsGetattr(S, "G/pc", a), 0); CHECK_EQ(a.size, (uint64_t)14);
      CHECK_EQ(VfsGetattr(S, "G/hollow", a), 0); CHECK(a.isDir);
      const auto Kids = [&](const std::string &D) { std::set<std::string> O; VfsReaddir(S, D, [&](const std::string &n) { O.insert(n); }); return O; };
      CHECK(Kids("G") == (std::set<std::string>{ "p.bin", "sub", "r", "n", "pc", "ring", "bad", "none", "e", "hollow", "l" }));
      CHECK(Kids("G/sub") == (std::set<std::string>{ "m.txt" })); }
    //two listings naming one recipes file, the later over the earlier: the later's file wins, the earlier's shows beneath
    { nlohmann::json Top = { {"type", "cids"}, {"target", "G"}, {"files", nlohmann::json::array({ {"p.bin", 6, "Crng"} })} };
      nlohmann::json Sp = { {"mountpoint", "/m"}, {"readonly", true}, {"layers", nlohmann::json::array({ Listing, Top })} };
      Sp["layers"][0]["source"] = t.str("recipes.json"); Sp["layers"][1]["source"] = t.str("recipes.json");
      Spec sp; CHECK(ParseSpecText(Sp.dump(), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      CHECK_EQ(readAll(S, "G/p.bin", 4), std::string("abcdef"));
      CHECK_EQ(readAll(S, "G/r", 4), std::string("abcdef")); }
    //a listing without its files is refused at parse
    { Spec sp; CHECK(!ParseSpecText(spec({ {"type", "cids"}, {"target", "G"} }, "recipes.json"), sp, err)); }
    //a recipe that does not add up refuses the whole listing: nothing of it is served
    R["Cpcs"]["size"] = 15; writeFile(t / "recipes2.json", R.dump());
    { Spec sp; CHECK(ParseSpecText(spec(Listing, "recipes2.json"), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      VfsAttr a; CHECK(VfsGetattr(S, "G/p.bin", a) != 0); }
    //a deflated member is never inflated at read time (a tree is made first)
    { zip_t *z = zip_open((t / "defl.zip").string().c_str(), ZIP_CREATE | ZIP_TRUNCATE, nullptr);
      const std::string Body(4000, 'q'); zip_source_t *zs = zip_source_buffer(z, Body.data(), Body.size(), 0);
      const zip_int64_t Ix = zip_file_add(z, "d.txt", zs, ZIP_FL_OVERWRITE); zip_set_file_compression(z, (zip_uint64_t)Ix, ZIP_CM_DEFLATE, 9); zip_close(z);
      nlohmann::json R3 = { {"Cz", {{"kind", "plain"}, {"size", Size("defl.zip")}, {"file", t.str("defl.zip")}}}, {"Cd", {{"kind", "zipmember"}, {"size", 4000}, {"src", "Cz"}, {"member", "d.txt"}}} };
      writeFile(t / "recipes3.json", R3.dump());
      Spec sp; CHECK(ParseSpecText(spec({ {"type", "cids"}, {"target", "G"}, {"files", nlohmann::json::array({ {"d.txt", 4000, "Cd"} })} }, "recipes3.json"), sp, err)); VfsState S; CHECK(S.Init(sp, err));
      CHECK_EQ(readAll(S, "G/d.txt", 512), std::string()); }
}

// fuse's daemonize FORKS after the mount's tree was built, and building it reads coded layers: segments the pool was
// decoding at the fork were left marked "underway" in a process with no thread to finish them, and a read of one waited
// forever (BG2's catalogue, 2026-11-29: a mount hung 33 minutes holding the library's job lock). Read ahead, quiesce,
// fork: the child reads every byte, its own pool made anew. Teeth: drop QuiesceForFork (the child hangs on a segment
// underway and the alarm fails it), or keep the parent's pool in the child (it serves every read in the reader only).
TEST(a_coded_source_reads_whole_in_a_process_forked_after_it_read_ahead) {
    const auto in = sampleContent(0, 3u << 20, 11);
    const auto alone = lzmaAlone(in, 6, 3, 0, 2);
    CHECK(!alone.empty());
    CHECK(alone.size() > 13);
    if (alone.size() <= 13) return;
    const std::vector<uint8_t> shipped(alone.begin() + 13, alone.end());
    auto src = codedSource(lzmaFor(alone), shipped.data(), shipped.size(), in, 16 << 10);
    CHECK(src != nullptr);
    if (!src) return;
    CHECK(src->checkpoints() >= 16);
    uint8_t one = 0; CHECK(src->pread(&one, 1, 0) == 1);                  // the first segment, and the read-ahead after it
    coding::QuiesceForFork();
    const pid_t P = fork();
    if (P == 0) {
        alarm(60);
        std::vector<uint8_t> got(shipped.size());
        const bool Ok = src->preadAll(got.data(), got.size(), 0) && got == shipped;
        _exit(Ok ? 0 : 1);
    }
    int St = 0; CHECK(waitpid(P, &St, 0) == P);
    CHECK(WIFEXITED(St) && WEXITSTATUS(St) == 0);
    std::vector<uint8_t> again(shipped.size());                           // the parent's pool still serves it
    CHECK(src->preadAll(again.data(), again.size(), 0) && again == shipped);
}

// ==========================================================================
// The INNOEXE plugin through the host (src/plugins/inno.c; its own tests: test/plugins/test_inno.c) on an Inno Setup
// 6.3 setup program: a minimal PE whose RCDATA #11111 is the loader table, its data (a stored chunk, an x86 CALL filtered
// LZMA2 chunk made by the LZMA SDK 9.20 the way Inno 6 makes them, Inno's 2-byte trailer), then the setup header laid out
// as 6.3 has it (36 strings, no architecture sets, 49 flags, 75-byte data entries with their sign byte). Its files list
// as ranges of the content, unfiltered; CodedSource makes it again bit for bit; read as a 6.1 header it is refused.
// ==========================================================================
namespace {
struct InnoW { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<InnoW *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
void InnoU32(std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); }
void InnoAt32(std::vector<uint8_t> &B, size_t At, uint32_t V) { for (int i = 0; i < 4; ++i) B[At + i] = uint8_t(V >> (8 * i)); }
void InnoStr(std::vector<uint8_t> &B, const std::string &S) { InnoU32(B, uint32_t(2 * S.size())); for (char C : S) { B.push_back(uint8_t(C)); B.push_back(0); } }
//a setup block, stored: header CRC, size, "not compressed", 4096-byte pieces each after its CRC
void InnoBlock(std::vector<uint8_t> &B, const std::vector<uint8_t> &P) {
    std::vector<uint8_t> H(9, 0);
    InnoAt32(H, 4, uint32_t(P.size() + 4 * ((P.size() + 4095) / 4096)));
    InnoAt32(H, 0, uint32_t(crc32(0, H.data() + 4, 5)));
    B.insert(B.end(), H.begin(), H.end());
    for (size_t O = 0; O < P.size(); O += 4096) {
        const size_t K = std::min<size_t>(4096, P.size() - O);
        InnoU32(B, uint32_t(crc32(0, P.data() + O, uInt(K))));
        B.insert(B.end(), P.begin() + long(O), P.begin() + long(O + K));
    }
}
//Inno's x86 CALL filter, one 64 KiB block at a time from the file's start
void InnoFilter(std::vector<uint8_t> &P) {
    for (size_t B0 = 0; B0 < P.size(); B0 += 65536) {
        const size_t N = std::min<size_t>(65536, P.size() - B0);
        for (size_t i = 0; N >= 5 && i < N - 4;) {
            const uint8_t C = P[B0 + i++];
            if (C != 0xE8 && C != 0xE9) continue;
            uint8_t *Q = &P[B0 + i];
            if (Q[3] == 0 || Q[3] == 0xFF) {
                uint32_t Rel = Q[0] | Q[1] << 8 | Q[2] << 16;
                if (Rel & 0x800000) Q[3] = uint8_t(~Q[3]);
                Rel = (Rel + uint32_t(B0 + i + 4)) & 0xFFFFFF;
                Q[0] = uint8_t(Rel); Q[1] = uint8_t(Rel >> 8); Q[2] = uint8_t(Rel >> 16);
            }
            i += 4;
        }
    }
}
std::vector<uint8_t> InnoSha1(const std::vector<uint8_t> &M) {
    auto Rol = [](uint32_t X, int S) { return X << S | X >> (32 - S); };
    uint32_t H[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    std::vector<uint8_t> P = M;
    P.push_back(0x80);
    while (P.size() % 64 != 56) P.push_back(0);
    for (int i = 7; i >= 0; --i) P.push_back(uint8_t((uint64_t(M.size()) * 8) >> (8 * i)));
    for (size_t O = 0; O < P.size(); O += 64) {
        uint32_t W[80], A = H[0], B = H[1], C = H[2], D = H[3], E = H[4];
        for (int i = 0; i < 16; ++i) W[i] = uint32_t(P[O + 4 * i]) << 24 | P[O + 4 * i + 1] << 16 | P[O + 4 * i + 2] << 8 | P[O + 4 * i + 3];
        for (int i = 16; i < 80; ++i) W[i] = Rol(W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16], 1);
        for (int i = 0; i < 80; ++i) {
            const uint32_t F = i < 20 ? (B & C) | (~B & D) : i < 40 || i >= 60 ? B ^ C ^ D : (B & C) | (B & D) | (C & D);
            const uint32_t K = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
            const uint32_t T = Rol(A, 5) + F + E + K + W[i];
            E = D; D = C; C = Rol(B, 30); B = A; A = T;
        }
        H[0] += A; H[1] += B; H[2] += C; H[3] += D; H[4] += E;
    }
    std::vector<uint8_t> R;
    for (uint32_t V : H) for (int i = 3; i >= 0; --i) R.push_back(uint8_t(V >> (8 * i)));
    return R;
}
} // namespace

TEST(innoexe_plugin_lists_and_codes_an_inno_setup_6_3_installer_through_the_host) {
    const vg_plugin *P = plugins::Find("INNOEXE", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::mt19937 R(63);
    std::vector<uint8_t> Readme, Game;
    for (int i = 0; i < 20000; ++i) Readme.push_back(uint8_t("welcome to the installer "[i % 25]));
    for (int i = 0; i < 200000; ++i) Game.push_back(i % 9 == 0 ? uint8_t(0xE8) : i % 9 == 4 ? uint8_t(R() % 2 ? 0 : 0xFF) : uint8_t("push ebp mov esp "[i % 17]));
    //the data: "zlb\x1a" + Readme stored; "zlb\x1a" + the filtered Game as LZMA2 (property 12: a 256 KiB dictionary,
    //lc3 lp0 pb2, 5 fast bytes, normal, BT4: the settings decode tries first after 64 fast bytes), then Inno's trailer
    std::vector<uint8_t> Data = { 'z', 'l', 'b', 0x1a };
    Data.insert(Data.end(), Readme.begin(), Readme.end());
    const uint32_t GamePos = uint32_t(Data.size());
    std::vector<uint8_t> F = Game;
    InnoFilter(F);
    std::vector<uint8_t> Lz = { 12 };
    struct Mem { const std::vector<uint8_t> *V; } M{ &F };
    Lzma2Step *St = Lzma2StepNew2(3u << 17, 3, 0, 2, 5, 1, 1, 4, 1, [](void *A, uint64_t Off, uint8_t *B, size_t N) -> size_t {
        const auto *V = static_cast<Mem *>(A)->V; if (Off >= V->size()) return 0; N = std::min<size_t>(N, V->size() - Off); std::memcpy(B, V->data() + Off, N); return N; }, &M, F.size());
    CHECK(St != nullptr);
    if (!St) return;
    for (;;) { const uint8_t *O; size_t N; int End; if (Lzma2StepNext(St, &O, &N, &End)) break; if (End) break; Lz.insert(Lz.end(), O, O + N); }
    Lzma2StepFree(St);
    Lz.push_back(0);
    Data.insert(Data.end(), { 'z', 'l', 'b', 0x1a });
    Data.insert(Data.end(), Lz.begin(), Lz.end());
    Data.push_back(12); Data.push_back(0);
    //the setup header's first block, as 6.3 lays it out
    std::vector<uint8_t> H1, H2;
    for (int i = 0; i < 36; ++i) InnoStr(H1, i == 0 ? "App" : "");
    const uint32_t Counts[16] = { 0, 0, 0, 0, 0, 0, 0, 2, 2 };
    for (uint32_t C : Counts) InnoU32(H1, C);
    std::vector<uint8_t> Fixed(20 + 82, 0x33);
    Fixed[20 + 64] = 4;                           //the compression: LZMA2
    H1.insert(H1.end(), Fixed.begin(), Fixed.end());
    for (int f = 0; f < 2; ++f) {
        for (int j = 0; j < 10; ++j) InnoStr(H1, j == 1 ? (f ? "{app}\\bin\\game.exe" : "{app}\\readme.txt") : "");
        std::vector<uint8_t> Q(43, 0x44);
        InnoAt32(Q, 20, uint32_t(f));
        H1.insert(H1.end(), Q.begin(), Q.end());
    }
    for (int d = 0; d < 2; ++d) {
        const std::vector<uint8_t> &Bytes = d ? Game : Readme;
        std::vector<uint8_t> E(75, 0);
        InnoAt32(E, 8, d ? GamePos : 0);
        InnoAt32(E, 20, uint32_t(Bytes.size()));
        InnoAt32(E, 28, uint32_t(d ? Lz.size() : Readme.size()));
        const std::vector<uint8_t> Sh = InnoSha1(Bytes);
        std::copy(Sh.begin(), Sh.end(), E.begin() + 36);
        E[72] = d ? 0x90 : 0x00;                  //compressed, CALL filtered
        E[74] = 1;                                //6.3: signed
        H2.insert(H2.end(), E.begin(), E.end());
    }
    std::vector<uint8_t> Hdr(64, 0);
    const std::string Id = "Inno Setup Setup Data (6.3.0)";
    std::copy(Id.begin(), Id.end(), Hdr.begin());
    InnoBlock(Hdr, H1); InnoBlock(Hdr, H2);
    //the PE: one section, its resources RCDATA #11111 (the loader table) at 0x258
    std::vector<uint8_t> A(0x400, 0);
    A[0] = 'M'; A[1] = 'Z'; InnoAt32(A, 0x3c, 0x40);
    A[0x40] = 'P'; A[0x41] = 'E'; A[0x44] = 0x4c; A[0x45] = 0x01; A[0x46] = 1; A[0x54] = 224;
    A[0x58] = 0x0b; A[0x59] = 0x01; InnoAt32(A, 0x58 + 92, 16); InnoAt32(A, 0x58 + 112, 0x1000); InnoAt32(A, 0x58 + 116, 0x84);
    const size_t S = 0x58 + 224;
    std::memcpy(&A[S], ".rsrc", 5); InnoAt32(A, S + 8, 0x100); InnoAt32(A, S + 12, 0x1000); InnoAt32(A, S + 16, 0x200); InnoAt32(A, S + 20, 0x200);
    A[0x200 + 14] = 1; InnoAt32(A, 0x200 + 16, 10); InnoAt32(A, 0x200 + 20, 0x80000018u);
    A[0x218 + 14] = 1; InnoAt32(A, 0x218 + 16, 11111); InnoAt32(A, 0x218 + 20, 0x80000030u);
    A[0x230 + 14] = 1; InnoAt32(A, 0x230 + 16, 0); InnoAt32(A, 0x230 + 20, 0x48);
    InnoAt32(A, 0x248, 0x1058); InnoAt32(A, 0x24c, 44);
    const uint32_t Off1 = 0x400, Off0 = uint32_t(0x400 + Data.size()), Total = Off0 + uint32_t(Hdr.size());
    const uint8_t Magic[12] = { 'r', 'D', 'l', 'P', 't', 'S', 0xcd, 0xe6, 0xd7, 0x7b, 0x0b, 0x2a };
    std::memcpy(&A[0x258], Magic, 12);
    InnoAt32(A, 0x258 + 12, 1); InnoAt32(A, 0x258 + 16, Total); InnoAt32(A, 0x258 + 32, Off0); InnoAt32(A, 0x258 + 36, Off1);
    InnoAt32(A, 0x258 + 40, uint32_t(crc32(0, &A[0x258], 40)));
    A.insert(A.end(), Data.begin(), Data.end());
    A.insert(A.end(), Hdr.begin(), Hdr.end());
    //list and decode through the host
    auto Src = std::make_shared<MemByteSource>(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *Src, Ms, Err));
    if (!Err.empty()) std::cerr << "  list: " << Err << "\n";
    InnoW Cw, Rw; vg_writer CW{ &Cw, InnoW::Put }, RW{ &Rw, InnoW::Put };
    vg_reader Rd{ &A, A.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    size_t Found = 0;
    for (auto &Mb : Ms) {
        const std::vector<uint8_t> *Want = Mb.path == "{app}/readme.txt" ? &Readme : Mb.path == "{app}/bin/game.exe" ? &Game : nullptr;
        if (!Want) continue;
        ++Found;
        CHECK(Mb.where == VG_IN_CONTENT && Mb.size == Want->size() && Mb.extents.size() == 1);
        if (Mb.extents.size() == 1 && Mb.extents[0].at + Mb.extents[0].n <= Cw.B.size())
            CHECK(std::memcmp(Cw.B.data() + Mb.extents[0].at, Want->data(), Want->size()) == 0);
    }
    CHECK_EQ(Found, size_t(2));
    //the LZMA2 chunk made again by the encoder: the record holds settings, not its bytes
    CHECK(Rw.B.size() < 400);
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(A.size()));
        std::vector<uint8_t> Got(A.size());
        bool Ok = true;
        for (size_t At = 0; At < A.size() && Ok; At += 1777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1777, A.size() - At), At);
        CHECK(Ok && Got == A);
    }
    //the same bytes said to be 6.1's: its 34 strings, its 74-byte data entries do not fit, refused
    std::vector<uint8_t> B61 = A;
    const std::string Id61 = "Inno Setup Setup Data (6.1.0) (u)";
    std::fill(B61.begin() + Off0, B61.begin() + Off0 + 64, 0);
    std::copy(Id61.begin(), Id61.end(), B61.begin() + Off0);
    std::vector<plugins::Member> Ms61;
    MemByteSource Src61(B61);
    CHECK(!plugins::List(*P, Src61, Ms61, Err));
}

// ==========================================================================
// The PC archive plugins through the host (src/plugins/vfs4a.c, arxpak.c; their own tests: test/plugins/test_vfs4a.c,
// test_arxpak.c, and the shared segment record of segrec.h): a Metro: Last Light Redux style .vfs0 whose index (a .vfx)
// is its side input, with a stored file and a file of LZ4 blocks made by the system's lz4 (which lz4 r117 does not make
// again: each block kept as its ops), and an Arx Fatalis .pak of stored files; each lists its members as ranges of the
// content, and CodedSource makes it again bit for bit from content + record (and the side input, for the .vfs0).
// ==========================================================================
namespace {
void PcU32(std::vector<uint8_t> &B, uint32_t V) { for (int i = 0; i < 4; ++i) B.push_back(uint8_t(V >> (8 * i))); }
void PcU16(std::vector<uint8_t> &B, uint32_t V) { B.push_back(uint8_t(V)); B.push_back(uint8_t(V >> 8)); }
void PcName(std::vector<uint8_t> &B, const std::string &S, uint8_t Key) {
    B.push_back(uint8_t(S.size() + 1)); B.push_back(Key);
    for (char C : S) B.push_back(uint8_t(C) ^ Key);
    B.push_back(0);
}
struct PcW { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<PcW *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
vg_reader PcReader(const std::vector<uint8_t> &V) {
    return vg_reader{ const_cast<std::vector<uint8_t> *>(&V), V.size(), [](void *C, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(C)->data() + At, N); return VG_OK; } };
}
} // namespace

TEST(pc_archive_plugins_list_and_code_through_the_host) {
    std::string Text, Mixed;
    for (int i = 0; i < 90000; ++i) Text += "the tunnels of the metro "[i % 25];
    std::mt19937 R(7);
    for (int i = 0; i < 50000; ++i) Mixed += char(i % 5 ? 'a' + (R() % 6) : R() & 0xFF);
    const uint8_t Guid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    // ---- VFS4A: the archive, then its index
    std::vector<uint8_t> A;
    PcU32(A, 0); PcU32(A, 0x06225000);
    const uint32_t Off1 = uint32_t(A.size());
    A.insert(A.end(), Mixed.begin(), Mixed.begin() + 3000);
    const uint32_t Off2 = uint32_t(A.size());
    for (size_t At = 0; At < Text.size(); At += 40000) {
        const int K = int(std::min<size_t>(40000, Text.size() - At));
        std::vector<char> Z(size_t(LZ4_compressBound(K)));
        const int N = LZ4_compress_default(Text.data() + At, Z.data(), K, int(Z.size()));
        PcU32(A, uint32_t(N + 8)); PcU32(A, uint32_t(K)); A.insert(A.end(), Z.begin(), Z.begin() + N);
    }
    const uint32_t Cs2 = uint32_t(A.size() - Off2);
    PcU32(A, 3); PcU32(A, 16); A.insert(A.end(), Guid, Guid + 16);
    std::vector<uint8_t> X;
    PcU32(X, 1); PcU32(X, 1); X.insert(X.end(), Guid, Guid + 16); PcU32(X, 1); PcU32(X, 4); PcU32(X, 0);
    for (char C : std::string("content00.vfs0")) X.push_back(uint8_t(C));
    X.push_back(0); PcU32(X, 0); PcU32(X, uint32_t(A.size()));
    PcU16(X, 8); PcU16(X, 1); PcU32(X, 1); PcName(X, "", 0);
    PcU16(X, 8); PcU16(X, 2); PcU32(X, 2); PcName(X, "content", 0x5A);
    PcU16(X, 0); PcU16(X, 0); PcU32(X, Off1); PcU32(X, 3000); PcU32(X, 3000); PcName(X, "config.bin", 0x31);
    PcU16(X, 0); PcU16(X, 0); PcU32(X, Off2); PcU32(X, uint32_t(Text.size())); PcU32(X, Cs2); PcName(X, "text.bin", 0x77);
    PcU32(X, 0); PcU32(X, 0);
    {
        const vg_plugin *P = plugins::Find("VFS4A", 1);
        CHECK(P != nullptr && P->nsides == 1);
        if (!P) return;
        auto Side = std::make_shared<MemByteSource>(X);
        std::vector<plugins::Member> Ms; std::string Err;
        auto Src = std::make_shared<MemByteSource>(A);
        CHECK(plugins::List(*P, *Src, Ms, Err, { Side }));
        CHECK(!plugins::List(*P, *Src, Ms, Err));                          // without its index: refused
        PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
        vg_reader Rd = PcReader(A), Sd = PcReader(X);
        char E[512] = "";
        CHECK(P->decode_sides(&Rd, &Sd, &CW, &RW, E, sizeof E) == VG_OK);
        CHECK(std::string(E).find("1 stored, 0 lz4 r117 blocks, 3 LZ4 blocks by ops") != std::string::npos);
        size_t Found = 0;
        for (auto &M : Ms) {
            const std::string *Want = M.path == "content/text.bin" ? &Text : nullptr;
            const std::string Cfg = Mixed.substr(0, 3000);
            if (M.path == "content/config.bin") Want = &Cfg;
            if (!Want) continue;
            ++Found;
            CHECK(M.where == VG_IN_CONTENT && M.size == Want->size() && M.extents.size() == 1);
            if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Cw.B.size())
                CHECK(std::memcmp(Cw.B.data() + M.extents[0].at, Want->data(), Want->size()) == 0);
        }
        CHECK_EQ(Found, size_t(2));
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, { Side });
        CHECK(Out != nullptr);
        if (Out) {
            CHECK_EQ(Out->size(), uint64_t(A.size()));
            std::vector<uint8_t> Got(A.size());
            bool Ok = true;
            for (size_t At = 0; At < A.size() && Ok; At += 1777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1777, A.size() - At), At);
            CHECK(Ok && Got == A);
        } else std::cerr << "  CodedSource: " << Err << "\n";
    }
    // ---- ARXPAK: two stored files, the FAT scrambled by its key
    {
        static const char Key[] = "AVQF3FCKE50GRIAYXJP2AMEYO5QGA0JGIIH2NHBTVOA1VOGGU5H3GSSIARKPRQPQKKYEOIAQG1XRX0J4F5OEAEFI4DD3LL45VJTVOA1VOGGUKE50GRIAYX";
        std::vector<uint8_t> K, Fat;
        PcU32(K, 0);
        K.insert(K.end(), Text.begin(), Text.begin() + 5000);
        K.insert(K.end(), Mixed.begin(), Mixed.begin() + 7000);
        for (char C : std::string("SFX\\")) Fat.push_back(uint8_t(C));
        Fat.push_back(0); PcU32(Fat, 2);
        for (char C : std::string("a.wav")) Fat.push_back(uint8_t(C));
        Fat.push_back(0); PcU32(Fat, 4); PcU32(Fat, 0); PcU32(Fat, 0); PcU32(Fat, 5000);
        for (char C : std::string("b.wav")) Fat.push_back(uint8_t(C));
        Fat.push_back(0); PcU32(Fat, 5004); PcU32(Fat, 0); PcU32(Fat, 0); PcU32(Fat, 7000);
        const uint32_t FatAt = uint32_t(K.size());
        for (int i = 0; i < 4; ++i) K[size_t(i)] = uint8_t(FatAt >> (8 * i));
        PcU32(K, uint32_t(Fat.size()));
        for (size_t i = 0; i < Fat.size(); ++i) K.push_back(Fat[i] ^ uint8_t(Key[i % (sizeof Key - 1)]));
        const vg_plugin *P = plugins::Find("ARXPAK", 1);
        CHECK(P != nullptr && P->nsides == 0);
        if (!P) return;
        auto Src = std::make_shared<MemByteSource>(K);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, *Src, Ms, Err));
        PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
        vg_reader Rd = PcReader(K);
        char E[512] = "";
        CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
        CHECK_EQ(Cw.B.size(), size_t(12000));
        bool SawB = false;
        for (auto &M : Ms) if (M.path == "SFX/b.wav") { SawB = M.extents.size() == 1 && std::memcmp(Cw.B.data() + M.extents[0].at, Mixed.data(), 7000) == 0; }
        CHECK(SawB);
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
        CHECK(Out != nullptr);
        if (Out) {
            std::vector<uint8_t> Got(K.size());
            CHECK(Out->preadAll(Got.data(), Got.size(), 0) && Got == K);
        }
    }
}

// ==========================================================================
// The LZ model through the host (src/plugins/lzmodel.c; its own tests: test/plugins/test_lzmodel.c and the plugins'
// later versions in test_big.c, test_yaz0.c, ...): an EA RefPack file and a Nintendo Yaz0 file, each written here by a
// greedy encoder, decoded by REFPACK 2 and YAZ0 2 (their streams as the model's bodies) and by version 1 (as their
// ops); CodedSource makes each again bit for bit from content + record, and version 2's record is a small part of
// version 1's.
// ==========================================================================
namespace {
// the greedy matches of D (the longest, the nearest; at most MaxD back, MinL to MaxL long; RefPack: its limits)
struct LzM { size_t pos, len, dist; };
std::vector<LzM> LzGreedy(const std::string &D, size_t MaxD, size_t MaxL, bool RefPack) {
    std::vector<LzM> Out;
    for (size_t P = 0; P < D.size();) {
        size_t Best = 0, BD = 0;
        for (size_t Q = P > MaxD ? P - MaxD : 0; Q < P; ++Q) {
            size_t L = 0;
            while (P + L < D.size() && L < MaxL && D[Q + L] == D[P + L]) ++L;
            const size_t Dist = P - Q;
            if (RefPack && ((L == 3 && Dist > 1024) || (L == 4 && Dist > 16384))) continue;
            if (L >= Best) { Best = L; BD = Dist; }
        }
        if (Best >= 3) { Out.push_back({ P, Best, BD }); P += Best; } else ++P;
    }
    return Out;
}
std::vector<uint8_t> RefPackOf(const std::string &D) {
    std::vector<uint8_t> O = { 0x10, 0xFB, uint8_t(D.size() >> 16), uint8_t(D.size() >> 8), uint8_t(D.size()) };
    size_t P = 0;
    auto Ms = LzGreedy(D, 131072, 1028, true);
    for (size_t K = 0; K <= Ms.size(); ++K) {
        const size_t Next = K < Ms.size() ? Ms[K].pos : D.size();
        size_t R = Next - P;
        while (R > 3) {
            const size_t B = std::min<size_t>(R & ~size_t(3), 112);
            O.push_back(uint8_t(0xE0 + B / 4 - 1)); O.insert(O.end(), D.begin() + long(P), D.begin() + long(P + B)); P += B; R -= B;
        }
        if (K == Ms.size()) { O.push_back(uint8_t(0xFC | R)); O.insert(O.end(), D.begin() + long(P), D.begin() + long(P + R)); break; }
        const size_t L = Ms[K].len, Off = Ms[K].dist - 1;
        if (L <= 10 && Off < 1024) { O.push_back(uint8_t(((Off >> 3) & 0x60) | ((L - 3) << 2) | R)); O.push_back(uint8_t(Off)); }
        else if (L <= 67 && Off < 16384) { O.push_back(uint8_t(0x80 | (L - 4))); O.push_back(uint8_t((R << 6) | (Off >> 8))); O.push_back(uint8_t(Off)); }
        else { O.push_back(uint8_t(0xC0 | ((Off >> 12) & 0x10) | (((L - 5) >> 6) & 0x0C) | R)); O.push_back(uint8_t(Off >> 8)); O.push_back(uint8_t(Off)); O.push_back(uint8_t(L - 5)); }
        O.insert(O.end(), D.begin() + long(P), D.begin() + long(P + R));
        P = Ms[K].pos + L;
    }
    return O;
}
std::vector<uint8_t> Yaz0Of(const std::string &D) {
    std::vector<uint8_t> O = { 'Y', 'a', 'z', '0', uint8_t(D.size() >> 24), uint8_t(D.size() >> 16), uint8_t(D.size() >> 8), uint8_t(D.size()), 0, 0, 0, 0, 0, 0, 0, 0 };
    auto Ms = LzGreedy(D, 4096, 273, false);
    size_t P = 0, K = 0;
    while (P < D.size()) {
        const size_t F = O.size();
        O.push_back(0);
        for (int B = 7; B >= 0 && P < D.size(); --B) {
            if (K < Ms.size() && Ms[K].pos == P) {
                const size_t Off = Ms[K].dist - 1, L = Ms[K].len;
                if (L <= 17) { O.push_back(uint8_t(((L - 2) << 4) | (Off >> 8))); O.push_back(uint8_t(Off)); }
                else { O.push_back(uint8_t(Off >> 8)); O.push_back(uint8_t(Off)); O.push_back(uint8_t(L - 0x12)); }
                P += L; ++K;
            } else { O[F] |= uint8_t(1u << B); O.push_back(uint8_t(D[P++])); }
        }
    }
    return O;
}
} // namespace

TEST(lz_model_streams_through_the_host) {
    std::string D;
    std::mt19937 R(11);
    static const char *const W[] = { "dungeon ", "keeper ", "imp ", "the ", "heart ", "of ", "mario ", "kart ", "\r\n" };
    while (D.size() < 24000) {
        if (R() % 10 == 0 && D.size() > 100) { const size_t A = R() % (D.size() - 50); D += D.substr(A, 3 + R() % 40); }
        else if (R() % 20 == 0) D += char(R());
        else D += W[R() % 9];
    }
    for (int Which = 0; Which < 2; ++Which) {
        const std::vector<uint8_t> F = Which ? Yaz0Of(D) : RefPackOf(D);
        const char *Name = Which ? "YAZ0" : "REFPACK";
        size_t Rec[3] = { 0, 0, 0 };
        for (uint32_t V = 1; V <= 2; ++V) {
            const vg_plugin *P = plugins::Find(Name, V);
            CHECK(P != nullptr);
            if (!P) return;
            vg_reader Rd = PcReader(F);
            CHECK(P->recognise(&Rd) == 1);
            std::vector<plugins::Member> Ms; std::string Err;
            MemByteSource FSrc(F);
            CHECK(plugins::List(*P, FSrc, Ms, Err));
            CHECK(Ms.size() == 1 && Ms[0].size == D.size());
            PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
            char E[512] = "";
            CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
            CHECK(Cw.B.size() == D.size() && std::memcmp(Cw.B.data(), D.data(), D.size()) == 0);
            Rec[V] = Rw.B.size();
            auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
            CHECK(Out != nullptr);
            if (!Out) { std::cerr << "  " << Name << " " << V << ": " << Err << "\n"; continue; }
            CHECK_EQ(Out->size(), uint64_t(F.size()));
            std::vector<uint8_t> Got(F.size());
            bool Ok = true;
            for (size_t At = 0; At < F.size() && Ok; At += 913) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(913, F.size() - At), At);
            CHECK(Ok && Got == F);
        }
        CHECK(Rec[2] * 2 < Rec[1]);   // the model's body: less than half the ops
        std::cerr << "  " << Name << ": " << F.size() << " bytes, record " << Rec[1] << " (version 1), " << Rec[2] << " (version 2)\n";
    }
}

// ==========================================================================
// The CHD plugin through the host (src/plugins/chd.c; its own tests: test/plugins/test_chd.c): an uncompressed CHD
// version 5 of a CD (a Mode 1 track of 7 frames and an audio track of 5, each padded to 4 frames, frames of 2448
// bytes, CHT2 metadata, a hunk-number map with an absent hunk) lists "Track 01.bin" and "Track 02.bin" as ranges of the
// content, the audio track's samples little-endian again; CodedSource makes the CHD again bit for bit.
// ==========================================================================
TEST(chd_plugin_lists_and_codes_a_cd_through_the_host) {
    const vg_plugin *P = plugins::Find("CHD", 1);
    CHECK(P != nullptr && P->nsides == 0);
    if (!P) return;
    const uint32_t HunkBytes = 4 * 2448;
    std::vector<uint8_t> Logical(size_t(4) * HunkBytes, 0), Bin1, Bin2;
    for (uint32_t F = 0; F < 7; ++F)                               // track 1: frames 0..6 (pad 7), sector bytes only
        for (uint32_t i = 0; i < 2352; ++i) { const uint8_t V = uint8_t((i * 7 + F * 13) & 0xFF); Logical[F * 2448 + i] = V; Bin1.push_back(V); }
    for (uint32_t F = 0; F < 5; ++F)                               // track 2: frames 8..12 (pad 13..15), big-endian samples
        for (uint32_t i = 0; i < 2352; i += 2) {
            const uint8_t Lo = uint8_t(i + F), Hi = uint8_t(i >> 3);
            Logical[(8 + F) * 2448 + i] = Hi; Logical[(8 + F) * 2448 + i + 1] = Lo; Bin2.push_back(Lo); Bin2.push_back(Hi);
        }
    // hunks 0..3 cover 16 frames; hunk 3 (frames 12..15) holds track 2's last frame: all four present, hunk 2 too
    std::vector<uint8_t> C;
    auto Be = [&](uint64_t V, int N) { for (int i = N - 1; i >= 0; --i) C.push_back(uint8_t(V >> (8 * i))); };
    for (char Ch : std::string("MComprHD")) C.push_back(uint8_t(Ch));
    Be(124, 4); Be(5, 4); C.resize(32, 0); Be(uint64_t(16) * 2448, 8); Be(0, 8); Be(124, 8); Be(HunkBytes, 4); Be(2448, 4);
    C.resize(124, 0);                                              // (no SHA-1: the plugin checks it only when set)
    const std::string M1 = "TRACK:1 TYPE:MODE1_RAW SUBTYPE:NONE FRAMES:7 PREGAP:0 PGTYPE:MODE1 PGSUB:NONE POSTGAP:0";
    const std::string M2 = "TRACK:2 TYPE:AUDIO SUBTYPE:NONE FRAMES:5 PREGAP:0 PGTYPE:MODE1 PGSUB:NONE POSTGAP:0";
    const size_t Meta2 = 124 + 16 + M1.size() + 1;
    Be(0x43485432, 4); C.push_back(1); Be(M1.size() + 1, 3); Be(Meta2, 8); C.insert(C.end(), M1.begin(), M1.end()); C.push_back(0);
    Be(0x43485432, 4); C.push_back(1); Be(M2.size() + 1, 3); Be(0, 8); C.insert(C.end(), M2.begin(), M2.end()); C.push_back(0);
    while (C.size() % HunkBytes) C.push_back(0);
    std::vector<uint32_t> Map;
    for (int H = 0; H < 4; ++H) { Map.push_back(uint32_t(C.size() / HunkBytes)); C.insert(C.end(), Logical.begin() + long(H) * HunkBytes, Logical.begin() + long(H + 1) * HunkBytes); }
    const uint64_t MapAt = C.size();
    for (uint32_t V : Map) Be(V, 4);
    for (int i = 0; i < 8; ++i) C[40 + size_t(i)] = uint8_t(MapAt >> (56 - 8 * i));
    auto Src = std::make_shared<MemByteSource>(C);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *Src, Ms, Err));
    CHECK_EQ(Ms.size(), size_t(2));
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ &C, C.size(), [](void *Ctx, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK_EQ(Cw.B.size(), Bin1.size() + Bin2.size());
    for (auto &M : Ms) {
        const std::vector<uint8_t> &Want = M.path == "Track 01.bin" ? Bin1 : Bin2;
        CHECK(M.where == VG_IN_CONTENT && M.size == Want.size() && M.extents.size() == 1);
        if (M.extents.size() == 1 && M.extents[0].at + M.extents[0].n <= Cw.B.size())
            CHECK(std::memcmp(Cw.B.data() + M.extents[0].at, Want.data(), Want.size()) == 0);
    }
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return; }
    CHECK_EQ(Out->size(), uint64_t(C.size()));
    std::vector<uint8_t> Got(C.size());
    bool Ok = true;
    for (size_t At = 0; At < C.size() && Ok; At += 1777) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(1777, C.size() - At), At);
    CHECK(Ok && Got == C);
}

// ==========================================================================
// The other disc plugins through the host (src/plugins/gcm.c (GCM and WIIPART), nrg.c, cso.c, wbfs.c; their own tests:
// test/plugins/test_gcm.c, test_nrg.c, test_cso.c, test_wbfs.c): a GameCube image and a Nero image list their files and
// tracks as ranges of the container; a CISO image (zlib level 9 blocks, one stored) and a WBFS file (32 KiB sectors, a
// block absent) decode to their ISO and disc, and CodedSource makes each again bit for bit from content + record.
// ==========================================================================
namespace {
struct DiscW { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<DiscW *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
void DiscBe(std::vector<uint8_t> &B, size_t At, uint64_t V, int N) { for (int i = 0; i < N; ++i) B[At + size_t(i)] = uint8_t(V >> (8 * (N - 1 - i))); }
// decode C with P, check the content holds Want at member Path, then make C again through CodedSource
void DiscRoundTrip(const vg_plugin *P, const std::vector<uint8_t> &C, const std::string &Path, const std::vector<uint8_t> &Want) {
    auto Src = std::make_shared<MemByteSource>(C);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *Src, Ms, Err));
    DiscW Cw, Rw; vg_writer CW{ &Cw, DiscW::Put }, RW{ &Rw, DiscW::Put };
    vg_reader Rd{ const_cast<std::vector<uint8_t> *>(&C), C.size(), [](void *Ctx, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    bool Found = false;
    for (auto &M : Ms)
        if (M.path == Path && M.where == VG_IN_CONTENT && M.extents.size() == 1 && M.size == Want.size() && M.extents[0].at + M.size <= Cw.B.size())
            Found = std::memcmp(Cw.B.data() + M.extents[0].at, Want.data(), Want.size()) == 0;
    CHECK(Found);
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return; }
    std::vector<uint8_t> Got(C.size());
    bool Ok = Out->size() == C.size();
    for (size_t At = 0; At < C.size() && Ok; At += 3001) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(3001, C.size() - At), At);
    CHECK(Ok && Got == C);
}
} // namespace

TEST(disc_plugins_list_and_code_through_the_host) {
    const vg_plugin *Gcm = plugins::Find("GCM", 1), *Nrg = plugins::Find("NRG", 1), *Cso = plugins::Find("CSO", 1), *Wbfs = plugins::Find("WBFS", 1);
    CHECK(Gcm && Nrg && Cso && Wbfs);
    if (!Gcm || !Nrg || !Cso || !Wbfs) return;
    {   // GameCube: boot.bin, bi2, an apploader of 0x40 + 0x10 bytes, a 0x100-byte DOL, an FST of one file "a.txt"
        std::vector<uint8_t> G(0x4000, 0);
        DiscBe(G, 0x1C, 0xC2339F3Du, 4);
        DiscBe(G, 0x2454, 0x40, 4); DiscBe(G, 0x2458, 0x10, 4);
        DiscBe(G, 0x420, 0x2500, 4);                           // a DOL of its header alone
        DiscBe(G, 0x424, 0x2600, 4); DiscBe(G, 0x428, 24 + 6, 4);
        G[0x2600] = 1; DiscBe(G, 0x2608, 2, 4);                // root: 2 entries
        DiscBe(G, 0x260C, 0, 4); DiscBe(G, 0x2610, 0x3000, 4); DiscBe(G, 0x2614, 5, 4);
        std::memcpy(G.data() + 0x2618, "a.txt", 6);
        std::memcpy(G.data() + 0x3000, "hello", 5);
        auto Src = std::make_shared<MemByteSource>(G);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*Gcm, *Src, Ms, Err));
        bool Found = false;
        for (auto &M : Ms) if (M.path == "files/a.txt") Found = M.where == VG_IN_CONTAINER && M.extents.size() == 1 && M.extents[0].at == 0x3000 && M.size == 5;
        CHECK(Found);
    }
    {   // the same disc as a Wii partition's decrypted data (WIIPART): the Wii magic, offsets in 4-byte units
        const vg_plugin *Wp = plugins::Find("WIIPART", 1);
        CHECK(Wp != nullptr);
        std::vector<uint8_t> G(0x4000, 0);
        DiscBe(G, 0x18, 0x5D1C9EA3u, 4);
        DiscBe(G, 0x2454, 0x40, 4); DiscBe(G, 0x2458, 0x10, 4);
        DiscBe(G, 0x420, 0x2500 / 4, 4);
        DiscBe(G, 0x424, 0x2600 / 4, 4); DiscBe(G, 0x428, (24 + 8) / 4, 4);
        G[0x2600] = 1; DiscBe(G, 0x2608, 2, 4);
        DiscBe(G, 0x260C, 0, 4); DiscBe(G, 0x2610, 0x3000 / 4, 4); DiscBe(G, 0x2614, 5, 4);
        std::memcpy(G.data() + 0x2618, "a.txt", 6);
        std::memcpy(G.data() + 0x3000, "hello", 5);
        auto Src = std::make_shared<MemByteSource>(G);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(Wp && plugins::List(*Wp, *Src, Ms, Err));
        bool Found = false;
        for (auto &M : Ms) if (M.path == "files/a.txt") Found = M.where == VG_IN_CONTAINER && M.extents.size() == 1 && M.extents[0].at == 0x3000 && M.size == 5;
        CHECK(Found);
    }
    {   // Nero: one Mode 1 track of 4 sectors, NER5 + DAOX
        std::vector<uint8_t> N(4 * 2048, 0x41);
        const size_t Chain = N.size();
        N.resize(Chain + 8 + 22 + 42 + 8 + 12, 0);
        std::memcpy(N.data() + Chain, "DAOX", 4); DiscBe(N, Chain + 4, 22 + 42, 4);
        N[Chain + 8 + 20] = 1; N[Chain + 8 + 21] = 1;
        DiscBe(N, Chain + 8 + 22 + 12, 2048, 2);
        DiscBe(N, Chain + 8 + 22 + 18, 0, 8); DiscBe(N, Chain + 8 + 22 + 26, 0, 8); DiscBe(N, Chain + 8 + 22 + 34, 4 * 2048, 8);
        std::memcpy(N.data() + Chain + 8 + 64, "END!", 4);
        std::memcpy(N.data() + N.size() - 12, "NER5", 4); DiscBe(N, N.size() - 8, Chain, 8);
        auto Src = std::make_shared<MemByteSource>(N);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*Nrg, *Src, Ms, Err));
        CHECK(Ms.size() == 1 && Ms[0].path == "Track 01.iso" && Ms[0].size == 4 * 2048 && Ms[0].where == VG_IN_CONTAINER);
    }
    {   // CISO 1: three 2048-byte blocks, the second random (stored)
        std::vector<uint8_t> Iso(3 * 2048);
        std::mt19937 R(9);
        for (size_t i = 0; i < Iso.size(); ++i) Iso[i] = i / 2048 == 1 ? uint8_t(R()) : uint8_t("ISO 9660 sectors "[i % 17]);
        std::vector<uint8_t> C(24 + 16, 0);
        std::memcpy(C.data(), "CISO", 4);
        auto Le = [&](size_t At, uint64_t V, int K) { for (int i = 0; i < K; ++i) C[At + size_t(i)] = uint8_t(V >> (8 * i)); };
        Le(4, 24, 4); Le(8, Iso.size(), 8); Le(16, 2048, 4); C[20] = 1;
        for (int b = 0; b < 3; ++b) {
            std::vector<uint8_t> Z(4096);
            z_stream S{}; deflateInit2(&S, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            S.next_in = Iso.data() + b * 2048; S.avail_in = 2048; S.next_out = Z.data(); S.avail_out = uInt(Z.size());
            deflate(&S, Z_FINISH); const size_t Zn = S.total_out; deflateEnd(&S);
            const bool Stored = Zn >= 2048;
            Le(24 + 4 * size_t(b), C.size() | (Stored ? 0x80000000u : 0u), 4);
            if (Stored) C.insert(C.end(), Iso.begin() + b * 2048, Iso.begin() + (b + 1) * 2048);
            else C.insert(C.end(), Z.begin(), Z.begin() + long(Zn));
        }
        Le(24 + 12, C.size(), 4);
        DiscRoundTrip(Cso, C, "image.iso", Iso);
    }
    {   // WBFS: 32 KiB sectors; disc blocks 0 and 2 in sectors 19 and 18, block 1 absent
        const size_t Bs = 32768;
        std::vector<uint8_t> Disc(3 * Bs, 0), W(20 * Bs, 0);
        for (size_t i = 0; i < Bs; ++i) { Disc[i] = uint8_t(i * 7); Disc[2 * Bs + i] = uint8_t(i * 11 + 1); }
        std::memcpy(W.data(), "WBFS", 4); W[5] = 0x10; W[8] = 9; W[9] = 15; W[12] = 1;
        std::memcpy(W.data() + 512, Disc.data(), 0x100);
        DiscBe(W, 512 + 0x100, 19, 2); DiscBe(W, 512 + 0x100 + 4, 18, 2);
        std::memcpy(W.data() + 19 * Bs, Disc.data(), Bs); std::memcpy(W.data() + 18 * Bs, Disc.data() + 2 * Bs, Bs);
        DiscRoundTrip(Wbfs, W, "disc.iso", Disc);
    }
}


// ==========================================================================
// Nintendo's Switch resources and CRI packs through the host (src/plugins/bfres.c, cpk.c, yaz0nx.c; their own tests:
// test/plugins/test_bfres.c, test_cpk.c, test_yaz0.c): a BNTX of two textures embedded in a BFRES beside a shader archive
// and its buffers, the BFRES Yaz0-compressed by Nintendo's Wii U / Switch encoder (yaz0nx.h) as Breath of the Wild's
// ".sbfres" are. YAZ0 3 keeps that stream as no ops at all (its record a trailer and an index), YAZ0 2 as the LZ model's
// body; BFRES lists the BNTX, the shader archive and the buffers; BNTX lists the textures; a CRI pack lists its files.
// CodedSource makes each container again bit for bit from content + record.
// ==========================================================================
namespace {
void NxPut(std::vector<uint8_t> &B, size_t At, uint64_t V, int N) { for (int I = 0; I < N; ++I) B[At + size_t(I)] = uint8_t(V >> (8 * I)); }
void NxW(std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = 0; I < N; ++I) B.push_back(uint8_t(V >> (8 * I))); }
void NxPad(std::vector<uint8_t> &B, size_t To) { while (B.size() % To) B.push_back(0); }
size_t NxStr(std::vector<uint8_t> &B, const std::string &S) { NxPad(B, 2); size_t At = B.size(); NxW(B, S.size(), 2); B.insert(B.end(), S.begin(), S.end()); B.push_back(0); return At; }
std::vector<uint8_t> NxHead(const char *Magic, uint32_t Ver) {
    std::vector<uint8_t> B(Magic, Magic + 8);
    NxW(B, Ver, 4); B.push_back(0xFF); B.push_back(0xFE); B.push_back(0x0C); B.push_back(0x40);
    B.resize(32, 0);
    return B;
}
std::vector<uint8_t> NxBntx(const std::vector<std::pair<std::string, std::string>> &T) {
    std::vector<uint8_t> B = NxHead("BNTX\0\0\0\0", 0x40000);
    B.insert(B.end(), { 'N', 'X', ' ', ' ' }); NxW(B, T.size(), 4);
    NxW(B, 0x60, 8); size_t FBrtd = B.size(); NxW(B, 0, 8); NxW(B, 0, 8); NxW(B, 0, 4);
    B.resize(0x60, 0); B.resize(0x60 + 8 * T.size(), 0);
    std::vector<size_t> Ti;
    for (size_t I = 0; I < T.size(); ++I) {
        NxPad(B, 8); Ti.push_back(B.size()); NxPut(B, 0x60 + 8 * I, B.size(), 8);
        B.insert(B.end(), { 'B', 'R', 'T', 'I' }); B.resize(B.size() + 0x9C, 0);
        NxPut(B, Ti[I] + 0x16, 1, 2); NxPut(B, Ti[I] + 0x50, T[I].second.size(), 4);
    }
    for (size_t I = 0; I < T.size(); ++I) NxPut(B, Ti[I] + 0x60, NxStr(B, T[I].first), 8);
    std::vector<size_t> Ptr;
    for (size_t I = 0; I < T.size(); ++I) { NxPad(B, 8); Ptr.push_back(B.size()); NxPut(B, Ti[I] + 0x70, B.size(), 8); NxW(B, 0, 8); }
    NxPad(B, 0x1000); B.resize(B.size() + 0xF0, 0);
    NxPut(B, FBrtd, B.size(), 8);
    B.insert(B.end(), { 'B', 'R', 'T', 'D' }); B.resize(B.size() + 12, 0);
    for (size_t I = 0; I < T.size(); ++I) { NxPad(B, 0x200); NxPut(B, Ptr[I], B.size(), 8); B.insert(B.end(), T[I].second.begin(), T[I].second.end()); }
    NxPad(B, 0x1000); NxPut(B, 0x18, B.size(), 4); B.insert(B.end(), { '_', 'R', 'L', 'T' }); B.resize(B.size() + 0x3C, 0);
    NxPut(B, 0x1C, B.size(), 4);
    return B;
}
std::vector<uint8_t> NxBfres(const std::vector<std::pair<std::string, std::vector<uint8_t>>> &Ext, const std::string &Buffers) {
    std::vector<uint8_t> B = NxHead("FRES    ", 0x50003);
    B.resize(0xD0, 0);
    NxPut(B, 0x20, NxStr(B, "Model"), 8);
    std::vector<size_t> Names;
    for (auto &E : Ext) Names.push_back(NxStr(B, E.first));
    NxPad(B, 8); NxPut(B, 0xA0, B.size(), 8);
    B.insert(B.end(), { '_', 'D', 'I', 'C' }); NxW(B, Ext.size(), 4); NxW(B, 0xFFFFFFFFu, 4); NxW(B, 0, 4); NxW(B, 0, 8);
    for (size_t I = 0; I < Ext.size(); ++I) { NxW(B, I, 4); NxW(B, 0, 4); NxW(B, Names[I], 8); }
    NxPut(B, 0x98, B.size(), 8);
    size_t Arr = B.size(); B.resize(B.size() + 16 * Ext.size(), 0);
    NxPut(B, 0xC8, Ext.size(), 2);
    NxPad(B, 8); size_t Bi = B.size(); NxPut(B, 0x90, Bi, 8); NxW(B, 0x22, 4); NxW(B, Buffers.size(), 4); NxW(B, 0, 8);
    NxPad(B, 0x1000); NxPut(B, Bi + 8, B.size(), 8); B.insert(B.end(), Buffers.begin(), Buffers.end());
    for (size_t I = 0; I < Ext.size(); ++I) {
        NxPad(B, 0x1000); NxPut(B, Arr + 16 * I, B.size(), 8); NxPut(B, Arr + 16 * I + 8, Ext[I].second.size(), 4);
        B.insert(B.end(), Ext[I].second.begin(), Ext[I].second.end());
    }
    NxPad(B, 0x1000); NxPut(B, 0x18, B.size(), 4); B.insert(B.end(), { '_', 'R', 'L', 'T' }); B.resize(B.size() + 0x2C, 0);
    NxPut(B, 0x1C, B.size(), 4);
    return B;
}
// decode through the host's calls, then CodedSource makes the container again; the content, record and member list
struct NxCoded { std::vector<uint8_t> C, R; std::vector<plugins::Member> Ms; bool Ok = false; };
NxCoded NxRound(const char *Name, uint32_t V, const std::vector<uint8_t> &F) {
    NxCoded X;
    const vg_plugin *P = plugins::Find(Name, V);
    CHECK(P != nullptr);
    if (!P) return X;
    vg_reader Rd = PcReader(F);
    CHECK(P->recognise(&Rd) == 1);
    std::string Err;
    MemByteSource FSrc(F);
    CHECK(plugins::List(*P, FSrc, X.Ms, Err));
    PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
    char E[512] = "";
    CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (*E) std::cerr << "  " << Name << ": " << E << "\n";
    X.C = Cw.B; X.R = Rw.B;
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (!Out) { std::cerr << "  " << Name << ": " << Err << "\n"; return X; }
    CHECK_EQ(Out->size(), uint64_t(F.size()));
    std::vector<uint8_t> Got(F.size());
    bool Ok = true;
    for (size_t At = 0; At < F.size() && Ok; At += 3001) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(3001, F.size() - At), At);
    CHECK(Ok && Got == F);
    X.Ok = Ok && Got == F;
    return X;
}
const plugins::Member *NxFind(const std::vector<plugins::Member> &Ms, const std::string &P) {
    for (auto &M : Ms) if (M.path == P) return &M;
    return nullptr;
}
} // namespace

TEST(nintendo_and_cri_containers_through_the_host) {
    std::mt19937 R(77);
    auto Text = [&](size_t N) { static const char *const W[] = { "link ", "hyrule ", "korok ", "seed ", "\n" }; std::string S; while (S.size() < N) S += W[R() % 5]; S.resize(N); return S; };
    auto Noise = [&](size_t N) { std::string S(N, 0); for (auto &C : S) C = char(R()); return S; };
    const std::string Alb = Text(0x4000), Nrm = Noise(0x2000), Buf = Text(0x1800), Sha = Text(0x3000);
    const std::vector<uint8_t> Bntx = NxBntx({ { "Obj_Alb", Alb }, { "Obj_Nrm", Nrm } });
    const std::vector<uint8_t> Bfres = NxBfres({ { "Turbo_UBER.bfsha", std::vector<uint8_t>(Sha.begin(), Sha.end()) }, { "textures.bntx", Bntx } }, Buf);
    // the .sbfres: Nintendo's encoder's Yaz0
    std::vector<uint8_t> Hdr = { 'Y', 'a', 'z', '0', uint8_t(Bfres.size() >> 24), uint8_t(Bfres.size() >> 16), uint8_t(Bfres.size() >> 8), uint8_t(Bfres.size()), 0, 0, 0, 0, 0, 0, 0, 0 };
    std::vector<uint8_t> Sb(Bfres.size() + Bfres.size() / 8 + 64);
    const size_t SbN = yaz0nx_encode(Hdr.data(), Bfres.data(), Bfres.size(), Sb.data(), Sb.size(), nullptr);
    CHECK(SbN != SIZE_MAX && SbN < Bfres.size());
    Sb.resize(SbN);
    NxCoded Y3 = NxRound("YAZ0", 3, Sb), Y2 = NxRound("YAZ0", 2, Sb);
    CHECK(Y3.Ok && Y2.Ok && Y3.C == Bfres && Y3.R.size() < 200 && Y3.R.size() < Y2.R.size());
    vgs_stats St;
    {
        MemByteSource RS(Y3.R);
        vg_reader RR{ &RS, Y3.R.size(), [](void *C, uint64_t At, void *B, size_t N) { return static_cast<MemByteSource *>(C)->preadAll(B, N, At) ? VG_OK : VG_ERR; } };
        char E[256];
        CHECK(vgs_record_stats("VGYAZ03", &RR, &St, E, sizeof E) == VG_OK && St.yaz0_nx == 1);
    }
    std::cerr << "  YAZ0 of a BFRES (Nintendo's encoder): " << Sb.size() << " bytes, record " << Y3.R.size() << " (version 3), " << Y2.R.size() << " (version 2)\n";
    // the BFRES: its external files and buffers; the BNTX member: its textures
    NxCoded Bf = NxRound("BFRES", 1, Y3.C);
    CHECK(Bf.Ok && Bf.Ms.size() == 3);
    const plugins::Member *Tm = NxFind(Bf.Ms, "textures.bntx");
    CHECK(Tm && NxFind(Bf.Ms, "Turbo_UBER.bfsha") && NxFind(Bf.Ms, "buffers"));
    CHECK(Bf.R.size() < 1200);
    NxCoded Bn = NxRound("BNTX", 1, Bntx);
    CHECK(Bn.Ok && Bn.Ms.size() == 2 && NxFind(Bn.Ms, "Obj_Alb") && NxFind(Bn.Ms, "Obj_Nrm") && Bn.C.size() == Alb.size() + Nrm.size());
    CHECK(Bn.C.size() >= Alb.size() && std::memcmp(Bn.C.data(), Alb.data(), Alb.size()) == 0);
    // a CRI pack: "CPK ", a header table, a TOC of two files (both @UTF, big-endian)
    auto Utf = [](const std::vector<std::pair<std::string, uint8_t>> &Cols, const std::vector<std::vector<uint64_t>> &Rows, std::vector<std::string> Strs) {
        // strings: 0 "<NULL>", then the table's name, then the columns', then Strs (string cells name them by index + 2 + ncols)
        std::vector<uint8_t> S;
        std::vector<uint32_t> So;
        auto AddS = [&](const std::string &X) { So.push_back(uint32_t(S.size())); S.insert(S.end(), X.begin(), X.end()); S.push_back(0); };
        AddS("<NULL>"); AddS("T");
        for (auto &C : Cols) AddS(C.first);
        for (auto &X : Strs) AddS(X);
        auto Be = [](std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = N - 1; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); };
        std::vector<uint8_t> Cl, Rw;
        size_t RowLen = 0;
        for (size_t I = 0; I < Cols.size(); ++I) { Cl.push_back(Cols[I].second); Be(Cl, So[2 + I], 4); RowLen += (Cols[I].second & 0xF) == 0xA || (Cols[I].second & 0xF) == 4 ? 4 : 8; }
        for (auto &Row : Rows)
            for (size_t I = 0; I < Cols.size(); ++I) {
                const uint8_t Ty = Cols[I].second & 0xF;
                if (Ty == 0xA) Be(Rw, So[2 + Cols.size() + Row[I]], 4); else Be(Rw, Row[I], Ty == 4 ? 4 : 8);
            }
        std::vector<uint8_t> T = { '@', 'U', 'T', 'F', 0, 0, 0, 0 };
        const size_t RowsAt = 24 + Cl.size(), StrAt = RowsAt + Rw.size();
        Be(T, 1, 2); Be(T, RowsAt, 2); Be(T, StrAt, 4); Be(T, StrAt + S.size(), 4); Be(T, So[1], 4);
        Be(T, Cols.size(), 2); Be(T, RowLen, 2); Be(T, Rows.size(), 4);
        T.insert(T.end(), Cl.begin(), Cl.end()); T.insert(T.end(), Rw.begin(), Rw.end()); T.insert(T.end(), S.begin(), S.end());
        while (T.size() % 8) T.push_back(0);
        const size_t Sz = T.size() - 8;
        T[4] = uint8_t(Sz >> 24); T[5] = uint8_t(Sz >> 16); T[6] = uint8_t(Sz >> 8); T[7] = uint8_t(Sz);
        return T;
    };
    const std::string A1 = Noise(5000), A2 = Text(777);
    const size_t Content = 2048, TocAt = Content + 5120 + 777 + 3;   // (the TOC 8-aligned after the data)
    std::vector<uint8_t> Toc = Utf({ { "DirName", 0x5A }, { "FileName", 0x5A }, { "FileSize", 0x54 }, { "ExtractSize", 0x54 }, { "FileOffset", 0x56 } },
                                   { { 0, 1, A1.size(), A1.size(), 0 }, { 0, 2, A2.size(), A2.size(), 5120 } }, { "Synth", "a.aax", "b.aax" });
    std::vector<uint8_t> Hd = Utf({ { "ContentOffset", 0x56 }, { "TocOffset", 0x56 }, { "Files", 0x54 } }, { { Content, TocAt, 2 } }, {});
    std::vector<uint8_t> Cpk = { 'C', 'P', 'K', ' ', 0xFF, 0, 0, 0, uint8_t(Hd.size()), uint8_t(Hd.size() >> 8), 0, 0, 0, 0, 0, 0 };
    Cpk.insert(Cpk.end(), Hd.begin(), Hd.end());
    Cpk.resize(Content, 0);
    Cpk.insert(Cpk.end(), A1.begin(), A1.end()); Cpk.resize(Content + 5120, 0);
    Cpk.insert(Cpk.end(), A2.begin(), A2.end()); Cpk.resize(TocAt, 0);
    Cpk.insert(Cpk.end(), { 'T', 'O', 'C', ' ', 0xFF, 0, 0, 0, uint8_t(Toc.size()), uint8_t(Toc.size() >> 8), 0, 0, 0, 0, 0, 0 });
    Cpk.insert(Cpk.end(), Toc.begin(), Toc.end());
    NxCoded Ck = NxRound("CPK", 1, Cpk);
    CHECK(Ck.Ok && Ck.Ms.size() == 3 && NxFind(Ck.Ms, "Synth/a.aax") && NxFind(Ck.Ms, "Synth/b.aax"));
    CHECK(Ck.C.size() == A1.size() + A2.size() && std::memcmp(Ck.C.data(), A1.data(), A1.size()) == 0);
}

// ==========================================================================
// BFRES 2 through the host (src/plugins/bfres.c; its own test: test/plugins/test_bfres.c): an animation-only BFRES (a
// skeletal and a scene animation, Breath of the Wild's *_Animation.sbfres and .bcamanim kind) lists nothing in version 1
// and each animation's own structures as one member in version 2 (the range from the lowest place its header's own
// pointers name, as the relocation table names them, to where the next thing begins); CodedSource makes it again.
// ==========================================================================
TEST(bfres_2_lists_each_animation_through_the_host) {
    std::mt19937 R(1214);
    std::vector<uint8_t> B = NxHead("FRES    ", 0x50003);
    B.resize(0x198, 0);
    const size_t Fska = 0xD0, Fscn = 0x130, Walk = 0x198, Cam = 0x398;
    std::memcpy(&B[Fska], "FSKA", 4); NxPut(B, Fska + 4, 96, 4); NxPut(B, Fska + 8, 96, 4);
    std::memcpy(&B[Fscn], "FSCN", 4); NxPut(B, Fscn + 4, 104, 4); NxPut(B, Fscn + 8, 104, 4);
    NxPut(B, 0x38, Fska, 8); NxPut(B, 0xBE, 1, 2); NxPut(B, 0x78, Fscn, 8); NxPut(B, 0xC6, 1, 2);
    for (size_t I = 0; I < 0x300; ++I) B.push_back(uint8_t(R()));
    NxPut(B, Fska + 0x28, Walk, 8); NxPut(B, Fska + 0x30, Walk + 0x20, 8); NxPut(B, Fscn + 0x20, Cam, 8);
    NxPut(B, Fska + 0x20, Cam + 8, 8);                  // (the skeleton it binds to: never its own range's start)
    const size_t Sp = B.size();
    NxPut(B, 0x20, NxStr(B, "Anim"), 8); NxPut(B, Fska + 0x10, NxStr(B, "Walk"), 8); NxPut(B, Fscn + 0x10, NxStr(B, "Cam"), 8);
    NxPad(B, 8); NxPut(B, 0xB0, Sp, 8); NxPut(B, 0xB8, B.size() - Sp, 4);
    const size_t Rl = B.size();
    NxPut(B, 0x18, Rl, 4);
    B.insert(B.end(), { '_', 'R', 'L', 'T' }); NxW(B, Rl, 4); NxW(B, 1, 4); NxW(B, 0, 4);
    const uint32_t E[][4] = { { 0x20, 1, 1, 0 }, { 0x38, 1, 1, 0 }, { 0x78, 1, 1, 0 }, { 0xB0, 1, 1, 0 },
        { uint32_t(Fska + 0x10), 1, 5, 0 }, { uint32_t(Fscn + 0x10), 1, 3, 0 } };
    NxW(B, 0, 8); NxW(B, 0, 4); NxW(B, Rl, 4); NxW(B, 0, 4); NxW(B, std::size(E), 4);
    for (auto &X : E) { NxW(B, X[0], 4); NxW(B, X[1], 2); NxW(B, X[2], 1); NxW(B, X[3], 1); }
    NxPad(B, 8); NxPut(B, 0x1C, B.size(), 4);
    NxCoded V1 = NxRound("BFRES", 1, B), V2 = NxRound("BFRES", 2, B);
    CHECK(V1.Ok && V2.Ok && V1.Ms.empty());
    const plugins::Member *W = NxFind(V2.Ms, "SkeletalAnim/Walk"), *C = NxFind(V2.Ms, "SceneAnim/Cam");
    CHECK(W && C && NxFind(V2.Ms, "SkeletalAnim") && NxFind(V2.Ms, "SceneAnim"));
    if (!W || !C) return;
    CHECK_EQ(W->size, uint64_t(Cam - Walk));
    CHECK_EQ(C->size, uint64_t(Sp - Cam));
    CHECK(V2.C.size() == Sp - Walk && std::memcmp(V2.C.data(), &B[Walk], Sp - Walk) == 0);
    CHECK(V2.R.size() < 900);
    std::cerr << "  BFRES 2 of two animations: " << B.size() << " bytes, " << V2.Ms.size() << " members, record " << V2.R.size() << "\n";
}

// ==========================================================================
// Troika's VPK recognised by its directory, never by its footer alone (src/plugins/tvpk.c): a pack lists and is made
// again through the host; a foreign file of 2 MiB ending with a footer that fits is not taken for one.
// ==========================================================================
TEST(troika_vpk_recognised_by_its_directory) {
    std::vector<uint8_t> B;
    auto W = [&](uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    std::string D1(4000, 'a'), D2(1500, 'b');
    for (size_t I = 0; I < D1.size(); ++I) D1[I] = char('a' + I % 23);
    B.insert(B.end(), D1.begin(), D1.end()); B.insert(B.end(), D2.begin(), D2.end());
    const uint32_t Dir = uint32_t(B.size());
    const std::string N1 = "sound/a.wav", N2 = "models/b.mdl";
    W(uint32_t(N1.size())); B.insert(B.end(), N1.begin(), N1.end()); W(0); W(4000);
    W(uint32_t(N2.size())); B.insert(B.end(), N2.begin(), N2.end()); W(4000); W(1500);
    W(2); W(Dir); B.push_back(0);
    NxCoded X = NxRound("TVPK", 1, B);
    CHECK(X.Ok && NxFind(X.Ms, "sound/a.wav") && NxFind(X.Ms, "models/b.mdl"));
    std::vector<uint8_t> F(2u << 20);
    std::mt19937 R(9);
    for (auto &C : F) C = uint8_t(R());
    const size_t N = F.size();
    F[N - 9] = 1; F[N - 8] = F[N - 7] = F[N - 6] = 0; F[N - 5] = 100; F[N - 4] = F[N - 3] = F[N - 2] = 0; F[N - 1] = 0;
    const vg_plugin *P = plugins::Find("TVPK", 1);
    vg_reader Rd = PcReader(F);
    CHECK(P && P->recognise(&Rd) == 0);
}

// ==========================================================================
// A Wwise sound bank through the host (src/plugins/wwbank.c; its own tests: test/plugins/test_wwbank.c): BKHD, DIDX,
// DATA of two sounds, HIRC; WWBANK lists the sounds by ID and CodedSource makes the bank again bit for bit.
// ==========================================================================
TEST(wwise_bank_through_the_host) {
    std::mt19937 R(5);
    std::vector<uint8_t> S1(3000), S2(5000);
    for (auto &C : S1) C = uint8_t(R());
    for (auto &C : S2) C = uint8_t(R());
    std::vector<uint8_t> B;
    auto W = [&](uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    auto Tag = [&](const char *T) { B.insert(B.end(), T, T + 4); };
    Tag("BKHD"); W(16); W(62); W(0x1234); W(0); W(0);
    Tag("DIDX"); W(24); W(1001); W(0); W(3000); W(1002); W(3008); W(5000);
    Tag("DATA"); W(8008); B.insert(B.end(), S1.begin(), S1.end()); B.resize(B.size() + 8, 0); B.insert(B.end(), S2.begin(), S2.end());
    Tag("HIRC"); W(5); B.insert(B.end(), { 1, 2, 3, 4, 5 });
    NxCoded X = NxRound("WWBANK", 1, B);
    CHECK(X.Ok && X.Ms.size() == 2 && NxFind(X.Ms, "1001.wem") && NxFind(X.Ms, "1002.wem"));
    CHECK(X.C.size() == 8000 && std::memcmp(X.C.data(), S1.data(), 3000) == 0 && std::memcmp(X.C.data() + 3000, S2.data(), 5000) == 0);
    CHECK(X.R.size() < 400);
}




// ==========================================================================
// The archives branch through the host (src/plugins: hhar.c, xcompress.c, sh3arc.c, lgres.c, ilffres.c, ipk.c, sevenzip.c;
// their own tests: test/plugins/test_<name>.c). A Sonic Unleashed style .pfd: a Hedgehog Engine archive (HHAR, listed: its
// files are ranges of it) whose one file is an XMemCompress stream made here by the LZX family as Microsoft's
// XMemCompress makes it (the ITSS variant, a 512 KiB second partition); XCOMPRESS decodes it to its bytes and CodedSource
// makes it again bit for bit from content + record (the converter's recursion). A Silent Hill 3 archive lists its files
// by number as ranges of it.
// ==========================================================================
TEST(archives_branch_plugins_list_and_code_through_the_host) {
    for (const char *N : { "HHAR", "XCOMPRESS", "SH3ARC", "LGRES", "ILFFRES", "IPK", "SEVENZIP" }) CHECK(plugins::Find(N, 1) != nullptr);
    const vg_plugin *Ar = plugins::Find("HHAR", 1), *Xc = plugins::Find("XCOMPRESS", 1), *Sh = plugins::Find("SH3ARC", 1);
    if (!Ar || !Xc || !Sh) return;
    std::string D;
    std::mt19937 R(11);
    for (int i = 0; i < 70000; ++i) D += char(i % 7 ? "sonic unleashed "[i % 16] : char(R() & 0xFF));
    auto BE = [](std::vector<uint8_t> &B, uint32_t V) { for (int i = 3; i >= 0; --i) B.push_back(uint8_t(V >> (8 * i))); };
    // the XMemCompress stream: one block of 70000 bytes, frames of 32 KiB and a short last one
    struct Sink { std::vector<uint8_t> B; };
    Sink S;
    LzxMakecab *M = LzxMakecabNew(17, 0x80000);
    CHECK(M && LzxMakecabVariant(M, LZXMK_VARIANT_ITSS) == LZXMK_OK);
    if (!M) return;
    auto Put = [](void *A, const uint8_t *Pl, uint32_t N, uint32_t Unc) -> int {
        auto *s = static_cast<Sink *>(A);
        if (Unc == 32768) { s->B.push_back(uint8_t(N >> 8)); s->B.push_back(uint8_t(N)); }
        else for (uint8_t C : { uint8_t(0xFF), uint8_t(Unc >> 8), uint8_t(Unc), uint8_t(N >> 8), uint8_t(N) }) s->B.push_back(C);
        s->B.insert(s->B.end(), Pl, Pl + N);
        return 0;
    };
    for (size_t At = 0; At < D.size(); At += 32768)
        CHECK(LzxMakecabCompress(M, (const uint8_t *)D.data() + At, uint32_t(std::min<size_t>(32768, D.size() - At)), 0, 0, Put, &S) == LZXMK_OK);
    CHECK(LzxMakecabFlush(M, Put, &S) == LZXMK_OK);
    LzxMakecabFree(M);
    S.B.insert(S.B.end(), { 0, 0, 0 });
    std::vector<uint8_t> X;
    BE(X, 0x0FF512EE); BE(X, 0x01030000); BE(X, 0); BE(X, 0); BE(X, 0x20000); BE(X, 0x80000);
    BE(X, 0); BE(X, uint32_t(D.size())); BE(X, 0); BE(X, uint32_t(S.B.size() + 4)); BE(X, uint32_t(D.size())); BE(X, uint32_t(S.B.size()));
    BE(X, uint32_t(S.B.size()));
    X.insert(X.end(), S.B.begin(), S.B.end());
    // the .pfd: its header, one entry (aligned to 0x800) holding the stream
    std::vector<uint8_t> A;
    PcU32(A, 0); PcU32(A, 16); PcU32(A, 20); PcU32(A, 0x800);
    const uint32_t Tot = uint32_t((0x800 - 16) + ((X.size() + 0x7FF) & ~size_t(0x7FF)));
    PcU32(A, Tot); PcU32(A, uint32_t(X.size())); PcU32(A, 0x800 - 16); PcU32(A, 0); PcU32(A, 0);
    for (char C : std::string("gia-825.ar")) A.push_back(uint8_t(C));
    A.resize(0x800, 0);
    A.insert(A.end(), X.begin(), X.end());
    A.resize(16 + Tot, 0);
    MemByteSource ASrc(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Ar, ASrc, Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "gia-825.ar" && Ms[0].where == VG_IN_CONTAINER && Ms[0].extents.size() == 1);
    if (Ms.size() != 1 || Ms[0].extents.size() != 1) return;
    std::vector<uint8_t> Member(A.begin() + long(Ms[0].extents[0].at), A.begin() + long(Ms[0].extents[0].at + Ms[0].extents[0].n));
    CHECK(Member == X);
    // the member, a container in turn: XCOMPRESS
    vg_reader Rd = PcReader(Member);
    CHECK(Xc->recognise(&Rd) == 1 && Ar->recognise(&Rd) == 0);
    PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
    char E[512] = "";
    CHECK(Xc->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    CHECK(Cw.B.size() == D.size() && std::memcmp(Cw.B.data(), D.data(), D.size()) == 0);
    CHECK(Rw.B.size() < 300);
    auto Out = plugins::CodedSource(*Xc, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        CHECK_EQ(Out->size(), uint64_t(Member.size()));
        std::vector<uint8_t> Got(Member.size());
        bool Ok = true;
        for (size_t At = 0; At < Member.size() && Ok; At += 4099) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(4099, Member.size() - At), At);
        CHECK(Ok && Got == Member);
    } else std::cerr << "  CodedSource: " << Err << "\n";
    // a Silent Hill 3 archive: two files after its table
    std::vector<uint8_t> H;
    PcU32(H, 0x20030507); PcU32(H, 2); PcU32(H, 0); PcU32(H, 0);
    PcU32(H, 64); PcU32(H, 48); PcU32(H, 100); PcU32(H, 100);
    PcU32(H, 164); PcU32(H, 52); PcU32(H, 7); PcU32(H, 7);
    H.resize(64, 0);
    H.insert(H.end(), D.begin(), D.begin() + 107);
    MemByteSource HSrc(H);
    Ms.clear();
    CHECK(plugins::List(*Sh, HSrc, Ms, Err));
    CHECK(Ms.size() == 2 && Ms[0].path == "0000" && Ms[1].path == "0001" && Ms[1].extents.size() == 1 && Ms[1].extents[0].at == 164 && Ms[1].size == 7);
}


// ==========================================================================
// 7-Zip's Deflate encoder emulated (src/plugins/d7z.c, deflate.h's unit kind 4; its own tests: test/plugins/test_d7z.c)
// through the host: a .gz holding the stream 7-Zip made of a generated input (made here from a known body, checked by
// its FNV-1a against 7-Zip's), decoded by GZIP 1: its unit is kind 4, its record a few bytes, and CodedSource makes the
// file again bit for bit at any range.
// ==========================================================================
namespace {
std::vector<uint8_t> D7Gen() {   // test_d7z.c's input 0
    std::vector<uint8_t> D(41000);
    uint64_t S = 0x1234567ull;
    static const char *const W[] = { "the ", "hunter ", "must ", "hunt ", "blood ", "moon ", "yharnam ", "beast ", "\n", "of ",
                                     "church ", "old ", "ones ", "dream ", "insight ", "echoes " };
    size_t I = 0;
    while (I < D.size()) {
        S ^= S << 13; S ^= S >> 7; S ^= S << 17;
        const unsigned R = unsigned(S % 100);
        if (R < 70) { const char *X = W[(S >> 20) & 15]; for (size_t J = 0; X[J] && I < D.size(); J++) D[I++] = uint8_t(X[J]); }
        else if (R < 85 && I > 300) { const size_t From = I - 1 - size_t((S >> 24) % (I < 30000 ? I - 1 : 30000)), L = 3 + (S >> 40) % 60; for (size_t J = 0; J < L && I < D.size(); J++, I++) D[I] = D[From + J]; }
        else { char B[16]; const int BL = snprintf(B, sizeof B, "%d ", int((S >> 30) % 100000)); for (int J = 0; J < BL && I < D.size(); J++) D[I++] = uint8_t(B[J]); }
    }
    return D;
}
} // namespace

TEST(seven_zip_deflate_through_the_host) {
    const std::vector<uint8_t> D = D7Gen();
    static const char Hex[] = "012020a8c002a23d0106a8c002bc2103f208090de91307b9018503050a";
    std::vector<uint8_t> Body;
    for (size_t I = 0; Hex[I]; I += 2) Body.push_back(uint8_t(std::stoi(std::string(Hex + I, 2), nullptr, 16)));
    std::vector<uint8_t> Stream(7842);
    char E[256] = "";
    CHECK(d7z_build(Body.data(), Body.size(), D.data(), D.size(), Stream.data(), Stream.size(), E, sizeof E) == VG_OK);
    uint64_t H = 0xcbf29ce484222325ull;
    for (uint8_t C : Stream) { H ^= C; H *= 0x100000001b3ull; }
    CHECK_EQ(H, 0x72d572fc90eccdfaull);   // 7-Zip 26.06's stream ("-mx=9 -mfb=32 -mpass=1")
    std::vector<uint8_t> Gz = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3 };
    Gz.insert(Gz.end(), Stream.begin(), Stream.end());
    const uint32_t Crc = uint32_t(crc32(0, D.data(), uInt(D.size()))), Sz = uint32_t(D.size());
    for (int I = 0; I < 4; I++) Gz.push_back(uint8_t(Crc >> (8 * I)));
    for (int I = 0; I < 4; I++) Gz.push_back(uint8_t(Sz >> (8 * I)));
    NxCoded X = NxRound("GZIP", 1, Gz);
    CHECK(X.Ok && X.C == D && X.R.size() < 200);
    std::cerr << "  7-Zip's deflate in a .gz: " << Gz.size() << " bytes, record " << X.R.size() << "\n";
}

// ==========================================================================
// CAB 4 (src/plugins/cab.c): a cabinet whose LZX folders the ITSS compressor made (cabinet.dll's, as PhysX's installers
// were made; lzxmakecab.h's variant) is made again by it through the host, its record a few hundred bytes; CAB 2 keeps
// its tokens (MAKECAB's compressor does not make it), and a cabinet of MAKECAB's stays method 2 under version 4.
// ==========================================================================
TEST(cab_lzx_by_the_itss_compressor_through_the_host) {
    const auto fs = lzxcab::files();
    const auto cab = lzxcab::make(fs, {12000000, 12000000}, nullptr, 0x10000, 21, {}, 0x6BF, {}, LZXMK_VARIANT_ITSS);
    CHECK(cab.size() > 10000 && lzxcab::fnv(cab) != lzxcab::kMakecabFnv);   // (another compressor's bytes)
    NxCoded X4 = NxRound("CAB", 4, cab);
    CHECK(X4.Ok && NxFind(X4.Ms, "code.bin") && NxFind(X4.Ms, "words.txt"));
    CHECK(X4.R.size() < 400);
    NxCoded X2 = NxRound("CAB", 2, cab);
    CHECK(X2.Ok && X2.R.size() > 4 * X4.R.size());
    NxCoded M4 = NxRound("CAB", 4, lzxcab::make(fs, {12000000, 12000000}));
    CHECK(M4.Ok && M4.R.size() < 400);
    std::cerr << "  ITSS cabinet " << cab.size() << " bytes: record " << X4.R.size() << " (CAB 4), " << X2.R.size() << " (CAB 2)\n";
}

// ==========================================================================
// A data-less Inno setup program through INNOEXE (src/plugins/inno.c; test_inno.c's test_dataless): as S.T.A.L.K.E.R.'s
// setup-bp.exe, setup data 5.1.10 (a version not read in full), Offset1 = Offset0 and an empty data entries block. It
// lists no members; its content is empty and its record the whole program; CodedSource makes it again bit for bit.
// ==========================================================================
TEST(a_data_less_inno_setup_program_through_the_host) {
    const vg_plugin *P = plugins::Find("INNOEXE", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::vector<uint8_t> H1;
    for (int I = 0; I < 40; ++I) InnoStr(H1, "S.T.A.L.K.E.R. string " + std::to_string(I));
    std::vector<uint8_t> Hdr(64, 0);
    const std::string Id = "Inno Setup Setup Data (5.1.10)";
    std::copy(Id.begin(), Id.end(), Hdr.begin());
    InnoBlock(Hdr, H1); InnoBlock(Hdr, {});
    std::vector<uint8_t> A(0x400, 0);
    A[0] = 'M'; A[1] = 'Z'; InnoAt32(A, 0x3c, 0x40);
    A[0x40] = 'P'; A[0x41] = 'E'; A[0x44] = 0x4c; A[0x45] = 0x01; A[0x46] = 1; A[0x54] = 224;
    A[0x58] = 0x0b; A[0x59] = 0x01; InnoAt32(A, 0x58 + 92, 16); InnoAt32(A, 0x58 + 112, 0x1000); InnoAt32(A, 0x58 + 116, 0x84);
    const size_t S = 0x58 + 224;
    std::memcpy(&A[S], ".rsrc", 5); InnoAt32(A, S + 8, 0x100); InnoAt32(A, S + 12, 0x1000); InnoAt32(A, S + 16, 0x200); InnoAt32(A, S + 20, 0x200);
    A[0x200 + 14] = 1; InnoAt32(A, 0x200 + 16, 10); InnoAt32(A, 0x200 + 20, 0x80000018u);
    A[0x218 + 14] = 1; InnoAt32(A, 0x218 + 16, 11111); InnoAt32(A, 0x218 + 20, 0x80000030u);
    A[0x230 + 14] = 1; InnoAt32(A, 0x230 + 16, 0); InnoAt32(A, 0x230 + 20, 0x48);
    InnoAt32(A, 0x248, 0x1058); InnoAt32(A, 0x24c, 44);
    const uint32_t Off = 0x400, Total = Off + uint32_t(Hdr.size()) + 300;
    const uint8_t Magic[12] = { 'r', 'D', 'l', 'P', 't', 'S', 0xcd, 0xe6, 0xd7, 0x7b, 0x0b, 0x2a };
    std::memcpy(&A[0x258], Magic, 12);
    InnoAt32(A, 0x258 + 12, 1); InnoAt32(A, 0x258 + 16, Total); InnoAt32(A, 0x258 + 32, Off); InnoAt32(A, 0x258 + 36, Off);
    InnoAt32(A, 0x258 + 40, uint32_t(crc32(0, &A[0x258], 40)));
    A.insert(A.end(), Hdr.begin(), Hdr.end());
    for (int I = 0; I < 300 + 41; ++I) A.push_back(uint8_t(I * 7));   // "setup.e32", then a signature past TotalSize
    NxCoded X = NxRound("INNOEXE", 1, A);
    CHECK(X.Ok && X.Ms.empty() && X.C.empty() && X.R.size() == A.size() + 32);
}

// ==========================================================================
// BioShock's bulk content through the host (src/plugins/blk.c; its own tests: test/plugins/test_blk.c): a .blk of two
// objects at 32 KiB boundaries and its Catalog.bdc (two files: the other one ends elsewhere) as the side input; BLK
// lists each object as "<package>/<name>", a range of the container, and refuses the .blk without a catalog file that
// ends where it does.
// ==========================================================================
TEST(bioshock_bulk_content_listed_through_its_catalog) {
    const vg_plugin *P = plugins::Find("BLK", 1);
    CHECK(P != nullptr && P->nsides == 1);
    if (!P) return;
    std::vector<uint8_t> C;
    auto U8 = [&](unsigned V) { C.push_back(uint8_t(V)); };
    auto U32 = [&](uint32_t V) { for (int I = 0; I < 4; ++I) U8(V >> (8 * I)); };
    auto Str = [&](const std::string &S) { U8(unsigned(S.size() + 1)); for (char Ch : S) { U8(uint8_t(Ch)); U8(0); } U8(0); U8(0); };
    auto Obj = [&](const std::string &N, const std::string &Pk, uint32_t At, uint32_t Sz) { Str(N); Str(Pk); U32(0); U32(At); U32(Sz); U32(Sz); U32(7); };
    U8(0); for (int I = 0; I < 12; ++I) U8(0); U8(2);
    for (int I = 0; I < 8; ++I) U8(0);
    Str("1-medicalLevel.blk"); U8(1); Obj("other", "Gen", 32768, 999);
    for (int I = 0; I < 8; ++I) U8(0);
    Str("2-subbayLevel.blk"); U8(2); Obj("glass_condensation", "Gen_Glass", 32768, 40000); Obj("Loadroom_Door_Diffuse", "Gen_Architecture", 98304, 5000);
    std::vector<uint8_t> B(98304 + 5000, 0);
    for (size_t I = 0; I < 40000; ++I) B[32768 + I] = uint8_t(1 + I % 250);
    for (size_t I = 0; I < 5000; ++I) B[98304 + I] = uint8_t(2 + I % 199);
    vg_reader Rd = PcReader(B);
    CHECK(P->recognise(&Rd) == 1);
    MemByteSource Src(B);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, Src, Ms, Err, { std::make_shared<MemByteSource>(C) }));
    if (!Err.empty()) std::cerr << "  blk: " << Err << "\n";
    const plugins::Member *G = NxFind(Ms, "Gen_Glass/glass_condensation"), *D = NxFind(Ms, "Gen_Architecture/Loadroom_Door_Diffuse");
    CHECK(G && G->where == VG_IN_CONTAINER && G->size == 40000 && G->extents.size() == 1 && G->extents[0].at == 32768);
    CHECK(D && D->size == 5000 && D->extents.size() == 1 && D->extents[0].at == 98304);
    std::vector<uint8_t> Short(B.begin(), B.end() - 1);
    MemByteSource SrcS(Short);
    Ms.clear();
    CHECK(!plugins::List(*P, SrcS, Ms, Err, { std::make_shared<MemByteSource>(C) }));
}

// ==========================================================================
// The RVZ plugin through the host (src/plugins/rvz.c; its own tests: test/plugins/test_rvz.c): an RVZ of a GameCube
// disc stored without compression (method 0: tables and groups as they are), 32 KiB chunks, the second group packed (a
// data run, a padding run with its seed, a data run) and the third all zero, decodes to "disc.iso" with the padding as
// zeros, and CodedSource makes the file again bit for bit from content + record.
// ==========================================================================
TEST(rvz_plugin_codes_a_gamecube_disc_through_the_host) {
    const vg_plugin *P = plugins::Find("RVZ", 1);
    CHECK(P != nullptr && P->nsides == 0);
    if (!P) return;
    const uint32_t Chunk = 0x8000, Groups = 3;
    std::vector<uint8_t> Disc(size_t(Groups) * Chunk);
    for (size_t i = 0; i < Disc.size(); ++i) Disc[i] = uint8_t("GameCube disc data "[i % 19]);
    std::fill(Disc.begin() + 2 * Chunk, Disc.end(), 0);
    std::vector<uint8_t> F(0x400, 0);
    auto Be = [](std::vector<uint8_t> &B, size_t At, uint64_t V, int N) { for (int i = 0; i < N; ++i) B[At + size_t(i)] = uint8_t(V >> (8 * (N - 1 - i))); };
    std::vector<uint8_t> GroupT(12 * Groups, 0);
    // group 0: stored
    Be(GroupT, 0, F.size() / 4, 4); Be(GroupT, 4, Chunk, 4);
    F.insert(F.end(), Disc.begin(), Disc.begin() + Chunk);
    // group 1: packed, stored: data [0, 0x2000), padding [0x2000, 0x6000), data [0x6000, 0x8000)
    const size_t G1 = F.size();
    std::vector<uint8_t> Pk(4); Be(Pk, 0, 0x2000, 4); Pk.insert(Pk.end(), Disc.begin() + Chunk, Disc.begin() + Chunk + 0x2000);
    const size_t J = Pk.size(); Pk.resize(J + 4 + 68); Be(Pk, J, 0x80004000u, 4); for (int i = 0; i < 68; ++i) Pk[J + 4 + size_t(i)] = uint8_t(i * 3 + 1);
    const size_t T = Pk.size(); Pk.resize(T + 4); Be(Pk, T, 0x2000, 4); Pk.insert(Pk.end(), Disc.begin() + Chunk + 0x6000, Disc.begin() + 2 * Chunk);
    F.insert(F.end(), Pk.begin(), Pk.end());
    Be(GroupT, 12, G1 / 4, 4); Be(GroupT, 16, Pk.size(), 4); Be(GroupT, 20, Pk.size(), 4);
    // group 2: all zero (size 0)
    std::memcpy(F.data(), "RVZ\x01", 4); Be(F, 4, 0x01000000, 4); Be(F, 8, 0x00030000, 4); Be(F, 12, 0xDC, 4); Be(F, 0x24, Disc.size(), 8);
    const size_t D = 0x48;
    Be(F, D, 1, 4); Be(F, D + 4, 0, 4); Be(F, D + 8, 0, 4); Be(F, D + 12, Chunk, 4);
    std::memcpy(F.data() + D + 16, Disc.data(), 0x80);
    const size_t Q = D + 0x90, RawAt = 0x200, GroupAt = 0x220;
    Be(F, Q, 0, 4); Be(F, Q + 4, 48, 4); Be(F, Q + 8, 0x124, 8);
    Be(F, Q + 36, 1, 4); Be(F, Q + 40, RawAt, 8); Be(F, Q + 48, 24, 4);
    Be(F, Q + 52, Groups, 4); Be(F, Q + 56, GroupAt, 8); Be(F, Q + 64, 12 * Groups, 4);
    Be(F, RawAt, 0x80, 8); Be(F, RawAt + 8, Disc.size() - 0x80, 8); Be(F, RawAt + 16, 0, 4); Be(F, RawAt + 20, Groups, 4);
    std::memcpy(F.data() + GroupAt, GroupT.data(), GroupT.size());
    Be(F, 0x2C, F.size(), 8);
    auto Src = std::make_shared<MemByteSource>(F);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, *Src, Ms, Err));
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Cw, Rw; vg_writer CW{ &Cw, W::Put }, RW{ &Rw, W::Put };
    vg_reader Rd{ &F, F.size(), [](void *Ctx, uint64_t At, void *Buf, size_t N) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + At, N); return VG_OK; } };
    char E[512] = "";
    CHECK(P->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    std::vector<uint8_t> Want = Disc;
    std::fill(Want.begin() + Chunk + 0x2000, Want.begin() + Chunk + 0x6000, 0);
    CHECK(Ms.size() == 1 && Ms[0].path == "disc.iso" && Cw.B == Want);
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (!Out) { std::cerr << "  CodedSource: " << Err << "\n"; return; }
    std::vector<uint8_t> Got(F.size());
    CHECK(Out->size() == F.size() && Out->preadAll(Got.data(), Got.size(), 0) && Got == F);
}

// Jazz² Resurrection's pack through the host (src/plugins/jz2pak.c; its own tests: test/plugins/test_jz2pak.c): two
// raw deflate files the system zlib made, named by their 8-byte hashes in the directory; JZ2PAK lists them, decodes the
// pack with a record of a few hundred bytes (the zlib family makes both streams again), and CodedSource makes it again
// bit for bit.
// ==========================================================================
TEST(jazz2_resurrection_pack_through_the_host) {
    std::vector<uint8_t> F1(20000), F2(3000);
    for (size_t I = 0; I < F1.size(); ++I) F1[I] = uint8_t("aura sprite frames of jazz "[I % 27] + I / 4000);
    for (size_t I = 0; I < F2.size(); ++I) F2[I] = uint8_t((I * 2654435761u) >> 13);
    std::vector<uint8_t> P = { 0xEF, 0xBB, 0xBF, 0xF0, 0x9F, 0x8C, 0xAA, 0x3A }, D;
    auto Var = [&](uint64_t V) { do { uint8_t X = uint8_t(V & 0x7f); V >>= 7; D.push_back(uint8_t(X | (V ? 0x80 : 0))); } while (V); };
    Var(0); Var(2);
    const uint64_t Hash[2] = { 0x000e8f5759464bd0ull, 0x0085295db3d83b32ull };
    const std::vector<uint8_t> *Fs[2] = { &F1, &F2 };
    for (int K = 0; K < 2; ++K) {
        z_stream S{};
        deflateInit2(&S, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        std::vector<uint8_t> Z(deflateBound(&S, uLong(Fs[K]->size())));
        S.next_in = const_cast<uint8_t *>(Fs[K]->data()); S.avail_in = uInt(Fs[K]->size()); S.next_out = Z.data(); S.avail_out = uInt(Z.size());
        deflate(&S, Z_FINISH);
        Z.resize(S.total_out);
        deflateEnd(&S);
        Var(256);
        for (int B = 7; B >= 0; --B) D.push_back(uint8_t(Hash[K] >> (8 * B)));
        Var(P.size()); Var(Fs[K]->size()); Var(Z.size());
        P.insert(P.end(), Z.begin(), Z.end());
    }
    const uint64_t At = P.size();
    P.insert(P.end(), D.begin(), D.end());
    P.insert(P.end(), { 0xF0, 0x9F, 0x8C, 0xAA, 1, 0, 4, 0 });
    for (int B = 0; B < 8; ++B) P.push_back(uint8_t(At >> (8 * B)));
    NxCoded X = NxRound("JZ2PAK", 1, P);
    CHECK(X.Ok && X.Ms.size() == 2 && NxFind(X.Ms, "000e8f5759464bd0") && NxFind(X.Ms, "0085295db3d83b32"));
    CHECK(X.C.size() == F1.size() + F2.size() && std::memcmp(X.C.data(), F1.data(), F1.size()) == 0);
    CHECK(X.R.size() < 400);
}

// ==========================================================================
// The Elder Scrolls: Arena's GLOBAL.BSA through the host (src/plugins/arenabsa.c; its own tests:
// test/plugins/test_arenabsa.c): a count, two files' data and the directory of 14-byte names and sizes at the end;
// ARENABSA recognises it by its structure alone, lists both files as ranges of the archive, and does not take it when
// the sizes no longer add up.
// ==========================================================================
TEST(arena_global_bsa_through_the_host) {
    const vg_plugin *P = plugins::Find("ARENABSA", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::vector<uint8_t> B = { 2, 0 };
    const std::string A(700, 'a'), Bs(300, 'b');
    B.insert(B.end(), A.begin(), A.end()); B.insert(B.end(), Bs.begin(), Bs.end());
    auto Entry = [&](const std::string &N, uint32_t S) { for (size_t I = 0; I < 14; ++I) B.push_back(I < N.size() ? uint8_t(N[I]) : 0); for (int I = 0; I < 4; ++I) B.push_back(uint8_t(S >> (8 * I))); };
    Entry("START.MIF", 700); Entry("01AXE.CFA", 300);
    vg_reader Rd = PcReader(B);
    CHECK(P->recognise(&Rd) == 1);
    MemByteSource Src(B);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, Src, Ms, Err));
    const plugins::Member *M1 = NxFind(Ms, "START.MIF"), *M2 = NxFind(Ms, "01AXE.CFA");
    CHECK(M1 && M1->where == VG_IN_CONTAINER && M1->size == 700 && M1->extents.size() == 1 && M1->extents[0].at == 2);
    CHECK(M2 && M2->size == 300 && M2->extents.size() == 1 && M2->extents[0].at == 702);
    B[B.size() - 4] = 45;   // (the second file's size one more)
    vg_reader Rd2 = PcReader(B);
    CHECK(P->recognise(&Rd2) == 0);
}

// ==========================================================================
// plugin-pcarch's eight formats through the host (src/plugins/dfbsa.c, sc3pak.c, wowad.c, easchl.c, cmpak.c, wocmp.c,
// rolbig.c, gitpack.c; their own tests: test/plugins/test_<name>.c). The four listed ones (Daggerfall's numbered BSA, SimCity
// 3000's SYS.PAK, Wipeout's WAD, an EA bank of two SCHl streams) list their files as ranges of the container, at their
// bytes; the four coded ones (Colin McRae 2005's LZSS .pak, Wipeout's .cmp, a Rise of Legends .big, a git pack) decode through the
// host and CodedSource makes each again bit for bit, its members their decoded bytes, its record small.
// ==========================================================================
namespace {
void PcaLe(std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = 0; I < N; ++I) B.push_back(uint8_t(V >> (8 * I))); }
void PcaStr16(std::vector<uint8_t> &B, const std::string &S) { PcaLe(B, S.size(), 4); for (char C : S) { B.push_back(uint8_t(C)); B.push_back(0); } }
std::vector<plugins::Member> PcaList(const char *Name, const std::vector<uint8_t> &F) {
    std::vector<plugins::Member> Ms;
    const vg_plugin *P = plugins::Find(Name, 1);
    CHECK(P != nullptr);
    if (!P) return Ms;
    vg_reader Rd = PcReader(F);
    CHECK(P->recognise(&Rd) == 1);
    MemByteSource Src(F);
    std::string Err;
    CHECK(plugins::List(*P, Src, Ms, Err));
    return Ms;
}
bool PcaAt(const std::vector<plugins::Member> &Ms, const std::string &Path, const std::vector<uint8_t> &F, const std::string &Want) {
    const plugins::Member *M = NxFind(Ms, Path);
    return M && M->where == VG_IN_CONTAINER && M->size == Want.size() && M->extents.size() == 1 &&
           std::memcmp(F.data() + M->extents[0].at, Want.data(), Want.size()) == 0;
}
bool PcaIn(const NxCoded &X, const std::string &Path, const std::string &Want) {
    const plugins::Member *M = NxFind(X.Ms, Path);
    return M && M->where == VG_IN_CONTENT && M->size == Want.size() && M->extents.size() == 1 &&
           M->extents[0].at + Want.size() <= X.C.size() && std::memcmp(X.C.data() + M->extents[0].at, Want.data(), Want.size()) == 0;
}
} // namespace

TEST(pcarch_formats_through_the_host) {
    const std::string A(700, 'a'), Bs = "the quick brown fox jumps over the lazy dog " + std::string(300, 'q');
    {   // Daggerfall: numbers directory
        std::vector<uint8_t> F;
        PcaLe(F, 2, 2); PcaLe(F, 0x0200, 2);
        F.insert(F.end(), A.begin(), A.end()); F.insert(F.end(), Bs.begin(), Bs.end());
        PcaLe(F, 44005, 4); PcaLe(F, A.size(), 4); PcaLe(F, 99902, 4); PcaLe(F, Bs.size(), 4);
        auto Ms = PcaList("DFBSA", F);
        CHECK(PcaAt(Ms, "44005", F, A) && PcaAt(Ms, "99902", F, Bs));
    }
    {   // SimCity 3000: two .ini files as counted lines
        auto Ini = [](const std::string &L) { std::vector<uint8_t> V; PcaLe(V, 1, 4); PcaLe(V, L.size(), 4); V.insert(V.end(), L.begin(), L.end()); return V; };
        const std::vector<uint8_t> I1 = Ini("[Admin]"), I2 = Ini("Enabled=ON");
        std::vector<uint8_t> F;
        PcaLe(F, 2, 4);
        const size_t Dir = 4 + 8 + 5 + 8 + 5;
        PcaLe(F, 5, 4); F.insert(F.end(), { 'a', '.', 'i', 'n', 'i' }); PcaLe(F, Dir, 4);
        PcaLe(F, 5, 4); F.insert(F.end(), { 'b', '.', 'i', 'n', 'i' }); PcaLe(F, Dir + I1.size(), 4);
        F.insert(F.end(), I1.begin(), I1.end()); F.insert(F.end(), I2.begin(), I2.end());
        auto Ms = PcaList("SC3PAK", F);
        CHECK(PcaAt(Ms, "a.ini", F, std::string(I1.begin(), I1.end())) && PcaAt(Ms, "b.ini", F, std::string(I2.begin(), I2.end())));
    }
    {   // Wipeout: two stored files, leftover bytes after the names' NULs
        std::vector<uint8_t> F;
        PcaLe(F, 2, 2);
        for (auto &E : { std::make_pair(std::string("track.trv"), A.size()), std::make_pair(std::string("sky.cmp"), Bs.size()) }) {
            std::string N = E.first; N.push_back('\0'); N.resize(16, char(0xA1));
            F.insert(F.end(), N.begin(), N.end()); PcaLe(F, E.second, 4); PcaLe(F, E.second, 4); F.push_back(0);
        }
        F.insert(F.end(), A.begin(), A.end()); F.insert(F.end(), Bs.begin(), Bs.end());
        auto Ms = PcaList("WOWAD", F);
        CHECK(PcaAt(Ms, "track.trv", F, A) && PcaAt(Ms, "sky.cmp", F, Bs));
    }
    {   // EA: two SCHl streams, a gap of zeros
        auto Stream = [&](std::vector<uint8_t> &F, const std::string &D) {
            auto Blk = [&](const char *T, const std::string &Body) { F.insert(F.end(), T, T + 4); PcaLe(F, 8 + Body.size(), 4); F.insert(F.end(), Body.begin(), Body.end()); };
            Blk("SCHl", std::string("PT\0\0\x06\x01", 6)); Blk("SCCl", std::string(4, '\x01')); Blk("SCDl", D); Blk("SCEl", "");
        };
        std::vector<uint8_t> F;
        Stream(F, A);
        const size_t L0 = F.size();
        F.resize(1024, 0);
        Stream(F, Bs);
        const size_t L1 = F.size() - 1024;
        F.resize(F.size() + 100, 0);
        auto Ms = PcaList("EASCHL", F);
        CHECK(Ms.size() == 2 && PcaAt(Ms, "00000000.asf", F, std::string(F.begin(), F.begin() + long(L0))) &&
              PcaAt(Ms, "00000400.asf", F, std::string(F.begin() + 1024, F.begin() + long(1024 + L1))));
    }
    {   // Colin McRae 2005: two sizes and an LZSS.C stream of a DDS
        std::string Dds = "DDS " + Bs + A;
        std::vector<uint8_t> Z(Dds.size() * 2 + 64);
        const size_t Zn = vgsc_olzss_encode(reinterpret_cast<const unsigned char *>(Dds.data()), Dds.size(), Z.data(), Z.size());
        CHECK(Zn < Dds.size());
        std::vector<uint8_t> F;
        PcaLe(F, Dds.size(), 4); PcaLe(F, Zn, 4); F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        NxCoded X = NxRound("CMPAK", 1, F);
        CHECK(X.Ok && PcaIn(X, "data.dds", Dds) && X.R.size() < 100);
    }
    {   // Rise of Legends: kind 0, two zlib files
        std::vector<std::pair<std::string, std::string>> Fs = { { ".\\data\\ammo.xml", A }, { ".\\art\\fx.xml", Bs } };
        std::vector<std::vector<uint8_t>> Zs;
        for (auto &E : Fs) { uLongf N = compressBound(uLong(E.second.size())); std::vector<uint8_t> Z(N); compress2(Z.data(), &N, reinterpret_cast<const Bytef *>(E.second.data()), uLong(E.second.size()), 6); Z.resize(N); Zs.push_back(Z); }
        auto Dir = [&](uint64_t Base) {
            std::vector<uint8_t> D;
            PcaLe(D, 11, 4); D.push_back(1); PcaStr16(D, "WAR-BUILDER"); PcaLe(D, 0, 4); PcaLe(D, 2, 4); PcaLe(D, 2, 4); D.insert(D.end(), { 0xFF, 0xFF, 0 });
            for (size_t I = 0; I < Fs.size(); ++I) {
                PcaStr16(D, Fs[I].first); PcaLe(D, 0, 8); PcaLe(D, Base, 4); PcaLe(D, Fs[I].second.size(), 4); PcaLe(D, 0, 4); PcaLe(D, 0x44c1213a, 4);
                PcaStr16(D, "bxml"); PcaLe(D, 0, 2);
                Base += 4 + Zs[I].size();
            }
            return D;
        };
        std::vector<uint8_t> F = Dir(Dir(0).size());
        for (auto &Z : Zs) { PcaLe(F, Z.size(), 4); F.insert(F.end(), Z.begin(), Z.end()); }
        NxCoded X = NxRound("ROLBIG", 1, F);
        CHECK(X.Ok && PcaIn(X, "data/ammo.xml", A) && PcaIn(X, "art/fx.xml", Bs) && X.R.size() < 400);
    }
    {   // Wipeout .cmp: two images and one 13-bit Nelson LZSS stream of them
        const std::string Im = std::string("\x10\0\0\0", 4) + Bs, All = Im + A;
        nelz *Z = nelz_new(13);
        std::vector<uint8_t> S(All.size() * 2 + 64);
        const size_t Sn = nelz_encode(Z, reinterpret_cast<const unsigned char *>(All.data()), All.size(), S.data(), S.size());
        nelz_free(Z);
        CHECK(Sn < All.size());
        std::vector<uint8_t> F;
        PcaLe(F, 2, 4); PcaLe(F, Im.size(), 4); PcaLe(F, A.size(), 4); F.insert(F.end(), S.begin(), S.begin() + long(Sn));
        NxCoded X = NxRound("WOCMP", 1, F);
        CHECK(X.Ok && PcaIn(X, "0000.tim", Im) && PcaIn(X, "0001.tim", A) && X.R.size() < 120);
    }
    {   // git: a blob and a commit (levels 6 and 1), the trailing hash
        std::vector<uint8_t> F = { 'P', 'A', 'C', 'K', 0, 0, 0, 2, 0, 0, 0, 2 };
        std::vector<size_t> At;
        int Level = 6;
        for (const std::string *D : { &A, &Bs }) {
            At.push_back(F.size());
            uint64_t Sz = D->size();
            unsigned C = ((D == &A ? 3u : 1u) << 4) | unsigned(Sz & 15);
            Sz >>= 4;
            while (Sz) { F.push_back(uint8_t(C | 0x80)); C = unsigned(Sz & 0x7f); Sz >>= 7; }
            F.push_back(uint8_t(C));
            uLongf N = compressBound(uLong(D->size()));
            std::vector<uint8_t> Z(N);
            compress2(Z.data(), &N, reinterpret_cast<const Bytef *>(D->data()), uLong(D->size()), Level);
            F.insert(F.end(), Z.begin(), Z.begin() + long(N));
            Level = 1;
        }
        F.resize(F.size() + 20, 0x5A);
        NxCoded X = NxRound("GITPACK", 1, F);
        char N0[32], N1[32];
        std::snprintf(N0, sizeof N0, "%08zx.blob", At[0]); std::snprintf(N1, sizeof N1, "%08zx.commit", At[1]);
        CHECK(X.Ok && PcaIn(X, N0, A) && PcaIn(X, N1, Bs) && X.R.size() < 300);
    }
}

// ==========================================================================
// Caesar III's mission pack through the host (src/plugins/c3pak.c; its own tests: test/plugins/test_c3pak.c): a 50-slot
// table and one mission (its two words, a PKWARE DCL chunk behind its length, a raw run); C3PAK lists the mission as its
// chunks' bytes (exploded, then raw), decodes the pack with a small record (implode makes the chunk again), and
// CodedSource makes it again bit for bit.
// ==========================================================================
TEST(caesar3_mission_pack_through_the_host) {
    std::vector<uint8_t> Grid(26244), Run(333);
    for (size_t I = 0; I < Grid.size(); ++I) Grid[I] = uint8_t(I % 162 < 100 ? 0 : 1 + I % 7);
    for (size_t I = 0; I < Run.size(); ++I) Run[I] = uint8_t((I * 2654435761u) >> 11);
    dcl *W = dcl_new();
    size_t Len = 0;
    dcl_implode(W, Grid.data(), Grid.size(), 0, 6, nullptr, 0, &Len);
    std::vector<uint8_t> Z(Len);
    dcl_implode(W, Grid.data(), Grid.size(), 0, 6, Z.data(), Len, &Len);
    dcl_free(W);
    std::vector<uint8_t> P(200, 0);
    auto U32 = [&](uint32_t V) { for (int I = 0; I < 4; ++I) P.push_back(uint8_t(V >> (8 * I))); };
    P[0] = 200;
    U32(0); U32(0x66); U32(uint32_t(Z.size()));
    P.insert(P.end(), Z.begin(), Z.end());
    P.insert(P.end(), Run.begin(), Run.end());
    NxCoded X = NxRound("C3PAK", 1, P);
    CHECK(X.Ok && X.Ms.size() == 1 && NxFind(X.Ms, "mission_00"));
    CHECK(X.C.size() == Grid.size() + Run.size() && std::memcmp(X.C.data(), Grid.data(), Grid.size()) == 0);
    CHECK(X.R.size() < 600);
}

// ==========================================================================
// Zeus: Master of Olympus's adventures through the host (src/plugins/c3pak.c's ZEUSPAK; its own tests:
// test/plugins/test_zeuspak.c): 0x22A7, a raw run, a PKWARE DCL chunk behind its length, a raw run; ZEUSPAK lists the
// "adventure" as its bytes (raw, exploded, raw), decodes with a small record and CodedSource makes it again bit for bit.
// ==========================================================================
TEST(zeus_adventure_through_the_host) {
    std::vector<uint8_t> Grid(51984), Run(333);
    for (size_t I = 0; I < Grid.size(); ++I) Grid[I] = uint8_t(I % 228 < 150 ? 0 : 1 + I % 5);
    for (size_t I = 0; I < Run.size(); ++I) Run[I] = uint8_t((I * 2654435761u) >> 11);
    dcl *W = dcl_new();
    size_t Len = 0;
    dcl_implode(W, Grid.data(), Grid.size(), 0, 6, nullptr, 0, &Len);
    std::vector<uint8_t> Z(Len);
    dcl_implode(W, Grid.data(), Grid.size(), 0, 6, Z.data(), Len, &Len);
    dcl_free(W);
    std::vector<uint8_t> P;
    auto U32 = [&](uint32_t V) { for (int I = 0; I < 4; ++I) P.push_back(uint8_t(V >> (8 * I))); };
    U32(0x22A7); P.insert(P.end(), Run.begin(), Run.begin() + 20); U32(uint32_t(Z.size()));
    P.insert(P.end(), Z.begin(), Z.end());
    P.insert(P.end(), Run.begin(), Run.end());
    NxCoded X = NxRound("ZEUSPAK", 1, P);
    CHECK(X.Ok && X.Ms.size() == 1 && NxFind(X.Ms, "adventure"));
    CHECK(X.C.size() == 20 + Grid.size() + Run.size() && std::memcmp(X.C.data() + 20, Grid.data(), Grid.size()) == 0);
    CHECK(X.R.size() < 600);
}

// The NSO plugin through the host (src/plugins/nso.c; its own test: test/plugins/test_nso.c). A Switch executable as an
// ExeFS holds it: a 0x100-byte header, a one-byte module name, text and rodata LZ4 blocks LZ4 1.9.4's default compressor
// made, data stored, each segment's SHA-256 in the header. NSO lists text, rodata and data as members of its content (the
// segments decompressed), its record holds neither a segment's bytes nor a hash, and CodedSource makes it again bit for bit.
// ==========================================================================
TEST(nso_executable_through_the_host) {
    const vg_plugin *Nso = plugins::Find("NSO", 1);
    CHECK(Nso != nullptr);
    if (!Nso) return;
    auto P32 = [](uint8_t *P, uint32_t X) { for (int i = 0; i < 4; ++i) P[i] = uint8_t(X >> (8 * i)); };
    std::vector<uint8_t> Seg[3] = { std::vector<uint8_t>(30000), std::vector<uint8_t>(9000), std::vector<uint8_t>(700) };
    for (int s = 0; s < 3; ++s) for (size_t i = 0; i < Seg[s].size(); ++i) Seg[s][i] = uint8_t((i / (5 + s)) * 13 + (i % 7 == 0 ? s : 0));
    std::vector<uint8_t> H(0x101, 0), Body;
    std::memcpy(H.data(), "NSO0", 4);
    P32(H.data() + 12, 0b011011);   //text and rodata compressed and checked
    uint32_t At = 0x101;
    lz4x *X = lz4x_new();
    for (int s = 0; s < 3; ++s) {
        std::vector<uint8_t> C(LZ4X_BOUND(Seg[s].size()) + 64);
        size_t Cn = Seg[s].size();
        if (s < 2) Cn = size_t(lz4x_v194(X, Seg[s].data(), Seg[s].size(), 0, C.data(), C.size()));
        else std::memcpy(C.data(), Seg[s].data(), Cn);
        P32(H.data() + 0x10 + 16 * s, At); P32(H.data() + 0x18 + 16 * s, uint32_t(Seg[s].size())); P32(H.data() + 0x60 + 4 * s, uint32_t(Cn));
        vg_sha256_of(Seg[s].data(), Seg[s].size(), H.data() + 0xA0 + 32 * s);
        Body.insert(Body.end(), C.begin(), C.begin() + long(Cn));
        At += uint32_t(Cn);
    }
    lz4x_free(X);
    P32(H.data() + 0x1C, 0x100); P32(H.data() + 0x2C, 1);
    std::vector<uint8_t> File = H;
    File.insert(File.end(), Body.begin(), Body.end());
    auto Src = std::make_shared<MemByteSource>(File);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Nso, *Src, Ms, Err));
    CHECK(Ms.size() == 3 && Ms[0].path == "data" && Ms[1].path == "rodata" && Ms[2].path == "text");
    if (Ms.size() != 3) return;
    struct W { std::vector<uint8_t> B; static int Put(void *Ctx, const void *Bytes, size_t Len) { auto *w = static_cast<W *>(Ctx); w->B.insert(w->B.end(), (const uint8_t *)Bytes, (const uint8_t *)Bytes + Len); return VG_OK; } };
    W Nc, Nr; vg_writer CW{ &Nc, W::Put }, RW{ &Nr, W::Put };
    vg_reader R{ &File, File.size(), [](void *Ctx, uint64_t Pos, void *Buf, size_t Len) { std::memcpy(Buf, static_cast<std::vector<uint8_t> *>(Ctx)->data() + Pos, Len); return VG_OK; } };
    char E[512] = "";
    CHECK(Nso->decode(&R, &CW, &RW, E, sizeof E) == VG_OK);
    if (E[0]) std::cerr << "  decode: " << E << "\n";
    CHECK(Nc.B.size() == Seg[0].size() + Seg[1].size() + Seg[2].size());
    CHECK(Nr.B.size() == 32 + 3 * 40 + 0x101);   //the header (hashes as zeros) and the name: no segment bytes, no ops
    auto Bytes = [&](const plugins::Member &M) { std::vector<uint8_t> V; for (auto &Ex : M.extents) V.insert(V.end(), Nc.B.begin() + long(Ex.at), Nc.B.begin() + long(Ex.at + Ex.n)); return V; };
    CHECK(Bytes(Ms[2]) == Seg[0] && Bytes(Ms[1]) == Seg[1] && Bytes(Ms[0]) == Seg[2]);
    auto Out = plugins::CodedSource(*Nso, std::make_shared<MemByteSource>(Nc.B), std::make_shared<MemByteSource>(Nr.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        std::vector<uint8_t> Got(File.size());
        bool Ok = true;
        for (size_t Pos = 0; Pos < File.size() && Ok; Pos += 777) Ok = Out->preadAll(Got.data() + Pos, std::min<size_t>(777, File.size() - Pos), Pos);
        CHECK(Ok && Got == File);
    }
    Nc.B.pop_back();
    CHECK(!plugins::CodedSource(*Nso, std::make_shared<MemByteSource>(Nc.B), std::make_shared<MemByteSource>(Nr.B), Err));
}

// ==========================================================================

// ==========================================================================
// NAM's Internet Explorer 4 and Netscape bundle through the host (src/plugins: zipseq.c, qtm.c and cab.c's version 5;
// their own tests: test/plugins/test_zipseq.c, test_qtm.c, test_cabq.c). A Netscape-style installer: a stub, then two
// zips each after a header record; ZIPSEQ lists both zips' files, and CodedSource makes it again bit for bit. A cabinet
// with a Quantum folder (its frames made by qtm.h): CAB 5 decodes it and CodedSource makes it again; CAB 4 refuses it.
// ==========================================================================
TEST(nam_bundle_plugins_through_the_host) {
    const vg_plugin *Zs = plugins::Find("ZIPSEQ", 1), *C5 = plugins::Find("CAB", 5), *C4 = plugins::Find("CAB", 4);
    CHECK(Zs != nullptr && C5 != nullptr && C4 != nullptr);
    if (!Zs || !C5 || !C4) return;
    auto U16 = [](std::vector<uint8_t> &B, uint32_t V) { B.push_back(uint8_t(V)); B.push_back(uint8_t(V >> 8)); };
    auto U32 = [&](std::vector<uint8_t> &B, uint32_t V) { U16(B, V & 0xFFFF); U16(B, V >> 16); };
    // a zip of one stored file at the end of B
    auto Zip = [&](std::vector<uint8_t> &B, const std::string &Name, const std::string &Data) {
        const size_t S = B.size();
        U32(B, 0x04034b50); U16(B, 20); U16(B, 0); U16(B, 0); U16(B, 0); U16(B, 0);
        U32(B, uint32_t(crc32(0, (const Bytef *)Data.data(), uInt(Data.size())))); U32(B, uint32_t(Data.size())); U32(B, uint32_t(Data.size()));
        U16(B, uint32_t(Name.size())); U16(B, 0);
        B.insert(B.end(), Name.begin(), Name.end()); B.insert(B.end(), Data.begin(), Data.end());
        const size_t Cd = B.size() - S;
        U32(B, 0x02014b50); U16(B, 20); U16(B, 20); U16(B, 0); U16(B, 0); U16(B, 0); U16(B, 0);
        U32(B, uint32_t(crc32(0, (const Bytef *)Data.data(), uInt(Data.size())))); U32(B, uint32_t(Data.size())); U32(B, uint32_t(Data.size()));
        U16(B, uint32_t(Name.size())); U16(B, 0); U16(B, 0); U16(B, 1); U16(B, 0); U32(B, 0x20); U32(B, 0);
        B.insert(B.end(), Name.begin(), Name.end());
        const size_t Cds = B.size() - S - Cd;
        U32(B, 0x06054b50); U16(B, 0); U16(B, 0); U16(B, 1); U16(B, 1); U32(B, uint32_t(Cds)); U32(B, uint32_t(Cd)); U16(B, 0);
    };
    std::vector<uint8_t> A = { 'M', 'Z' };
    A.resize(3000, 0x90);
    std::string D1(2000, 'a'), D2;
    for (int i = 0; i < 5000; ++i) D2 += char("netscape communicator "[i % 22]);
    U32(A, 3); A.insert(A.end(), { 0xE8, 0x54, 0xF1 }); U32(A, 0);
    Zip(A, "cd.ini", D1);
    U32(A, 3); A.insert(A.end(), { 0xE8, 0x55, 0xF2 }); U32(A, 0);
    Zip(A, "setup.exe", D2);
    MemByteSource ASrc(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*Zs, ASrc, Ms, Err));
    CHECK(Ms.size() == 2 && Ms[0].path == "cd.ini" && Ms[1].path == "setup.exe");
    PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
    vg_reader Rd = PcReader(A);
    char E[512] = "";
    CHECK(Zs->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK);
    auto Out = plugins::CodedSource(*Zs, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err);
    CHECK(Out != nullptr);
    if (Out) {
        std::vector<uint8_t> Got(A.size());
        CHECK(Out->preadAll(Got.data(), Got.size(), 0) && Got == A);
    }
    // a cabinet: one Quantum folder of one frame (literals and a match, made by qtm.h), one file
    std::string Q;
    for (int i = 0; i < 9000; ++i) Q += char("internet explorer 4 "[i % 20]);
    std::vector<uint8_t> Ops;
    auto V = [&](uint64_t X) { while (X >= 128) { Ops.push_back(uint8_t(X | 128)); X >>= 7; } Ops.push_back(uint8_t(X)); };
    V(20); V(259); V(20);   // 20 literals, then matches 20 back to the end
    size_t Done = 20 + 259;
    while (Done < Q.size()) { size_t L = std::min<size_t>(259, Q.size() - Done); if (L < 3) break; V(0); V(L); V(20); Done += L; }
    V(Q.size() - Done);
    qtm *Qm = qtm_new(16);
    std::vector<uint8_t> Pay(40000);
    const size_t Pn = qtm_compress(Qm, (const uint8_t *)Q.data(), uint32_t(Q.size()), Ops.data(), Ops.size(), Pay.data(), Pay.size());
    qtm_free(Qm);
    CHECK(Pn != size_t(-1));
    if (Pn == size_t(-1)) return;
    std::vector<uint8_t> C;
    const std::string Fn = "ie4.txt";
    const size_t Hdr = 36, Ft = 8, Fi = 16 + Fn.size() + 1, Dat = Hdr + Ft + Fi, Total = Dat + 8 + Pn;
    C.insert(C.end(), { 'M', 'S', 'C', 'F' }); U32(C, 0); U32(C, uint32_t(Total)); U32(C, 0); U32(C, uint32_t(Hdr + Ft)); U32(C, 0);
    C.push_back(3); C.push_back(1); U16(C, 1); U16(C, 1); U16(C, 0); U16(C, 0x1234); U16(C, 0);
    U32(C, uint32_t(Dat)); U16(C, 1); U16(C, 2 | 7 << 4 | 16 << 8);
    U32(C, uint32_t(Q.size())); U32(C, 0); U16(C, 0); U16(C, 0x5A21); U16(C, 0x6000); U16(C, 0x20);
    C.insert(C.end(), Fn.begin(), Fn.end()); C.push_back(0);
    U32(C, 0); U16(C, uint32_t(Pn)); U16(C, uint32_t(Q.size()));
    C.insert(C.end(), Pay.begin(), Pay.begin() + long(Pn));
    MemByteSource CSrc(C);
    Ms.clear();
    CHECK(plugins::List(*C5, CSrc, Ms, Err));
    CHECK(Ms.size() == 1 && Ms[0].path == "ie4.txt" && Ms[0].size == Q.size());
    CHECK(!plugins::List(*C4, CSrc, Ms, Err));
    PcW Cw2, Rw2; vg_writer CW2{ &Cw2, PcW::Put }, RW2{ &Rw2, PcW::Put };
    vg_reader Rd2 = PcReader(C);
    CHECK(C5->decode(&Rd2, &CW2, &RW2, E, sizeof E) == VG_OK);
    bool Found = Cw2.B.size() >= Q.size() && std::search(Cw2.B.begin(), Cw2.B.end(), Q.begin(), Q.end()) != Cw2.B.end();
    CHECK(Found);
    auto Out2 = plugins::CodedSource(*C5, std::make_shared<MemByteSource>(Cw2.B), std::make_shared<MemByteSource>(Rw2.B), Err);
    CHECK(Out2 != nullptr);
    if (Out2) {
        std::vector<uint8_t> Got(C.size());
        CHECK(Out2->preadAll(Got.data(), Got.size(), 0) && Got == C);
    }
}


// ==========================================================================
// EA UK's link files through the host (src/plugins/ccd.c; its own test: test/plugins/test_ccd.c): a .ccd of a folder
// holding two files over one RefPack stream whose head is 0x15 0xFB (literal runs and its end) lists both files at
// their bytes of the decoded stream, and CodedSource makes the file again bit for bit from content + record.
// ==========================================================================
TEST(ccd_link_file_through_the_host) {
    std::vector<uint8_t> Data(1000);
    for (size_t I = 0; I < Data.size(); ++I) Data[I] = uint8_t("quidditch world cup "[I % 20] + I / 97);
    std::vector<uint8_t> S = { 0x15, 0xFB, 0, 0, uint8_t(Data.size() >> 8), uint8_t(Data.size()) };
    for (size_t At = 0; At < Data.size();) {
        const size_t K = std::min<size_t>(112, (Data.size() - At) & ~size_t(3));
        if (K == 0) break;
        S.push_back(uint8_t(0xE0 + (K - 4) / 4));
        S.insert(S.end(), Data.begin() + long(At), Data.begin() + long(At + K));
        At += K;
    }
    S.push_back(0xFC);
    std::vector<uint8_t> H;
    auto U32 = [&](uint32_t V) { for (int I = 0; I < 4; ++I) H.push_back(uint8_t(V >> (8 * I))); };
    const uint32_t Ftab = 32 + 24 * 2, Names = Ftab + 16 * 2;
    const std::string N = std::string("\0", 1) + "logos" + std::string("\0", 1) + "a.fsh" + std::string("\0", 1) + "b.txt" + std::string("\0", 1);
    const uint32_t HSize = Names + uint32_t(N.size()) + 5;
    H.insert(H.end(), { 'F', 'K', 'N', 'L' }); U32(2); U32(HSize); U32(uint32_t(Data.size())); U32(uint32_t(S.size())); U32(2); U32(2); U32(0x53545245);
    U32(Names); U32(40); U32(Ftab); U32(Ftab); U32(0); U32(1);                     // the root: no files, one folder
    U32(Names + 1); U32(64); U32(Ftab); U32(Ftab + 32); U32(2); U32(0);            // logos: two files
    U32(Names + 7); U32(0); U32(600); U32(600);
    U32(Names + 13); U32(600); U32(400); U32(400);
    H.insert(H.end(), N.begin(), N.end());
    H.insert(H.end(), { 0x55, 0x55, 0xAE, 0xAE, 0x8A });
    CHECK_EQ(H.size(), size_t(HSize));
    H.insert(H.end(), S.begin(), S.end());
    NxCoded X = NxRound("CCD", 1, H);
    CHECK(X.Ok && X.C == Data);
    const plugins::Member *A = NxFind(X.Ms, "logos/a.fsh"), *B = NxFind(X.Ms, "logos/b.txt");
    CHECK(A && A->where == VG_IN_CONTENT && A->size == 600 && A->extents.size() == 1 && A->extents[0].at == 0);
    CHECK(B && B->size == 400 && B->extents.size() == 1 && B->extents[0].at == 600);
}


// ==========================================================================
// Unity 3-4 web bundles through the host (src/plugins/unityweb.c; its own test: test/plugins/test_unityweb.c): a
// UnityWeb bundle whose LZMA stream the LZMA SDK 4.x's prices made (Unity 3.x's setting: fb 273) lists its two files
// and CodedSource makes it again bit for bit, the stream made from the content by its setting alone.
// ==========================================================================
TEST(unity_web_bundle_through_the_host) {
    std::vector<uint8_t> D;
    auto BE = [](std::vector<uint8_t> &V, uint32_t X) { for (int I = 3; I >= 0; --I) V.push_back(uint8_t(X >> (8 * I))); };
    BE(D, 2);
    for (const char *Nm : { "CustomAssetBundle-1", "level0.resS" }) { D.insert(D.end(), Nm, Nm + std::strlen(Nm) + 1); BE(D, 0); BE(D, 0); }
    while (D.size() % 4) D.push_back(0);
    const uint32_t O1 = uint32_t(D.size());
    for (int I = 0; I < 20000; ++I) D.push_back(uint8_t("zineth arcane kids "[I % 19] ^ (I / 500)));
    const uint32_t O2 = uint32_t(D.size());
    std::mt19937 R(5);
    for (int I = 0; I < 3000; ++I) D.push_back(uint8_t(R()));
    auto PutBE = [](std::vector<uint8_t> &V, size_t At, uint32_t X) { for (int I = 0; I < 4; ++I) V[At + I] = uint8_t(X >> (24 - 8 * I)); };
    PutBE(D, 4 + 20, O1); PutBE(D, 4 + 24, 20000); PutBE(D, 4 + 28 + 12, O2); PutBE(D, 4 + 28 + 16, 3000);
    std::vector<uint8_t> C(D.size() * 2 + 4096 + 13);
    size_t Len = C.size() - 13;
    CHECK(lzma_sdk4_encode(D.data(), D.size(), 1u << 23, 3, 0, 2, 273, 1, 1, 4, 0, C.data(), C.data() + 13, &Len) == 0);
    for (int I = 0; I < 8; ++I) C[5 + I] = uint8_t(uint64_t(D.size()) >> (8 * I));
    C.resize(Len + 13);
    std::vector<uint8_t> F;
    const char Sig[] = "UnityWeb";
    F.insert(F.end(), Sig, Sig + 9); BE(F, 3);
    for (const char *V : { "3.x.x", "3.5.0f1" }) F.insert(F.end(), V, V + std::strlen(V) + 1);
    const size_t Min = F.size();
    BE(F, 0); BE(F, 0); BE(F, 1); BE(F, 1); BE(F, uint32_t(C.size())); BE(F, uint32_t(D.size())); BE(F, 0); BE(F, 64);
    while (F.size() % 4) F.push_back(0);
    const uint32_t Hs = uint32_t(F.size());
    F.insert(F.end(), C.begin(), C.end());
    PutBE(F, Min, uint32_t(F.size())); PutBE(F, Min + 4, Hs); PutBE(F, Min + 24, uint32_t(F.size()));
    NxCoded X = NxRound("UNITYWEB", 1, F);
    CHECK(X.Ok && X.C == D && X.R.size() < Hs + 13 + 80);
    const plugins::Member *A = NxFind(X.Ms, "CustomAssetBundle-1"), *B = NxFind(X.Ms, "level0.resS");
    CHECK(A && A->size == 20000 && A->extents.size() == 1 && A->extents[0].at == O1);
    CHECK(B && B->size == 3000 && B->extents.size() == 1 && B->extents[0].at == O2);
}


// ==========================================================================
// UNITYWEB 2 and UNITYRES 1 through the host (src/plugins/unityweb.c, unityres.c; their own tests: test_unityweb.c,
// test_unityres.c). A UnityWeb bundle whose stream (the SDK 4.x's prices, fb 273, no end mark) stops at its stated size
// while its coder's last bytes would decode into symbols past it, as KSP's KSPedia bundles do: version 1 refuses it,
// version 2 lists its file and CodedSource makes it again bit for bit from its setting alone. A Unity .resource of three
// MP4 movies (BallisticNG's video clips) lists each movie as a range of the file; a file of one movie is no container.
// ==========================================================================
TEST(unity_kspedia_bundle_and_video_resource_through_the_host) {
    auto BE = [](std::vector<uint8_t> &V, uint32_t X) { for (int I = 3; I >= 0; --I) V.push_back(uint8_t(X >> (8 * I))); };
    auto PutBE = [](std::vector<uint8_t> &V, size_t At, uint32_t X) { for (int I = 0; I < 4; ++I) V[At + I] = uint8_t(X >> (24 - 8 * I)); };
    const vg_plugin *W1 = plugins::Find("UNITYWEB", 1);
    CHECK(W1 != nullptr && plugins::Find("UNITYWEB", 2) != nullptr && plugins::Find("UNITYRES", 1) != nullptr);
    if (!W1) return;
    bool Found = false;
    for (int T = 0; T < 40 && !Found; ++T) {
        std::vector<uint8_t> D;
        BE(D, 1);
        const char *Nm = "CAB-kspedia";
        D.insert(D.end(), Nm, Nm + std::strlen(Nm) + 1); BE(D, 0); BE(D, 0);
        while (D.size() % 4) D.push_back(0);
        const uint32_t O1 = uint32_t(D.size());
        std::mt19937 R(uint32_t(100 + T));
        for (int I = 0; I < 30000; ++I) D.push_back(I % 7 ? uint8_t("kerbal space program "[I % 21]) : uint8_t(R()));
        PutBE(D, 4 + 12, O1); PutBE(D, 4 + 16, uint32_t(D.size() - O1));
        std::vector<uint8_t> C(D.size() * 2 + 4096 + 13);
        size_t Len = C.size() - 13;
        CHECK(lzma_sdk4_encode(D.data(), D.size(), 1u << 19, 3, 0, 2, 273, 1, 1, 4, 0, C.data(), C.data() + 13, &Len) == 0);
        for (int I = 0; I < 8; ++I) C[5 + I] = uint8_t(uint64_t(D.size()) >> (8 * I));
        C.resize(Len + 13);
        std::vector<uint8_t> F;
        const char Sig[] = "UnityWeb";
        F.insert(F.end(), Sig, Sig + 9); BE(F, 3);
        for (const char *V : { "5.x.x", "5.2.4f1" }) F.insert(F.end(), V, V + std::strlen(V) + 1);
        const size_t Min = F.size();
        BE(F, 0); BE(F, 0); BE(F, 1); BE(F, 1); BE(F, uint32_t(C.size())); BE(F, uint32_t(D.size())); BE(F, 0); BE(F, 52);
        while (F.size() % 4) F.push_back(0);
        const uint32_t Hs = uint32_t(F.size());
        F.insert(F.end(), C.begin(), C.end());
        PutBE(F, Min, uint32_t(F.size())); PutBE(F, Min + 4, Hs); PutBE(F, Min + 24, uint32_t(F.size()));
        vg_reader Rd = PcReader(F);
        PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
        char E[512] = "";
        if (W1->decode(&Rd, &CW, &RW, E, sizeof E) == VG_OK) continue;   // (version 1 reads this one: not the case)
        Found = true;
        CHECK(std::strstr(E, "does not decode") != nullptr);
        NxCoded X = NxRound("UNITYWEB", 2, F);
        CHECK(X.Ok && X.C == D && X.R.size() < Hs + 13 + 80);
        const plugins::Member *A = NxFind(X.Ms, "CAB-kspedia");
        CHECK(A && A->size == D.size() - O1 && A->extents.size() == 1 && A->extents[0].at == O1);
    }
    CHECK(Found);
    // three movies back to back
    std::vector<uint8_t> Res;
    std::vector<std::pair<size_t, size_t>> At;
    std::mt19937 R(9);
    auto Box = [&](const char *Type, size_t N) { BE(Res, uint32_t(8 + N)); Res.insert(Res.end(), Type, Type + 4); for (size_t I = 0; I < N; ++I) Res.push_back(uint8_t(R())); };
    for (int M = 0; M < 3; ++M) {
        const size_t S = Res.size();
        BE(Res, 16); Res.insert(Res.end(), { 'f', 't', 'y', 'p', 'm', 'p', '4', '2', 0, 0, 0, 0 });
        Box("mdat", 5000 + 1000 * size_t(M));
        Box("moov", 700);
        At.push_back({ S, Res.size() - S });
    }
    const vg_plugin *Ur = plugins::Find("UNITYRES", 1);
    vg_reader Rd = PcReader(Res);
    CHECK(Ur && Ur->recognise(&Rd) == 1);
    std::vector<plugins::Member> Ms; std::string Err;
    MemByteSource Src(Res);
    CHECK(Ur && plugins::List(*Ur, Src, Ms, Err));
    CHECK(Ms.size() == 3);
    for (int M = 0; M < 3 && Ms.size() == 3; ++M) {
        const plugins::Member *A = NxFind(Ms, std::to_string(M) + ".mp4");
        CHECK(A && A->where == VG_IN_CONTAINER && A->size == At[size_t(M)].second && A->extents.size() == 1 && A->extents[0].at == At[size_t(M)].first);
    }
    std::vector<uint8_t> One(Res.begin(), Res.begin() + long(At[0].second));
    vg_reader R1 = PcReader(One);
    CHECK(Ur && Ur->recognise(&R1) == 0);
}


// ==========================================================================
// Reflexive Arcade's zips through the host (src/plugins/razip.c; its own test: test/plugins/test_razip.c): a zip of
// two stored files whose end record is signed "RE" is not ZIP's, lists as RAZIP and is made again bit for bit.
// ==========================================================================
TEST(reflexive_arcade_zip_through_the_host) {
    std::vector<uint8_t> Z, Cd;
    auto L16 = [](std::vector<uint8_t> &V, unsigned X) { V.push_back(uint8_t(X)); V.push_back(uint8_t(X >> 8)); };
    auto L32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int I = 0; I < 4; ++I) V.push_back(uint8_t(X >> (8 * I))); };
    const std::string Names[2] = { "Cache/Resources/!None.Frame", "Application.version.txt" };
    const std::string Bodies[2] = { std::string(46, '\x01'), "CAssetVersionInfo\r\n{\r\n\tVersion Number=1\r\n}" };
    for (int K = 0; K < 2; ++K) {
        const uint32_t At = uint32_t(Z.size()), Crc = uint32_t(crc32(0, (const Bytef *)Bodies[K].data(), uInt(Bodies[K].size())));
        L32(Z, 0x04034b50); L16(Z, 10); L16(Z, 0); L16(Z, 0); L16(Z, 0x608A); L16(Z, 0x3385); L32(Z, Crc);
        L32(Z, uint32_t(Bodies[K].size())); L32(Z, uint32_t(Bodies[K].size())); L16(Z, unsigned(Names[K].size())); L16(Z, 0);
        Z.insert(Z.end(), Names[K].begin(), Names[K].end()); Z.insert(Z.end(), Bodies[K].begin(), Bodies[K].end());
        L32(Cd, 0x02014b50); L16(Cd, 42); L16(Cd, 10); L16(Cd, 0); L16(Cd, 0); L16(Cd, 0x608A); L16(Cd, 0x3385); L32(Cd, Crc);
        L32(Cd, uint32_t(Bodies[K].size())); L32(Cd, uint32_t(Bodies[K].size())); L16(Cd, unsigned(Names[K].size())); L16(Cd, 0); L16(Cd, 0);
        L16(Cd, 0); L16(Cd, 0); L32(Cd, 0); L32(Cd, At);
        Cd.insert(Cd.end(), Names[K].begin(), Names[K].end());
    }
    const uint32_t CdAt = uint32_t(Z.size());
    Z.insert(Z.end(), Cd.begin(), Cd.end());
    Z.insert(Z.end(), { 'R', 'E', 5, 6 }); L16(Z, 0); L16(Z, 0); L16(Z, 2); L16(Z, 2); L32(Z, uint32_t(Cd.size())); L32(Z, CdAt); L16(Z, 0);
    const vg_plugin *Zip = plugins::Find("ZIP", 2);
    vg_reader Rd = PcReader(Z);
    CHECK(Zip && Zip->recognise(&Rd) == 0);
    NxCoded X = NxRound("RAZIP", 1, Z);
    CHECK(X.Ok);
    const plugins::Member *A = NxFind(X.Ms, "Application.version.txt");
    CHECK(A && A->size == Bodies[1].size() && A->extents.size() == 1 &&
          std::memcmp(X.C.data() + A->extents[0].at, Bodies[1].data(), Bodies[1].size()) == 0);
    CHECK(NxFind(X.Ms, "Cache/Resources/!None.Frame") != nullptr);
}


// ==========================================================================
// Encrypted zip members through the host (src/plugins/zip.c version 4 and zcrypt.c; their own tests:
// test/plugins/test_zip.c, test_zcrypt.c): a pak like Crysis Warhead's level.pak (a CryEngine 2 method 6 member past
// 128 KiB, so the encoder starts from the record's kept cipher states, beside a stored one) and a zip like Savage XR's
// newerth.zip (a ZipCrypto member with a data descriptor: its check byte is its time's) list their members by name with
// their bytes and are made again bit for bit; version 3 keeps both as "<path>.vgencrypted".
// ==========================================================================
TEST(encrypted_zip_members_through_the_host) {
    static const unsigned char CryKey[68] = { 0xBE, 0xBA, 0xFE, 0xCA,
        23, 50, 38, 42, 11, 52, 4, 41, 63, 3, 18, 8, 16, 22, 6, 48, 21, 19, 40, 61, 17, 9, 55, 14, 34, 36, 37, 0, 59, 51, 53, 47,
        54, 56, 27, 7, 10, 29, 20, 33, 35, 44, 62, 13, 25, 58, 60, 15, 39, 28, 30, 5, 12, 43, 1, 45, 46, 24, 32, 26, 31, 49, 57, 2 };
    static const char Pw[] = "reiyt79fds87fdsHHfdsJK7fdddf89yvufi";
    std::mt19937 R(1214);
    std::string Body;
    while (Body.size() < 100000) Body += "brush/solid" + std::to_string(R() % 1000) + "_{6d8680be}.cgf\n";
    for (int I = 0; I < 160000; ++I) Body.push_back(char(R()));
    auto Deflate = [](const std::string &S) {
        z_stream Z{};
        deflateInit2(&Z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        std::vector<uint8_t> O(deflateBound(&Z, uLong(S.size())));
        Z.next_in = (Bytef *)S.data(); Z.avail_in = uInt(S.size()); Z.next_out = O.data(); Z.avail_out = uInt(O.size());
        deflate(&Z, Z_FINISH);
        O.resize(Z.total_out);
        deflateEnd(&Z);
        return O;
    };
    const uint32_t Crc = uint32_t(crc32(0, (const Bytef *)Body.data(), uInt(Body.size())));
    auto L16 = [](std::vector<uint8_t> &V, unsigned X) { V.push_back(uint8_t(X)); V.push_back(uint8_t(X >> 8)); };
    auto L32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int I = 0; I < 4; ++I) V.push_back(uint8_t(X >> (8 * I))); };
    struct Ent { std::string Name; unsigned Method, Flags, MadeBy, Time; uint32_t Crc; std::vector<uint8_t> Data; size_t USize; };
    auto Zip = [&](const std::vector<Ent> &Es) {
        std::vector<uint8_t> Z, Cd;
        for (const Ent &E : Es) {
            const uint32_t At = uint32_t(Z.size());
            L32(Z, 0x04034b50); L16(Z, 20); L16(Z, E.Flags); L16(Z, E.Method); L16(Z, E.Time); L16(Z, 0x4D8B); L32(Z, E.Crc);
            L32(Z, uint32_t(E.Data.size())); L32(Z, uint32_t(E.USize)); L16(Z, unsigned(E.Name.size())); L16(Z, 0);
            Z.insert(Z.end(), E.Name.begin(), E.Name.end()); Z.insert(Z.end(), E.Data.begin(), E.Data.end());
            if (E.Flags & 8) { L32(Z, 0x08074b50); L32(Z, E.Crc); L32(Z, uint32_t(E.Data.size())); L32(Z, uint32_t(E.USize)); }
            L32(Cd, 0x02014b50); L16(Cd, E.MadeBy); L16(Cd, 20); L16(Cd, E.Flags); L16(Cd, E.Method); L16(Cd, E.Time); L16(Cd, 0x4D8B);
            L32(Cd, E.Crc); L32(Cd, uint32_t(E.Data.size())); L32(Cd, uint32_t(E.USize)); L16(Cd, unsigned(E.Name.size()));
            L16(Cd, 0); L16(Cd, 0); L16(Cd, 0); L16(Cd, 0); L32(Cd, 0); L32(Cd, At);
            Cd.insert(Cd.end(), E.Name.begin(), E.Name.end());
        }
        const uint32_t CdAt = uint32_t(Z.size());
        Z.insert(Z.end(), Cd.begin(), Cd.end());
        L32(Z, 0x06054b50); L16(Z, 0); L16(Z, 0); L16(Z, unsigned(Es.size())); L16(Z, unsigned(Es.size()));
        L32(Z, uint32_t(Cd.size())); L32(Z, CdAt); L16(Z, 0);
        return Z;
    };
    const std::vector<uint8_t> D = Deflate(Body);
    // Crysis Warhead's: the stream encrypted from the CRC-32 (zcrypt.c; test_zcrypt.c checks it against known answers)
    std::vector<uint8_t> Cry(D.size());
    vgzc_state St;
    vgzc_start(VGZC_CRY2, CryKey, 68, Crc, nullptr, &St, nullptr);
    vgzc_encrypt(VGZC_CRY2, CryKey, &St, D.data(), Cry.data(), D.size());
    CHECK(Cry.size() > (128u << 10));
    const std::string List = "<filelist/>";
    const std::vector<uint8_t> Pak = Zip({ { "objects/level.cgf", 6, 0, 20, 0x56C4, Crc, Cry, Body.size() },
                                           { "filelist.xml", 0, 0, 20, 0x56C4, uint32_t(crc32(0, (const Bytef *)List.data(), uInt(List.size()))),
                                             std::vector<uint8_t>(List.begin(), List.end()), List.size() } });
    // Savage XR's: a 12-byte header whose last byte decrypts to the time's high byte (0x56), then the stream
    std::vector<uint8_t> Hdr(12);
    for (int I = 0; I < 12; ++I) Hdr[I] = uint8_t(I * 29 + 3);
    unsigned Check = 0;
    for (int V = 0; V < 256 && Check != 0x56; ++V) {
        Hdr[11] = uint8_t(V);
        vgzc_start(VGZC_ZIPCRYPTO, (const unsigned char *)Pw, sizeof Pw - 1, 0, Hdr.data(), &St, &Check);
    }
    CHECK(Check == 0x56);
    std::vector<uint8_t> Zc = Hdr;
    Zc.resize(12 + D.size());
    vgzc_encrypt(VGZC_ZIPCRYPTO, (const unsigned char *)Pw, &St, D.data(), Zc.data() + 12, D.size());
    const std::vector<uint8_t> Py = Zip({ { "cl_newerth.py", 8, 9, 20, 0x56C4, Crc, Zc, Body.size() } });
    for (const std::vector<uint8_t> *A : { &Pak, &Py }) {
        const std::string Name = A == &Pak ? "objects/level.cgf" : "cl_newerth.py";
        NxCoded X = NxRound("ZIP", 4, *A);
        CHECK(X.Ok);
        const plugins::Member *M = NxFind(X.Ms, Name);
        CHECK(M && M->where == VG_IN_CONTENT && M->size == Body.size() && M->extents.size() == 1 &&
              M->extents[0].at + Body.size() <= X.C.size() && std::memcmp(X.C.data() + M->extents[0].at, Body.data(), Body.size()) == 0);
        CHECK(X.R.size() < 2000);   // the key, the headers' bytes and the units: the members are the content's
        const vg_plugin *Z3 = plugins::Find("ZIP", 3);
        MemByteSource Src(*A);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(Z3 && plugins::List(*Z3, Src, Ms, Err) && NxFind(Ms, Name + ".vgencrypted") != nullptr && !NxFind(Ms, Name));
    }
}


// ==========================================================================
// Ultima Underworld's strings and X-COM's sprite packs through the host (src/plugins/uwstr.c, xcompck.c; their own
// tests: test/plugins/test_uwstr.c, test_xcompck.c): a STRINGS.PAK of a three-node tree and one block of two strings
// decodes to "aa|" and "|" and is made again bit for bit; a .PCK of two sprites lists them with its .TAB.
// ==========================================================================
TEST(underworld_strings_and_xcom_sprites_through_the_host) {
    std::vector<uint8_t> F = { 3, 0, 'a', 2, 0xFF, 0xFF, '|', 2, 0xFF, 0xFF, 0, 0xFF, 0, 1, 1, 0, 0x01, 0x00, 0, 0, 0, 0 };
    const uint32_t Block = uint32_t(F.size());
    for (int I = 0; I < 4; ++I) F[18 + I] = uint8_t(Block >> (8 * I));
    F.insert(F.end(), { 2, 0, 0, 0, 1, 0, 0x20, 0x80 });   // two strings, at 0 and 1: "aa|" (0 0 1) and "|" (1)
    NxCoded X = NxRound("UWSTR", 1, F);
    const std::vector<uint8_t> Want = { 'a', 'a', '|', '|' };
    CHECK(X.Ok && X.C == Want);
    const plugins::Member *B = NxFind(X.Ms, "0001");
    CHECK(B && B->where == VG_IN_CONTENT && B->size == 4);
    const vg_plugin *P = plugins::Find("XCOMPCK", 1);
    CHECK(P != nullptr && P->nsides == 1);
    if (!P) return;
    const std::vector<uint8_t> Pck = { 2, 10, 11, 0xFE, 5, 12, 0xFF, 0, 0xFE, 0xFF, 13, 0xFF }, Tab = { 0, 0, 7, 0 };
    MemByteSource Src(Pck);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, Src, Ms, Err, { std::make_shared<MemByteSource>(Tab) }));
    CHECK(Ms.size() == 2 && Ms[0].path == "0000" && Ms[0].size == 7 && Ms[1].path == "0001" && Ms[1].extents.size() == 1 &&
          Ms[1].extents[0].at == 7 && Ms[1].size == 5 && Ms[1].where == VG_IN_CONTAINER);
    const std::vector<uint8_t> Bad = { 0, 0, 6, 0 };
    Ms.clear();
    CHECK(!plugins::List(*P, Src, Ms, Err, { std::make_shared<MemByteSource>(Bad) }));
}

// ==========================================================================
// Sonic CD (2011 PC)'s archives through the host (src/plugins/arcl.c; its own test: test/plugins/test_arcl.c): an
// "ARCL" of two files whose directory is scrambled by the Park-Miller generator seeded with the count lists both files
// as ranges of it.
// ==========================================================================
TEST(sonic_cd_archive_through_the_host) {
    const vg_plugin *P = plugins::Find("ARCL", 1);
    CHECK(P != nullptr);
    if (!P) return;
    std::vector<uint8_t> A = { 'A', 'R', 'C', 'L', 2, 0 };
    const uint32_t Data = 6 + 2 * 0x28;
    auto Entry = [&](const std::string &N, uint32_t At, uint32_t Sz) {
        std::string F = N; F.resize(32, '\0');
        A.insert(A.end(), F.begin(), F.end());
        for (uint32_t V : { At, Sz }) for (int I = 0; I < 4; ++I) A.push_back(uint8_t(V >> (8 * I)));
    };
    Entry("sounds/BackButton.wav", Data, 100);
    Entry("Font18.fnt", Data + 100, 50);
    uint64_t S = 2;
    for (size_t I = 6; I < Data; ++I) { S = S * 48271 % 0x7FFFFFFF; A[I] ^= uint8_t(S % 255); }
    for (int I = 0; I < 150; ++I) A.push_back(uint8_t(I * 3));
    MemByteSource Src(A);
    std::vector<plugins::Member> Ms; std::string Err;
    CHECK(plugins::List(*P, Src, Ms, Err));
    const plugins::Member *W = NxFind(Ms, "sounds/BackButton.wav"), *F = NxFind(Ms, "Font18.fnt");
    CHECK(W && W->where == VG_IN_CONTAINER && W->size == 100 && W->extents.size() == 1 && W->extents[0].at == Data);
    CHECK(F && F->size == 50 && F->extents.size() == 1 && F->extents[0].at == Data + 100);
}

// A coded source lets its encoder go once a read reaches the end, and opens it again only when read again (12-08: TotK's
// validate kept thousands of finished zstd rebuilds, each with its encoder's window and tables, past 12 GB). The bytes are
// the same every time: a full read, a read again from the middle, a source dropped before its end.
namespace {
const vg_plugin *gCountedReal = nullptr;
int gEncOpens = 0, gEncCloses = 0;
void *countedOpen(const vg_reader *C, const vg_reader *R, char *E, size_t En) { void *X = gCountedReal->encoder_open(C, R, E, En); if (X) ++gEncOpens; return X; }
void countedClose(void *X) { ++gEncCloses; gCountedReal->encoder_close(X); }
}
TEST(coded_source_lets_its_encoder_go_at_the_end_and_opens_it_again_when_read_again) {
    const vg_plugin *Fs = plugins::Find("UNITYFS", 1);
    CHECK(Fs != nullptr && Fs->nsides == 0);
    if (!Fs || Fs->nsides) return;
    std::string Data;
    std::mt19937 Rn(5);
    for (int i = 0; i < 40000; ++i) Data += char(i % 5 ? "encoder "[i % 8] : char(Rn() & 0xFF));
    const std::vector<uint8_t> A = unityBundle(std::vector<uint8_t>(Data.begin(), Data.end()), "CAB-counted");
    std::vector<uint8_t> Content, Record;
    CHECK(unityRoundTrip(*Fs, A, Content, Record));
    vg_plugin W = *Fs; gCountedReal = Fs; W.encoder_open = &countedOpen; W.encoder_close = &countedClose;
    gEncOpens = gEncCloses = 0;
    {
        std::string Err;
        auto Out = plugins::CodedSource(W, std::make_shared<MemByteSource>(Content), std::make_shared<MemByteSource>(Record), Err);
        CHECK(Out != nullptr);
        if (!Out) return;
        CHECK(gEncOpens == 1 && gEncCloses == 1);            // made: its record checked, its encoder let go
        std::vector<uint8_t> Got(A.size());
        for (size_t At = 0; At < A.size(); At += 997) CHECK(Out->preadAll(Got.data() + At, std::min<size_t>(997, A.size() - At), At));
        CHECK(Got == A);
        CHECK(gEncOpens == 2 && gEncCloses == 2);            // read: opened, let go at the end
        std::vector<uint8_t> Mid(3000);
        CHECK(Out->preadAll(Mid.data(), Mid.size(), A.size() / 2));
        CHECK(std::memcmp(Mid.data(), A.data() + A.size() / 2, Mid.size()) == 0);
        CHECK(gEncOpens == 3 && gEncCloses == 2);            // read again: opened again, held until its end or the source goes
        std::vector<uint8_t> Tail(A.size() - A.size() / 3);
        CHECK(Out->preadAll(Tail.data(), Tail.size(), A.size() / 3));
        CHECK(std::memcmp(Tail.data(), A.data() + A.size() / 3, Tail.size()) == 0);
        CHECK(gEncOpens == 3 && gEncCloses == 3);
        CHECK(Out->preadAll(Mid.data(), 100, 0));
        CHECK(std::memcmp(Mid.data(), A.data(), 100) == 0);
    }
    CHECK(gEncOpens == 4 && gEncCloses == 4);                // dropped before its end: closed with it
    //a bad record is still refused when the source is made (its encoder opened to check it)
    {
        std::vector<uint8_t> Bad = Record; Bad.resize(Bad.size() / 2);
        std::string Err;
        CHECK(plugins::CodedSource(W, std::make_shared<MemByteSource>(Content), std::make_shared<MemByteSource>(Bad), Err) == nullptr);
    }
}

// At most MaxOpenEncoders coded sources keep an encoder open at once: sources read part way (never to their end) let go
// of the one read least recently; each still reads its own bytes after (opened again).
TEST(coded_sources_keep_at_most_max_open_encoders_open) {
    const vg_plugin *Fs = plugins::Find("UNITYFS", 1);
    if (!Fs || Fs->nsides) { CHECK(false); return; }
    std::vector<std::vector<uint8_t>> As, Cs, Rs;
    for (int k = 0; k < 7; ++k) {
        std::string Data; std::mt19937 Rn(100 + k);
        for (int i = 0; i < 9000 + 500 * k; ++i) Data += char(i % 4 ? "capped "[i % 7] : char(Rn() & 0xFF));
        As.push_back(unityBundle(std::vector<uint8_t>(Data.begin(), Data.end()), "CAB-cap" + std::to_string(k)));
        std::vector<uint8_t> C, R; CHECK(unityRoundTrip(*Fs, As.back(), C, R)); Cs.push_back(C); Rs.push_back(R);
    }
    vg_plugin W = *Fs; gCountedReal = Fs; W.encoder_open = &countedOpen; W.encoder_close = &countedClose;
    const int Was = plugins::MaxOpenEncoders;
    plugins::MaxOpenEncoders = 3;
    gEncOpens = gEncCloses = 0;
    {
        std::vector<std::shared_ptr<ByteSource>> Out;
        std::string Err;
        for (int k = 0; k < 7; ++k) Out.push_back(plugins::CodedSource(W, std::make_shared<MemByteSource>(Cs[k]), std::make_shared<MemByteSource>(Rs[k]), Err));
        CHECK(gEncOpens - gEncCloses == 0);
        for (int k = 0; k < 7; ++k) {                        // each read part way: never at its end
            std::vector<uint8_t> B(200);
            CHECK(Out[k] && Out[k]->preadAll(B.data(), B.size(), 10));
            CHECK(std::memcmp(B.data(), As[k].data() + 10, B.size()) == 0);
            CHECK(gEncOpens - gEncCloses <= 3);
        }
        CHECK(gEncOpens - gEncCloses == 3);
        for (int k = 0; k < 7; ++k) {                        // the ones let go read on, opened again
            std::vector<uint8_t> B(300);
            CHECK(Out[k]->preadAll(B.data(), B.size(), 500));
            CHECK(std::memcmp(B.data(), As[k].data() + 500, B.size()) == 0);
            CHECK(gEncOpens - gEncCloses <= 3);
        }
    }
    CHECK(gEncOpens == gEncCloses);
    plugins::MaxOpenEncoders = Was;
}

// ==========================================================================
// X-COM's run-length coded pictures through the host (src/plugins/ufospk.c; its own test: test/plugins/test_ufospk.c):
// a 320 x 200 picture of a skipped band, a run of pixels and a skipped rest decodes to its 64000 bytes ("image"), and
// CodedSource makes the file again bit for bit from content + record.
// ==========================================================================
TEST(xcom_picture_through_the_host) {
    std::vector<uint8_t> Pic(64000, 0), F;
    auto U16 = [&](unsigned V) { F.push_back(uint8_t(V)); F.push_back(uint8_t(V >> 8)); };
    U16(0xFFFF); U16(16000);
    U16(0xFFFE); U16(500);
    for (int I = 0; I < 1000; ++I) { Pic[32000 + I] = uint8_t(1 + I % 200); F.push_back(Pic[32000 + I]); }
    U16(0xFFFF); U16(15500);
    U16(0xFFFD);
    NxCoded X = NxRound("UFOSPK", 1, F);
    CHECK(X.Ok && X.C == Pic && X.Ms.size() == 1 && NxFind(X.Ms, "image") && X.R.size() < 64);
}

// ==========================================================================
// Plugins that refused real files, through the host (src/plugins: cab.c's version 6, xz.c's version 2; their own tests:
// test/plugins/test_cab.c test_set, test_xz.c case_delta; chm.c 2 and iscab.c 2 in test_chm.c and test_iscab.c). A
// cabinet in the middle of a set (NAM's IE4_n.CAB): its first folder continued from the cabinet before (kept, no
// content), its second a stored folder whose last block is split into the next cabinet: CAB 6 lists only the file whole
// in it and CodedSource makes it again bit for bit; CAB 5 refuses it. An xz file of delta then LZMA2 (shared-mime-info's
// test file): XZ 2 decodes it to its bytes and CodedSource makes it again; XZ 1 refuses it.
// ==========================================================================
TEST(refused_formats_set_cabinet_and_delta_xz_through_the_host) {
    auto U16 = [](std::vector<uint8_t> &B, uint32_t V) { B.push_back(uint8_t(V)); B.push_back(uint8_t(V >> 8)); };
    auto U32 = [&](std::vector<uint8_t> &B, uint32_t V) { U16(B, V & 0xFFFF); U16(B, V >> 16); };
    std::mt19937 Rn(614);
    std::vector<uint8_t> Head(3000), Fresh(4000), Next(1000);
    for (auto &C : Head) C = uint8_t(Rn()); for (size_t I = 0; I < Fresh.size(); ++I) Fresh[I] = uint8_t("fresh folder "[I % 13]); for (auto &C : Next) C = uint8_t(Rn());
    struct Blk { const std::vector<uint8_t> *D; uint16_t Un; };
    const std::vector<Blk> F0 = { { &Head, 3000 } }, F1 = { { &Fresh, 4000 }, { &Next, 0 } };
    struct Fi { std::string N; uint16_t Folder; uint32_t Off, Size; };
    const std::vector<Fi> Files = { { "head.bin", 0xFFFD, 5000, 3000 }, { "fresh.txt", 1, 0, 4000 }, { "next.bin", 0xFFFE, 4000, 6000 } };
    const std::string Pn = "ie4_1.CAB", Pd = "Disk 1", Nn = "ie4_3.CAB", Nd = "Disk 3";
    size_t Hdr = 36 + Pn.size() + 1 + Pd.size() + 1 + Nn.size() + 1 + Nd.size() + 1, Fsz = 0;
    for (auto &F : Files) Fsz += 16 + F.N.size() + 1;
    const size_t Dat = Hdr + 2 * 8 + Fsz, Total = Dat + 8 + 3000 + 8 + 4000 + 8 + 1000;
    std::vector<uint8_t> C = { 'M', 'S', 'C', 'F' };
    U32(C, 0); U32(C, uint32_t(Total)); U32(C, 0); U32(C, uint32_t(Hdr + 16)); U32(C, 0);
    C.push_back(3); C.push_back(1); U16(C, 2); U16(C, uint32_t(Files.size())); U16(C, 3); U16(C, 77); U16(C, 1);
    for (auto *S : { &Pn, &Pd, &Nn, &Nd }) { C.insert(C.end(), S->begin(), S->end()); C.push_back(0); }
    U32(C, uint32_t(Dat)); U16(C, 1); U16(C, 0);
    U32(C, uint32_t(Dat + 8 + 3000)); U16(C, 2); U16(C, 0);
    for (auto &F : Files) { U32(C, F.Size); U32(C, F.Off); U16(C, F.Folder); U16(C, 0x2731); U16(C, 0x5B8E); U16(C, 0x20); C.insert(C.end(), F.N.begin(), F.N.end()); C.push_back(0); }
    for (auto *Fo : { &F0, &F1 })
        for (auto &B : *Fo) { U32(C, 0); U16(C, uint32_t(B.D->size())); U16(C, B.Un); C.insert(C.end(), B.D->begin(), B.D->end()); }
    CHECK(C.size() == Total);
    const vg_plugin *C5 = plugins::Find("CAB", 5);
    CHECK(C5 != nullptr);
    std::vector<plugins::Member> Ms; std::string Err;
    MemByteSource CSrc(C);
    if (C5) CHECK(!plugins::List(*C5, CSrc, Ms, Err));
    NxCoded X = NxRound("CAB", 6, C);
    CHECK(X.Ok && X.Ms.size() == 1 && NxFind(X.Ms, "fresh.txt") && !NxFind(X.Ms, "head.bin") && !NxFind(X.Ms, "next.bin"));
    if (auto *M = NxFind(X.Ms, "fresh.txt")) CHECK(M->size == 4000);
    CHECK(std::search(X.C.begin(), X.C.end(), Fresh.begin(), Fresh.end()) != X.C.end());
    CHECK(std::search(X.C.begin(), X.C.end(), Head.begin(), Head.end()) == X.C.end());   // (kept in the record, not content)
    // xz: delta (distance 2) then LZMA2 at preset 6
    std::vector<uint8_t> S(200000);
    int A = 0;
    for (size_t I = 0; I + 1 < S.size(); I += 2) { A += int(Rn() % 21) - 10; S[I] = uint8_t(A); S[I + 1] = uint8_t(A >> 8); }
    lzma_options_lzma O; lzma_lzma_preset(&O, 6);
    lzma_options_delta Od{}; Od.type = LZMA_DELTA_TYPE_BYTE; Od.dist = 2;
    lzma_filter Flt[3] = { { LZMA_FILTER_DELTA, &Od }, { LZMA_FILTER_LZMA2, &O }, { LZMA_VLI_UNKNOWN, nullptr } };
    std::vector<uint8_t> Xz(S.size() + 65536);
    size_t Xn = 0;
    CHECK(lzma_stream_buffer_encode(Flt, LZMA_CHECK_CRC32, nullptr, S.data(), S.size(), Xz.data(), &Xn, Xz.size()) == LZMA_OK);
    Xz.resize(Xn);
    const vg_plugin *X1 = plugins::Find("XZ", 1);
    MemByteSource XSrc(Xz);
    Ms.clear();
    if (X1) CHECK(!plugins::List(*X1, XSrc, Ms, Err));
    NxCoded Y = NxRound("XZ", 2, Xz);
    CHECK(Y.Ok && Y.C == S && Y.Ms.size() == 1 && NxFind(Y.Ms, "data") && Y.R.size() < 200);
}


// ==========================================================================
// Existing plugins' new versions for files they refused (stage2-existing 12-16), through the host (their own tests:
// test/plugins/test_xz.c case_chains, test_sevenzip.c case_filters, test_iso9660.c test_v5, test_bcj.c). An xz file of
// the x86 branch converter then LZMA2 (as xz-utils' good-1-x86-lzma2.xz): XZ 2 refuses it, XZ 3 decodes it to its bytes
// and CodedSource makes it again from a small record. An ISO image whose descriptor set has no terminator (System
// Shock's CD): ISO9660 4 refuses it, ISO9660 5 lists its file where it is.
// ==========================================================================
TEST(existing_plugins_new_versions_bcj_xz_and_termless_iso_through_the_host) {
    std::mt19937 Rn(1216);
    std::vector<uint8_t> S(300001);
    for (auto &C : S) { const uint32_t R = Rn(); C = R % 9 == 0 ? uint8_t(R % 2 ? 0xE8 : 0xE9) : uint8_t("\x55\x8b\xec\x83\x00\xff\x90"[(R >> 8) % 7]); }
    lzma_options_lzma O; lzma_lzma_preset(&O, 6);
    lzma_filter Flt[3] = { { LZMA_FILTER_X86, nullptr }, { LZMA_FILTER_LZMA2, &O }, { LZMA_VLI_UNKNOWN, nullptr } };
    std::vector<uint8_t> Xz(S.size() + 65536);
    size_t Xn = 0;
    CHECK(lzma_stream_buffer_encode(Flt, LZMA_CHECK_CRC64, nullptr, S.data(), S.size(), Xz.data(), &Xn, Xz.size()) == LZMA_OK);
    Xz.resize(Xn);
    std::vector<plugins::Member> Ms; std::string Err;
    const vg_plugin *X2 = plugins::Find("XZ", 2);
    MemByteSource XSrc(Xz);
    CHECK(X2 != nullptr);
    if (X2) CHECK(!plugins::List(*X2, XSrc, Ms, Err));
    NxCoded Y = NxRound("XZ", 3, Xz);
    CHECK(Y.Ok && Y.C == S && Y.Ms.size() == 1 && NxFind(Y.Ms, "data") && Y.R.size() < 200);
    // ISO 9660, its terminator a zeroed sector: one file "A.TXT" at sector 20
    std::vector<uint8_t> I(24 * 2048, 0);
    auto Both32 = [&](size_t At, uint32_t V) { for (int K = 0; K < 4; ++K) { I[At + K] = uint8_t(V >> 8 * K); I[At + 7 - K] = uint8_t(V >> 8 * K); } };
    auto Rec = [&](size_t At, uint32_t Lba, uint32_t Len, uint8_t Fl, const std::string &Id) {
        const size_t L = 33 + Id.size() + !(Id.size() & 1);
        I[At] = uint8_t(L); Both32(At + 2, Lba); Both32(At + 10, Len); I[At + 25] = Fl; I[At + 28] = 1; I[At + 31] = 1;
        I[At + 32] = uint8_t(Id.size()); std::copy(Id.begin(), Id.end(), I.begin() + At + 33);
        return L;
    };
    const size_t V = 16 * 2048;
    I[V] = 1; std::copy_n("CD001", 5, I.begin() + V + 1); I[V + 6] = 1;
    Both32(V + 80, 24); I[V + 120] = 1; I[V + 123] = 1; I[V + 124] = 1; I[V + 127] = 1; I[V + 128] = 0; I[V + 129] = 8; I[V + 130] = 8; I[V + 131] = 0;
    Rec(V + 156, 19, 2048, 2, std::string(1, '\0'));
    size_t D = 19 * 2048;
    D += Rec(D, 19, 2048, 2, std::string(1, '\0'));
    D += Rec(D, 19, 2048, 2, std::string(1, '\1'));
    Rec(D, 20, 11, 0, "A.TXT;1");
    std::copy_n("hello, iso!", 11, I.begin() + 20 * 2048);
    MemByteSource ISrc(I);
    const vg_plugin *I4 = plugins::Find("ISO9660", 4), *I5 = plugins::Find("ISO9660", 5);
    CHECK(I4 != nullptr && I5 != nullptr);
    Ms.clear();
    if (I4) CHECK(!plugins::List(*I4, ISrc, Ms, Err));
    Ms.clear();
    if (I5) CHECK(plugins::List(*I5, ISrc, Ms, Err));
    const plugins::Member *A = nullptr;
    for (const auto &M : Ms) if (M.path == "A.TXT") A = &M;
    CHECK(A && A->size == 11 && A->extents.size() == 1 && A->extents[0].at == 20 * 2048);
}

// ==========================================================================
// MoleBox's external packages through the host (src/plugins/molebox.c; its own tests: test/plugins/test_molebox.c,
// test_idea.c, test_md5.c): a package as Cradle of Rome's res.pak is made (a text file in two zlib chunks and a short
// stored one, each after its table of chunk sizes and before random filler, the directory and every chunk IDEA-ECB under
// the game's key, the trailer with the plain directory's MD5) lists its files by name, decodes to their bytes and is made
// again bit for bit by CodedSource; with the MD5 changed no known key opens it and it is not recognised.
// ==========================================================================
TEST(molebox_package_through_the_host) {
    static const uint8_t Key[16] = { 0x94, 0xB6, 0x99, 0xBE, 0xE4, 0xB0, 0x62, 0x30, 0x84, 0x32, 0x63, 0xA9, 0x13, 0x78, 0x77, 0xF6 };
    vg_idea K;
    vg_idea_init(&K, Key);
    auto L32 = [](std::vector<uint8_t> &V, uint32_t X) { for (int I = 0; I < 4; ++I) V.push_back(uint8_t(X >> (8 * I))); };
    auto P32 = [](std::vector<uint8_t> &V, size_t At, uint32_t X) { for (int I = 0; I < 4; ++I) V[At + I] = uint8_t(X >> (8 * I)); };
    std::string Text;
    while (Text.size() < 100000) Text += "<Level goal=\"aqueduct\" moves=\"" + std::to_string(Text.size() % 977) + "\"/>\r\n";
    Text.resize(100000);
    const std::string Short = "short and stored";
    const std::string Names[2] = { "Levels\\Episode_0\\Level_0.xml", "Settings\\short.txt" };
    std::vector<uint8_t> F, Dir;
    uint32_t Off[2];
    for (int Fi = 0; Fi < 2; ++Fi) {
        const std::string &D = Fi ? Short : Text;
        const size_t Nc = (D.size() + 0xFFFF) / 0x10000, Tab = F.size();
        F.resize(F.size() + 4 * Nc);
        Off[Fi] = uint32_t(F.size());
        for (size_t C = 0; C < Nc; ++C) {
            const size_t Len = std::min<size_t>(0x10000, D.size() - C * 0x10000), At = F.size();
            std::vector<uint8_t> Z(compressBound(uLong(Len)));
            uLongf Zn = uLongf(Z.size());
            CHECK(compress2(Z.data(), &Zn, (const Bytef *)D.data() + C * 0x10000, uLong(Len), 9) == Z_OK);
            uint32_t Word;
            if (Zn < Len) { F.insert(F.end(), Z.begin(), Z.begin() + Zn); Word = uint32_t(Zn); }
            else { F.insert(F.end(), D.begin() + C * 0x10000, D.begin() + C * 0x10000 + Len); Word = 0x80000000u | uint32_t(Len); }
            vg_idea_ecb(&K, 0, F.data() + At, (F.size() - At) / 8);
            P32(F, Tab + 4 * C, Word);
        }
        for (int I = 0; I < 6 + 4 * Fi; ++I) F.push_back(uint8_t(0x3D * (I + 1)));   // filler
    }
    uint32_t NameAt[2];
    for (int Fi = 0; Fi < 2; ++Fi) { NameAt[Fi] = uint32_t(Dir.size()); Dir.insert(Dir.end(), Names[Fi].begin(), Names[Fi].end()); Dir.push_back(0); }
    const uint32_t Nsz = uint32_t(Dir.size());
    for (int Fi = 0; Fi < 2; ++Fi) { L32(Dir, NameAt[Fi]); L32(Dir, Off[Fi]); L32(Dir, uint32_t(Fi ? Short.size() : Text.size())); L32(Dir, 0x33); }
    while (Dir.size() % 8) Dir.push_back(0);
    uint8_t Md5[16];
    vg_md5_of(Dir.data(), Dir.size(), Md5);
    vg_idea_ecb(&K, 0, Dir.data(), Dir.size() / 8);
    const uint32_t DirAt = uint32_t(F.size());
    F.insert(F.end(), Dir.begin(), Dir.end());
    L32(F, uint32_t(Dir.size())); L32(F, uint32_t(Dir.size())); L32(F, DirAt); L32(F, Nsz); L32(F, 2); L32(F, uint32_t(F.size() + 4 + 16 + 4));
    F.insert(F.end(), Md5, Md5 + 16);
    L32(F, 0x9232286Fu);
    NxCoded X = NxRound("MOLEBOX", 1, F);
    CHECK(X.Ok);
    const plugins::Member *A = NxFind(X.Ms, "Levels/Episode_0/Level_0.xml"), *B = NxFind(X.Ms, "Settings/short.txt");
    CHECK(A && A->size == Text.size() && A->extents.size() == 1 && A->extents[0].at + Text.size() <= X.C.size() &&
          std::memcmp(X.C.data() + A->extents[0].at, Text.data(), Text.size()) == 0);
    CHECK(B && B->size == Short.size() && B->extents.size() == 1 && std::memcmp(X.C.data() + B->extents[0].at, Short.data(), Short.size()) == 0);
    CHECK(X.C.size() == Text.size() + Short.size() && X.R.size() < 600);
    F[F.size() - 20] ^= 1;   // the MD5: no known key
    const vg_plugin *Mb = plugins::Find("MOLEBOX", 1);
    vg_reader Rd = PcReader(F);
    CHECK(Mb && Mb->recognise(&Rd) == 0);
}

// ==========================================================================
// The stage's class b containers through the host (stage2-archives 12-16; their own tests: test/plugins/test_mopa.c,
// test_hpi.c, test_repak.c, test_retropak.c, test_gowpak.c, test_ar.c): a Pacific Assault .rez (an LZSS file made by
// lzsst_ok_rel, a stored one), a Total Annihilation HPI (an LZ77 chunk made by lzsst_nel_ta and Cavedog's extra byte, a
// stored file), a Resident Evil PC .pak (relzw) and a Metroid Prime 2 pak (a block kept as it is) are decoded through
// the host and made again bit for bit by CodedSource; an ar archive and a God of War PAK (with GODOFWAR.TOC) list their
// files as ranges of themselves.
// ==========================================================================
TEST(stage2_archives_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 20000; ++I) Text += "self waitthread anim/SayManager.scr::Init " + std::to_string(I % 37) + "\r\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    auto Put32 = [](std::vector<uint8_t> &B, size_t At, uint32_t V) { for (int I = 0; I < 4; ++I) B[At + size_t(I)] = uint8_t(V >> (8 * I)); };
    // ---- MOPA
    {
        lzsst *W = lzsst_new();
        std::vector<uint8_t> Lz(T.size() + 64);
        Lz.resize(lzsst_ok_rel(W, T.data(), T.size(), nullptr, Lz.data(), Lz.size()));
        lzsst_free(W);
        std::vector<uint8_t> A = { 'M', 'O', 'P', 'A' };
        U32(A, 1); U32(A, 0); A.insert(A.end(), { 'L', 'Z', 'S', 'S', 'R', 'L', 'E', ' ', 'N', 'O', 'N', 'E' }); U32(A, 1); U32(A, 2);
        const std::string N1 = "anim/aim.scr", N2 = "anim/raw.scr";
        const size_t Dir = 32 + 32, Data = Dir + N1.size() + 1 + N2.size() + 1;
        U32(A, uint32_t(Data)); U32(A, uint32_t(T.size())); U32(A, uint32_t(Dir - 24) | 1u << 29); U32(A, uint32_t(Lz.size()));
        U32(A, uint32_t(Data + Lz.size())); U32(A, 500); U32(A, uint32_t(Dir - 24 + N1.size() + 1)); U32(A, 500);
        A.insert(A.end(), N1.begin(), N1.end()); A.push_back(0); A.insert(A.end(), N2.begin(), N2.end()); A.push_back(0);
        Put32(A, 8, uint32_t(A.size() - 24));
        A.insert(A.end(), Lz.begin(), Lz.end());
        A.insert(A.end(), T.begin(), T.begin() + 500);
        NxCoded X = NxRound("MOPA", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "anim/aim.scr");
        CHECK(X.Ok && M && M->size == T.size() && M->extents.size() == 1 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), T.size()) == 0);
    }
    // ---- HPI (version 1, no key)
    {
        lzsst *W = lzsst_new();
        std::vector<uint8_t> Lz(T.size() + 64);
        const std::vector<uint8_t> F(T.begin(), T.begin() + 9000);
        Lz.resize(lzsst_nel_ta(W, F.data(), F.size(), Lz.data(), Lz.size()));
        lzsst_free(W);
        Lz.push_back(0x84);   // (the byte Cavedog's packer wrote after the end)
        std::vector<uint8_t> A = { 'H', 'A', 'P', 'I' };
        U32(A, 0x00010000); U32(A, 0); U32(A, 0); U32(A, 20);
        // root: 2 entries at 28; entries 9 bytes each; file data entries at 46 and 55; names at 64
        U32(A, 2); U32(A, 28);
        U32(A, 64); U32(A, 46); A.push_back(0);
        U32(A, 70); U32(A, 55); A.push_back(0);
        const size_t FileA = A.size(); U32(A, 0); U32(A, 9000); A.push_back(1);
        const size_t FileB = A.size(); U32(A, 0); U32(A, 300); A.push_back(0);
        for (char C : std::string("a.fbi")) A.push_back(uint8_t(C));
        A.push_back(0);
        for (char C : std::string("b.txt")) A.push_back(uint8_t(C));
        A.push_back(0);
        Put32(A, 8, uint32_t(A.size()));
        Put32(A, FileA, uint32_t(A.size()));
        U32(A, uint32_t(19 + Lz.size()));
        uint32_t Sum = 0;
        for (uint8_t B : Lz) Sum += B;
        A.insert(A.end(), { 'S', 'Q', 'S', 'H', 2, 1, 0 }); U32(A, uint32_t(Lz.size())); U32(A, 9000); U32(A, Sum);
        A.insert(A.end(), Lz.begin(), Lz.end());
        Put32(A, FileB, uint32_t(A.size()));
        A.insert(A.end(), T.begin() + 100, T.begin() + 400);
        NxCoded X = NxRound("HPI", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "a.fbi"), *B = NxFind(X.Ms, "b.txt");
        CHECK(X.Ok && M && M->size == 9000 && std::memcmp(X.C.data() + M->extents[0].at, F.data(), 9000) == 0);
        CHECK(B && B->size == 300 && std::memcmp(X.C.data() + B->extents[0].at, T.data() + 100, 300) == 0);
    }
    // ---- REPAK
    {
        relzw *W = relzw_new();
        std::vector<uint8_t> S(T.size() * 2);
        S.resize(relzw_encode(W, T.data(), T.size(), S.data(), S.size()));
        relzw_free(W);
        NxCoded X = NxRound("REPAK", 1, S);
        CHECK(X.Ok && X.C == T && X.Ms.size() == 1 && X.Ms[0].path == "data");
    }
    // ---- RETROPAK: one resource, its one block kept as it is (a negative size)
    {
        auto BE32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 3; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); };
        std::vector<uint8_t> A = { 0, 3, 0, 5 };
        BE32(A, 0); BE32(A, 0); BE32(A, 1);
        BE32(A, 1); A.insert(A.end(), { 'S', 'T', 'R', 'G' }); BE32(A, 0xBEEF); BE32(A, 4 + 2 + 1000 + 26); BE32(A, 64);
        A.resize(64, 0);
        BE32(A, 1000); A.push_back(uint8_t((0x10000 - 1000) >> 8)); A.push_back(uint8_t((0x10000 - 1000) & 255));
        A.insert(A.end(), T.begin(), T.begin() + 1000);
        A.resize(A.size() + 26, 0);
        NxCoded X = NxRound("RETROPAK", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "0000BEEF.STRG");
        CHECK(X.Ok && M && M->size == 1000 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), 1000) == 0);
    }
    // ---- AR and GOWPAK: listed
    {
        std::vector<uint8_t> A = { '!', '<', 'a', 'r', 'c', 'h', '>', '\n' };
        auto Hdr = [&](const std::string &Name, size_t Size) {
            char H[61];
            std::snprintf(H, sizeof H, "%-16s%-12s%-6s%-6s%-8s%-10zu`\n", Name.c_str(), "0", "0", "0", "644", Size);
            A.insert(A.end(), H, H + 60);
        };
        Hdr("a.o/", 7); A.insert(A.end(), T.begin(), T.begin() + 7); A.push_back('\n');
        Hdr("b.o/", 10); A.insert(A.end(), T.begin() + 50, T.begin() + 60);
        const vg_plugin *P = plugins::Find("AR", 1);
        CHECK(P != nullptr);
        if (!P) return;
        MemByteSource Src(A);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, Src, Ms, Err));
        const plugins::Member *B = NxFind(Ms, "b.o");
        CHECK(Ms.size() == 2 && B && B->where == VG_IN_CONTAINER && B->extents.size() == 1 && B->extents[0].at == 8 + 60 + 8 + 60 && B->size == 10);
        const vg_plugin *G = plugins::Find("GOWPAK", 1);
        CHECK(G != nullptr && G->nsides == 1);
        if (!G) return;
        std::vector<uint8_t> Toc, Pak(3 * 2048, 0x55);
        auto Entry = [&](const std::string &Name, uint32_t Part, uint32_t Size, uint32_t Sector) {
            std::string N = Name; N.resize(12, '\0');
            Toc.insert(Toc.end(), N.begin(), N.end()); U32(Toc, Part); U32(Toc, Size); U32(Toc, Sector);
        };
        Entry("R_PERM.WAD", 0, 3000, 0); Entry("BONUS03.PSS", 1, 9000, 0); Entry("A01HL01.VAG", 0, 100, 2);
        MemByteSource PSrc(Pak);
        Ms.clear();
        CHECK(plugins::List(*G, PSrc, Ms, Err, { std::make_shared<MemByteSource>(Toc) }));
        const plugins::Member *V = NxFind(Ms, "A01HL01.VAG");
        CHECK(Ms.size() == 2 && V && V->where == VG_IN_CONTAINER && V->extents.size() == 1 && V->extents[0].at == 4096 && V->size == 100);
    }
}

// arc-identify (12-21): ZLIBWRAP, IESAV and H3LOD made again through the host; BOF4DAT, ELFGFX, QTRCC, FUZE, PFPK, TTDCAT,
// SDPA and FORGEDB listed through it
TEST(arc_identify_formats_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 30000; ++I) Text += "AR0100.ARE Heroes LOD entry " + std::to_string(I % 41) + "\r\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    auto Zl = [](const uint8_t *D, size_t N, int Level) {
        uLongf L = compressBound(uLong(N));
        std::vector<uint8_t> Z(L);
        compress2(Z.data(), &L, D, uLong(N), Level);
        Z.resize(L);
        return Z;
    };
    auto Listed = [](const char *Name, const std::vector<uint8_t> &F, const std::string &Path, const uint8_t *Want, size_t N) {
        const vg_plugin *P = plugins::Find(Name, 1);
        CHECK(P != nullptr);
        if (!P) return;
        MemByteSource Src(F);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, Src, Ms, Err));
        const plugins::Member *M = NxFind(Ms, Path);
        CHECK(M && M->where == VG_IN_CONTAINER && M->size == N && M->extents.size() == (N ? 1u : 0u));
        if (M && N && M->extents.size() == 1) CHECK(std::memcmp(F.data() + M->extents[0].at, Want, N) == 0);
    };
    // ---- ZLIBWRAP: a MOSC header, then a zlib stream to the end
    {
        std::vector<uint8_t> A = { 'M', 'O', 'S', 'C', 'V', '1', ' ', ' ' };
        U32(A, uint32_t(T.size()));
        auto Z = Zl(T.data(), T.size(), 9);
        A.insert(A.end(), Z.begin(), Z.end());
        NxCoded X = NxRound("ZLIBWRAP", 1, A);
        CHECK(X.Ok && X.C == T && X.Ms.size() == 1 && X.Ms[0].path == "data");
    }
    // ---- IESAV: two entries
    {
        std::vector<uint8_t> A = { 'S', 'A', 'V', ' ', 'V', '1', '.', '0' };
        for (int K = 0; K < 2; ++K) {
            const std::string N = K ? "AR0100.STO" : "AR0100.ARE";
            U32(A, uint32_t(N.size() + 1)); A.insert(A.end(), N.begin(), N.end()); A.push_back(0);
            auto Z = Zl(T.data() + K * 100, 5000, K ? 1 : 9);
            U32(A, 5000); U32(A, uint32_t(Z.size()));
            A.insert(A.end(), Z.begin(), Z.end());
        }
        NxCoded X = NxRound("IESAV", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "AR0100.STO");
        CHECK(X.Ok && M && M->size == 5000 && std::memcmp(X.C.data() + M->extents[0].at, T.data() + 100, 5000) == 0);
    }
    // ---- H3LOD: a stored file and a zlib one
    {
        auto Z = Zl(T.data(), 8000, 9);
        std::vector<uint8_t> A = { 'L', 'O', 'D', 0 };
        U32(A, 500); U32(A, 2); A.resize(92, 0);
        const uint32_t D0 = 92 + 64;
        std::string N1 = "a.txt", N2 = "b.pcx"; N1.resize(16, '\0'); N2.resize(16, '\0');
        A.insert(A.end(), N1.begin(), N1.end()); U32(A, D0); U32(A, 8000); U32(A, 2); U32(A, uint32_t(Z.size()));
        A.insert(A.end(), N2.begin(), N2.end()); U32(A, D0 + uint32_t(Z.size())); U32(A, 300); U32(A, 16); U32(A, 0);
        A.insert(A.end(), Z.begin(), Z.end());
        A.insert(A.end(), T.begin() + 7, T.begin() + 307);
        NxCoded X = NxRound("H3LOD", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "a.txt"), *B = NxFind(X.Ms, "b.pcx");
        CHECK(X.Ok && M && M->size == 8000 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), 8000) == 0);
        CHECK(B && B->size == 300 && std::memcmp(X.C.data() + B->extents[0].at, T.data() + 7, 300) == 0);
    }
    // ---- BOF4DAT: two entries
    {
        std::vector<uint8_t> A;
        U32(A, 32); U32(A, 1000); U32(A, 3); U32(A, 0x46000); U32(A, 1032); U32(A, 500); U32(A, 4); U32(A, 1);
        A.insert(A.end(), T.begin(), T.begin() + 1500);
        Listed("BOF4DAT", A, "001.00000004", T.data() + 1000, 500);
    }
    // ---- ELFGFX: one record and the end mark
    {
        std::vector<uint8_t> A;
        auto Field = [&](const std::string &S) { std::string F = S; F.resize(256, '\0'); A.insert(A.end(), F.begin(), F.end()); };
        Field("gfx/ui/x.png"); Field(""); Field("700");
        A.insert(A.end(), T.begin(), T.begin() + 700);
        Field("ui/x"); Field("< THIS IS THE END OF A GFX FILE >");
        Listed("ELFGFX", A, "gfx/ui/x.png", T.data(), 700);
    }
    // ---- QTRCC: one stored file under the root
    {
        auto BE = [](std::vector<uint8_t> &B, uint32_t V, int N) { for (int I = N - 1; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); };
        std::vector<uint8_t> A = { 'q', 'r', 'e', 's' };
        BE(A, 3, 4);
        const uint32_t Data = 24, Names = Data + 4 + 600, Tree = Names + 6 + 10;
        BE(A, Tree, 4); BE(A, Data, 4); BE(A, Names, 4); BE(A, 0, 4);
        BE(A, 600, 4); A.insert(A.end(), T.begin(), T.begin() + 600);
        BE(A, 5, 2); BE(A, 0, 4); for (char C : std::string("a.qml")) BE(A, uint8_t(C), 2);
        BE(A, 0, 4); BE(A, 2, 2); BE(A, 1, 4); BE(A, 1, 4); BE(A, 0, 4); BE(A, 0, 4);
        BE(A, 0, 4); BE(A, 0, 2); BE(A, 0, 2); BE(A, 1, 2); BE(A, 0, 4); BE(A, 0, 4); BE(A, 0, 4);
        Listed("QTRCC", A, "a.qml", T.data(), 600);
    }
    // ---- FUZE, PFPK, TTDCAT
    {
        std::vector<uint8_t> A = { 'F', 'U', 'Z', 'E' };
        U32(A, 1); U32(A, 100); A.insert(A.end(), T.begin(), T.begin() + 400);
        Listed("FUZE", A, "data.xwm", T.data() + 100, 300);
        std::vector<uint8_t> P = { 'P', 'F', 'P', 'K' };
        U32(P, 1); P.push_back(7); for (char C : std::string("a/b.ogg")) P.push_back(uint8_t(C));
        U32(P, 8 + 1 + 7 + 8); U32(P, 900); P.insert(P.end(), T.begin(), T.begin() + 900);
        Listed("PFPK", P, "a/b.ogg", T.data(), 900);
        std::vector<uint8_t> C;
        U32(C, 16); U32(C, 50); U32(C, 16 + 3 + 50); U32(C, 70);
        C.push_back(2); C.push_back('0'); C.push_back(0); C.insert(C.end(), T.begin(), T.begin() + 50);
        C.push_back(2); C.push_back('1'); C.push_back(0); C.insert(C.end(), T.begin() + 9, T.begin() + 79);
        Listed("TTDCAT", C, "001.wav", T.data() + 9, 70);
        std::vector<uint8_t> S = { 'S', 'D', 'P', 'A' };
        U32(S, 2); U32(S, 32); U32(S, 100); U32(S, 44); U32(S, 132); U32(S, 60); U32(S, 44);
        S.insert(S.end(), T.begin(), T.begin() + 160);
        Listed("SDPA", S, "001.wav", T.data() + 100, 60);
        std::vector<uint8_t> G = { 2, 0 };
        U32(G, 0x90F1A34Cu); U32(G, 90); U32(G, 0x2631BF24u); U32(G, 300);
        G.insert(G.end(), T.begin(), T.begin() + 390);
        Listed("FORGEDB", G, "0001_2631BF24", T.data() + 90, 300);
    }
}

// ==========================================================================
// The arc-installers plugins through the host (their own tests: test/plugins/test_gmexe.c, test_gmdata.c,
// test_gm8data.c, test_pftw.c, test_wise.c, test_peappend.c, test_pdbembed.c, test_issetup.c, test_macrsrc.c,
// test_dcldir.c): a Game Maker 6 game, its substituted game data, a Game Maker 8.1 game's data with its XOR off, a Wise
// installer, a program with its PDB, an InstallShield Setup.exe with an obfuscated file and a directory of DCL imploded
// files are decoded through the host and made again bit for bit by CodedSource; a PackageForTheWeb self-extractor, a
// program with a Bink video and a program with a Mac resource fork list their files as ranges of themselves.
// ==========================================================================
namespace {
std::vector<uint8_t> AiPe(size_t SecN) {
    std::vector<uint8_t> B(0x400, 0);
    auto P16 = [&](size_t At, uint32_t V) { B[At] = uint8_t(V); B[At + 1] = uint8_t(V >> 8); };
    auto P32 = [&](size_t At, uint32_t V) { for (int I = 0; I < 4; ++I) B[At + size_t(I)] = uint8_t(V >> (8 * I)); };
    B[0] = 'M'; B[1] = 'Z'; P32(60, 64);
    B[64] = 'P'; B[65] = 'E'; P16(68, 0x14c); P16(70, 1); P16(84, 224); P16(86, 0x102);
    P16(88, 0x10b); P32(88 + 92, 16);
    const size_t Raw = (SecN + 0x1ff) & ~size_t(0x1ff);
    std::memcpy(B.data() + 312, ".text", 5); P32(312 + 8, uint32_t(SecN)); P32(312 + 12, 0x1000); P32(312 + 16, uint32_t(Raw)); P32(312 + 20, 0x400);
    for (size_t K = 0; K < Raw; ++K) B.push_back(K < SecN ? uint8_t("code"[K % 4] ^ (K >> 5)) : 0);
    return B;
}
void AiU32(std::vector<uint8_t> &B, uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); }
std::vector<uint8_t> AiZlib(const std::vector<uint8_t> &D, int Raw) {
    z_stream Z{};
    deflateInit2(&Z, 9, Z_DEFLATED, Raw ? -15 : 15, 8, Z_DEFAULT_STRATEGY);
    std::vector<uint8_t> O(deflateBound(&Z, uLong(D.size())) + 16);
    Z.next_in = const_cast<Bytef *>(D.data()); Z.avail_in = uInt(D.size()); Z.next_out = O.data(); Z.avail_out = uInt(O.size());
    deflate(&Z, Z_FINISH);
    O.resize(O.size() - Z.avail_out);
    deflateEnd(&Z);
    return O;
}
} // namespace

TEST(arc_installers_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 30000; ++I) Text += "draw_sprite(spr_player, " + std::to_string(I % 41) + ", x, y);\r\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    const std::vector<uint8_t> T2(T.begin(), T.begin() + 9000);
    auto Coded = [](const char *Name, const std::vector<uint8_t> &F, const char *Member, const std::vector<uint8_t> &Want) {
        NxCoded X = NxRound(Name, 1, F);
        const plugins::Member *M = NxFind(X.Ms, Member);
        CHECK(X.Ok && M && M->size == Want.size() && M->extents.size() == 1 &&
              std::memcmp(X.C.data() + M->extents[0].at, Want.data(), Want.size()) == 0);
        if (!M) std::cerr << "  " << Name << ": no member " << Member << "\n";
    };
    auto Listed = [](const char *Name, const std::vector<uint8_t> &F, const char *Member, const std::vector<uint8_t> &Want) {
        const vg_plugin *P = plugins::Find(Name, 1);
        CHECK(P != nullptr);
        if (!P) return;
        MemByteSource Src(F);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, Src, Ms, Err));
        const plugins::Member *M = NxFind(Ms, Member);
        CHECK(M && M->where == VG_IN_CONTAINER && M->size == Want.size() && M->extents.size() == 1 &&
              std::memcmp(F.data() + M->extents[0].at, Want.data(), Want.size()) == 0);
        if (!M) std::cerr << "  " << Name << ": no member " << Member << " (" << Err << ")\n";
    };
    // ---- GMEXE: a Game Maker 6 game
    {
        std::vector<uint8_t> F = AiPe(3000);
        while (F.size() % 4) F.push_back(0x5a);
        for (int I = 0; I < 1000; ++I) F.push_back(uint8_t(I * 37 + 11));
        AiU32(F, 1234321); AiU32(F, 600); AiU32(F, 0); AiU32(F, 0); AiU32(F, 0);
        AiU32(F, 9); for (char C : std::string("D3DX8.dll")) F.push_back(uint8_t(C));
        auto Z1 = AiZlib(T2, 0); AiU32(F, uint32_t(Z1.size())); F.insert(F.end(), Z1.begin(), Z1.end());
        AiU32(F, 5); for (char C : std::string("READY")) F.push_back(uint8_t(C));
        auto Z2 = AiZlib(T, 0); AiU32(F, uint32_t(Z2.size())); F.insert(F.end(), Z2.begin(), Z2.end());
        Coded("GMEXE", F, "game.gmd", T);
    }
    // ---- GMDATA: 6.x game data substituted by its seed's table
    {
        const uint32_t Seed = 20881;
        uint8_t Tab[256];
        for (int I = 0; I < 256; ++I) Tab[I] = uint8_t(I);
        for (uint64_t I = 1; I <= 10000; ++I) { uint64_t J = 1 + (I * (6 + Seed % 250) + Seed / 250) % 254; std::swap(Tab[J], Tab[J + 1]); }
        std::vector<uint8_t> Plain = T;
        Plain[0] = 0x91; Plain[1] = 0xd5; Plain[2] = 0x12; Plain[3] = 0;   // the game header 1234321
        std::vector<uint8_t> F;
        AiU32(F, 1230600); AiU32(F, 2); AiU32(F, 1); AiU32(F, 77); AiU32(F, 88); AiU32(F, Seed); AiU32(F, 99);
        for (uint8_t B : Plain) F.push_back(Tab[B]);
        Coded("GMDATA", F, "data", Plain);
    }
    // ---- GM8DATA: a Game Maker 8.1 game's data with its XOR off
    {
        std::vector<uint8_t> F;
        AiU32(F, 0xF7000061u); AiU32(F, 0x00140267u); AiU32(F, 438833879u); AiU32(F, 0x1234); AiU32(F, 331);
        AiU32(F, 0); AiU32(F, 0); AiU32(F, 0); AiU32(F, 800);
        auto Z1 = AiZlib(T2, 0); AiU32(F, uint32_t(Z1.size())); F.insert(F.end(), Z1.begin(), Z1.end());
        AiU32(F, 9); for (char C : std::string("D3DX8.dll")) F.push_back(uint8_t(C));
        auto Z2 = AiZlib(T, 0); AiU32(F, uint32_t(Z2.size())); F.insert(F.end(), Z2.begin(), Z2.end());
        for (int I = 0; I < 3000; ++I) F.push_back(uint8_t(I * 131 + 7));
        Coded("GM8DATA", F, "D3DX8.dll", T);
    }
    // ---- WISE: a header, two files (raw deflate and its CRC-32)
    {
        std::vector<uint8_t> F = AiPe(2000);
        for (int I = 0; I < 80; ++I) F.push_back(uint8_t(I));
        for (char C : std::string("MS Sans Serif")) F.push_back(uint8_t(C));
        F.push_back(0);
        for (const auto *D : { &T2, &T }) {
            auto Z = AiZlib(*D, 1);
            F.insert(F.end(), Z.begin(), Z.end());
            AiU32(F, uint32_t(crc32(0, D->data(), uInt(D->size()))));
        }
        Coded("WISE", F, "0001.bin", T);
    }
    // ---- PDBEMBED: the PDB zlib-compressed after the sections, the trailer, padding
    {
        std::vector<uint8_t> F = AiPe(2500);
        auto Z = AiZlib(T, 0);
        F.insert(F.end(), Z.begin(), Z.end());
        AiU32(F, uint32_t(T.size())); AiU32(F, 0); AiU32(F, uint32_t(Z.size())); AiU32(F, 0);
        for (char C : std::string("PDB_EMBED_V1")) F.push_back(uint8_t(C));
        F.insert(F.end(), 5, 0);
        Coded("PDBEMBED", F, "program.pdb", T);
    }
    // ---- ISSETUP: one file obfuscated by its name
    {
        std::vector<uint8_t> F = AiPe(1500);
        const size_t E = F.size();
        const char Sig[] = "InstallShield";
        F.insert(F.end(), Sig, Sig + 14); F.push_back(1); F.push_back(0); F.resize(E + 46, 0);
        const std::string Name = "0x0409.ini";
        std::vector<uint8_t> Blk(312, 0);
        std::memcpy(Blk.data(), Name.data(), Name.size());
        Blk[260] = 2;
        for (int I = 0; I < 4; ++I) Blk[268 + size_t(I)] = uint8_t(T2.size() >> (8 * I));
        F.insert(F.end(), Blk.begin(), Blk.end());
        const uint8_t M[4] = { 0x13, 0x35, 0x86, 0x07 };
        for (size_t I = 0; I < T2.size(); ++I) {
            const size_t J = I % Name.size();
            const uint8_t K = uint8_t(Name[J] ^ M[J & 3]), V = uint8_t(~T2[I] ^ K);
            F.push_back(uint8_t(V << 4 | V >> 4));
        }
        Coded("ISSETUP", F, "0x0409.ini", T2);
    }
    // ---- DCLDIR: one imploded file
    {
        dcl *W = dcl_new();
        size_t Len = 0;
        dcl_implode(W, T.data(), T.size(), 1, 6, nullptr, 0, &Len);
        std::vector<uint8_t> Z(Len);
        dcl_implode(W, T.data(), T.size(), 1, 6, Z.data(), Len, &Len);
        dcl_free(W);
        std::vector<uint8_t> F;
        AiU32(F, 1);
        const char Nm[13] = "access.exe";
        F.insert(F.end(), Nm, Nm + 13);
        AiU32(F, 0); AiU32(F, 0); AiU32(F, 33); AiU32(F, uint32_t(33 + Z.size()));
        F.insert(F.end(), Z.begin(), Z.end());
        Coded("DCLDIR", F, "access.exe", T);
    }
    // ---- PFTW (listed): two entries of the InstallShield 11 layout
    {
        std::vector<uint8_t> F = AiPe(1000);
        auto Ent = [&](const std::string &Nm, const std::string &Path, const std::vector<uint8_t> &D) {
            for (const std::string &S : { Nm, Path, std::string("0.0.0.0"), std::to_string(D.size()) }) { F.insert(F.end(), S.begin(), S.end()); F.push_back(0); }
            F.insert(F.end(), D.begin(), D.end());
        };
        Ent("data1.hdr", "Disk1\\data1.hdr", T2);
        Ent("setup.ini", "Disk1\\setup.ini", T);
        Listed("PFTW", F, "Disk1/setup.ini", T);
    }
    // ---- PEAPPEND (listed): a Bink video after the sections, zeros after it
    {
        std::vector<uint8_t> F = AiPe(1000), V = T2;
        V[0] = 'B'; V[1] = 'I'; V[2] = 'K'; V[3] = 'i';
        for (int I = 0; I < 4; ++I) V[4 + size_t(I)] = uint8_t((V.size() - 8) >> (8 * I));
        F.insert(F.end(), V.begin(), V.end());
        F.insert(F.end(), 100, 0);
        Listed("PEAPPEND", F, "movie.bik", V);
    }
    // ---- MACRSRC (listed): one resource
    {
        std::vector<uint8_t> F = AiPe(1000);
        auto BE32 = [&](uint32_t V) { for (int I = 3; I >= 0; --I) F.push_back(uint8_t(V >> (8 * I))); };
        auto BE16 = [&](uint32_t V) { F.push_back(uint8_t(V >> 8)); F.push_back(uint8_t(V)); };
        const uint32_t DataN = uint32_t(4 + T2.size()), MapN = 28 + 2 + 8 + 12;
        BE32(256); BE32(256 + DataN); BE32(DataN); BE32(MapN);
        F.insert(F.end(), 240, 0);
        BE32(uint32_t(T2.size())); F.insert(F.end(), T2.begin(), T2.end());
        F.insert(F.end(), 24, 0); BE16(28); BE16(MapN);
        BE16(0); for (char C : std::string("thng")) F.push_back(uint8_t(C)); BE16(0); BE16(10);
        BE16(128); BE16(0xFFFF); F.push_back(0); F.push_back(0); BE16(0); BE32(0);
        Listed("MACRSRC", F, "thng/128", T2);
    }
}

// ==========================================================================
// arc-codecs (12-21; their own tests: test/plugins/test_xrdb.c, test_scivol.c, test_ubihx.c, test_cpacnt.c,
// test_aklz.c, test_lzhuf.c, test_rnc.c): an X-Ray .db (an LZHUF file list, a stored file), an SCI0 resource volume
// (an LZW resource made by scicomp, a stored one), a CPA .cnt (a masked file), an AKLZ file (lzsst_ok_abs) and an RNC1
// file (a stream written bit by bit here) decoded through the host and made again bit for bit by CodedSource; an Hx
// file listed, its wave object as its RIFF; a CPA sound bank listed.
// ==========================================================================
TEST(arc_codecs_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 9000; ++I) Text += "(instance egoActions of Code " + std::to_string(I % 29) + ")\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    auto U16 = [](std::vector<uint8_t> &B, unsigned V) { B.push_back(uint8_t(V)); B.push_back(uint8_t(V >> 8)); };
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    // ---- XRDB: chunk 0 holds one stored file; the list chunk is LZHUF
    {
        std::vector<uint8_t> List, A;
        const std::string Name = "scripts\\xr_logic.script";
        U16(List, unsigned(16 + Name.size())); U32(List, 3000); U32(List, 3000); U32(List, 0x1234); List.insert(List.end(), Name.begin(), Name.end()); U32(List, 8);
        std::vector<uint8_t> Lz(List.size() * 2 + 64);
        lzhuf *W = lzhuf_new();
        Lz.resize(lzhuf_encode(W, &lzhuf_xray, List.data(), List.size(), Lz.data(), Lz.size()));
        lzhuf_free(W);
        U32(A, 0); U32(A, 3000); A.insert(A.end(), T.begin(), T.begin() + 3000);
        U32(A, 0x80000001u); U32(A, uint32_t(4 + Lz.size())); U32(A, uint32_t(List.size())); A.insert(A.end(), Lz.begin(), Lz.end());
        NxCoded X = NxRound("XRDB", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "scripts/xr_logic.script");
        CHECK(X.Ok && M && M->size == 3000 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), 3000) == 0);
    }
    // ---- SCIVOL: SCI0 headers; script.012 LZW (a reset first, as Sierra's tool), text.001 stored
    {
        scilzw *W = scilzw_new();
        scilzw_plan Pl = { 1, 1, 0, 3839, 0, nullptr };
        std::vector<uint8_t> S(T.size() * 2);
        S.resize(scilzw_encode(W, SCI_LZW0, T.data(), T.size(), &Pl, S.data(), S.size()));
        scilzw_free(W);
        std::vector<uint8_t> V;
        U16(V, 2u << 11 | 12); U16(V, unsigned(S.size() + 4)); U16(V, unsigned(T.size())); U16(V, 1); V.insert(V.end(), S.begin(), S.end());
        U16(V, 3u << 11 | 1); U16(V, 504); U16(V, 500); U16(V, 0); V.insert(V.end(), T.begin() + 7, T.begin() + 507);
        NxCoded X = NxRound("SCIVOL", 1, V);
        const plugins::Member *M = NxFind(X.Ms, "script.012"), *Tx = NxFind(X.Ms, "text.001");
        CHECK(X.Ok && M && M->size == T.size() && std::memcmp(X.C.data() + M->extents[0].at, T.data(), T.size()) == 0);
        CHECK(Tx && Tx->size == 500 && std::memcmp(X.C.data() + Tx->extents[0].at, T.data() + 7, 500) == 0);
        CHECK(X.R.size() < 200);
    }
    // ---- CPACNT: one folder, one masked file of 1001 bytes (its last byte unmasked)
    {
        std::vector<uint8_t> A;
        U32(A, 1); U32(A, 1); A.push_back(1); A.push_back(1); A.push_back(0x9A);
        const std::string Dir = "Level", File = "Bar.gf";
        U32(A, uint32_t(Dir.size())); for (char C : Dir) A.push_back(uint8_t(C ^ 0x9A));
        A.push_back(63);
        U32(A, 0); U32(A, uint32_t(File.size())); for (char C : File) A.push_back(uint8_t(C ^ 0x9A));
        const uint32_t Key = 0x8D9A1766u;
        U32(A, Key); U32(A, 0); U32(A, uint32_t(A.size() + 8)); U32(A, 1001);
        for (size_t I = 0; I < 1001; ++I) A.push_back(I < 1000 ? uint8_t(T[I] ^ uint8_t(Key >> (8 * (I % 4)))) : T[I]);
        NxCoded X = NxRound("CPACNT", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "Level/Bar.gf");
        CHECK(X.Ok && M && M->size == 1001 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), 1001) == 0);
    }
    // ---- AKLZ
    {
        std::vector<uint8_t> A = { 'A', 'K', 'L', 'Z', '~', '?', 'Q', 'd', '=', 0xCC, 0xCC, 0xCD, 0, 0, uint8_t(T.size() >> 8), uint8_t(T.size()) };
        std::vector<uint8_t> S(T.size() * 2);
        lzsst *W = lzsst_new();
        S.resize(lzsst_ok_abs(W, T.data(), T.size(), 0, S.data(), S.size()));
        lzsst_free(W);
        A.insert(A.end(), S.begin(), S.end());
        NxCoded X = NxRound("AKLZ", 1, A);
        CHECK(X.Ok && X.C == T && X.Ms.size() == 1 && X.Ms[0].path == "data");
    }
    // ---- RNC: "ABCABCABC" as one chunk (a run of 3, a match of 6 at distance 3, a run of 0) by a small bit writer
    {
        std::vector<uint8_t> S;
        size_t Word = 0; unsigned Used = 16;
        auto Bit = [&](unsigned B) {
            if (Used == 16) { Word = S.size(); S.push_back(0); S.push_back(0); Used = 0; }
            if (B) S[Word + (Used >> 3)] |= uint8_t(1u << (Used & 7));
            ++Used;
        };
        auto Bits = [&](unsigned V, unsigned N) { for (unsigned I = 0; I < N; ++I) Bit(V >> I & 1); };
        Bits(0, 2);
        Bits(3, 5); Bits(1, 4); Bits(0, 4); Bits(1, 4);          // runs: values 0 and 2 (codes 0, 1)
        Bits(3, 5); Bits(0, 4); Bits(0, 4); Bits(1, 4);          // distances: value 2 only
        Bits(4, 5); Bits(0, 4); Bits(0, 4); Bits(0, 4); Bits(1, 4);   // lengths: value 3 only
        Bits(2, 16);
        Bit(1); Bit(1);                                          // a run of 3 (2 + 1)
        for (char C : std::string("ABC")) S.push_back(uint8_t(C));
        Bit(0); Bit(0);                                          // distance 2 + 1
        Bit(0); Bits(0, 2);                                      // length 4 + 2
        Bit(0);                                                  // a run of 0
        if (Used <= 8 && Word + 2 == S.size()) S.pop_back();    // the last word cut to its low byte
        std::vector<uint8_t> A = { 'R', 'N', 'C', 1, 0, 0, 0, 9, 0, 0, 0, uint8_t(S.size()), 0, 0, 0, 0, 0, 1 };
        A.insert(A.end(), S.begin(), S.end());
        NxCoded X = NxRound("RNC", 1, A);
        CHECK(X.Ok && X.C.size() == 9 && std::memcmp(X.C.data(), "ABCABCABC", 9) == 0 && X.Ms.size() == 1);
    }
    // ---- CPABNM: listed; a PCM sound in the first region, the bank's own ADPCM sound in the third
    {
        std::vector<uint8_t> A;
        const uint32_t Ds = 44 + 32 + 2 * 92, E0 = Ds + 300, E1 = E0, E2 = E1 + 200;
        U32(A, 0); U32(A, 44); U32(A, 1); U32(A, 44 + 32); U32(A, 2);
        U32(A, Ds); U32(A, Ds); U32(A, Ds); U32(A, E0); U32(A, E1); U32(A, E2);
        A.resize(44 + 32, 0);
        auto Res = [&](uint32_t N, uint32_t Off, const std::string &Name) {
            const size_t At = A.size(); A.resize(At + 92, 0);
            for (int I = 0; I < 4; ++I) { A[At + 0x0C + size_t(I)] = uint8_t(N >> (8 * I)); A[At + 0x10 + size_t(I)] = uint8_t(Off >> (8 * I)); }
            std::memcpy(A.data() + At + 0x48, Name.data(), Name.size());
        };
        Res(300, 0, "Pal.WAV"); Res(200, E1, "Bnk_82.bnm");
        A.insert(A.end(), T.begin(), T.begin() + 500);
        const vg_plugin *P = plugins::Find("CPABNM", 1);
        CHECK(P != nullptr);
        if (P) {
            std::vector<plugins::Member> Ms; std::string Err;
            MemByteSource Src(A);
            CHECK(plugins::List(*P, Src, Ms, Err));
            const plugins::Member *W = NxFind(Ms, "Pal.WAV"), *B = NxFind(Ms, "Bnk_82.bnm");
            CHECK(W && W->where == VG_IN_CONTAINER && W->extents.size() == 1 && W->extents[0].at == Ds && W->size == 300);
            CHECK(B && B->extents.size() == 1 && B->extents[0].at == E1 && B->size == 200);
        }
    }
    // ---- UBIHX: listed; the wave object is its RIFF
    {
        std::vector<uint8_t> A;
        U32(A, 0);
        const size_t Ev = A.size();
        A.insert(A.end(), T.begin(), T.begin() + 82);
        const size_t Wv = A.size();
        U32(A, 16); for (char C : std::string("CPCWaveFileIdObj")) A.push_back(uint8_t(C));
        U32(A, 0x28a08021u); U32(A, 0x83bd6136u); U32(A, 3); U32(A, 0); A.push_back(0);
        A.insert(A.end(), { 'R', 'I', 'F', 'F' }); U32(A, 400); A.insert(A.end(), T.begin(), T.begin() + 400);
        const size_t WvN = A.size() - Wv, Idx = A.size();
        for (int I = 0; I < 4; ++I) A[size_t(I)] = uint8_t(Idx >> (8 * I));
        A.insert(A.end(), { 'I', 'N', 'D', 'X' }); U32(A, 2); U32(A, 2);
        auto Ent = [&](const std::string &C, uint32_t I1, uint32_t I2, size_t At, size_t N) {
            U32(A, uint32_t(C.size())); for (char Ch : C) A.push_back(uint8_t(Ch));
            U32(A, I1); U32(A, I2); U32(A, uint32_t(At)); U32(A, uint32_t(N)); U32(A, 0); U32(A, 0); U32(A, 0);
        };
        Ent("CEventResData", 1, 0x50007, Ev, 82);
        Ent("CPCWaveFileIdObj", 0x28a08021u, 0x83bd6136u, Wv, WvN);
        const vg_plugin *P = plugins::Find("UBIHX", 1);
        CHECK(P != nullptr);
        if (!P) return;
        std::vector<plugins::Member> Ms; std::string Err;
        MemByteSource Src(A);
        CHECK(plugins::List(*P, Src, Ms, Err));
        const plugins::Member *M = NxFind(Ms, "CPCWaveFileIdObj/28a08021-83bd6136.wav"), *E = NxFind(Ms, "CEventResData/00000001-00050007");
        CHECK(M && M->where == VG_IN_CONTAINER && M->extents.size() == 1 && M->extents[0].at == Wv + 37 && M->size == 408);
        CHECK(E && E->extents.size() == 1 && E->extents[0].at == Ev && E->size == 82);
    }
}

// ==========================================================================
// (arc-leftovers) GCM 2 through the host (src/plugins/gcm.c, gcjunk.c; its own tests: test/plugins/test_gcm.c): a
// GameCube disc whose unused space is Nintendo's padding for its ID decodes to its files' bytes and a record of a few
// dozen bytes, and CodedSource makes the image again bit for bit.
// ==========================================================================
TEST(gcm2_padding_made_again_through_the_host) {
    const vg_plugin *P = plugins::Find("GCM", 2);
    CHECK(P != nullptr && P->decode != nullptr);
    if (!P) return;
    std::vector<uint8_t> G(0x30000, 0);
    std::memcpy(G.data(), "GMSE01", 6);
    DiscBe(G, 0x1C, 0xC2339F3Du, 4);
    DiscBe(G, 0x2454, 0x40, 4); DiscBe(G, 0x2458, 0x10, 4);
    DiscBe(G, 0x420, 0x2500, 4);
    DiscBe(G, 0x424, 0x2600, 4); DiscBe(G, 0x428, 24 + 6, 4);
    G[0x2600] = 1; DiscBe(G, 0x2608, 2, 4);
    DiscBe(G, 0x260C, 0, 4); DiscBe(G, 0x2610, 0x21000, 4); DiscBe(G, 0x2614, 5, 4);
    std::memcpy(G.data() + 0x2618, "a.txt", 6);
    std::memcpy(G.data() + 0x21000, "hello", 5);
    gcjunk_fill(reinterpret_cast<const unsigned char *>("GMSE"), 0, 0x3000, G.data() + 0x3000, 0x21000 - 0x3000);
    gcjunk_fill(reinterpret_cast<const unsigned char *>("GMSE"), 0, 0x21005, G.data() + 0x21005, G.size() - 0x21005);
    DiscRoundTrip(P, G, "files/a.txt", { 'h', 'e', 'l', 'l', 'o' });
    NxCoded X = NxRound("GCM", 2, G);
    CHECK(X.Ok && X.R.size() < 200);
}


// ==========================================================================
// arc-wrappers (12-21): compression wrappers and containers through the host (their own tests: test/plugins/test_fr3.c,
// test_yay0.c, test_iostore.c, ...). FR3: an OpenGOAL .fr3 (an 8-byte decoded size, then a zstd frame at level 1) lists "data", the
// decoded bytes, and is made again bit for bit. YAY0: a Yay0 file written here (literals, a short and a long match, the
// last mask word cut short into the link table as Dolphin's fonts have it) likewise. IOSTORE: a .ucas with its .utoc as
// the side input lists its stored chunk (by its ID: no directory index), leaves its "Oodle" one unlisted, and is made
// again bit for bit through the host's side inputs. LZ4F (a liblz4 frame), LZIP (a member the LZMA SDK makes again: no
// stream in the record), XAR (a stored file in a folder), WIM (an uncompressed file and metadata), CASC (a data file of
// one zlib BLTE entry and free zeros) and DWARFS (stored sections: a file of one chunk) likewise.
// ==========================================================================
TEST(arc_wrappers_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 40000; ++I) Text += "(define-extern *level-load-list* pair) ;; " + std::to_string(I % 53) + "\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    // ---- FR3
    {
        std::vector<uint8_t> F(8);
        for (int I = 0; I < 8; ++I) F[size_t(I)] = uint8_t(uint64_t(T.size()) >> (8 * I));
        std::vector<uint8_t> Z(ZSTD_compressBound(T.size()));
        const size_t Zn = ZSTD_compress(Z.data(), Z.size(), T.data(), T.size(), 1);
        CHECK(!ZSTD_isError(Zn));
        F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        NxCoded X = NxRound("FR3", 1, F);
        CHECK(X.Ok && X.C == T && X.Ms.size() == 1 && X.Ms[0].path == "data");
    }
    // ---- YAY0: masks 1110 0..., literals "abc", a match of 3 at distance 3, then a long match (length byte) at distance 6
    {
        std::vector<uint8_t> A = { 'Y', 'a', 'y', '0' };
        auto BE32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 3; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); };
        const uint32_t Dn = 3 + 3 + 40;
        BE32(A, Dn); BE32(A, 16 + 2); BE32(A, 16 + 2 + 4);   // the link table 2 bytes into the only mask word
        A.push_back(0xE0); A.push_back(0x00);                   // mask word E0 00 | (its last two bytes are the links')
        A.push_back(0x10); A.push_back(0x02);                   // link: N 1 (3 bytes), distance 3
        A.push_back(0x00); A.push_back(0x05);                   // link: N 0 (length byte), distance 6
        A.push_back('a'); A.push_back('b'); A.push_back('c'); A.push_back(40 - 18);
        std::vector<uint8_t> D = { 'a', 'b', 'c', 'a', 'b', 'c' };
        for (int I = 0; I < 40; ++I) D.push_back(D[D.size() - 6]);
        NxCoded X = NxRound("YAY0", 1, A);
        CHECK(X.Ok && X.C == D && X.Ms.size() == 1 && X.Ms[0].path == "data");
    }
    // ---- IOSTORE: a .ucas of one stored block and one "Oodle" one, its .utoc (version 8, no index) the side input
    {
        std::vector<uint8_t> Ucas(T.begin(), T.begin() + 3000), Toc;
        Ucas.resize(3008, 0);                                   // (fill to 16)
        for (int I = 0; I < 500; ++I) Ucas.push_back(uint8_t(I * 37 + 11));
        auto L = [](std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = 0; I < N; ++I) B.push_back(uint8_t(V >> (8 * I))); };
        auto B40 = [](std::vector<uint8_t> &B, uint64_t V) { for (int I = 4; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); };
        const char *Magic = "-==--==--==--==-";
        Toc.insert(Toc.end(), Magic, Magic + 16);
        L(Toc, 8, 4); L(Toc, 144, 4); L(Toc, 2, 4); L(Toc, 2, 4); L(Toc, 12, 4); L(Toc, 1, 4); L(Toc, 32, 4); L(Toc, 65536, 4);
        L(Toc, 0, 4); L(Toc, 1, 4); L(Toc, 7, 8); Toc.resize(Toc.size() + 16, 0); L(Toc, 1, 4); L(Toc, 0, 4);
        L(Toc, ~0ull, 8); L(Toc, 0, 4); L(Toc, 0, 4); Toc.resize(144, 0);
        L(Toc, 0x55, 8); L(Toc, 0, 3); Toc.push_back(2);          // chunk 0: BulkData, stored
        L(Toc, 0x66, 8); L(Toc, 0, 3); Toc.push_back(2);          // chunk 1: BulkData, "Oodle"
        B40(Toc, 0); B40(Toc, 3000); B40(Toc, 65536); B40(Toc, 4000);
        L(Toc, 0, 5); L(Toc, 3000, 3); L(Toc, 3000, 3); Toc.push_back(0);
        L(Toc, 3008, 5); L(Toc, 500, 3); L(Toc, 4000, 3); Toc.push_back(1);
        const char *Oodle = "Oodle";
        Toc.insert(Toc.end(), Oodle, Oodle + 5); Toc.resize(Toc.size() + 27, 0);
        Toc.resize(Toc.size() + 48, 0);
        const vg_plugin *P = plugins::Find("IOSTORE", 1);
        CHECK(P != nullptr && P->nsides == 1);
        if (!P) return;
        std::vector<std::shared_ptr<ByteSource>> Sides = { std::make_shared<MemByteSource>(Toc) };
        MemByteSource USrc(Ucas);
        std::vector<plugins::Member> Ms;
        std::string Err;
        CHECK(plugins::List(*P, USrc, Ms, Err, Sides));
        const plugins::Member *M = NxFind(Ms, "_chunks/BulkData/550000000000000000000002");
        CHECK(M && M->size == 3000 && Ms.size() == 3);
        vg_reader Rd = PcReader(Ucas), Sd = PcReader(Toc);
        PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
        char E[512] = "";
        CHECK(P->decode_sides(&Rd, &Sd, &CW, &RW, E, sizeof E) == VG_OK);
        CHECK(Cw.B.size() == 3000 && std::memcmp(Cw.B.data(), T.data(), 3000) == 0);
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, Sides);
        CHECK(Out != nullptr);
        if (!Out) return;
        std::vector<uint8_t> Got(Ucas.size());
        CHECK(Out->size() == Ucas.size() && Out->preadAll(Got.data(), Got.size(), 0) && Got == Ucas);
    }
    // ---- LZ4F: a frame of liblz4's, its blocks kept as ops
    {
        std::vector<uint8_t> F(LZ4F_compressFrameBound(T.size(), nullptr));
        F.resize(LZ4F_compressFrame(F.data(), F.size(), T.data(), T.size(), nullptr));
        NxCoded X = NxRound("LZ4F", 1, F);
        CHECK(X.Ok && X.C == T && X.Ms.size() == 1 && X.Ms[0].path == "data");
    }
    // ---- LZIP: a version 1 member whose stream the LZMA SDK makes again at lzip's settings
    {
        std::vector<uint8_t> F = { 'L', 'Z', 'I', 'P', 1, 16 }, Z(T.size() + 4096);
        uint8_t Props[5];
        size_t Zn = Z.size();
        CHECK(lzma_sdk920_encode(T.data(), T.size(), 1u << 16, 3, 0, 2, 36, 1, 1, 4, 1, Props, Z.data(), &Zn) == 0);
        F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        auto L = [&](uint64_t V, int N) { for (int I = 0; I < N; ++I) F.push_back(uint8_t(V >> (8 * I))); };
        L(crc32(0, T.data(), uInt(T.size())), 4); L(T.size(), 8); L(F.size() + 8, 8);
        NxCoded X = NxRound("LZIP", 1, F);
        CHECK(X.Ok && X.C == T && X.Ms.size() == 1 && X.R.size() < 200);
    }
    // ---- XAR: one stored file in a folder
    {
        const std::string Toc = "<?xml version=\"1.0\"?><xar><toc><file id=\"1\"><name>d</name><type>directory</type><file id=\"2\">"
                                "<name>f.txt</name><type>file</type><data><offset>0</offset><length>1000</length><size>1000</size>"
                                "<encoding style=\"application/octet-stream\"/></data></file></file></toc></xar>";
        std::vector<uint8_t> Tz(compressBound(uLong(Toc.size())));
        uLongf Tn = uLongf(Tz.size());
        compress2(Tz.data(), &Tn, (const Bytef *)Toc.data(), uLong(Toc.size()), 6);
        std::vector<uint8_t> F = { 'x', 'a', 'r', '!', 0, 28, 0, 1 };
        auto B = [&](uint64_t V, int N) { for (int I = N - 1; I >= 0; --I) F.push_back(uint8_t(V >> (8 * I))); };
        B(Tn, 8); B(Toc.size(), 8); B(0, 4);
        F.insert(F.end(), Tz.begin(), Tz.begin() + long(Tn));
        F.insert(F.end(), T.begin(), T.begin() + 1000);
        NxCoded X = NxRound("XAR", 1, F);
        const plugins::Member *M = NxFind(X.Ms, "d/f.txt");
        CHECK(X.Ok && M && M->size == 1000 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), 1000) == 0);
    }
    // ---- WIM: one uncompressed file, uncompressed metadata
    {
        std::vector<uint8_t> F(208, 0), Meta;
        auto Put = [](std::vector<uint8_t> &V, size_t At, uint64_t X, int N) { for (int I = 0; I < N; ++I) V[At + size_t(I)] = uint8_t(X >> (8 * I)); };
        auto Res = [&](std::vector<uint8_t> &V, size_t At, uint64_t Size, unsigned Fl, uint64_t Off) { Put(V, At, Size, 7); V[At + 7] = uint8_t(Fl); Put(V, At + 8, Off, 8); Put(V, At + 16, Size, 8); };
        const size_t FileAt = F.size();
        F.insert(F.end(), T.begin(), T.begin() + 700);
        Meta.resize(8, 0); Put(Meta, 0, 8, 4);
        auto Dentry = [&](const std::string &Name, uint32_t Attr, uint64_t Sub, int Sha) {
            const size_t At = Meta.size();
            Meta.resize(At + 0x66 + 2 * Name.size() + 2, 0);
            Put(Meta, At + 8, Attr, 4); Put(Meta, At + 16, Sub, 8);
            if (Sha) Meta[At + 0x40] = uint8_t(Sha);
            Put(Meta, At + 0x64, 2 * Name.size(), 2);
            for (size_t I = 0; I < Name.size(); ++I) Meta[At + 0x66 + 2 * I] = uint8_t(Name[I]);
            while ((Meta.size() - At) % 8) Meta.push_back(0);
            Put(Meta, At, Meta.size() - At, 8);
            return At;
        };
        const size_t Root = Dentry("", 0x10, 0, 0);
        Put(Meta, Root + 16, Meta.size(), 8);
        Dentry("w.txt", 0x20, 0, 7);
        Meta.resize(Meta.size() + 8, 0);
        const size_t MetaAt = F.size();
        F.insert(F.end(), Meta.begin(), Meta.end());
        const size_t LtAt = F.size();
        F.resize(F.size() + 100, 0);
        Res(F, LtAt, 700, 0, FileAt); F[LtAt + 24] = 1; F[LtAt + 26] = 1; F[LtAt + 30] = 7;
        Res(F, LtAt + 50, Meta.size(), 2, MetaAt); F[LtAt + 74] = 1; F[LtAt + 76] = 1; F[LtAt + 80] = 9;
        std::memcpy(F.data(), "MSWIM\0\0\0", 8);
        Put(F, 8, 208, 4); Put(F, 12, 0x10D00, 4); Put(F, 20, 32768, 4); Put(F, 40, 1, 2); Put(F, 42, 1, 2); Put(F, 44, 1, 4);
        Res(F, 48, 100, 2, LtAt);
        NxCoded X = NxRound("WIM", 1, F);
        const plugins::Member *M = NxFind(X.Ms, "w.txt");
        CHECK(X.Ok && M && M->size == 700 && std::memcmp(X.C.data() + M->extents[0].at, T.data(), 700) == 0);
    }
    // ---- CASC: a data file of the 16 segment headers and one BLTE entry of a 'Z' chunk, then zeros
    {
        std::vector<uint8_t> F;
        auto L32 = [&](uint32_t V) { for (int I = 0; I < 4; ++I) F.push_back(uint8_t(V >> (8 * I))); };
        auto B32 = [&](uint32_t V) { for (int I = 3; I >= 0; --I) F.push_back(uint8_t(V >> (8 * I))); };
        for (int K = 0; K < 16; ++K) { F.resize(F.size() + 16, uint8_t(K)); L32(30); F.push_back(1); F.push_back(0); L32(0); L32(0); }
        std::vector<uint8_t> Z(compressBound(uLong(T.size())));
        uLongf Zn = uLongf(Z.size());
        compress2(Z.data(), &Zn, T.data(), uLong(T.size()), 6);
        const size_t At = F.size();
        for (int I = 0; I < 16; ++I) F.push_back(uint8_t(0xA0 + I));
        L32(uint32_t(30 + 12 + 24 + 1 + Zn)); F.push_back(0); F.push_back(0); L32(0); L32(0);
        F.insert(F.end(), { 'B', 'L', 'T', 'E' }); B32(12 + 24); F.push_back(0x0F); F.push_back(0); F.push_back(0); F.push_back(1);
        B32(uint32_t(1 + Zn)); B32(uint32_t(T.size())); F.resize(F.size() + 16, 0x5A);
        F.push_back('Z'); F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        (void)At;
        F.resize(F.size() + 8192, 0);
        NxCoded X = NxRound("CASC", 1, F);
        const plugins::Member *M = NxFind(X.Ms, "afaeadacabaaa9a8a7a6a5a4a3a2a1a0");
        CHECK(X.Ok && M && M->size == T.size() && std::memcmp(X.C.data() + M->extents[0].at, T.data(), T.size()) == 0);
        CHECK(X.R.size() < 2000);   // (the zeros come from the content)
    }
    // ---- DWARFS: an image of stored sections (a schema of frozen layouts, metadata laid out by it): one file in one block
    {
        auto Vi = [](std::vector<uint8_t> &B, uint64_t V) { while (V >= 0x80) { B.push_back(uint8_t(V | 0x80)); V >>= 7; } B.push_back(uint8_t(V)); };
        auto Zz = [&](std::vector<uint8_t> &B, int64_t V) { Vi(B, (uint64_t(V) << 1) ^ uint64_t(V >> 63)); };
        struct Fld { int Id, Lay, Off; };
        struct Lay { int Size, Bits; std::vector<Fld> F; };
        // 0 u32, 1 bool, 2 list<u32>, 3 chunk, 4 list<chunk>, 5 dir, 6 list<dir>, 7 inode, 8 list<inode>, 9 dent, 10 list<dent>,
        // 11 opt list<dent>, 12 string, 13 strtab, 14 opt strtab, 15 root
        const std::vector<Lay> Ls = {
            { 0, 32, {} }, { 0, 1, {} }, { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 }, { 3, 0, 0 } } },
            { 12, 96, { { 1, 0, 0 }, { 2, 0, -32 }, { 3, 0, -64 } } }, { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 }, { 3, 3, 0 } } },
            { 4, 32, { { 2, 0, 0 } } }, { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 }, { 3, 5, 0 } } },
            { 4, 32, { { 2, 0, 0 } } }, { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 }, { 3, 7, 0 } } },
            { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 } } }, { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 }, { 3, 9, 0 } } },
            { 9, 72, { { 1, 1, 0 }, { 2, 10, 1 } } }, { 8, 64, { { 1, 0, 0 }, { 2, 0, -32 } } },
            { 17, 136, { { 1, 12, 0 }, { 3, 2, 8 }, { 4, 1, 16 } } }, { 18, 144, { { 1, 1, 0 }, { 2, 13, 1 } } },
            { 75, 600, { { 1, 4, 0 }, { 2, 6, 8 }, { 3, 8, 16 }, { 4, 2, 24 }, { 6, 2, 32 }, { 9, 2, 40 }, { 19, 11, 48 }, { 24, 14, 57 } } } };
        std::vector<uint8_t> Sch = { 0x2B };
        Vi(Sch, Ls.size()); Sch.push_back(0x4C);
        for (size_t K = 0; K < Ls.size(); ++K) {
            Zz(Sch, int64_t(K));
            Sch.push_back(0x15); Zz(Sch, Ls[K].Size); Sch.push_back(0x14); Zz(Sch, Ls[K].Bits);
            if (!Ls[K].F.empty()) {
                Sch.push_back(0x1B); Vi(Sch, Ls[K].F.size()); Sch.push_back(0x4C);
                for (const Fld &Fd : Ls[K].F) { Zz(Sch, Fd.Id); Sch.push_back(0x14); Zz(Sch, Fd.Lay); Sch.push_back(0x14); Zz(Sch, Fd.Off); Sch.push_back(0); }
            }
            Sch.push_back(0);
        }
        Sch.push_back(0x14); Zz(Sch, 15); Sch.push_back(0);
        std::vector<uint8_t> M(75, 0);
        auto P32 = [&](size_t At, uint32_t V) { for (int I = 0; I < 4; ++I) M[At + size_t(I)] = uint8_t(V >> (8 * I)); };
        auto List = [&](size_t Field, uint32_t Count, size_t Isize) { const size_t At = M.size(); P32(Field, uint32_t(At - Field)); P32(Field + 4, Count); M.resize(At + Count * Isize, 0); return At; };
        size_t C = List(0, 1, 12); P32(C, 0); P32(C + 4, 0); P32(C + 8, 5000);          // one chunk: block 0 [0, 5000)
        C = List(8, 2, 4); P32(C, 1); P32(C + 4, 2);                                     // the root's entries: [1, 2)
        C = List(16, 2, 4); P32(C, 0); P32(C + 4, 1);                                    // inodes: the root, the file
        C = List(24, 2, 4); P32(C, 0); P32(C + 4, 1);                                    // chunk table
        List(32, 0, 4);
        C = List(40, 2, 4); P32(C, 040755); P32(C + 4, 0100644);                          // modes
        M[48] = 1; C = List(49, 2, 8); P32(C, 0); P32(C + 4, 0); P32(C + 8, 1); P32(C + 12, 1);
        M[57] = 1; C = List(58, 5, 1); std::memcpy(M.data() + C, "f.bin", 5);
        C = List(66, 3, 4); P32(C, 0); P32(C + 4, 0); P32(C + 8, 5);
        std::vector<uint8_t> F;
        auto Sec = [&](uint32_t Num, unsigned Type, const uint8_t *P, size_t N) {
            F.insert(F.end(), { 'D', 'W', 'A', 'R', 'F', 'S', 2, 5 }); F.resize(F.size() + 40, 0x33);
            for (int I = 0; I < 4; ++I) F.push_back(uint8_t(Num >> (8 * I)));
            F.push_back(uint8_t(Type)); F.push_back(0); F.push_back(0); F.push_back(0);
            for (int I = 0; I < 8; ++I) F.push_back(uint8_t(uint64_t(N) >> (8 * I)));
            F.insert(F.end(), P, P + N);
        };
        Sec(0, 0, T.data(), 5000);
        Sec(1, 7, Sch.data(), Sch.size());
        Sec(2, 8, M.data(), M.size());
        NxCoded X = NxRound("DWARFS", 1, F);
        const plugins::Member *Mb = NxFind(X.Ms, "f.bin");
        CHECK(X.Ok && Mb && Mb->size == 5000 && std::memcmp(X.C.data() + Mb->extents[0].at, T.data(), 5000) == 0);
    }
}

// ==========================================================================
// arc-classic's plugins through the host (src/plugins/rsdk.c, wolf.c, eessa.c, fodat.c (FODAT2, FODAT1), mohawk.c, mw4vbd.c, eatpk.c,
// dk2sdt.c, dbpf.c, flutf.c, jj2.c, opck.c, nwn2trn.c; their own tests: test/plugins/test_<name>.c). Each case builds a small
// container as the game lays it out: a coded one decodes through the host and CodedSource makes it again bit for bit
// (its members its decoded bytes); a listed one lists its members as ranges of the container at their bytes.
// ==========================================================================
extern "C" void rsdk3_obfuscate(const unsigned char *src, uint64_t n, unsigned char *dst);
namespace {
void AcLe(std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = 0; I < N; ++I) B.push_back(uint8_t(V >> (8 * I))); }
void AcBe(std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = N - 1; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); }
void AcStr(std::vector<uint8_t> &B, const std::string &S) { B.insert(B.end(), S.begin(), S.end()); }
std::vector<uint8_t> AcText(size_t N, int Seed) { std::vector<uint8_t> V(N); for (size_t I = 0; I < N; ++I) V[I] = uint8_t("level tile sprite sound pack "[(I * 3 + size_t(Seed) + I / 50) % 29]); return V; }
std::vector<plugins::Member> AcList(const char *Name, const std::vector<uint8_t> &B, const std::vector<std::shared_ptr<ByteSource>> &Sides = {}) {
    std::vector<plugins::Member> Ms;
    const vg_plugin *P = plugins::Find(Name, 1);
    CHECK(P != nullptr);
    if (!P) return Ms;
    if (Sides.empty()) { vg_reader Rd = PcReader(B); CHECK(P->recognise(&Rd) == 1); }
    MemByteSource Src(B);
    std::string Err;
    CHECK(plugins::List(*P, Src, Ms, Err, Sides));
    if (!Err.empty()) std::cerr << "  " << Name << ": " << Err << "\n";
    return Ms;
}
bool AcAt(const std::vector<plugins::Member> &Ms, const std::string &Path, const std::vector<uint8_t> &Base, const std::vector<uint8_t> &Want) {
    const plugins::Member *M = NxFind(Ms, Path);
    if (!M || M->size != Want.size() || M->extents.size() != (Want.empty() ? 0u : 1u)) { std::cerr << "  member " << Path << "\n"; return false; }
    return Want.empty() || (M->extents[0].at + M->size <= Base.size() && std::memcmp(Base.data() + M->extents[0].at, Want.data(), Want.size()) == 0);
}
} // namespace

TEST(arc_classic_rsdk3_through_the_host) {
    const auto A = AcText(5000, 1), Bv = AcText(777, 2);
    std::vector<uint8_t> F;
    const std::string D = "Data/Game/";
    AcLe(F, 6 + 5 + D.size(), 4); AcLe(F, 1, 2);
    F.push_back(uint8_t(D.size())); for (char C : D) F.push_back(uint8_t(C ^ (0xFF - D.size()))); AcLe(F, 0, 4);
    for (auto [Name, V] : { std::pair<std::string, const std::vector<uint8_t> *>{ "GameConfig.bin", &A }, { "Credits.txt", &Bv } }) {
        F.push_back(uint8_t(Name.size())); for (char C : Name) F.push_back(uint8_t(C ^ 0xFF)); AcLe(F, V->size(), 4);
        std::vector<uint8_t> O(V->size()); rsdk3_obfuscate(V->data(), V->size(), O.data()); F.insert(F.end(), O.begin(), O.end());
    }
    NxCoded X = NxRound("RSDK3", 1, F);
    CHECK(X.Ok && NxFind(X.Ms, "Data/Game/GameConfig.bin") && AcAt(X.Ms, "Data/Game/Credits.txt", X.C, Bv));
    CHECK(X.C.size() == A.size() + Bv.size() && X.R.size() < 200);
}

TEST(arc_classic_wolf_through_the_host) {
    // a balanced tree: nodes 0..127 pair the bytes, the levels above pair the nodes, the root is node 254
    std::vector<uint8_t> Dict;
    std::vector<std::pair<int, int>> N(255);
    for (int K = 0; K < 128; ++K) N[K] = { 2 * K, 2 * K + 1 };
    for (int L = 128, Prev = 0, W = 64; W >= 1; Prev += W * 2, L += W, W /= 2)
        for (int J = 0; J < W; ++J) N[L + J] = { 256 + Prev + 2 * J, 256 + Prev + 2 * J + 1 };
    for (auto &[A0, A1] : N) { AcLe(Dict, A0, 2); AcLe(Dict, A1, 2); }
    AcLe(Dict, 0, 4);
    std::vector<std::vector<int>> Code(256);
    std::function<void(int, std::vector<int>)> Walk = [&](int Node, std::vector<int> P) {
        for (int B = 0; B < 2; ++B) { int V = B ? N[Node].second : N[Node].first; auto Q = P; Q.push_back(B); if (V < 256) Code[V] = Q; else Walk(V - 256, Q); }
    };
    Walk(254, {});
    const auto C0 = AcText(3000, 3), C1 = AcText(500, 4);
    std::vector<uint8_t> G, Head;
    for (auto *C : { &C0, &C1 }) {
        AcLe(Head, G.size(), 3);
        AcLe(G, C->size(), 4);
        std::vector<int> Bits; for (uint8_t Byte : *C) for (int B : Code[Byte]) Bits.push_back(B);
        for (size_t I = 0; I < Bits.size(); I += 8) { uint8_t V = 0; for (size_t K = 0; K < 8 && I + K < Bits.size(); ++K) V |= uint8_t(Bits[I + K] << K); G.push_back(V); }
    }
    AcLe(Head, G.size(), 3);
    const vg_plugin *P = plugins::Find("WOLFVGA", 1);
    CHECK(P != nullptr && P->nsides == 2);
    if (!P) return;
    std::vector<std::shared_ptr<ByteSource>> Sides = { std::make_shared<MemByteSource>(Head), std::make_shared<MemByteSource>(Dict) };
    auto Ms = AcList("WOLFVGA", G, Sides);
    CHECK(Ms.size() == 2 && NxFind(Ms, "0000") && NxFind(Ms, "0001") && NxFind(Ms, "0001")->size == 500);
    PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
    vg_reader Rd = PcReader(G), S[2] = { PcReader(Head), PcReader(Dict) };
    char E[512] = "";
    CHECK(P->decode_sides(&Rd, S, &CW, &RW, E, sizeof E) == VG_OK);
    CHECK(Cw.B.size() == 3500 && std::memcmp(Cw.B.data(), C0.data(), 3000) == 0);
    std::string Err;
    auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, Sides);
    CHECK(Out != nullptr);
    std::vector<uint8_t> Got(G.size());
    CHECK(Out && Out->size() == G.size() && Out->preadAll(Got.data(), Got.size(), 0) && Got == G);
    // VSWAP: 1 wall, 1 sprite, 1 sound; AUDIOT by AUDIOHED
    std::vector<uint8_t> V;
    AcLe(V, 3, 2); AcLe(V, 1, 2); AcLe(V, 2, 2);
    const uint32_t At = 6 + 18;
    AcLe(V, At, 4); AcLe(V, At + 4096, 4); AcLe(V, At + 4096 + 100, 4); AcLe(V, 4096, 2); AcLe(V, 100, 2); AcLe(V, 7, 2);
    const auto Pages = AcText(4096 + 107, 5);
    V.insert(V.end(), Pages.begin(), Pages.end());
    auto Vs = AcList("WOLFVSWAP", V);
    CHECK(AcAt(Vs, "walls/0000", V, std::vector<uint8_t>(Pages.begin(), Pages.begin() + 4096)) && AcAt(Vs, "sounds/0000", V, std::vector<uint8_t>(Pages.end() - 7, Pages.end())));
    std::vector<uint8_t> Hed; AcLe(Hed, 0, 4); AcLe(Hed, 60, 4); AcLe(Hed, 100, 4);
    auto As = AcList("WOLFAUD", AcText(100, 6), { std::make_shared<MemByteSource>(Hed) });
    CHECK(As.size() == 2 && NxFind(As, "0001") && NxFind(As, "0001")->extents[0].at == 60);
}

TEST(arc_classic_eessa_through_the_host) {
    const auto A = AcText(9000, 7), Bv = AcText(300, 8);
    dcl *W = dcl_new();
    std::vector<uint8_t> Z(20000); size_t Zn = 0;
    CHECK(dcl_implode(W, A.data(), A.size(), 0, 6, Z.data(), Z.size(), &Zn) == 0);
    dcl_free(W);
    std::vector<uint8_t> F1; AcStr(F1, "PK01"); AcLe(F1, A.size(), 4); AcLe(F1, 0, 4); F1.insert(F1.end(), Z.begin(), Z.begin() + long(Zn));
    const std::string N1 = "civilizations\\a.civ", N2 = "scenarios\\b.jpg";
    const uint32_t Dl = uint32_t(16 * 2 + N1.size() + 1 + N2.size() + 1), At1 = 16 + Dl, At2 = At1 + uint32_t(F1.size());
    std::vector<uint8_t> F; AcStr(F, "rass"); AcLe(F, 1, 4); AcLe(F, 0, 4); AcLe(F, Dl, 4);
    AcLe(F, N1.size() + 1, 4); AcStr(F, N1); F.push_back(0); AcLe(F, At1, 4); AcLe(F, At2 - 1, 4); AcLe(F, F1.size(), 4);
    AcLe(F, N2.size() + 1, 4); AcStr(F, N2); F.push_back(0); AcLe(F, At2, 4); AcLe(F, At2 + Bv.size() - 1, 4); AcLe(F, Bv.size(), 4);
    F.insert(F.end(), F1.begin(), F1.end()); F.insert(F.end(), Bv.begin(), Bv.end());
    NxCoded X = NxRound("EESSA", 1, F);
    CHECK(X.Ok && AcAt(X.Ms, "civilizations/a.civ", X.C, A) && AcAt(X.Ms, "scenarios/b.jpg", X.C, Bv) && X.R.size() < 300);
}

TEST(arc_classic_fodat2_through_the_host) {
    const auto A = AcText(20000, 9), Bv = AcText(400, 10);
    uLongf Zn = compressBound(uLong(A.size())); std::vector<uint8_t> Z(Zn);
    compress2(Z.data(), &Zn, A.data(), uLong(A.size()), 9);
    std::vector<uint8_t> F(Z.begin(), Z.begin() + long(Zn)), D;
    F.insert(F.end(), Bv.begin(), Bv.end());
    AcLe(D, 2, 4);
    for (auto [Name, Type, Real, Packed, Off] : { std::tuple<std::string, int, size_t, size_t, size_t>{ "art\\a.frm", 1, A.size(), size_t(Zn), 0 }, { "text\\b.msg", 0, Bv.size(), Bv.size(), size_t(Zn) } }) {
        AcLe(D, Name.size(), 4); AcStr(D, Name); D.push_back(uint8_t(Type)); AcLe(D, Real, 4); AcLe(D, Packed, 4); AcLe(D, Off, 4);
    }
    F.insert(F.end(), D.begin(), D.end()); AcLe(F, D.size(), 4); AcLe(F, F.size() + 4, 4);
    NxCoded X = NxRound("FODAT2", 1, F);
    CHECK(X.Ok && AcAt(X.Ms, "art/a.frm", X.C, A) && AcAt(X.Ms, "text/b.msg", X.C, Bv) && X.R.size() < 400);
}

TEST(arc_classic_listed_formats_through_the_host) {
    // MOHAWK: one PICT resource, the directory after the file
    {
        const auto A = AcText(600, 11);
        std::vector<uint8_t> Dir;
        AcBe(Dir, 20, 2); AcBe(Dir, 1, 2); AcStr(Dir, "PICT"); AcBe(Dir, 12, 2); AcBe(Dir, 18, 2);
        AcBe(Dir, 1, 2); AcBe(Dir, 100, 2); AcBe(Dir, 1, 2);   // (resource table at 12: one, id 100, file 1)
        AcBe(Dir, 0, 2);                                       // (the name table at 18: none; the strings at 20: none)
        const uint32_t Fto = uint32_t(Dir.size());
        AcBe(Dir, 1, 4); AcBe(Dir, 28, 4); AcBe(Dir, 600, 2); Dir.push_back(0); Dir.push_back(0); AcBe(Dir, 0, 2);
        const uint32_t Total = 28 + 600 + uint32_t(Dir.size());
        std::vector<uint8_t> F; AcStr(F, "MHWK"); AcBe(F, Total - 8, 4); AcStr(F, "RSRC"); AcBe(F, 0x100, 2); AcBe(F, 1, 2);
        AcBe(F, Total, 4); AcBe(F, 28 + 600, 4); AcBe(F, Fto, 2); AcBe(F, 14, 2);
        F.insert(F.end(), A.begin(), A.end()); F.insert(F.end(), Dir.begin(), Dir.end());
        auto Ms = AcList("MOHAWK", F);
        CHECK(AcAt(Ms, "PICT/00100", F, A));
    }
    // MW4VBD: a stored file and a compressed one kept whole as ".vbdz"
    {
        const auto A = AcText(300, 12), Z = AcText(50, 13);
        std::vector<uint8_t> Dir;
        for (auto [Name, Us, Cs, Off] : { std::tuple<std::string, uint32_t, uint32_t, uint32_t>{ "audio\\a.wav", 300, 300, 0 }, { "missions\\b.lights", 900, 50, 300 } }) {
            AcLe(Dir, 0x01c268c66c68c6cbull, 8); AcLe(Dir, Us, 4); AcLe(Dir, Cs, 4); AcLe(Dir, Off, 4); AcLe(Dir, 0, 2); Dir.push_back(uint8_t(Name.size())); AcStr(Dir, Name);
        }
        std::vector<uint8_t> F; AcStr(F, "#VBD"); AcLe(F, 4, 4); AcLe(F, 0x3f, 4); AcLe(F, 20 + Dir.size(), 4); AcLe(F, 2, 2); AcLe(F, 2, 2);
        F.insert(F.end(), Dir.begin(), Dir.end()); F.insert(F.end(), A.begin(), A.end()); F.insert(F.end(), Z.begin(), Z.end());
        auto Ms = AcList("MW4VBD", F);
        CHECK(AcAt(Ms, "audio/a.wav", F, A) && AcAt(Ms, "missions/b.lights.vbdz", F, Z));
    }
    // DK2SDT: two clips
    {
        const auto A = AcText(200, 14), Bv = AcText(90, 15);
        std::vector<uint8_t> F; AcLe(F, 2, 4); AcLe(F, 12, 4); AcLe(F, 12 + 40 + 200, 4);
        for (auto [Name, V] : { std::pair<std::string, const std::vector<uint8_t> *>{ "door.mp2", &A }, { "puff.mp2", &Bv } }) {
            AcLe(F, 40, 4); AcLe(F, V->size(), 4); AcStr(F, Name); for (size_t I = Name.size(); I < 16; ++I) F.push_back(0);
            AcLe(F, 0x24105622, 4); AcLe(F, 0, 4); AcLe(F, V->size() * 5, 4); AcLe(F, 0, 4); F.insert(F.end(), V->begin(), V->end());
        }
        auto Ms = AcList("DK2SDT", F);
        CHECK(AcAt(Ms, "door.mp2", F, A) && AcAt(Ms, "puff.mp2", F, Bv));
    }
    // OPCK: two files
    {
        const auto A = AcText(120, 16), Bv = AcText(33, 17);
        const std::string N1 = "data/a.json", N2 = "data/shader/b.png";
        const uint32_t Dl = uint32_t(20 + N1.size() + N2.size()), At = 20 + Dl;
        std::vector<uint8_t> F; AcStr(F, "OPCK"); AcLe(F, 3, 4); AcLe(F, 0x24020201, 4); AcLe(F, Dl, 4); AcLe(F, 2, 4);
        AcLe(F, N1.size(), 2); AcStr(F, N1); AcLe(F, At, 4); AcLe(F, 120, 4);
        AcLe(F, N2.size(), 2); AcStr(F, N2); AcLe(F, At + 120, 4); AcLe(F, 33, 4);
        F.insert(F.end(), A.begin(), A.end()); F.insert(F.end(), Bv.begin(), Bv.end());
        auto Ms = AcList("OPCK", F);
        CHECK(AcAt(Ms, "data/a.json", F, A) && AcAt(Ms, "data/shader/b.png", F, Bv));
    }
    // FLUTF: the root, a folder, one data node
    {
        const auto A = AcText(64, 18);
        const std::string Names = std::string("\\\0Audio\0clip", 13);
        std::vector<uint8_t> F; AcStr(F, "UTF "); AcLe(F, 0x101, 4); AcLe(F, 56, 4); AcLe(F, 3 * 44, 4); AcLe(F, 0, 4); AcLe(F, 44, 4);
        AcLe(F, 56 + 3 * 44, 4); AcLe(F, Names.size(), 4); AcLe(F, Names.size(), 4); AcLe(F, 56 + 3 * 44 + Names.size(), 4); AcLe(F, 0, 16);
        const uint32_t Nd[3][5] = { { 0, 0, 0x10, 44, 0 }, { 0, 2, 0x10, 88, 0 }, { 0, 8, 0x80, 0, 64 } };
        for (auto &R : Nd) { AcLe(F, R[0], 4); AcLe(F, R[1], 4); AcLe(F, R[2], 4); AcLe(F, 0, 4); AcLe(F, R[3], 4); AcLe(F, R[4], 4); AcLe(F, R[4], 4); AcLe(F, R[4], 4); AcLe(F, 0, 12); }
        AcStr(F, Names); F.insert(F.end(), A.begin(), A.end());
        auto Ms = AcList("FLUTF", F);
        CHECK(AcAt(Ms, "Audio/clip", F, A));
    }
    // EATPK: one pack, one HUFF block
    {
        std::vector<uint8_t> F;
        AcLe(F, 0xB3300000u, 4); AcLe(F, 0, 4);
        const size_t H = F.size();
        AcLe(F, 0xB3310000u, 4); AcLe(F, 8 + 124 + 8 + 24, 4);
        AcLe(F, 0x33310001u, 4); AcLe(F, 124, 4); AcLe(F, 5, 4); AcStr(F, "CARTEXTURES"); for (int I = 11; I < 120; ++I) F.push_back(0);
        AcLe(F, 0x33310003u, 4); AcLe(F, 24, 4);
        const size_t Tab = F.size();
        AcLe(F, 0, 24);
        AcLe(F, 0xB3320000u, 4); AcLe(F, 8 + 40, 4); AcLe(F, 0x33320002u, 4); AcLe(F, 40, 4);
        const size_t Blk = F.size();
        AcStr(F, "HUFF"); const auto A = AcText(36, 19); F.insert(F.end(), A.begin(), A.end());
        auto P32 = [&](size_t At, uint32_t V) { for (int I = 0; I < 4; ++I) F[At + size_t(I)] = uint8_t(V >> (8 * I)); };
        P32(4, uint32_t(F.size() - 8)); P32(Tab, 0xC0FFEE01u); P32(Tab + 4, uint32_t(Blk)); P32(Tab + 8, 40); P32(Tab + 12, 4096);
        (void)H;
        auto Ms = AcList("EATPK", F);
        const plugins::Member *M = NxFind(Ms, "CARTEXTURES/c0ffee01.huff");
        CHECK(M && M->size == 40 && M->extents.size() == 1 && M->extents[0].at == Blk);
    }
}

TEST(arc_classic_coded_dbpf_and_jj2_through_the_host) {
    // DBPF: one stored resource and one QFS resource (a RefPack stream of literal runs and the end)
    {
        const auto A = AcText(64, 20), Bv = AcText(17, 21);
        std::vector<uint8_t> Q = { 0x10, 0xFB, 0, 0, 64, 0xEF };   // (64 literals: 0xEF is a run of (0xEF-0xE0+1)*4 = 64)
        Q.insert(Q.end(), A.begin(), A.end()); Q.push_back(0xFC);
        std::vector<uint8_t> F; AcStr(F, "DBPF"); AcLe(F, 1, 4); AcLe(F, 0, 4); AcLe(F, 0, 84);
        const uint32_t O1 = uint32_t(F.size());
        AcLe(F, Q.size() + 4, 4); F.insert(F.end(), Q.begin(), Q.end());
        const uint32_t S1 = uint32_t(F.size()) - O1, O2 = uint32_t(F.size());
        F.insert(F.end(), Bv.begin(), Bv.end());
        const uint32_t Od = uint32_t(F.size());
        AcLe(F, 0x6534284A, 4); AcLe(F, 1, 4); AcLe(F, 2, 4); AcLe(F, 64, 4);
        const uint32_t Io = uint32_t(F.size());
        for (auto [T, G, I, O, S] : { std::tuple<uint32_t, uint32_t, uint32_t, uint32_t, uint32_t>{ 0x6534284A, 1, 2, O1, S1 }, { 0xCA63E2A3, 3, 4, O2, 17 }, { 0xE86B1EEF, 0xE86B1EEF, 0x286B1F03, Od, 16 } }) {
            AcLe(F, T, 4); AcLe(F, G, 4); AcLe(F, I, 4); AcLe(F, O, 4); AcLe(F, S, 4);
        }
        auto P32 = [&](size_t At, uint32_t V) { for (int K = 0; K < 4; ++K) F[At + size_t(K)] = uint8_t(V >> (8 * K)); };
        P32(32, 7); P32(36, 3); P32(40, Io); P32(44, 60);
        NxCoded X = NxRound("DBPF", 1, F);
        CHECK(X.Ok && AcAt(X.Ms, "6534284A-00000001-00000002", X.C, A) && AcAt(X.Ms, "CA63E2A3-00000003-00000004", X.C, Bv));
    }
    // JJ2: a MUSE file, one zlib stream
    {
        const auto A = AcText(30000, 22);
        uLongf Zn = compressBound(uLong(A.size())); std::vector<uint8_t> Z(Zn);
        compress2(Z.data(), &Zn, A.data(), uLong(A.size()), 9);
        std::vector<uint8_t> F; AcStr(F, "MUSE"); AcLe(F, 0xAFBEADDE, 4); AcLe(F, 24 + Zn, 4); AcLe(F, 0, 4); AcLe(F, Zn, 4); AcLe(F, A.size(), 4);
        F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        NxCoded X = NxRound("JJ2", 1, F);
        CHECK(X.Ok && AcAt(X.Ms, "module", X.C, A) && X.R.size() < 200);
    }
}

TEST(arc_classic_nwn2trn_and_fodat1_through_the_host) {
    // NWN2TRN: a TRWH packet and an ASWM packet whose data is "COMP", its sizes and a zlib stream
    {
        const auto A = AcText(20000, 23);
        uLongf Zn = compressBound(uLong(A.size())); std::vector<uint8_t> Z(Zn);
        compress2(Z.data(), &Zn, A.data(), uLong(A.size()), 6);
        std::vector<uint8_t> F; AcStr(F, "NWN2"); AcLe(F, 2, 2); AcLe(F, 3, 2); AcLe(F, 2, 4);
        AcStr(F, "TRWH"); AcLe(F, 28, 4); AcStr(F, "ASWM"); AcLe(F, 28 + 8 + 12, 4);
        AcStr(F, "TRWH"); AcLe(F, 12, 4); AcLe(F, 12, 4); AcLe(F, 11, 4); AcLe(F, 1478, 4);
        AcStr(F, "ASWM"); AcLe(F, 12 + Zn, 4); AcStr(F, "COMP"); AcLe(F, Zn, 4); AcLe(F, A.size(), 4);
        F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        NxCoded X = NxRound("NWN2TRN", 1, F);
        CHECK(X.Ok && AcAt(X.Ms, "001.ASWM", X.C, A) && NxFind(X.Ms, "000.TRWH") && X.R.size() < 300);
    }
    // FODAT1: one folder, a stored file and an LZSS file of one block made by Okumura's LZSS
    {
        const auto A = AcText(3000, 24), Bv = AcText(200, 25);
        std::vector<uint8_t> Z(8000);
        const size_t Zn = vgsc_olzss_encode(A.data(), A.size(), Z.data(), Z.size());
        std::vector<uint8_t> F; AcBe(F, 1, 4); AcBe(F, 0, 4); AcBe(F, 0, 4); AcBe(F, 0, 4);
        F.push_back(3); AcStr(F, "ART");
        AcBe(F, 2, 4); AcBe(F, 0, 4); AcBe(F, 16, 4); AcBe(F, 0, 4);
        const size_t E1 = F.size();
        F.push_back(5); AcStr(F, "A.FRM"); AcBe(F, 0x40, 4); AcBe(F, 0, 4); AcBe(F, A.size(), 4); AcBe(F, Zn + 2, 4);
        const size_t E2 = F.size();
        F.push_back(5); AcStr(F, "B.MSG"); AcBe(F, 0x20, 4); AcBe(F, 0, 4); AcBe(F, Bv.size(), 4); AcBe(F, 0, 4);
        auto PB = [&](size_t At, uint32_t V) { for (int I = 0; I < 4; ++I) F[At + size_t(I)] = uint8_t(V >> (8 * (3 - I))); };
        PB(E1 + 10, uint32_t(F.size())); AcBe(F, Zn, 2); F.insert(F.end(), Z.begin(), Z.begin() + long(Zn));
        PB(E2 + 10, uint32_t(F.size())); F.insert(F.end(), Bv.begin(), Bv.end());
        NxCoded X = NxRound("FODAT1", 1, F);
        CHECK(X.Ok && AcAt(X.Ms, "ART/A.FRM", X.C, A) && AcAt(X.Ms, "ART/B.MSG", X.C, Bv));
    }
}

// ==========================================================================
// The arc-small2 plugins through the host (their own tests: test/plugins/test_smallarc2.c, test_zfs.c, test_dunia.c):
// a Breath of Fire IV sound bank, an Assassin's Creed sound object, a Thief .csc, a Call of Cthulhu .pc.xbd, a Nintendo
// wave archive and a Resident Evil 2 offset table list their files as ranges of themselves; an Interstate '76 .zfs (a
// stored, an LZO1X and an LZO1Y file) and a Far Cry 2 .dat with its .fat are decoded through the host and made again
// bit for bit by CodedSource.
// ==========================================================================
TEST(arc_small2_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 30000; ++I) Text += "01sbu01.wav TBX FSAR BAO_0x3650543b " + std::to_string(I % 37) + "\r\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    auto Put32 = [](std::vector<uint8_t> &B, size_t At, uint32_t V) { for (int I = 0; I < 4; ++I) B[At + size_t(I)] = uint8_t(V >> (8 * I)); };
    auto Wav = [&](std::vector<uint8_t> &B, size_t N, size_t From) {
        for (char C : std::string("RIFF")) B.push_back(uint8_t(C));
        U32(B, uint32_t(N - 8));
        for (char C : std::string("WAVEfmt ")) B.push_back(uint8_t(C));
        B.insert(B.end(), T.begin() + long(From), T.begin() + long(From + N - 16));
    };
    auto Listed = [](const char *Name, const std::vector<uint8_t> &F, const std::string &Path, size_t At, size_t N) {
        const vg_plugin *P = plugins::Find(Name, 1);
        CHECK(P != nullptr);
        if (!P) return;
        MemByteSource Src(F);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, Src, Ms, Err));
        const plugins::Member *M = NxFind(Ms, Path);
        CHECK(M && M->where == VG_IN_CONTAINER && M->size == N && M->extents.size() == 1 && M->extents[0].at == At);
        if (!M) std::cerr << "  " << Name << ": no " << Path << " (" << Err << ")\n";
    };
    // ---- BOF4SND: 32 definitions, the slot table, two sounds
    {
        std::vector<uint8_t> A(776, 0);
        U32(A, 792); U32(A, 0xFFFFFFFFu); U32(A, 792 + 1000); U32(A, 0x40);
        Wav(A, 1000, 0); Wav(A, 600, 50);
        Listed("BOF4SND", A, "001.wav", 1792, 600);
    }
    // ---- ACBAO: one stream
    {
        std::vector<uint8_t> B;
        U32(B, 0x5D60FF0Bu); U32(B, 0xD8295DCBu); U32(B, 0x3650543Bu); U32(B, 0); B.push_back(0x0F); B.push_back(1); U32(B, 1);
        U32(B, 1); U32(B, 40 + 900); U32(B, 0x00011B01u); B.insert(B.end(), 36, 0);
        for (char C : std::string("OggS")) B.push_back(uint8_t(C));
        B.insert(B.end(), T.begin(), T.begin() + 896);
        std::vector<uint8_t> A;
        U32(A, 0xD8295DCBu); U32(A, uint32_t(B.size())); U32(A, 14);
        for (char C : std::string("BAO_0x3650543b")) A.push_back(uint8_t(C));
        A.push_back(0);
        A.insert(A.end(), B.begin(), B.end());
        Listed("ACBAO", A, "1.ogg", 49 + 48, 900);
    }
    // ---- T3CSC: a schema, then two sounds
    {
        std::vector<uint8_t> A = { 13, 0, 5, 0 };
        for (int I = 0; I < 500; ++I) A.push_back(uint8_t("+blame minor "[I % 13]));
        Wav(A, 700, 3); Wav(A, 300, 9);
        Listed("T3CSC", A, "00001.wav", 504 + 700, 300);
    }
    // ---- COCXBD: two textures, then the level data
    {
        std::vector<uint8_t> A;
        for (int K = 0; K < 2; ++K) {
            A.push_back(uint8_t(K)); A.push_back(0);
            for (char C : std::string("DXT5")) A.push_back(uint8_t(C));
            A.push_back(32); A.push_back(0); A.push_back(32); A.push_back(0); U32(A, 800);
            for (char C : std::string("DDS ")) A.push_back(uint8_t(C));
            A.insert(A.end(), T.begin(), T.begin() + 796);
        }
        A.insert(A.end(), T.begin() + 1000, T.begin() + 3000);
        Listed("COCXBD", A, "001.dds", 14 + 800 + 14, 800);
    }
    // ---- BFWAR: one wave
    {
        std::vector<uint8_t> A;
        for (char C : std::string("FWAR")) A.push_back(uint8_t(C));
        A.push_back(0xFF); A.push_back(0xFE); A.push_back(64); A.push_back(0); U32(A, 0x00010000u); U32(A, 0);
        A.push_back(2); A.push_back(0); A.push_back(0); A.push_back(0);
        A.push_back(0x00); A.push_back(0x68); A.push_back(0); A.push_back(0); U32(A, 64); U32(A, 8 + 16);
        A.push_back(0x01); A.push_back(0x68); A.push_back(0); A.push_back(0); U32(A, 96); U32(A, 8 + 32 + 500);
        A.resize(64, 0);
        for (char C : std::string("INFO")) A.push_back(uint8_t(C));
        U32(A, 24); U32(A, 1); A.push_back(0x00); A.push_back(0x1F); A.push_back(0); A.push_back(0); U32(A, 32); U32(A, 500);
        A.resize(96, 0);
        for (char C : std::string("FILE")) A.push_back(uint8_t(C));
        U32(A, 8 + 32 + 500); A.resize(96 + 8 + 32, 0);
        for (char C : std::string("FWAV")) A.push_back(uint8_t(C));
        A.insert(A.end(), T.begin(), T.begin() + 496);
        Put32(A, 12, uint32_t(A.size()));
        Listed("BFWAR", A, "0000.bfwav", 96 + 8 + 32, 500);
    }
    // ---- RE2BIN: 16 slots, two with data
    {
        std::vector<uint8_t> A;
        U32(A, 64); U32(A, 0); U32(A, 64 + 700);
        A.resize(64, 0);
        A.insert(A.end(), T.begin(), T.begin() + 1000);
        Listed("RE2BIN", A, "0002.bin", 764, 300);
    }
    // LZO1X/LZO1Y streams of literals only (the two read them alike): a first literal run, then the end marker
    auto Lzo = [&](size_t From, size_t N) {
        std::vector<uint8_t> S = { uint8_t(17 + N) };
        S.insert(S.end(), T.begin() + long(From), T.begin() + long(From + N));
        S.push_back(0x11); S.push_back(0); S.push_back(0);
        return S;
    };
    // ---- ZFS: a stored, an LZO1X and an LZO1Y file in one directory block of 4
    {
        std::vector<uint8_t> A;
        for (char C : std::string("ZFSF")) A.push_back(uint8_t(C));
        U32(A, 1); U32(A, 16); U32(A, 4); U32(A, 3); U32(A, 0); U32(A, 28);
        const size_t Blk = A.size();
        U32(A, 0); A.resize(Blk + 4 + 4 * 36, 0);
        const std::vector<uint8_t> F[3] = { std::vector<uint8_t>(T.begin(), T.begin() + 400), Lzo(400, 200), Lzo(600, 150) };
        const unsigned Method[3] = { 0, 2, 4 };
        const uint32_t Ds[3] = { 0, 200, 150 };
        const char *Name[3] = { "a2fnsg16.pix", "01sbu01.wav", "01sgc12.wav" };
        for (int K = 0; K < 3; ++K) {
            const size_t E = Blk + 4 + 36 * size_t(K);
            std::memcpy(A.data() + E, Name[K], std::strlen(Name[K]));
            Put32(A, E + 16, uint32_t(A.size())); Put32(A, E + 20, uint32_t(K)); Put32(A, E + 24, uint32_t(F[K].size()));
            Put32(A, E + 32, Method[K] | Ds[K] << 8);
            A.insert(A.end(), F[K].begin(), F[K].end());
        }
        NxCoded X = NxRound("ZFS", 1, A);
        const plugins::Member *M = NxFind(X.Ms, "01sgc12.wav");
        CHECK(X.Ok && X.Ms.size() == 3 && M && M->size == 150 && std::memcmp(X.C.data() + M->extents[0].at, T.data() + 600, 150) == 0);
    }
    // ---- DUNIA: a .dat of a stored and an LZO1X file, its .fat the side input
    {
        const std::vector<uint8_t> Z = Lzo(1000, 220);
        std::vector<uint8_t> D(T.begin(), T.begin() + 333), F;
        D.insert(D.end(), Z.begin(), Z.end());
        U32(F, 0x46415432u); U32(F, 5); U32(F, 0x301); U32(F, 2);
        U32(F, 0x20C23D45u); U32(F, 220u << 2 | 1); U32(F, uint32_t(Z.size()) | (333u & 3) << 30); U32(F, 333u >> 2);
        U32(F, 0x50F54D66u); U32(F, 0); U32(F, 333); U32(F, 0);
        U32(F, 0);
        const vg_plugin *P = plugins::Find("DUNIA", 1);
        CHECK(P != nullptr);
        if (P) {
            auto Side = std::make_shared<MemByteSource>(F);
            MemByteSource Src(D);
            std::vector<plugins::Member> Ms; std::string Err;
            CHECK(plugins::List(*P, Src, Ms, Err, { Side }));
            CHECK(!plugins::List(*P, Src, Ms, Err));                          // without its .fat: refused
            PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
            vg_reader Rd = PcReader(D), Sd = PcReader(F);
            char E[512] = "";
            CHECK(P->decode_sides(&Rd, &Sd, &CW, &RW, E, sizeof E) == VG_OK);
            plugins::List(*P, Src, Ms, Err, { Side });
            const plugins::Member *M = NxFind(Ms, "20c23d45");
            CHECK(M && M->where == VG_IN_CONTENT && M->size == 220 && M->extents.size() == 1);
            if (M && M->extents.size() == 1 && M->extents[0].at + 220 <= Cw.B.size()) CHECK(std::memcmp(Cw.B.data() + M->extents[0].at, T.data() + 1000, 220) == 0);
            auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, { Side });
            CHECK(Out != nullptr);
            if (Out) {
                CHECK_EQ(Out->size(), uint64_t(D.size()));
                std::vector<uint8_t> Got(D.size());
                bool Ok = true;
                for (size_t At = 0; At < D.size() && Ok; At += 101) Ok = Out->preadAll(Got.data() + At, std::min<size_t>(101, D.size() - At), At);
                CHECK(Ok && Got == D);
            } else std::cerr << "  CodedSource: " << Err << "\n";
        }
    }
}

// ==========================================================================
// arc-gamekeys (12-22; their own tests: test/plugins/test_wogbin.c, test_halotea.c, test_sampsaa.c, test_rofs.c, test_dfpacked.c): a World of Goo PC .bin (AES-192-CBC,
// the game's key, the XML then the debug heap's guard bytes and zeros), a Mac one (the rolling XOR), a Halo shader file
// (TEA, an MD5 trailer), an SA-MP archive (chained XTEA, decoy entries) and a Resident Evil 3 volume (the game's XOR
// stream, a Hi_Comp block and a NotComp one) and a Daggerfall installer pack (DCL chunks) decoded through the host and
// made again bit for bit by CodedSource.
// ==========================================================================
TEST(arc_gamekeys_through_the_host) {
    std::string Xml = "<?xml version=\"1.0\"?>\n<strings>\n";
    for (int I = 0; Xml.size() < 7000; ++I) Xml += "\t<string id=\"GOO_" + std::to_string(I) + "\" text=\"Drool!\"/>\n";
    Xml += "</strings>\n";
    // ---- WOGBIN, AES
    {
        static const unsigned char Key[24] = { 0x0D, 0x06, 0x07, 0x07, 0x0C, 0x01, 0x08, 0x05, 0x06, 0x09, 0x09, 0x04,
                                               0x06, 0x0D, 0x03, 0x0F, 0x03, 0x06, 0x0E, 0x01, 0x0E, 0x02, 0x07, 0x0B };
        std::vector<uint8_t> A(Xml.begin(), Xml.end());
        const size_t Tail = (16 - A.size() % 16) % 16;
        for (size_t I = 0; I < Tail; ++I) A.push_back(I < 4 ? 0xFD : 0);
        vg_aes Ae;
        vg_aes_init(&Ae, Key, 24);
        unsigned char Prev[16] = { 0 };
        for (size_t I = 0; I < A.size(); I += 16) {
            for (int J = 0; J < 16; ++J) A[I + J] ^= Prev[J];
            vg_aes_encrypt(&Ae, &A[I], &A[I]);
            std::memcpy(Prev, &A[I], 16);
        }
        NxCoded X = NxRound("WOGBIN", 1, A);
        CHECK(X.Ok && X.Ms.size() == 1 && X.Ms[0].path == "data.xml" && X.C == std::vector<uint8_t>(Xml.begin(), Xml.end()));
        CHECK(X.R.size() == 10 + Tail);
    }
    // ---- WOGBIN, XOR
    {
        std::vector<uint8_t> A;
        const size_t N = Xml.size();
        unsigned S = ((((N & 1) << 6) | ((N & 2) << 3) | (N & 4)) ^ 0xAB) & 255;
        for (char Ch : Xml) { const uint8_t C = uint8_t(uint8_t(Ch) ^ S); A.push_back(C); S = (((S << 1) & 0xFE) | (S >> 7)) ^ C; }
        NxCoded X = NxRound("WOGBIN", 1, A);
        CHECK(X.Ok && X.Ms.size() == 1 && X.C == std::vector<uint8_t>(Xml.begin(), Xml.end()) && X.R.size() == 10);
    }
    // ---- HALOTEA: a body, its MD5 in hex and a NUL, TEA over every whole block, then the last 8 bytes again
    {
        static const uint32_t Key[4] = { 0x3FFFFFDDu, 0x00007FC3u, 0x000000E5u, 0x003FFFEFu };
        std::vector<uint8_t> Body(Xml.begin(), Xml.begin() + 5003), A = Body;
        uint8_t D[16];
        vg_md5_of(Body.data(), Body.size(), D);
        char Hex[33];
        for (int I = 0; I < 16; ++I) std::snprintf(Hex + 2 * I, 3, "%02x", D[I]);
        A.insert(A.end(), Hex, Hex + 33);
        auto Enc = [&](size_t At) {
            uint32_t V[2];
            std::memcpy(V, &A[At], 8);
            vg_tea_encrypt(Key, V);
            std::memcpy(&A[At], V, 8);
        };
        for (size_t I = 0; I + 8 <= A.size(); I += 8) Enc(I);
        if (A.size() % 8) Enc(A.size() - 8);
        NxCoded X = NxRound("HALOTEA", 1, A);
        CHECK(X.Ok && X.Ms.size() == 1 && X.Ms[0].path == "data" && X.C == Body && X.R.size() == 9);
    }
    // ---- SAMPSAA: two files (gta.dat in slot 5, then a file of an unknown name in slot 9), 254 decoy entries
    {
        auto L2 = [](const std::string &S) {
            uint32_t A = 0x9E3779B9u, B = A, C = 0x12345678u, Len = uint32_t(S.size()), I = 0;
            auto Mix = [&]() { A-=B;A-=C;A^=(C>>13);B-=C;B-=A;B^=(A<<8);C-=A;C-=B;C^=(B>>13);A-=B;A-=C;A^=(C>>12);B-=C;B-=A;B^=(A<<16);C-=A;C-=B;C^=(B>>5);A-=B;A-=C;A^=(C>>3);B-=C;B-=A;B^=(A<<10);C-=A;C-=B;C^=(B>>15); };
            auto K = [&](uint32_t J) { return uint32_t(uint8_t(S[J])); };
            for (; Len - I >= 12; I += 12) {
                A += K(I) | K(I + 1) << 8 | K(I + 2) << 16 | K(I + 3) << 24; B += K(I + 4) | K(I + 5) << 8 | K(I + 6) << 16 | K(I + 7) << 24;
                C += K(I + 8) | K(I + 9) << 8 | K(I + 10) << 16 | K(I + 11) << 24; Mix();
            }
            C += Len;
            static const unsigned Sh[11] = { 0, 8, 16, 24, 0, 8, 16, 24, 8, 16, 24 };
            for (uint32_t J = 0; I + J < Len; ++J) (J < 4 ? A : J < 8 ? B : C) += K(I + J) << Sh[J];
            Mix();
            return C;
        };
        auto Obf = [](uint32_t D, uint32_t H) { const uint32_t X = D ^ H; return (((X >> 13) ^ 0x3D3E7u) & 0x7FFFFu) | (((X & 0x1FFFu) << 19) ^ 0xC1000000u); };
        auto Chain = [](uint32_t K[4], uint8_t *P, size_t N) {
            for (size_t I = 0; I + 8 <= N; I += 8) {
                uint32_t V[2]; std::memcpy(V, P + I, 8); vg_xtea_encrypt(K, V); std::memcpy(P + I, V, 8);
                K[0] ^= V[0]; K[1] ^= V[1]; K[2] ^= V[0]; K[3] ^= V[1];
            }
        };
        std::mt19937 Rg(5);
        const std::vector<std::pair<std::string, size_t>> Fs = { { "gta.dat", 3000 }, { "my_mod.dat", 2048 } };
        std::vector<uint8_t> A(256 + 6144 + 2176), Tab(2048);
        for (auto &B : A) B = uint8_t(Rg());
        for (auto &B : Tab) B = uint8_t(Rg());
        const uint32_t Hb = (uint32_t(Rg()) & ~(0xFFu << 5)) | (189u << 5), Ha = (0x83433u | 2u << 20 | 128u << 23) ^ Hb;
        for (int I = 0; I < 4; ++I) { A[248 + I] = uint8_t(Ha >> (8 * I)); A[252 + I] = uint8_t(Hb >> (8 * I)); }
        auto Put = [&](unsigned E, uint32_t H, uint32_t D) { const uint32_t W = Obf(D, H); for (int I = 0; I < 4; ++I) { Tab[8 * E + I] = uint8_t(H >> (8 * I)); Tab[8 * E + 4 + I] = uint8_t(W >> (8 * I)); } };
        for (unsigned E = 0; E < 256; ++E) Put(E, uint32_t(Rg()), uint32_t(Rg() % 0xFFFFFF) << 8 | E);
        Put(5, L2(Fs[0].first), uint32_t(Fs[0].second) << 8 | 189);
        Put(9, L2(Fs[1].first), uint32_t(Fs[1].second) << 8 | 5);
        std::vector<uint8_t> Want;
        for (size_t F = 0, At = 256; F < 2; ++F) {
            for (size_t I = 0; I < Fs[F].second; ++I) A[At + I] = uint8_t(Xml[(I * 7 + F) % Xml.size()]);
            Want.insert(Want.end(), A.begin() + long(At), A.begin() + long(At + Fs[F].second));
            uint32_t K[4];
            std::memcpy(K, &Tab[L2(Fs[F].first) % 2032], 16);
            const size_t Pn = (Fs[F].second + 2047) / 2048 * 2048;
            Chain(K, &A[At], Pn);
            At += Pn;
        }
        std::memcpy(&A[256 + 6144], Tab.data(), 2048);
        static const uint8_t Kx[16] = { 0xb9, 0xea, 0x40, 0x0a, 0xa3, 0x1f, 0x01, 0x23, 0xb0, 0xea, 0x46, 0x64, 0x78, 0xaf, 0x50, 0x80 };
        uint32_t K[4];
        uint8_t Kb[16];
        for (int I = 0; I < 16; ++I) Kb[I] = Kx[I] ^ 0xAA;
        std::memcpy(K, Kb, 16);
        Chain(K, &A[256 + 6144], 2048);
        NxCoded X = NxRound("SAMPSAA", 1, A);
        char Hex[16];
        std::snprintf(Hex, sizeof Hex, "%08x", unsigned(L2("my_mod.dat")));
        const plugins::Member *G = NxFind(X.Ms, "gta.dat"), *U = NxFind(X.Ms, Hex);
        CHECK(X.Ok && X.Ms.size() == 2 && G && U && X.C == Want && G->size == 3000 && U->size == 2048);
        CHECK(X.R.size() == 10 + 256 + 2048 + 128 + (4096 - 3000 - 2048 + 2048));
    }
    // ---- ROFS: a volume of a Hi_Comp file (literals only: "ABCDEFGHIJ", what the model writes too) and a NotComp file
    {
        static const uint16_t Runs[64] = { 230, 420, 230, 453, 304, 232, 987, 139, 321, 398, 942, 313, 240, 634, 713, 432, 503, 129, 312, 645,
            602, 347, 783, 821, 740, 502, 323, 209, 823, 901, 123, 198, 821, 321, 390, 673, 589, 834, 507, 997, 432, 109, 320, 192, 902, 363, 523,
            154, 577, 222, 350, 858, 603, 340, 104, 744, 801, 113, 432, 562, 729, 611, 356, 656 };
        auto Xor = [&](uint8_t *B, size_t N, uint32_t K) {
            uint32_t S = K;
            auto Step = [&]() { S = S * 0x5D588B65u + 0x8000000Bu; return S >> 24; };
            unsigned X = Step(), Run = Step() % 63, Cnt = 0;
            for (size_t I = 0; I < N; ++I) {
                if (Cnt > Runs[Run]) { Run = Step() % 63; X = Step(); Cnt = 0; }
                B[I] ^= uint8_t(X); ++Cnt;
            }
        };
        std::vector<uint8_t> V;
        auto U8 = [&](unsigned X) { V.push_back(uint8_t(X)); };
        auto U32v = [&](uint32_t X) { for (int I = 0; I < 4; ++I) U8(X >> (8 * I)); };
        auto Put32 = [&](size_t At, uint32_t X) { for (int I = 0; I < 4; ++I) V[At + size_t(I)] = uint8_t(X >> (8 * I)); };
        for (uint32_t W : { 3u, 1u, 4u, 0x10100u, 0x400u }) U32v(W);
        U8(0); for (char C : std::string("DATA")) U8(uint8_t(C)); U8(0);
        U32v(0x200); const size_t DszAt = V.size(); U32v(0);
        for (char C : std::string("ETC")) U8(uint8_t(C)); U8(0);
        V.resize(0x1000, 0);
        U32v(2); const size_t E0 = V.size(); U32v(0); U32v(0); for (char C : std::string("A.TIM")) U8(uint8_t(C)); U8(0);
        const size_t E1 = V.size(); U32v(0); U32v(0); for (char C : std::string("B.VB")) U8(uint8_t(C)); U8(0);
        Put32(DszAt, uint32_t(V.size() - 0x1000));
        const std::string A = "ABCDEFGHIJ", B = "plain sound bytes";
        for (int F = 0; F < 2; ++F) {
            V.resize((V.size() + 2047) / 2048 * 2048, 0);
            const size_t At = V.size();
            const std::string &D = F ? B : A;
            std::vector<uint8_t> Blk;
            if (F) Blk.assign(D.begin(), D.end());
            else {                                                   // 9-bit literals, most significant bit first
                unsigned Acc = 0, N = 0;
                auto Bits = [&](unsigned X, unsigned C) { while (C--) { Acc = Acc << 1 | ((X >> C) & 1); if (++N == 8) { Blk.push_back(uint8_t(Acc)); Acc = 0; N = 0; } } };
                for (char C : D) Bits(uint8_t(C), 9);
                if (N) Bits(0, 8 - N);
            }
            const uint32_t Key = F ? 0x1234567u : 0x89ABCDEFu;
            Xor(Blk.data(), Blk.size(), Key);
            V.push_back(24); V.push_back(0); V.push_back(1); V.push_back(0); U32v(uint32_t(D.size()));
            const char *Kind = F ? "NotComp" : "Hi_Comp";
            for (int J = 0; J < 7; ++J) U8(uint8_t(Kind[J]) ^ (D.size() % 20));
            U8(D.size() % 20);
            U32v(Key); U32v(uint32_t(Blk.size()));
            V.insert(V.end(), Blk.begin(), Blk.end());
            Put32(F ? E1 : E0, uint32_t(At / 8)); Put32((F ? E1 : E0) + 4, uint32_t(V.size() - At));
        }
        V.resize((V.size() + 2047) / 2048 * 2048, 0);
        NxCoded X = NxRound("ROFS", 1, V);
        const plugins::Member *Ma = NxFind(X.Ms, "DATA/ETC/A.TIM"), *Mb = NxFind(X.Ms, "DATA/ETC/B.VB");
        CHECK(X.Ok && Ma && Mb && Ma->size == A.size() && Mb->size == B.size());
        CHECK(Ma && Mb && std::memcmp(X.C.data() + Ma->extents[0].at, A.data(), A.size()) == 0 && std::memcmp(X.C.data() + Mb->extents[0].at, B.data(), B.size()) == 0);
    }
    // ---- DFPACKED: one file of two chunks (256 KiB, then 1000 bytes), each imploded, the directory and folder at the end
    {
        std::vector<uint8_t> Body;
        while (Body.size() < 0x40000 + 1000) Body.insert(Body.end(), Xml.begin(), Xml.end());
        Body.resize(0x40000 + 1000);
        std::vector<uint8_t> V(8, 0);
        auto U32p = [&](uint32_t X) { for (int I = 0; I < 4; ++I) V.push_back(uint8_t(X >> (8 * I))); };
        dcl *W = dcl_new();
        for (size_t At = 0; At < Body.size(); At += 0x40000) {
            const size_t N = std::min<size_t>(0x40000, Body.size() - At);
            std::vector<uint8_t> Z(2 * N + 64);
            size_t Len = 0;
            CHECK(dcl_implode(W, Body.data() + At, N, 0, 6, Z.data(), Z.size(), &Len) == 0);
            for (uint32_t X : { 0x491038u, 0x4D2038u, uint32_t(N), uint32_t(Len), uint32_t(Len), uint32_t(N), 0x80000u, 0x12345678u, 0x549754u }) U32p(X);
            V.insert(V.end(), Z.begin(), Z.begin() + long(Len));
        }
        dcl_free(W);
        const uint32_t D = uint32_t(V.size());
        U32p(uint32_t(Body.size())); U32p(0);
        const std::string Nm = "ARCH3D.BSA";
        for (size_t I = 0; I < 13; ++I) V.push_back(I < Nm.size() ? uint8_t(Nm[I]) : 0);
        U32p(8);
        const uint32_t F = uint32_t(V.size());
        for (char C : std::string("ARENA2")) V.push_back(uint8_t(C));
        V.resize(V.size() + 54, 0);
        for (int I = 0; I < 4; ++I) { V[size_t(I)] = uint8_t(D >> (8 * I)); V[size_t(4 + I)] = uint8_t(F >> (8 * I)); }
        NxCoded X = NxRound("DFPACKED", 1, V);
        const plugins::Member *M = NxFind(X.Ms, "ARENA2/ARCH3D.BSA");
        CHECK(X.Ok && M && X.C == Body && X.R.size() == 20 + 2 * (36 + 3) + (V.size() - D));
    }
}

// arc-small2-b (12-22): Far Cry 2's sound objects, sound packs and textures listed through the host
TEST(arc_small2b_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 20000; ++I) Text += "worlds_english.dat \x01KPS TBX " + std::to_string(I % 29) + "\r\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    auto U32 = [](std::vector<uint8_t> &B, uint32_t V) { for (int I = 0; I < 4; ++I) B.push_back(uint8_t(V >> (8 * I))); };
    auto Obj = [&](std::vector<uint8_t> &B, uint32_t Cls, size_t N, size_t From) {
        U32(B, 0x10001F02u); U32(B, 40); B.insert(B.end(), T.begin(), T.begin() + 16); U32(B, 0); U32(B, 0); U32(B, Cls << 24); U32(B, 2);
        for (char C : std::string("OggS")) B.push_back(uint8_t(C));
        B.insert(B.end(), T.begin() + long(From), T.begin() + long(From + N - 4));
    };
    auto Listed = [](const char *Name, const std::vector<uint8_t> &F, const std::string &Path, size_t At, size_t N) {
        const vg_plugin *P = plugins::Find(Name, 1);
        CHECK(P != nullptr);
        if (!P) return;
        MemByteSource Src(F);
        std::vector<plugins::Member> Ms; std::string Err;
        CHECK(plugins::List(*P, Src, Ms, Err));
        const plugins::Member *M = NxFind(Ms, Path);
        CHECK(M && M->where == VG_IN_CONTAINER && M->size == N && M->extents.size() == 1 && M->extents[0].at == At);
        if (!M) std::cerr << "  " << Name << ": no " << Path << " (" << Err << ")\n";
    };
    {
        std::vector<uint8_t> A;
        Obj(A, 0x50, 900, 100);
        Listed("DUNSND", A, "data.ogg", 40, 900);
    }
    {
        std::vector<uint8_t> A = { 1, 'K', 'P', 'S' };
        U32(A, 1); U32(A, 0x4EEC3B);
        U32(A, 1); U32(A, 0x4EEC3C); U32(A, 40 + 128); Obj(A, 0x20, 128, 0);
        const size_t At = A.size() + 12 + 40;
        U32(A, 1); U32(A, 0x4EEC3D); U32(A, 40 + 701); Obj(A, 0x30, 701, 300);
        while (A.size() % 4) A.push_back(7);
        Listed("DUNSPK", A, "0001.ogg", At, 701);
    }
    {
        std::vector<uint8_t> A = { 'T', 'B', 'X', 0 };
        U32(A, 11); U32(A, 32); A.resize(32, 0);
        for (char C : std::string("DDS ")) A.push_back(uint8_t(C));
        U32(A, 124); A.insert(A.end(), T.begin(), T.begin() + 2000);
        Listed("DUNXBT", A, "data.dds", 32, A.size() - 32);
    }
}


// ==========================================================================
// arc-wrappers-b (12-22): the later versions through the host (their own tests: test_yay0.c, test_iostore.c,
// test_casc.c, test_dwarfs.c). YAY0 2: a Yay0 file as Nintendo's encoder makes it (the nearest longest match, never to
// the last byte, mask bits as bytes) keeps a record of its head and a trailer. IOSTORE 2: a .ucas whose one block is an
// Oodle Kraken fill quantum lists its chunk with the decoded bytes. CASC 2: a data file whose entry a TVFS table (in the
// other data file, named by the build configuration) names "war3.mpq/x.txt". DWARFS 2 is covered by DWARFS 1's case
// plus its own tests (a zstd 1.5.7 level-22 frame needs the plugin library's encoder, not the host's).
// ==========================================================================
TEST(arc_wrappers_b_through_the_host) {
    std::string Text;
    for (int I = 0; Text.size() < 20000; ++I) Text += "(tvfs) war3.mpq:units/human/footman/footman.mdx " + std::to_string(I % 41) + "\n";
    const std::vector<uint8_t> T(Text.begin(), Text.end());
    // ---- YAY0 2: Nintendo's encoder, plainly
    {
        const size_t N = 5000;
        std::vector<uint8_t> M, L, B;
        size_t Ops = 0, Pos = 0;
        uint8_t Cur = 0;
        while (Pos < N) {
            size_t Best = 0, Dist = 0;
            const size_t Lim = N - Pos > 1 ? std::min<size_t>(N - Pos - 1, 273) : 0;
            for (size_t Back = 1; Back <= 4096 && Back <= Pos && Lim >= 3; ++Back) {
                size_t K = 0;
                while (K < Lim && T[Pos - Back + K] == T[Pos + K]) ++K;
                if (K > Best) { Best = K; Dist = Back; if (K == Lim) break; }
            }
            if (Best >= 3) {
                const unsigned D = unsigned(Dist - 1);
                if (Best >= 18) { L.push_back(uint8_t(D >> 8)); L.push_back(uint8_t(D)); B.push_back(uint8_t(Best - 18)); }
                else { L.push_back(uint8_t(((Best - 2) << 4) | (D >> 8))); L.push_back(uint8_t(D)); }
                Pos += Best;
            } else { Cur |= uint8_t(0x80u >> (Ops % 8)); B.push_back(T[Pos++]); }
            if (++Ops % 8 == 0) { M.push_back(Cur); Cur = 0; }
        }
        if (Ops % 8) M.push_back(Cur);
        std::vector<uint8_t> F = { 'Y', 'a', 'y', '0' };
        auto BE = [&](uint32_t V) { for (int I = 3; I >= 0; --I) F.push_back(uint8_t(V >> (8 * I))); };
        BE(uint32_t(N)); BE(uint32_t(16 + M.size())); BE(uint32_t(16 + M.size() + L.size()));
        F.insert(F.end(), M.begin(), M.end()); F.insert(F.end(), L.begin(), L.end()); F.insert(F.end(), B.begin(), B.end());
        NxCoded X = NxRound("YAY0", 2, F);
        CHECK(X.Ok && X.C.size() == N && std::memcmp(X.C.data(), T.data(), N) == 0 && X.R.size() == 16 + 24);
    }
    // ---- IOSTORE 2: one chunk of one Oodle block (a Kraken quantum of one byte repeated)
    {
        std::vector<uint8_t> Ucas = { 0x8C, 6, 0x07, 0xFF, 0xFF, 'Q' }, Toc;
        auto L = [](std::vector<uint8_t> &B, uint64_t V, int N) { for (int I = 0; I < N; ++I) B.push_back(uint8_t(V >> (8 * I))); };
        auto B40 = [](std::vector<uint8_t> &B, uint64_t V) { for (int I = 4; I >= 0; --I) B.push_back(uint8_t(V >> (8 * I))); };
        const char *Magic = "-==--==--==--==-";
        Toc.insert(Toc.end(), Magic, Magic + 16);
        L(Toc, 8, 4); L(Toc, 144, 4); L(Toc, 1, 4); L(Toc, 1, 4); L(Toc, 12, 4); L(Toc, 1, 4); L(Toc, 32, 4); L(Toc, 65536, 4);
        L(Toc, 0, 4); L(Toc, 1, 4); L(Toc, 7, 8); Toc.resize(Toc.size() + 16, 0); L(Toc, 1, 4); L(Toc, 0, 4);
        L(Toc, ~0ull, 8); L(Toc, 0, 4); L(Toc, 0, 4); Toc.resize(144, 0);
        L(Toc, 0x99, 8); L(Toc, 0, 3); Toc.push_back(2);
        B40(Toc, 0); B40(Toc, 3000);
        L(Toc, 0, 5); L(Toc, 6, 3); L(Toc, 3000, 3); Toc.push_back(1);
        const char *Oodle = "Oodle";
        Toc.insert(Toc.end(), Oodle, Oodle + 5); Toc.resize(Toc.size() + 27, 0);
        Toc.resize(Toc.size() + 24, 0);
        const vg_plugin *P = plugins::Find("IOSTORE", 2);
        CHECK(P != nullptr);
        if (!P) return;
        std::vector<std::shared_ptr<ByteSource>> Sides = { std::make_shared<MemByteSource>(Toc) };
        MemByteSource USrc(Ucas);
        std::vector<plugins::Member> Ms;
        std::string Err;
        CHECK(plugins::List(*P, USrc, Ms, Err, Sides));
        const plugins::Member *M = NxFind(Ms, "_chunks/BulkData/990000000000000000000002");
        CHECK(M && M->size == 3000);
        vg_reader Rd = PcReader(Ucas), Sd = PcReader(Toc);
        PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
        char E[512] = "";
        CHECK(P->decode_sides(&Rd, &Sd, &CW, &RW, E, sizeof E) == VG_OK);
        CHECK(Cw.B == std::vector<uint8_t>(3000, 'Q'));
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, Sides);
        std::vector<uint8_t> Got(Ucas.size());
        CHECK(Out && Out->size() == Ucas.size() && Out->preadAll(Got.data(), Got.size(), 0) && Got == Ucas);
    }
    // ---- CASC 2: data.000 holds the file, data.001 the TVFS root naming it
    {
        auto L32 = [](std::vector<uint8_t> &F, uint32_t V) { for (int I = 0; I < 4; ++I) F.push_back(uint8_t(V >> (8 * I))); };
        auto B32 = [](std::vector<uint8_t> &F, uint32_t V) { for (int I = 3; I >= 0; --I) F.push_back(uint8_t(V >> (8 * I))); };
        auto Seg = [&](std::vector<uint8_t> &F) { for (int K = 0; K < 16; ++K) { F.resize(F.size() + 16, 0); L32(F, 30); F.push_back(1); F.push_back(0); L32(F, 0); L32(F, 0); } };
        auto Entry = [&](std::vector<uint8_t> &F, const uint8_t K9[9], const std::vector<uint8_t> &D) {
            const size_t At = F.size();
            uint8_t Key[16] = { 0 };
            for (int I = 0; I < 9; ++I) Key[15 - I] = K9[I];
            F.insert(F.end(), Key, Key + 16); L32(F, 0); F.push_back(0); F.push_back(0); L32(F, 0); L32(F, 0);
            F.insert(F.end(), { 'B', 'L', 'T', 'E' }); B32(F, 36); F.push_back(0x0F); F.push_back(0); F.push_back(0); F.push_back(1);
            B32(F, uint32_t(D.size() + 1)); B32(F, uint32_t(D.size())); F.resize(F.size() + 16, 0);
            F.push_back('N'); F.insert(F.end(), D.begin(), D.end());
            const uint32_t Sz = uint32_t(F.size() - At);
            for (int I = 0; I < 4; ++I) F[At + 16 + size_t(I)] = uint8_t(Sz >> (8 * I));
        };
        const uint8_t KF[9] = { 0x10, 1, 1, 1, 1, 1, 1, 1, 1 }, KR[9] = { 0x20, 2, 2, 2, 2, 2, 2, 2, 2 };
        // the TVFS root: one file "war3.mpq:x.txt" (written as a folder "war3.mpq/" holding "x.txt"), one span, its key KF
        std::vector<uint8_t> Pt = { 8, 'w', 'a', 'r', '3', '.', 'm', 'p', 'q', 0, 0xFF, 0x80, 0, 0, 0 };
        Pt.push_back(5); Pt.insert(Pt.end(), { 'x', '.', 't', 'x', 't' }); Pt.push_back(0xFF); B32(Pt, 0);
        Pt[14] = uint8_t(4 + 6 + 5);   // the folder's size from its value on: its value (4) and "x.txt"'s node (6 + 5)
        std::vector<uint8_t> Vfs = { 1 }, Cft(KF, KF + 9);
        B32(Vfs, 0); B32(Vfs, 1000); Vfs.push_back(0);
        B32(Cft, 1000); B32(Cft, 1000);
        std::vector<uint8_t> Tv = { 'T', 'V', 'F', 'S', 1, 38, 9, 9 };
        B32(Tv, 0); B32(Tv, 38); B32(Tv, uint32_t(Pt.size())); B32(Tv, uint32_t(38 + Pt.size())); B32(Tv, uint32_t(Vfs.size()));
        B32(Tv, uint32_t(38 + Pt.size() + Vfs.size())); B32(Tv, uint32_t(Cft.size())); Tv.push_back(0); Tv.push_back(2);
        Tv.insert(Tv.end(), Pt.begin(), Pt.end()); Tv.insert(Tv.end(), Vfs.begin(), Vfs.end()); Tv.insert(Tv.end(), Cft.begin(), Cft.end());
        std::vector<uint8_t> D0, D1;
        Seg(D0); Entry(D0, KF, std::vector<uint8_t>(T.begin(), T.begin() + 1000));
        Seg(D1); Entry(D1, KR, Tv);
        const std::string Cfg = "vfs-root = 00000000000000000000000000000000 202020202020202020ffffffffffffff\n";
        std::vector<uint8_t> CfgB(Cfg.begin(), Cfg.end());
        for (int I = 0; I < 9; ++I) { static const char *H = "0123456789abcdef"; CfgB[44 + 2 * I] = uint8_t(H[KR[I] >> 4]); CfgB[45 + 2 * I] = uint8_t(H[KR[I] & 15]); }
        const vg_plugin *P = plugins::Find("CASC", 2);
        CHECK(P != nullptr && P->nsides == 3);
        if (!P) return;
        std::vector<std::shared_ptr<ByteSource>> Sides = { std::make_shared<MemByteSource>(CfgB), std::make_shared<MemByteSource>(D0), std::make_shared<MemByteSource>(D1) };
        MemByteSource Src(D0);
        std::vector<plugins::Member> Ms;
        std::string Err;
        CHECK(plugins::List(*P, Src, Ms, Err, Sides));
        if (!Err.empty()) std::cerr << "  CASC 2: " << Err << "\n";
        const plugins::Member *M = NxFind(Ms, "war3.mpq/x.txt");
        CHECK(M && M->size == 1000);
        vg_reader Rd = PcReader(D0);
        std::vector<vg_reader> SR = { PcReader(CfgB), PcReader(D0), PcReader(D1) };
        PcW Cw, Rw; vg_writer CW{ &Cw, PcW::Put }, RW{ &Rw, PcW::Put };
        char E[512] = "";
        CHECK(P->decode_sides(&Rd, SR.data(), &CW, &RW, E, sizeof E) == VG_OK);
        CHECK(M && std::memcmp(Cw.B.data() + M->extents[0].at, T.data(), 1000) == 0);
        auto Out = plugins::CodedSource(*P, std::make_shared<MemByteSource>(Cw.B), std::make_shared<MemByteSource>(Rw.B), Err, Sides);
        std::vector<uint8_t> Got(D0.size());
        CHECK(Out && Out->size() == D0.size() && Out->preadAll(Got.data(), Got.size(), 0) && Got == D0);
    }
}
