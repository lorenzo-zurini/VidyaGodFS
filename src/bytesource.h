#ifndef VIDYAGODFS_BYTESOURCE_H
#define VIDYAGODFS_BYTESOURCE_H

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cerrno>
#include <string>
#include <vector>
#include <memory>
#include <sys/types.h>
#include "hostio.h"    // host fd I/O behind the backend-neutral shim (Pread/Close)

// MmapByteSource backing: raw mmap on POSIX, read-into-memory via ifstream on Windows.
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#else
#include <fstream>
#endif

// ---------------------------------------------------------------------------
// ByteSource — a random-access, read-only, thread-safe byte stream. This is the ONE abstraction the zip
// layer reads through, so a zip archive's bytes can come from a plain file (FdByteSource), an in-memory
// buffer (MemByteSource), or — the point of all this — a binary delta over ANOTHER ByteSource
// (DeltaByteSource, in vgdelta.h). Nothing is ever materialized: pread computes where to read from.
// pread has no shared cursor, so concurrent reads on one source are safe.
// ---------------------------------------------------------------------------
struct ByteSource {
    virtual ~ByteSource() = default;

    // Reads up to n bytes at absolute offset off into buf. Returns bytes read (>=0, short only at/near EOF)
    // or -errno. Implementations must be safe to call concurrently.
    virtual ssize_t pread(void *buf, size_t n, uint64_t off) = 0;
    virtual uint64_t size() const = 0;
    // Asks for [off, off+n) to be on its way, without waiting: a source over a disk queues every range those bytes
    // need at once, so the reads that follow find them read or arriving. A disk that seeks serves the queue in one
    // sweep; read one after another, each waits for its own seek (a delta's view of a file is hundreds of short runs
    // all over its base — measured ten times faster queued). The default does nothing.
    virtual void prefetch(uint64_t off, uint64_t n) { (void)off; (void)n; }
    // Whether its bytes lie in runs all over what it reads from (a delta's view), not in one run as stored.
    virtual bool scattered() const { return false; }
    // How [off, off+len) of these bytes is made, appended to Out as canonical text: two ranges described alike are the
    // same bytes, made the same way (a file a delta chain leaves alone is described alike from version to version, so
    // what hashes it once need not read it again). False: this source cannot say (bytes in memory, a decoder's): read
    // them. Within one process: a file is named by its device and inode.
    virtual bool describe(uint64_t off, uint64_t len, std::string &Out) const { (void)off; (void)len; (void)Out; return false; }
    // Gives back the memory it holds only to be quick (a delta's flat map, mapped from its scratch file: the pages a
    // read touched): it reads the same afterwards, paging in again what a read needs. Safe while others read. A mount
    // of a long chain calls it on a version nothing reads now. The default holds nothing of the kind.
    virtual void release() {}

    // Reads EXACTLY n bytes across any short reads; false on EOF/error. Convenience for header/CD parsers.
    bool preadAll(void *buf, size_t n, uint64_t off) {
        uint8_t *p = static_cast<uint8_t *>(buf);
        size_t done = 0;
        while (done < n) {
            ssize_t r = pread(p + done, n - done, off + done);
            if (r <= 0) return false;
            done += static_cast<size_t>(r);
        }
        return true;
    }
};

// Wraps an O_RDONLY fd (borrowed by default, owned when own=true). ::pread has no shared offset → thread-safe.
struct FdByteSource : ByteSource {
    int      fd  = -1;
    bool     own = false;
    uint64_t sz  = 0;
    FdByteSource(int f, uint64_t s, bool owns = false) : fd(f), own(owns), sz(s) {}
    ~FdByteSource() override { if (own && fd >= 0) HostIO::Close(fd); }
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        return HostIO::Pread(fd, buf, n, off);   // returns bytes read (>=0) or -errno
    }
    void prefetch(uint64_t off, uint64_t n) override {
        if (off < sz && n) HostIO::Prefetch(fd, off, n < sz - off ? n : sz - off);
    }
    uint64_t size() const override { return sz; }
    bool describe(uint64_t off, uint64_t len, std::string &Out) const override {
#ifndef _WIN32
        struct stat st{};
        if (fd < 0 || ::fstat(fd, &st) != 0 || off > sz || len > sz - off) return false;
        Out += "F" + std::to_string((uint64_t)st.st_dev) + ":" + std::to_string((uint64_t)st.st_ino) + "@" + std::to_string(off) + "+" + std::to_string(len) + ";";
        return true;
#else
        (void)off; (void)len; (void)Out; return false;
#endif
    }
};

// Wraps an owned in-memory buffer (authoring byte-verification + tests).
struct MemByteSource : ByteSource {
    std::vector<uint8_t> data;
    explicit MemByteSource(std::vector<uint8_t> d) : data(std::move(d)) {}
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        if (off >= data.size()) return 0;
        size_t avail = data.size() - static_cast<size_t>(off);
        size_t want  = n < avail ? n : avail;
        std::memcpy(buf, data.data() + off, want);
        return static_cast<ssize_t>(want);
    }
    uint64_t size() const override { return data.size(); }
};

// ---------------------------------------------------------------------------
// ConcatByteSource — stitches N ByteSources into ONE contiguous address space, back to back in a fixed order.
// This is what makes a MULTI-BASE delta possible with NO format change: a .vgdelta's COPY offsets index into
// this concatenation, so one delta can pull identical runs from wine ‖ dxvk ‖ prev-prefix ‖ … The parts are
// themselves ByteSources (often DeltaByteSources reconstructing their own chains) — nothing is materialized;
// pread dispatches to the part covering an offset and splits reads that straddle a boundary. Order + each
// part's bytes must match what generation concatenated (deterministic reconstruction guarantees this).
// ---------------------------------------------------------------------------
// A whole file mapped read-only (POSIX mmap, MADV_SEQUENTIAL; Windows falls back to reading it into
// memory — conversions there are small). Exposes the flat pointer (`p`/`n`) for callers that need
// contiguous access (GenerateDelta's matcher, the convert tool's memcmp verify) while still being a
// ByteSource for everything else. Replaces the app's former local `MapSrc`.
struct MmapByteSource : ByteSource {
    const uint8_t *p = nullptr;
    uint64_t       n = 0;
#ifndef _WIN32
    int   fd = -1;
    void *m  = nullptr;
    uint64_t dev = 0, ino = 0;                  // (its file, for describe; 0 0: not mapped from a file)
    bool describe(uint64_t off, uint64_t len, std::string &Out) const override {
        if (!ino || off > n || len > n - off) return false;
        Out += "F" + std::to_string(dev) + ":" + std::to_string(ino) + "@" + std::to_string(off) + "+" + std::to_string(len) + ";";
        return true;
    }
    bool Map(const std::string &path) {
        fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return false;
        struct stat st{};
        if (::fstat(fd, &st) != 0 || st.st_size <= 0) return false;
        n = (uint64_t)st.st_size; dev = (uint64_t)st.st_dev; ino = (uint64_t)st.st_ino;
        m = ::mmap(nullptr, (size_t)n, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) { m = nullptr; return false; }
        ::madvise(m, (size_t)n, MADV_SEQUENTIAL);
        p = (const uint8_t *)m;
        return true;
    }
    ~MmapByteSource() override { if (m) ::munmap(m, (size_t)n); if (fd >= 0) ::close(fd); }
#else
    std::vector<uint8_t> d;
    bool Map(const std::string &path) {
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        f.seekg(0, std::ios::end);
        std::streamoff sz = f.tellg();
        if (sz < 0) return false;
        d.resize((size_t)sz);
        f.seekg(0, std::ios::beg);
        f.read((char *)d.data(), sz);
        if ((std::streamoff)f.gcount() != sz) return false;
        p = d.data(); n = (uint64_t)sz;
        return true;
    }
#endif
    ssize_t pread(void *b, size_t k, uint64_t o) override {
        if (o >= n) return 0;
        uint64_t a = n - o; size_t w = k < a ? k : a;
        std::memcpy(b, p + o, w);
        return (ssize_t)w;
    }
    uint64_t size() const override { return n; }
};

// SliceByteSource — bytes [off, off+len) of another source, read from 0: one extent of a file a VIEW lists (ISA 10).
struct SliceByteSource : ByteSource {
    std::shared_ptr<ByteSource> src;
    uint64_t off = 0, len = 0;
    SliceByteSource(std::shared_ptr<ByteSource> s, uint64_t o, uint64_t n) : src(std::move(s)), off(o), len(n) {}
    ssize_t pread(void *buf, size_t n, uint64_t o) override {
        if (o >= len) return 0;
        const uint64_t avail = len - o;
        return src->pread(buf, n < avail ? n : static_cast<size_t>(avail), off + o);
    }
    void prefetch(uint64_t o, uint64_t n) override { if (o < len) src->prefetch(off + o, n < len - o ? n : len - o); }
    uint64_t size() const override { return len; }
    bool describe(uint64_t o, uint64_t n, std::string &Out) const override {
        if (o > len || n > len - o) return false;
        return src->describe(off + o, n, Out);
    }
};

struct ConcatByteSource : ByteSource {
    struct Part { std::shared_ptr<ByteSource> src; uint64_t start; uint64_t len; };
    std::vector<Part> parts;
    uint64_t total = 0;
    explicit ConcatByteSource(const std::vector<std::shared_ptr<ByteSource>> &sources) {
        for (const auto &s : sources) {
            const uint64_t len = s ? s->size() : 0;
            parts.push_back({s, total, len});
            total += len;
        }
    }
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        if (off >= total) return 0;
        uint8_t *p = static_cast<uint8_t *>(buf);
        size_t done = 0;
        while (done < n && off + done < total) {
            const uint64_t pos = off + done;
            // locate the part covering `pos` (binary search over start offsets; parts are ordered + contiguous)
            size_t lo = 0, hi = parts.size();
            while (lo + 1 < hi) { size_t mid = (lo + hi) / 2; if (parts[mid].start <= pos) lo = mid; else hi = mid; }
            const Part &pt = parts[lo];
            if (pt.len == 0 || pos >= pt.start + pt.len) break;   // gap/empty part → stop (short read)
            const uint64_t local = pos - pt.start;
            size_t want = n - done;
            const uint64_t avail = pt.len - local;
            if (want > avail) want = static_cast<size_t>(avail);
            const ssize_t r = pt.src->pread(p + done, want, local);
            if (r <= 0) return done > 0 ? static_cast<ssize_t>(done) : r;
            done += static_cast<size_t>(r);
        }
        return static_cast<ssize_t>(done);
    }
    bool scattered() const override {
        for (const Part &pt : parts) if (pt.src && pt.src->scattered()) return true;
        return false;
    }
    bool describe(uint64_t off, uint64_t n, std::string &Out) const override {
        if (off > total || n > total - off) return false;
        const uint64_t end = off + n;
        for (const Part &pt : parts)
            if (pt.len && pt.start < end && off < pt.start + pt.len) {
                if (!pt.src) return false;
                const uint64_t a = off > pt.start ? off - pt.start : 0;
                const uint64_t b = end < pt.start + pt.len ? end - pt.start : pt.len;
                if (!pt.src->describe(a, b - a, Out)) return false;
            }
        return true;
    }
    void prefetch(uint64_t off, uint64_t n) override {
        const uint64_t end = off + n < off || off + n > total ? total : off + n;
        for (const Part &pt : parts)
            if (pt.src && pt.len && pt.start < end && off < pt.start + pt.len) {
                const uint64_t a = off > pt.start ? off - pt.start : 0;
                const uint64_t b = end < pt.start + pt.len ? end - pt.start : pt.len;
                pt.src->prefetch(a, b - a);
            }
    }
    uint64_t size() const override { return total; }
};

#endif // VIDYAGODFS_BYTESOURCE_H
