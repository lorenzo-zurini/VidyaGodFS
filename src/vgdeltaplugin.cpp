// vgdeltaplugin.cpp - VGDELTA 1: a gen 9 opaque delta (.vgdelta) kept as it is, as a coded format of generation 10.
//
// USER 2026-12-16: what the migration has not decoded yet stays an opaque delta, decoded at the golden pass. Such a
// delta rebuilds a whole build (its zip, or one raw file) over its base, so in a tree it is a coded line: CONTENT is its
// base by CID (several bases are one base, joined in order, as gen 9 reads them), RECORD is the .vgdelta file as it is,
// and the container it makes is what gen 9's applier (vgdelta.h) makes of them: the same code, so bit for bit by
// construction. A chain (a delta over a delta) is a coded line over another's output by CID; the host makes a VGDELTA
// line's bytes with DeltaByteSource itself (pluginsource.cpp), so a chain composes into one flat map as gen 9's mount
// composed it, however deep. These functions are the same applier behind the plugin ABI, for every other caller.
//
// Made only: it recognises nothing (no container is "a delta"), lists nothing (what a delta makes is listed by its own
// format: an open line over its output) and decodes nothing (a delta is made from two builds, never from one).
#include "vgdeltaplugin.h"
#include "vgdelta.h"

#include <algorithm>
#include <cstdio>
#include <memory>
#include <string>

namespace {

// A plugin reader as the applier's byte source (the host's reader: safe from any thread)
struct ReaderSource : ByteSource {
    vg_reader R;
    explicit ReaderSource(const vg_reader &X) : R(X) {}
    ssize_t pread(void *Buf, size_t N, uint64_t Off) override
    {
        if (Off >= R.size) return 0;
        N = static_cast<size_t>(std::min<uint64_t>(N, R.size - Off));
        if (N && R.read(R.ctx, Off, Buf, N) != VG_OK) return -1;
        return static_cast<ssize_t>(N);
    }
    uint64_t size() const override { return R.size; }
};

void Say(char *Err, size_t ErrLen, const std::string &S)
{
    if (Err && ErrLen) std::snprintf(Err, ErrLen, "%s", S.c_str());
}

std::shared_ptr<vgdelta::DeltaByteSource> Make(const vg_reader *Content, const vg_reader *Record, char *Err, size_t ErrLen)
{
    if (!Content || !Record || !Record->read || (Content->size && !Content->read)) { Say(Err, ErrLen, "VGDELTA: no content or record"); return nullptr; }
    std::string E;
    auto D = vgdelta::DeltaByteSource::Create(std::make_shared<ReaderSource>(*Record), std::make_shared<ReaderSource>(*Content), E);
    if (!D) Say(Err, ErrLen, "VGDELTA: " + (E.empty() ? std::string("the record is no .vgdelta") : E));
    return D;
}

int Recognise(const vg_reader *) { return 0; }

int List(const vg_reader *, vg_member_fn, void *, char *Err, size_t ErrLen)
{
    Say(Err, ErrLen, "VGDELTA lists nothing: what a delta makes is listed by its own format (an open line over it)");
    return VG_ERR;
}

uint64_t EncodedSize(const vg_reader *Content, const vg_reader *Record, char *Err, size_t ErrLen)
{
    auto D = Make(Content, Record, Err, ErrLen);
    return D ? D->size() : UINT64_MAX;
}

struct Encoder { std::shared_ptr<vgdelta::DeltaByteSource> D; };

void *EncoderOpen(const vg_reader *Content, const vg_reader *Record, char *Err, size_t ErrLen)
{
    auto D = Make(Content, Record, Err, ErrLen);
    return D ? new Encoder{ std::move(D) } : nullptr;
}

int Encode(void *Enc, uint64_t At, void *Buf, size_t N, char *Err, size_t ErrLen)
{
    auto *X = static_cast<Encoder *>(Enc);
    if (!X || At > X->D->size() || N > X->D->size() - At) { Say(Err, ErrLen, "VGDELTA: a read past the end"); return VG_ERR; }
    if (N && !X->D->preadAll(Buf, N, At)) { Say(Err, ErrLen, "VGDELTA: its base or record does not read"); return VG_ERR; }
    return VG_OK;
}

void EncoderClose(void *Enc) { delete static_cast<Encoder *>(Enc); }

} // namespace

extern "C" const vg_plugin vg_plugin_vgdelta = {
    VG_PLUGIN_ABI, "VGDELTA", 1,
    "a gen 9 opaque delta kept as it is (until the golden pass): content = its base (several joined in order), record = "
    "the .vgdelta; makes what gen 9's applier makes. Made only: recognises, lists and decodes nothing",
    Recognise, List, nullptr, EncodedSize, EncoderOpen, Encode, EncoderClose,
    0, nullptr, nullptr, nullptr, nullptr,   /* no side inputs */
    nullptr   /* record_kept: a gen 9 opaque delta, not counted (the builder keeps its own rule) */
};

namespace vgdelta {
bool IsPlugin(const vg_plugin &P) { return &P == &vg_plugin_vgdelta; }
}
