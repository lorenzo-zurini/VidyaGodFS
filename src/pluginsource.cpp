// pluginsource.cpp - see pluginsource.h.
#include "pluginsource.h"

#include <mutex>

namespace plugins {
namespace {

int ReadAt(void *Ctx, uint64_t At, void *Buf, size_t N)
{
    auto *S = static_cast<ByteSource *>(Ctx);
    return At <= S->size() && N <= S->size() - At && S->preadAll(Buf, N, At) ? VG_OK : VG_ERR;
}

vg_reader Reader(ByteSource &S) { return vg_reader{ &S, S.size(), &ReadAt }; }

struct Collect { std::vector<Member> *Out; };
int OnMember(void *User, const vg_member *M)
{
    auto *C = static_cast<Collect *>(User);
    if (C->Out->size() >= VG_MAX_MEMBERS) return VG_STOP;
    Member X;
    X.path = M->path ? M->path : "";
    X.link = M->link ? M->link : "";
    X.size = M->size; X.kind = M->kind; X.where = M->where;
    if (M->nextents && M->extents) X.extents.assign(M->extents, M->extents + M->nextents);
    C->Out->push_back(std::move(X));
    return VG_OK;
}

// A coded container, made range by range by one encoder (its calls one at a time)
struct Coded : ByteSource {
    const vg_plugin *P = nullptr;
    std::shared_ptr<ByteSource> content, record;
    vg_reader rc{}, rr{};
    void *enc = nullptr;
    uint64_t n = 0;
    std::mutex mu;
    ~Coded() override { if (enc) P->encoder_close(enc); }
    ssize_t pread(void *Buf, size_t N, uint64_t Off) override {
        if (Off >= n) return 0;
        const size_t K = static_cast<size_t>(std::min<uint64_t>(N, n - Off));
        char Err[256] = {};
        std::lock_guard<std::mutex> G(mu);
        return P->encode(enc, Off, Buf, K, Err, sizeof Err) == VG_OK ? static_cast<ssize_t>(K) : -1;
    }
    uint64_t size() const override { return n; }
};

} // namespace

const vg_plugin *Find(const std::string &Name, uint32_t Version) { return vg_plugin_find(Name.c_str(), Version); }

bool List(const vg_plugin &P, ByteSource &Container, std::vector<Member> &Out, std::string &Err)
{
    if (P.abi != VG_PLUGIN_ABI || !P.list) { Err = "the plugin " + std::string(P.name) + " lists nothing"; return false; }
    const vg_reader R = Reader(Container);
    Collect C{ &Out };
    char E[512] = {};
    if (P.list(&R, &OnMember, &C, E, sizeof E) != VG_OK) { Err = std::string(P.name) + ": " + (E[0] ? E : "refused"); return false; }
    return true;
}

std::shared_ptr<ByteSource> CodedSource(const vg_plugin &P, std::shared_ptr<ByteSource> Content, std::shared_ptr<ByteSource> Record, std::string &Err)
{
    if (P.abi != VG_PLUGIN_ABI || !P.encoder_open || !P.encode || !P.encoder_close || !P.encoded_size)
    { Err = "the plugin " + std::string(P.name) + " codes nothing"; return nullptr; }
    auto S = std::make_shared<Coded>();
    S->P = &P; S->content = std::move(Content); S->record = std::move(Record);
    S->rc = Reader(*S->content); S->rr = Reader(*S->record);
    char E[512] = {};
    S->n = P.encoded_size(&S->rc, &S->rr, E, sizeof E);
    if (S->n == UINT64_MAX) { Err = std::string(P.name) + ": " + (E[0] ? E : "its record does not read"); return nullptr; }
    S->enc = P.encoder_open(&S->rc, &S->rr, E, sizeof E);
    if (!S->enc) { Err = std::string(P.name) + ": " + (E[0] ? E : "its record does not read"); return nullptr; }
    return S;
}

} // namespace plugins
