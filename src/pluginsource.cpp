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
    std::vector<std::shared_ptr<ByteSource>> sides;
    std::vector<vg_reader> rs;
    vg_reader rc{}, rr{};
    void *enc = nullptr;
    uint64_t n = 0;
    std::mutex mu;
    ~Coded() override { if (enc) P->encoder_close(enc); }
    void *open(char *E, size_t En) {
        return P->nsides ? P->encoder_open_sides(&rc, &rr, rs.data(), E, En) : P->encoder_open(&rc, &rr, E, En);
    }
    //The encoder is let go once a read reaches the end, and opened again only if the source is read again: a source kept
    //(a store keeps one per CID for its life) holds no encoder state. TotK's validate, 12-08: thousands of zstd rebuilds
    //checked one after another, each keeping its btultra2 window and match tables, grew past 12 GB. The bytes are the
    //encoder's either way (a later read starts it over, as reading backwards does).
    ssize_t pread(void *Buf, size_t N, uint64_t Off) override {
        if (Off >= n) return 0;
        const size_t K = static_cast<size_t>(std::min<uint64_t>(N, n - Off));
        char Err[256] = {};
        std::lock_guard<std::mutex> G(mu);
        if (!enc && !(enc = open(Err, sizeof Err))) return -1;
        if (P->encode(enc, Off, Buf, K, Err, sizeof Err) != VG_OK) return -1;
        if (Off + K == n) { P->encoder_close(enc); enc = nullptr; }
        return static_cast<ssize_t>(K);
    }
    uint64_t size() const override { return n; }
};

} // namespace

const vg_plugin *Find(const std::string &Name, uint32_t Version) { return vg_plugin_find(Name.c_str(), Version); }

bool List(const vg_plugin &P, ByteSource &Container, std::vector<Member> &Out, std::string &Err, const std::vector<std::shared_ptr<ByteSource>> &Sides)
{
    if (P.abi != VG_PLUGIN_ABI) { Err = "the plugin " + std::string(P.name) + " is of another ABI"; return false; }
    if (Sides.size() != P.nsides) { Err = std::string(P.name) + " reads " + std::to_string(P.nsides) + " side input(s), " + std::to_string(Sides.size()) + " given"; return false; }
    const vg_reader R = Reader(Container);
    std::vector<vg_reader> Rs; for (const auto &S : Sides) Rs.push_back(Reader(*S));
    Collect C{ &Out };
    char E[512] = {};
    const int Rc = P.nsides ? (P.list_sides ? P.list_sides(&R, Rs.data(), &OnMember, &C, E, sizeof E) : VG_ERR)
                            : (P.list ? P.list(&R, &OnMember, &C, E, sizeof E) : VG_ERR);
    if (Rc != VG_OK) { Err = std::string(P.name) + ": " + (E[0] ? E : "refused"); return false; }
    return true;
}

std::shared_ptr<ByteSource> CodedSource(const vg_plugin &P, std::shared_ptr<ByteSource> Content, std::shared_ptr<ByteSource> Record, std::string &Err,
                                        std::vector<std::shared_ptr<ByteSource>> Sides)
{
    const bool WithSides = P.nsides > 0;
    if (P.abi != VG_PLUGIN_ABI || !P.encode || !P.encoder_close
        || (WithSides ? !P.encoder_open_sides || !P.encoded_size_sides : !P.encoder_open || !P.encoded_size))
    { Err = "the plugin " + std::string(P.name) + " codes nothing"; return nullptr; }
    if (Sides.size() != P.nsides) { Err = std::string(P.name) + " reads " + std::to_string(P.nsides) + " side input(s), " + std::to_string(Sides.size()) + " given"; return nullptr; }
    auto S = std::make_shared<Coded>();
    S->P = &P; S->content = std::move(Content); S->record = std::move(Record); S->sides = std::move(Sides);
    S->rc = Reader(*S->content); S->rr = Reader(*S->record);
    for (const auto &X : S->sides) S->rs.push_back(Reader(*X));
    char E[512] = {};
    S->n = WithSides ? P.encoded_size_sides(&S->rc, &S->rr, S->rs.data(), E, sizeof E) : P.encoded_size(&S->rc, &S->rr, E, sizeof E);
    if (S->n == UINT64_MAX) { Err = std::string(P.name) + ": " + (E[0] ? E : "its record does not read"); return nullptr; }
    S->enc = S->open(E, sizeof E);
    if (!S->enc) { Err = std::string(P.name) + ": " + (E[0] ? E : "its record does not read"); return nullptr; }
    return S;
}

} // namespace plugins
