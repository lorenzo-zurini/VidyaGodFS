// pluginsource.cpp - see pluginsource.h.
#include "pluginsource.h"
#include "vgdelta.h"
#include "vgdeltaplugin.h"

#include <list>
#include <mutex>

namespace plugins {
int MaxOpenEncoders = 32;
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

// A coded container, made range by range by one encoder (its calls one at a time). Its encoder is open only while it
// is read: opened at its first read, let go once a read reaches the end, and at most MaxOpenEncoders are open at once
// across every coded source (opening one more lets go of the one read least recently that is not being read now). A
// store keeps one source per CID for its life: TotK's validate, 12-08, held some 26,700 zstd encoders (1 MB each) and
// 24,000 segment cursors open at once, 34 GB. The bytes are the encoder's either way: a later read starts it over, as
// reading backwards does.
struct Coded;
struct OpenEncoders {
    std::mutex mu;
    std::list<Coded *> lru;                              // most recently read first
    static OpenEncoders &Get() { static OpenEncoders O; return O; }
};
struct Coded : ByteSource {
    const vg_plugin *P = nullptr;
    std::shared_ptr<ByteSource> content, record;
    std::vector<std::shared_ptr<ByteSource>> sides;
    std::vector<vg_reader> rs;
    vg_reader rc{}, rr{};
    void *enc = nullptr;
    uint64_t n = 0;
    std::mutex mu;
    bool listed = false;
    std::list<Coded *>::iterator at;
    ~Coded() override { std::lock_guard<std::mutex> G(mu); let_go(); }
    void *open(char *E, size_t En) {
        return P->nsides ? P->encoder_open_sides(&rc, &rr, rs.data(), E, En) : P->encoder_open(&rc, &rr, E, En);
    }
    void let_go() {                                     // (its mu held)
        if (enc) { P->encoder_close(enc); enc = nullptr; }
        auto &O = OpenEncoders::Get();
        std::lock_guard<std::mutex> G(O.mu);
        if (listed) { O.lru.erase(at); listed = false; }
    }
    void used() {                                       // (its mu held, its encoder open): first in line, others let go past the cap
        auto &O = OpenEncoders::Get();
        std::lock_guard<std::mutex> G(O.mu);            // (held throughout: a source listed cannot finish its destructor meanwhile)
        if (listed) O.lru.splice(O.lru.begin(), O.lru, at);
        else { O.lru.push_front(this); at = O.lru.begin(); listed = true; }
        const size_t Cap = static_cast<size_t>(std::max(1, MaxOpenEncoders));
        for (auto It = O.lru.end(); O.lru.size() > Cap && It != O.lru.begin();)
        {
            --It;
            Coded *X = *It;
            if (X == this) continue;
            std::unique_lock<std::mutex> L(X->mu, std::try_to_lock);   // (one being read now, or going, keeps its place)
            if (!L.owns_lock()) continue;
            if (X->enc) { X->P->encoder_close(X->enc); X->enc = nullptr; }
            X->listed = false;
            It = O.lru.erase(It);
        }
    }
    ssize_t pread(void *Buf, size_t N, uint64_t Off) override {
        if (Off >= n) return 0;
        const size_t K = static_cast<size_t>(std::min<uint64_t>(N, n - Off));
        char Err[256] = {};
        std::lock_guard<std::mutex> G(mu);
        if (!enc && !(enc = open(Err, sizeof Err))) return -1;
        used();
        if (P->encode(enc, Off, Buf, K, Err, sizeof Err) != VG_OK) return -1;
        if (Off + K == n) let_go();
        return static_cast<ssize_t>(K);
    }
    uint64_t size() const override { return n; }
};

} // namespace

const vg_plugin *Find(const std::string &Name, uint32_t Version) { return vg_plugin_find(Name.c_str(), Version); }

const vg_plugin *Provider(const std::string &Capability)
{
    const size_t S = Capability.find('/');
    if (S == std::string::npos || S == 0 || S + 1 >= Capability.size() || Capability.size() - S - 1 > 9) return nullptr;
    uint32_t L = 0;
    for (size_t I = S + 1; I < Capability.size(); ++I) { if (Capability[I] < '0' || Capability[I] > '9') return nullptr; L = L * 10 + static_cast<uint32_t>(Capability[I] - '0'); }
    const vg_plugin *P = vg_plugin_find(Capability.substr(0, S).c_str(), L);
    return P && P->encode ? P : nullptr;
}

std::string CapabilityOf(const vg_plugin &P) { return std::string(P.name) + "/" + std::to_string(P.version); }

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
    if (vgdelta::IsPlugin(P))
    {   //a kept gen 9 delta: gen 9's applier over its base, read at random by any thread; over a base that is another
        //delta's output it composes the two into one flat map (a chain of hundreds of builds reads as one delta)
        if (!Content || !Record) { Err = "VGDELTA: no content or record"; return nullptr; }
        std::string E;
        auto D = vgdelta::DeltaByteSource::Create(std::move(Record), std::move(Content), E);
        if (!D) { Err = "VGDELTA: " + (E.empty() ? std::string("the record is no .vgdelta") : E); return nullptr; }
        return D;
    }
    auto S = std::make_shared<Coded>();
    S->P = &P; S->content = std::move(Content); S->record = std::move(Record); S->sides = std::move(Sides);
    S->rc = Reader(*S->content); S->rr = Reader(*S->record);
    for (const auto &X : S->sides) S->rs.push_back(Reader(*X));
    char E[512] = {};
    S->n = WithSides ? P.encoded_size_sides(&S->rc, &S->rr, S->rs.data(), E, sizeof E) : P.encoded_size(&S->rc, &S->rr, E, sizeof E);
    if (S->n == UINT64_MAX) { Err = std::string(P.name) + ": " + (E[0] ? E : "its record does not read"); return nullptr; }
    void *X = S->open(E, sizeof E);                     // (opened once to check its record, then let go: opened again when read)
    if (!X) { Err = std::string(P.name) + ": " + (E[0] ? E : "its record does not read"); return nullptr; }
    P.encoder_close(X);
    return S;
}

} // namespace plugins
