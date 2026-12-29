#include "treeplan.h"
#include "vgdelta.h"
#include "coding.h"
#include "hostio.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <fcntl.h>
#include <set>
#include <unordered_map>
#include <unordered_set>

bool Within(const std::string &vrel, const std::string &root)
{
    return root.empty() || vrel == root || vrel.rfind(root + "/", 0) == 0;
}

//A layer whose bytes a delta can be built over (named by its CID): a zip's file, a delta's rebuilt archive, a single
//file's own bytes (a disc image).
static bool CarriesBytes(const LayerSpec &L) { return L.type == LayerType::Zip || L.type == LayerType::Delta || L.type == LayerType::File || L.type == LayerType::Coded; }
//A layer rebuilt over the bytes its `bases` name: a delta over its base, a coded stream over its content.
static bool Rebuilt(const LayerSpec &L) { return L.type == LayerType::Delta || L.type == LayerType::Coded || L.type == LayerType::View || L.type == LayerType::Tree; }
//A layer of FILES a tree reads from by path (a view's, a tree's): never bytes a delta, a coded stream or a view reads.
static bool CarriesFiles(const LayerSpec &L) { return L.type == LayerType::View || L.type == LayerType::Tree; }
static std::string Name(const LayerSpec &L)
{
    const size_t S = L.source.find_last_of("/\\");
    return S == std::string::npos ? L.source : L.source.substr(S + 1);
}

class RemovalIndex
{
public:
    RemovalIndex(const std::vector<Removal> &Rs, bool Fold) : fold(Fold)
    {
        for (const Removal &R : Rs)
        {
            if (R.from >= R.to) continue;
            at[Key(R.path)].emplace_back(R.from, R.to);
            maxTo = std::max(maxTo, R.to);
        }
    }
    std::string Key(const std::string &V) const
    {
        if (!fold) return V;
        std::string K = V;
        for (char &C : K) C = static_cast<char>(std::tolower(static_cast<unsigned char>(C)));
        return K;
    }
    bool fold;
    size_t maxTo = 0;
    std::unordered_map<std::string, std::vector<std::pair<size_t, size_t>>> at;   // path (key) -> the layers [from, to) it hides
};

bool RemovalHides(const RemovalIndex &X, size_t Layer, const std::string &vrel)
{
    if (Layer >= X.maxTo) return false;
    //the intervals over a folder (every removal at it or above it), and over the path itself (its folder's and its own):
    //remembered per thread, so the layers asked of one path, or the names of one folder, are not looked up again
    struct Memo { const RemovalIndex *Of = nullptr; std::string Key; std::vector<std::pair<size_t, size_t>> Iv; };
    thread_local Memo Folder, Path;
    const std::string K = X.Key(vrel);
    if (Path.Of != &X || Path.Key != K)
    {
        const size_t Slash = K.rfind('/');
        const std::string Up = Slash == std::string::npos ? std::string() : K.substr(0, Slash);
        if (Folder.Of != &X || Folder.Key != Up)
        {
            Folder.Of = &X; Folder.Key = Up; Folder.Iv.clear();
            if (!Up.empty())
                for (size_t S = 0;; ++S)
                {
                    S = Up.find('/', S);
                    if (const auto It = X.at.find(S == std::string::npos ? Up : Up.substr(0, S)); It != X.at.end())
                        Folder.Iv.insert(Folder.Iv.end(), It->second.begin(), It->second.end());
                    if (S == std::string::npos) break;
                }
        }
        Path.Of = &X; Path.Key = K; Path.Iv = Folder.Iv;
        if (const auto It = X.at.find(K); It != X.at.end()) Path.Iv.insert(Path.Iv.end(), It->second.begin(), It->second.end());
    }
    for (const auto &[From, To] : Path.Iv) if (From <= Layer && Layer < To) return true;
    return false;
}

TreePlan PlanTree(const Spec &S, const std::vector<bool> &Failed)
{
    const size_t N = S.layers.size();
    TreePlan P;
    P.mounts.resize(N); P.bases.resize(N); P.sides.resize(N); P.maskedUnder.resize(N); P.whole.assign(N, false); P.broken.assign(N, false);
    std::unordered_map<std::string, size_t> Carrier;   // CID -> the first layer carrying it (one CID, one file)
    //A CID two layers carry with different bytes (the same record or delta over different bases: a per-file chain's
    //unchanged record): which file it names is not one thing, so anything built over it is refused, never given the
    //first one's bytes.
    std::unordered_set<std::string> Ambiguous;
    for (size_t I = 0; I < N; ++I)
    {
        const LayerSpec &L = S.layers[I];
        if (!L.bytesOnly)
        {
            //A file's submount ("its name:a path") places it at that path, renamed (a TAKE of a single file).
            for (const auto &M : L.submounts) P.mounts[I].push_back(M);
            if (P.mounts[I].empty()) P.mounts[I].push_back({ std::string(), L.target });
        }
        if ((CarriesBytes(L) || CarriesFiles(L)) && !L.cid.empty())
        {
            const auto [It, New] = Carrier.try_emplace(L.cid, I);
            //bytes as stored (a file, a zip) are one CID's bytes whichever type carries them; rebuilt ones (a delta, a
            //coded stream, a view, a tree) are their type's over their bases
            const auto Kind = [](const LayerSpec &X) { return X.type == LayerType::Zip ? LayerType::File : X.type; };
            if (!New && (S.layers[It->second].bases != L.bases || S.layers[It->second].sides != L.sides || Kind(S.layers[It->second]) != Kind(L))) Ambiguous.insert(L.cid);
        }
    }
    //Which deltas can rebuild: every CID on a zip, a file, or a delta that can; no ring.
    enum Mark : unsigned char { Unseen, Visiting, Done };
    std::vector<Mark> Seen(N, Unseen);
    std::function<bool(size_t)> Rebuilds = [&](size_t D) -> bool {
        if (Seen[D] == Done) return !P.broken[D];
        if (Seen[D] == Visiting) return false;
        Seen[D] = Visiting;
        std::string Why;
        if (D < Failed.size() && Failed[D]) Why = "its bytes did not rebuild over its bases";
        //a delta over NO base is its own bytes, zstd-compressed with random access (content at rest); a coded stream
        //always has its content
        if ((S.layers[D].type == LayerType::Delta ? !S.layers[D].basesNamed : S.layers[D].bases.empty() && S.layers[D].type != LayerType::Tree) && Why.empty()) Why = "it names no base";   // a tree over nothing: its own bytes
        for (const std::string &C : S.layers[D].bases)
        {
            const auto It = Carrier.find(C);
            if (It == Carrier.end()) { if (Why.empty()) Why = "it names " + C + ", which no zip, delta or file here carries"; continue; }
            if (Ambiguous.count(C)) { if (Why.empty()) Why = "it names " + C + ", which two layers here carry with different bytes (the same file over other bases)"; continue; }
            if (CarriesFiles(S.layers[It->second]) && S.layers[D].type != LayerType::Tree) { if (Why.empty()) Why = "it names " + C + ", a view or tree: files, not bytes"; continue; }
            P.bases[D].push_back(It->second);
            if (Rebuilt(S.layers[It->second]))
            {
                if (Seen[It->second] == Visiting) { if (Why.empty()) Why = "its bases name each other in a ring"; }
                else if (!Rebuilds(It->second) && Why.empty()) Why = "it names " + C + ", the delta " + Name(S.layers[It->second]) + " that cannot rebuild";
            }
        }
        if (S.layers[D].type == LayerType::Coded) for (const std::string &C : S.layers[D].sides)   // a coded stream's side inputs: bytes, as its content (a view's are names only)
        {
            const auto It = Carrier.find(C);
            if (It == Carrier.end()) { if (Why.empty()) Why = "its side input " + C + " is on no zip, delta or file here"; continue; }
            if (Ambiguous.count(C)) { if (Why.empty()) Why = "its side input " + C + " is carried by two layers here with different bytes"; continue; }
            if (CarriesFiles(S.layers[It->second])) { if (Why.empty()) Why = "its side input " + C + " is a view or tree: files, not bytes"; continue; }
            P.sides[D].push_back(It->second);
            if (Rebuilt(S.layers[It->second]))
            {
                if (Seen[It->second] == Visiting) { if (Why.empty()) Why = "its bases name each other in a ring"; }
                else if (!Rebuilds(It->second) && Why.empty()) Why = "its side input " + C + " cannot rebuild";
            }
        }
        P.broken[D] = !Why.empty();
        if (P.broken[D]) P.problems.push_back(std::string(S.layers[D].type == LayerType::Coded ? "coded stream " : S.layers[D].type == LayerType::View ? "view " : S.layers[D].type == LayerType::Tree ? "tree " : "delta ") + Name(S.layers[D]) + " (at '" + S.layers[D].target + "') cannot rebuild: " + Why);
        Seen[D] = Done;
        return !P.broken[D];
    };
    for (size_t I = 0; I < N; ++I) if (Rebuilt(S.layers[I])) Rebuilds(I);
    //Where each file is hidden, and up to which layer: a delta that rebuilds hides the files it names, beneath it, inside
    //its places — and what they were rebuilt from too, so whatever hides a file it names (from beneath that one) also
    //hides that file's own bases. Passed down the names, once per file: a chain of a thousand versions is a thousand
    //steps, not a million. Per CID: place -> the highest layer whose placements beneath it are hidden there.
    //Who names each CID as a base: deltas and trees hide what they name at their places; coded streams and views pass
    //on what hides THEM, to their bases and side inputs (a disc's containers, read through the disc image's delta, the CD sectors' coded stream and the
    //view a tree reads, are hidden under that tree's place: a file the install needs is the tree's own entry)
    std::unordered_map<std::string, std::vector<size_t>> NamedBy;   // CID -> the layers naming it as a base
    for (size_t D = 0; D < N; ++D)
        if ((S.layers[D].type == LayerType::Delta || S.layers[D].type == LayerType::Tree || S.layers[D].type == LayerType::Coded ||
             S.layers[D].type == LayerType::View) && !P.broken[D])
        {
            for (const std::string &C : S.layers[D].bases) NamedBy[C].push_back(D);
            //its side inputs too (a header, an InstallShield volume): read only to make its bytes or listing, so wherever it
            //is hidden they are (a view's sides never take its content's narrow rule)
            for (const std::string &C : S.layers[D].sides) NamedBy[C].push_back(D);
        }
    const auto Hides = [&](size_t D) { return S.layers[D].type == LayerType::Delta || S.layers[D].type == LayerType::Tree; };
    std::unordered_map<std::string, std::map<std::string, size_t>> Down;
    std::unordered_set<std::string> Passed;
    std::function<const std::map<std::string, size_t> &(const std::string &)> DownOf = [&](const std::string &C) -> const std::map<std::string, size_t> & {
        auto &Out = Down[C];
        if (!Passed.insert(C).second) return Out;          // a ring was refused above, this only terminates
        const auto Add = [&](const std::string &Place, size_t Upto) { auto &U = Out[Place]; U = std::max(U, Upto); };
        const auto It = NamedBy.find(C);
        if (It == NamedBy.end()) return Out;
        for (size_t D : It->second)
        {
            if (Hides(D)) for (const auto &M : P.mounts[D]) Add(M.second, D);
            if (!S.layers[D].cid.empty())
                for (const auto &[Place, Upto] : std::map<std::string, size_t>(DownOf(S.layers[D].cid))) Add(Place, Upto);   // whatever hides D hides D's bases
        }
        return Out;
    };
    for (size_t L = 0; L < N; ++L)
    {
        if (!(CarriesBytes(S.layers[L]) || CarriesFiles(S.layers[L])) || S.layers[L].cid.empty()) continue;
        //what names it directly, but a view: a view's own content keeps the narrow rule below (a disc placed deeper shows)
        std::map<std::string, size_t> Places;
        const auto Add = [&](const std::string &Place, size_t Upto) { auto &U = Places[Place]; U = std::max(U, Upto); };
        if (const auto It = NamedBy.find(S.layers[L].cid); It != NamedBy.end())
            for (size_t D : It->second)
            {
                if (S.layers[D].type == LayerType::View &&
                    std::find(S.layers[D].bases.begin(), S.layers[D].bases.end(), S.layers[L].cid) != S.layers[D].bases.end()) continue;   // (its content: below)
                if (Hides(D)) for (const auto &M : P.mounts[D]) Add(M.second, D);
                if (!S.layers[D].cid.empty()) for (const auto &[Place, Upto] : std::map<std::string, size_t>(DownOf(S.layers[D].cid))) Add(Place, Upto);
            }
        for (const auto &[Place, Upto] : Places)
            if (L < Upto) P.maskedUnder[L].push_back(Place);
    }
    //A view's content (a disc) is hidden where it lies directly in the view's own folder, or in the folder of whatever
    //hides the view (the tree that reads it): there it is what the view and the tree show, not a file of its own. A
    //placement deeper down or elsewhere (a recompilation reading its disc from assets/, an emulator's image) is the
    //package's own and shows.
    std::unordered_map<std::string, std::vector<size_t>> ViewsOf;   // content CID -> the views reading it
    for (size_t D = 0; D < N; ++D)
        if (S.layers[D].type == LayerType::View && !P.broken[D]) for (const std::string &C : S.layers[D].bases) ViewsOf[C].push_back(D);
    for (size_t L = 0; L < N; ++L)
    {
        const LayerSpec &CL = S.layers[L];
        if (!CarriesBytes(CL) || CL.cid.empty()) continue;
        const auto V = ViewsOf.find(CL.cid);
        if (V == ViewsOf.end()) continue;
        std::map<std::string, size_t> Places;                  // folder -> the highest layer hiding there
        for (size_t D : V->second)
        {
            for (const auto &M : P.mounts[D]) { auto &U = Places[M.second]; U = std::max(U, D); }
            if (!S.layers[D].cid.empty()) for (const auto &[Place, Upto] : std::map<std::string, size_t>(DownOf(S.layers[D].cid))) { auto &U = Places[Place]; U = std::max(U, Upto); }
        }
        for (const auto &M : P.mounts[L])
        {
            //where it lies: a file in its target folder by its own name, or at its submount's path; anything else at its place
            std::string Folder = M.second, Path = M.second;
            if (CL.type == LayerType::File)
            {
                if (M.first.empty()) Path = (M.second.empty() ? std::string() : M.second + "/") + Name(CL);
                else { const size_t S2 = M.second.find_last_of('/'); Folder = S2 == std::string::npos ? std::string() : M.second.substr(0, S2); }
            }
            const auto It = Places.find(Folder);
            if (It != Places.end() && L < It->second) P.maskedUnder[L].push_back(Path);
        }
    }
    //What a layer hides of itself (a re-provided copy: the paths later layers rewrite stay below it).
    for (size_t L = 0; L < N; ++L)
        for (const std::string &H : S.layers[L].hide) P.maskedUnder[L].push_back(H);
    if (!S.removals.empty()) P.removals = std::make_shared<const RemovalIndex>(S.removals, S.caseInsensitive);
    for (size_t L = 0; L < N; ++L)
        P.whole[L] = S.layers[L].bytesOnly
                  || ((!P.maskedUnder[L].empty() || P.removals) && std::all_of(P.mounts[L].begin(), P.mounts[L].end(), [&](const auto &M) {
                         return std::any_of(P.maskedUnder[L].begin(), P.maskedUnder[L].end(), [&](const std::string &U) { return Within(M.second, U); })
                             || (P.removals && RemovalHides(*P.removals, L, M.second)); }));
    return P;
}

LayerBytes::LayerBytes(const Spec &Sp, const TreePlan &Pl, std::vector<bool> K)
    : S(Sp), P(Pl), Keep(std::move(K)), State(Sp.layers.size(), St::None), Memo(Sp.layers.size()), Uses(Sp.layers.size(), 0)
{
    for (size_t D = 0; D < S.layers.size(); ++D)
        if (Rebuilt(S.layers[D]) && !P.broken[D])
            for (size_t B : P.bases[D]) ++Uses[B];
}

std::shared_ptr<ByteSource> LayerBytes::Get(size_t I, std::string *Err)
{
    auto Fail = [&](const std::string &Why) -> std::shared_ptr<ByteSource> {
        if (Err) *Err = Why;
        if (Rebuilt(S.layers[I])) State[I] = St::Failed; else State[I] = St::None;
        return nullptr;
    };
    if (I >= S.layers.size() || !CarriesBytes(S.layers[I])) return nullptr;
    if (State[I] == St::Built) return Memo[I];
    if (State[I] == St::Failed) return Fail("it did not rebuild");
    if (State[I] == St::Building) return Fail("its bases name each other in a ring");
    const LayerSpec &L = S.layers[I];
    if (Rebuilt(L) && P.broken[I]) return Fail("it cannot rebuild (see the plan's problems)");
    State[I] = St::Building;
    HostIO::Fd Fd = HostIO::Open(L.source, O_RDONLY);
    if (Fd < 0) return Fail("cannot open " + L.source);
    HostIO::Stat St_;
    if (HostIO::Fstat(Fd, St_) != 0) { HostIO::Close(Fd); return Fail("cannot stat " + L.source); }
    std::shared_ptr<ByteSource> Src = std::make_shared<FdByteSource>(Fd, St_.size, true);
    if (L.type == LayerType::Coded)
    {
        std::string Why;
        auto Content = Get(P.bases[I][0], &Why);
        if (!Content) return Fail("its content " + L.bases[0] + " has no bytes (" + Why + ")");
        auto Desc = std::make_shared<MemByteSource>(std::vector<uint8_t>(L.description.begin(), L.description.end()));
        std::vector<std::shared_ptr<ByteSource>> Sides;
        for (size_t K : P.sides[I])
        {
            auto V = Get(K, &Why);
            if (!V) return Fail("its side input " + S.layers[K].cid + " has no bytes (" + Why + ")");
            Sides.push_back(std::move(V));
        }
        if (L.decoded) Src = coding::DecodedByteSource::Create(Desc, Src, Content, Why, Sides);   // (its base: the stored stream)
        else Src = coding::CodedByteSource::Create(Desc, Src, Content, 0, Why, Sides);
        if (!Src) return Fail(std::string(L.decoded ? "bad decoded layer " : "bad coded stream ") + L.source + ": " + Why);
        for (size_t B : P.bases[I])                          // the stream reads its content through its own reference
        {
            if (Uses[B] == 0) continue;
            --Uses[B];
            if (Uses[B] == 0 && !(B < Keep.size() && Keep[B])) { Memo[B].reset(); State[B] = St::None; }
        }
    }
    if (L.type == LayerType::Delta)
    {
        std::vector<std::shared_ptr<ByteSource>> Parts;
        for (size_t B : P.bases[I])
        {
            std::string Why;
            auto V = Get(B, &Why);
            if (!V) return Fail("its base " + S.layers[B].cid + " has no bytes (" + Why + ")");
            Parts.push_back(std::move(V));
        }
        std::shared_ptr<ByteSource> Base = Parts.size() == 1 ? Parts[0] : std::make_shared<ConcatByteSource>(Parts);
        std::string Why;
        Src = vgdelta::DeltaByteSource::Create(Src, Base, Why, false);
        if (!Src) return Fail("bad delta " + L.source + ": " + Why);
        for (const auto &B : Parts) B->release();            // composing read its bases' maps whole: given back
        Parts.clear(); Base.reset();
        for (size_t B : P.bases[I])                          // a flattened delta needs nothing of its bases' views
        {
            if (Uses[B] == 0) continue;
            --Uses[B];
            if (Uses[B] == 0 && !(B < Keep.size() && Keep[B])) { Memo[B].reset(); State[B] = St::None; }
        }
    }
    Memo[I] = Src;
    State[I] = St::Built;
    if (OnBuilt) OnBuilt(I, Src);
    return Src;
}

namespace
{
std::string Lower(std::string S) { for (char &C : S) C = (char)std::tolower((unsigned char)C); return S; }

std::vector<std::string> Split(const std::string &S)
{
    std::vector<std::string> V; size_t A = 0, B;
    while ((B = S.find('/', A)) != std::string::npos) { V.push_back(S.substr(A, B - A)); A = B + 1; }
    V.push_back(S.substr(A));
    return V;
}

//Each visible name layer I puts in the tree: (entry as its source holds it, its path in the tree, that path lower-cased,
//the mount that put it there). Prepared once per listing and mount when a cache is given.
using NameFn = std::function<void(const std::string &, const std::string &, const std::string &, const std::pair<std::string, std::string> &)>;
void Visible(const Spec &S, const TreePlan &P, size_t I, const EntriesFn &Entries, PreparedNames *Cache, const NameFn &Out)
{
    if (P.whole[I]) return;
    const LayerSpec &L = S.layers[I];
    auto Masked = [&](const std::string &V) {
        return std::any_of(P.maskedUnder[I].begin(), P.maskedUnder[I].end(), [&](const std::string &U) { return Within(V, U); })
            || (P.removals && RemovalHides(*P.removals, I, V));
    };
    if (L.type == LayerType::File)
    {
        const size_t Sl = L.source.find_last_of("/\\");
        const std::string Base = Sl == std::string::npos ? L.source : L.source.substr(Sl + 1);
        for (const auto &M : P.mounts[I])
        {
            const std::string V = !M.first.empty() ? M.second : M.second.empty() ? Base : M.second + "/" + Base;
            if (!Masked(V)) Out(Base, V, Lower(V), M);
        }
        return;
    }
    const std::vector<std::string> *E = Entries(I);
    if (!E) return;
    for (const auto &M : P.mounts[I])
    {
        const auto &[Sub, Place] = M;
        std::vector<std::array<std::string, 3>> Local;
        std::vector<std::array<std::string, 3>> *Names = &Local;
        bool Fresh = true;
        if (Cache)
        {
            auto [It, New] = Cache->Of.try_emplace(std::to_string(reinterpret_cast<uintptr_t>(E)) + '\x1f' + Sub + '\x1f' + Place);
            Names = &It->second;
            Fresh = New;
        }
        if (Fresh)
            for (const std::string &Raw : *E)
            {
                std::string Entry = Raw;
                while (!Entry.empty() && Entry.back() == '/') Entry.pop_back();
                if (Entry.empty()) continue;
                std::string Rel;
                if (Sub.empty()) Rel = Entry;
                else if (Entry == Sub) Rel.clear();                                // the mount is this one entry (a file a TAKE takes)
                else if (Entry.size() > Sub.size() && Entry.compare(0, Sub.size(), Sub) == 0 && Entry[Sub.size()] == '/') Rel = Entry.substr(Sub.size() + 1);
                else continue;
                std::string V = Rel.empty() ? Place : Place.empty() ? Rel : Place + "/" + Rel;
                if (V.empty()) continue;
                std::string Lv = Lower(V);
                Names->push_back({ Raw, std::move(V), std::move(Lv) });
            }
        for (const auto &[Raw, V, Lv] : *Names)
            if (!Masked(V)) Out(Raw, V, Lv, M);
    }
}
} // namespace

std::vector<CaseConflict> CaseConflicts(const Spec &S, const TreePlan &P, const EntriesFn &Entries, PreparedNames *Cache)
{
    std::vector<CaseConflict> Out;
    std::unordered_map<std::string, std::pair<std::string, size_t>> Seen;   // lower-cased path -> (spelling, layer)
    std::unordered_set<std::string> Reported;
    for (size_t I = 0; I < S.layers.size(); ++I)
        Visible(S, P, I, Entries, Cache, [&](const std::string &, const std::string &V, const std::string &Lv, const auto &) {
            const auto [It, New] = Seen.try_emplace(Lv, V, I);
            if (New) return;
            const auto &[Prev, J] = It->second;
            if (Prev == V || S.layers[J].source == S.layers[I].source) return;   // one file mounted twice is no conflict
            const std::vector<std::string> A = Split(Prev), B = Split(V);
            size_t K = 0;
            while (K < A.size() && K < B.size() && A[K] == B[K]) ++K;
            if (K >= A.size() || K >= B.size()) return;
            std::string Key;
            for (size_t C = 0; C <= K; ++C) { if (C) Key += '/'; Key += Lower(A[C]); }
            if (!Reported.insert(Key).second) return;
            Out.push_back({ Key, J, I, A[K], B[K], K + 1 < A.size() || K + 1 < B.size() });
        });
    return Out;
}

std::map<size_t, std::map<std::string, std::string>> CaseRenames(const Spec &S, const TreePlan &P, const EntriesFn &Entries)
{
    std::map<size_t, std::map<std::string, std::string>> Out;
    std::unordered_map<std::string, std::string> Canon;   // lower-cased path prefix -> the tree's spelling of its last part
    for (size_t I = 0; I < S.layers.size(); ++I)
        Visible(S, P, I, Entries, nullptr, [&](const std::string &Raw, const std::string &V, const std::string &, const std::pair<std::string, std::string> &M) {
            const std::vector<std::string> C = Split(V);
            std::string Prefix, Fixed;
            bool Changed = false;
            for (size_t K = 0; K < C.size(); ++K)
            {
                const std::string Key = Prefix.empty() ? Lower(C[K]) : Prefix + "/" + Lower(C[K]);
                const std::string &Spelt = Canon.try_emplace(Key, C[K]).first->second;
                Changed = Changed || Spelt != C[K];
                if (K) Fixed += '/';
                Fixed += Spelt;
                Prefix = Key;
            }
            if (!Changed || S.layers[I].type == LayerType::File) return;
            //Back from the tree to the entry, through the mount that put it there: its place must keep its case, or it
            //is not this entry's to fix.
            const auto &[Sub, Place] = M;
            const std::string Pfx = Place.empty() ? std::string() : Place + "/";
            if (V == Place || Fixed.compare(0, Pfx.size(), Pfx) != 0) return;   // only its place would change case
            std::string Entry = (Sub.empty() ? std::string() : Sub + "/") + Fixed.substr(Pfx.size());
            if (!Raw.empty() && Raw.back() == '/') Entry += '/';
            if (Entry != Raw) Out[I][Raw] = Entry;
        });
    return Out;
}
