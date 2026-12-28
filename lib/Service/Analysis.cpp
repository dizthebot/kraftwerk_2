//===- Analysis.cpp - Summaries of many functions in parallel -------------===//

#include "kraftwerk/Service/Analysis.h"
#include "kraftwerk/Target/Common/Convention.h"

#include "kraftwerk/Service/LiftPipeline.h"
#include "kraftwerk/Service/ObjectTypes.h"

#include "llvm/ADT/DenseMap.h"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <map>
#include <set>
#include <thread>
#include <tuple>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

struct Graph {
  std::vector<uint64_t> nodes;
  llvm::DenseMap<uint64_t, unsigned> index;
  std::vector<std::vector<unsigned>> succ; // callees

  unsigned add(uint64_t a) {
    auto [it, fresh] = index.try_emplace(a, unsigned(nodes.size()));
    if (fresh) {
      nodes.push_back(a);
      succ.emplace_back();
    }
    return it->second;
  }
};

unsigned threadCount(unsigned asked) {
  unsigned n = asked ? asked : std::thread::hardware_concurrency();
  return std::max(1u, std::min(n, 64u));
}

/// Runs `fn(i)` for i in [0, n) on `threads` threads.
template <typename Fn>
void parallelFor(unsigned n, unsigned threads, const std::atomic<bool> &cancel,
                 Fn fn) {
  std::atomic<unsigned> next{0};
  std::vector<std::thread> pool;
  for (unsigned t = 0; t < threads; ++t)
    pool.emplace_back([&] {
      for (unsigned i; (i = next++) < n && !cancel.load();)
        fn(i);
    });
  for (auto &th : pool)
    th.join();
}

/// Tarjan's algorithm, iterative. Components come out callees first.
std::vector<std::vector<unsigned>> components(const Graph &g) {
  unsigned n = g.nodes.size();
  std::vector<int> idx(n, -1), low(n, 0);
  std::vector<bool> onStack(n, false);
  std::vector<unsigned> stack;
  std::vector<std::vector<unsigned>> out;
  int counter = 0;
  struct Frame {
    unsigned v;
    unsigned next;
  };
  for (unsigned root = 0; root < n; ++root) {
    if (idx[root] >= 0)
      continue;
    std::vector<Frame> call{{root, 0}};
    idx[root] = low[root] = counter++;
    stack.push_back(root);
    onStack[root] = true;
    while (!call.empty()) {
      Frame &f = call.back();
      if (f.next < g.succ[f.v].size()) {
        unsigned w = g.succ[f.v][f.next++];
        if (idx[w] < 0) {
          idx[w] = low[w] = counter++;
          stack.push_back(w);
          onStack[w] = true;
          call.push_back({w, 0});
        } else if (onStack[w]) {
          low[f.v] = std::min(low[f.v], idx[w]);
        }
        continue;
      }
      unsigned v = f.v;
      call.pop_back();
      if (!call.empty())
        low[call.back().v] = std::min(low[call.back().v], low[v]);
      if (low[v] == idx[v]) {
        std::vector<unsigned> comp;
        unsigned w;
        do {
          w = stack.back();
          stack.pop_back();
          onStack[w] = false;
          comp.push_back(w);
        } while (w != v);
        out.push_back(std::move(comp));
      }
    }
  }
  return out;
}

} // namespace

std::vector<uint64_t> service::bottomUpOrder(Session &session,
                                              unsigned threads) {
  auto img = session.image();
  const Disassembler &dis = session.disassembler();
  Graph g;
  for (const FunctionInfo &f : session.functions())
    g.add(f.addr);
  // Close over call targets that are not known starts (no .pdata entry).
  std::atomic<bool> never{false};
  std::vector<std::vector<uint64_t>> callees;
  for (unsigned begin = 0; begin < g.nodes.size();) {
    unsigned end = g.nodes.size();
    callees.resize(end);
    parallelFor(end - begin, threadCount(threads), never, [&](unsigned k) {
      FunctionExtent ext = dis.walk(*img, g.nodes[begin + k], 20000);
      for (const std::set<uint64_t> *set : {&ext.calls, &ext.tailCalls})
        for (uint64_t c : *set)
          if (img->isExecutable(c))
            callees[begin + k].push_back(c);
    });
    for (unsigned k = begin; k < end; ++k)
      for (uint64_t c : callees[k])
        g.add(c);
    begin = end;
  }
  for (unsigned k = 0; k < callees.size(); ++k)
    for (uint64_t c : callees[k])
      g.succ[k].push_back(g.index[c]);
  std::vector<uint64_t> out;
  for (auto &comp : components(g))
    for (unsigned v : comp)
      out.push_back(g.nodes[v]);
  return out;
}

std::optional<CallSummary> LiftSummaries::operator()(uint64_t addr) const {
  if (auto s = session.summary(conv, addr))
    return s;
  std::lock_guard<std::mutex> g(mu);
  auto it = own.find(addr);
  return it == own.end() ? std::nullopt : std::optional(it->second);
}

void LiftSummaries::add(std::vector<std::pair<uint64_t, CallSummary>> list) {
  for (auto &[a, s] : list)
    s.provisional = true;
  {
    std::lock_guard<std::mutex> g(mu);
    for (auto &[a, s] : list)
      own[a] = s;
  }
  session.setSummaries(conv, list);
}

void LiftSummaries::drop(const std::vector<uint64_t> &addrs) {
  std::lock_guard<std::mutex> g(mu);
  for (uint64_t a : addrs)
    own.erase(a);
}

/// One pass over the call graph. `further`: functions beyond opts.depth to
/// look at as well. Of what opts.lift has only `anew` is computed again, and the
/// callers of what changed. Returns the functions it looked at.
static std::vector<uint64_t> analyzeGraph(Session &session, const AnalysisOptions &opts,
                                          AnalysisProgress &progress,
                                          const std::set<uint64_t> &further,
                                          const std::vector<uint64_t> &anew) {
  auto setPhase = [&](const char *p) {
    std::lock_guard<std::mutex> g(progress.mu);
    progress.phase = p;
  };
  setPhase("call graph");
  initializeLiftPipeline();
  auto img = session.image();
  const Disassembler &dis = session.disassembler();
  unsigned threads = threadCount(opts.threads);

  // 1. Call graph (direct calls and tail calls into executable code).
  Graph g;
  std::vector<unsigned> depthOf;
  std::set<uint64_t> rootSet(opts.roots.begin(), opts.roots.end());
  if (opts.roots.empty()) {
    for (const FunctionInfo &f : session.functions())
      g.add(f.addr);
    // Functions only reached through vtables (virtual calls are typed by
    // their slot's functions in step 3).
    for (const auto &slot : virtualSlots(*img))
      for (uint64_t f : slot)
        if (img->isExecutable(f))
          g.add(f);
  } else {
    for (uint64_t r : opts.roots)
      g.add(r);
  }
  depthOf.assign(g.nodes.size(), 0);
  // Breadth-first by level; each level's walks run in parallel.
  std::vector<unsigned> level;
  for (unsigned i = 0; i < g.nodes.size(); ++i)
    level.push_back(i);
  while (!level.empty() && !progress.cancel) {
    std::vector<std::vector<uint64_t>> callees(level.size());
    parallelFor(level.size(), threads, progress.cancel, [&](unsigned k) {
      FunctionExtent ext = dis.walk(*img, g.nodes[level[k]], 20000);
      // A PLT entry of a function the image defines is that function (as
      // the lift's calls see it: rewriteStateCalls looks the summary up
      // under the function's address).
      auto add = [&](uint64_t c) {
        if (auto al = img->pltAliasMap().find(c); al != img->pltAliasMap().end())
          c = al->second;
        if (img->isExecutable(c))
          callees[k].push_back(c);
      };
      for (uint64_t c : ext.calls)
        add(c);
      for (uint64_t c : ext.tailCalls)
        add(c);
    });
    std::vector<unsigned> next;
    for (unsigned k = 0; k < level.size(); ++k) {
      unsigned v = level[k];
      bool expand = depthOf[v] < opts.depth;
      for (uint64_t c : callees[k]) {
        bool known = g.index.count(c);
        if (!known && !expand && !further.count(c))
          continue;
        unsigned w = g.add(c);
        if (!known) {
          depthOf.push_back(depthOf[v] + 1);
          next.push_back(w);
        }
        g.succ[v].push_back(w);
      }
    }
    level = std::move(next);
  }
  for (auto &s : g.succ) {
    llvm::sort(s);
    s.erase(std::unique(s.begin(), s.end()), s.end());
  }

  std::vector<std::optional<CallSummary>> before(g.nodes.size());
  std::vector<std::atomic<bool>> changed(g.nodes.size());
  if (!further.empty()) {
    for (unsigned v = 0; v < g.nodes.size(); ++v)
      if (auto s = (*opts.lift)(g.nodes[v]); s && s->provisional)
        before[v] = std::move(s);
    opts.lift->drop(anew);
  }

  // 2. Components, scheduled bottom-up.
  std::vector<std::vector<unsigned>> comps = components(g);
  std::vector<unsigned> compOf(g.nodes.size());
  for (unsigned c = 0; c < comps.size(); ++c)
    for (unsigned v : comps[c])
      compOf[v] = c;
  std::vector<unsigned> pending(comps.size(), 0);
  std::vector<std::vector<unsigned>> dependents(comps.size());
  for (unsigned c = 0; c < comps.size(); ++c) {
    std::set<unsigned> deps;
    for (unsigned v : comps[c])
      for (unsigned w : g.succ[v])
        if (compOf[w] != c)
          deps.insert(compOf[w]);
    pending[c] = deps.size();
    for (unsigned d : deps)
      dependents[d].push_back(c);
  }
  SummaryLookup lookup = [&](uint64_t t) {
    return opts.lift ? (*opts.lift)(t) : session.summary(opts.convention, t);
  };
  auto store = [&](const std::vector<std::pair<uint64_t, CallSummary>> &list) {
    if (opts.lift)
      opts.lift->add(list);
    else
      session.setSummaries(opts.convention, list);
  };
  auto summarize = [&](uint64_t addr, bool vtableUnion) {
    setVtableUnion(vtableUnion);
    unsigned snapshot = opts.snapshot ? 1 + unsigned(*opts.snapshot) : 0;
    Session::SummaryKey key{opts.convention, addr,
                            unsigned(opts.resolve) | unsigned(vtableUnion) << 1 | snapshot << 2};
    if (opts.reuse)
      if (auto s = session.rememberedSummary(key, lookup))
        return *s;
    uint64_t generation = session.summaryGeneration();
    Session::SummaryTrace trace;
    SummaryLookup traced = [&](uint64_t t) {
      return trace.seen.try_emplace(t, lookup(t)).first->second;
    };
    trace.result = summarizeFunction(*img, addr, opts.convention, traced, opts.resolve, &progress.cancel);
    CallSummary s = trace.result;
    if (!progress.cancel)
      session.rememberSummary(key, std::move(trace), generation);
    return s;
  };
  auto needed = [&](unsigned v) {
    uint64_t a = g.nodes[v];
    if (opts.skipRoots && rootSet.count(a))
      return false;
    if (before[v] && llvm::any_of(g.succ[v], [&](unsigned w) { return bool(changed[w]); }))
      return true;
    return !(opts.reuse && lookup(a));
  };
  unsigned total = 0;
  for (unsigned v = 0; v < g.nodes.size(); ++v)
    total += needed(v);
  progress.total = total;
  setPhase("lifting");

  std::mutex qmu;
  std::condition_variable qcv;
  std::deque<unsigned> ready;
  unsigned remaining = comps.size();
  for (unsigned c = 0; c < comps.size(); ++c)
    if (!pending[c])
      ready.push_back(c);

  std::vector<std::thread> pool;
  for (unsigned t = 0; t < threads; ++t)
    pool.emplace_back([&] {
      BinaryImage::ScopedSnapshot snap(opts.snapshot);
      std::vector<std::pair<uint64_t, CallSummary>> batch;
      auto flush = [&] {
        if (!batch.empty())
          store(batch);
        batch.clear();
      };
      for (;;) {
        unsigned c;
        {
          std::unique_lock<std::mutex> l(qmu);
          qcv.wait(l, [&] {
            return !ready.empty() || remaining == 0 || progress.cancel;
          });
          if (remaining == 0 || progress.cancel)
            break;
          c = ready.front();
          ready.pop_front();
        }
        // Functions that call each other are computed anew together: one would
        // take what the pass before made of the other for a fact.
        if (!further.empty() && llvm::any_of(comps[c], needed)) {
          std::vector<uint64_t> group;
          for (unsigned v : comps[c])
            if (before[v])
              group.push_back(g.nodes[v]);
          opts.lift->drop(group);
        }
        for (unsigned v : comps[c]) {
          if (progress.cancel)
            break;
          if (!needed(v))
            continue;
          // Bottom-up along direct calls only: vtable slot functions are not
          // ordered before their callers, so their unions wait for step 3.
          CallSummary s = summarize(g.nodes[v], /*vtableUnion=*/false);
          if (!s.complete)
            ++progress.incomplete;
          if (s.source.rfind("lift failed", 0) == 0)
            ++progress.failed;
          // Members of a recursive component must see each other's
          // results only once they exist: publish right away.
          if (before[v]) {
            CallSummary was = *before[v], is = s;
            was.passedOnTo.clear();
            is.passedOnTo.clear();
            was.provisional = is.provisional;
            changed[v] = !(was == is);
          }
          batch.push_back({g.nodes[v], s});
          if (comps[c].size() > 1 || batch.size() >= 64)
            flush();
          ++progress.done;
        }
        flush();
        {
          std::lock_guard<std::mutex> l(qmu);
          --remaining;
          for (unsigned d : dependents[c])
            if (--pending[d] == 0)
              ready.push_back(d);
        }
        qcv.notify_all();
      }
      flush();
    });
  for (auto &th : pool)
    th.join();

  // 3. Virtual calls: functions that still take every argument register
  // (an unknown call passes them all on) are summarized again with virtual
  // calls typed by their vtable slot (the union of what the image's tables
  // have there), then the callers of what changed. Each round reads only
  // the previous round's results, so the outcome does not depend on
  // scheduling.
  if (!progress.cancel && !virtualSlots(*img).empty()) {
    setPhase("virtual calls");
    common::ConventionInfo ci = common::conventionInfo(opts.convention);
    auto allRegs = [&](const CallSummary &cs) {
      return cs.intArgs >= ci.intArgs.size() && cs.fpArgs >= ci.fpArgs.size();
    };
    std::vector<std::vector<unsigned>> preds(g.nodes.size());
    for (unsigned v = 0; v < g.nodes.size(); ++v)
      for (unsigned w : g.succ[v])
        preds[w].push_back(v);
    std::vector<unsigned> todo;
    for (unsigned v = 0; v < g.nodes.size(); ++v)
      if (auto cs = lookup(g.nodes[v]);
          cs && allRegs(*cs))
        todo.push_back(v);
    auto same = [](const CallSummary &a, const CallSummary &b) {
      return a.intArgs == b.intArgs && a.fpArgs == b.fpArgs &&
             a.stackArgs == b.stackArgs && a.returnsRax == b.returnsRax &&
             a.returnsPair == b.returnsPair && a.returnsFP == b.returnsFP &&
             a.fpRegs == b.fpRegs &&
             a.complete == b.complete && a.alsoReads == b.alsoReads;
    };
    for (unsigned round = 0; round < 4 && !todo.empty() && !progress.cancel;
         ++round) {
      std::vector<CallSummary> results(todo.size());
      parallelFor(todo.size(), threads, progress.cancel, [&](unsigned k) {
        BinaryImage::ScopedSnapshot snap(opts.snapshot);
        results[k] = summarize(g.nodes[todo[k]], /*vtableUnion=*/true);
      });
      std::vector<std::pair<uint64_t, CallSummary>> batch;
      std::set<unsigned> next;
      for (unsigned k = 0; k < todo.size(); ++k) {
        auto old = lookup(g.nodes[todo[k]]);
        if (old && same(*old, results[k]))
          continue;
        batch.push_back({g.nodes[todo[k]], results[k]});
        for (unsigned p : preds[todo[k]])
          next.insert(p);
      }
      if (progress.cancel)
        break;
      store(batch);
      todo.assign(next.begin(), next.end());
    }
  }
  return g.nodes;
}

void service::runAnalysis(Session &session, const AnalysisOptions &opts,
                          AnalysisProgress &progress) {
  progress.running = true;
  progress.started = std::chrono::steady_clock::now();
  std::set<uint64_t> further;
  std::vector<uint64_t> anew;
  std::vector<uint64_t> looked = analyzeGraph(session, opts, progress, further, anew);
  // For one lift: further down where a function hands on a register it got, as
  // only the callee tells whether that is an argument.
  constexpr unsigned kMaxRounds = 32, kMaxFurther = 100;
  const common::ConventionInfo ci = common::conventionInfo(opts.convention);
  // What a function was computed anew for, once each: one that calls itself
  // goes on handing the register to itself.
  std::set<std::tuple<uint64_t, uint64_t, unsigned>> tried;
  for (unsigned round = 0; opts.lift && !progress.cancel; ++round) {
    std::map<uint64_t, CallSummary> handing;
    for (uint64_t f : looked)
      if (auto s = (*opts.lift)(f); s && s->provisional && !s->passedOnTo.empty())
        handing.emplace(f, std::move(*s));
    // Open: handed on to a function without a summary, maybe through others.
    std::set<uint64_t> asked;
    std::set<std::pair<uint64_t, unsigned>> open;
    // One followed that takes more only by a guess tells nothing.
    auto onlyGuessed = [&](const CallSummary &c, uint64_t to, unsigned reg) {
      return c.guessed && further.count(to) &&
             llvm::is_contained(llvm::ArrayRef<unsigned>(ci.intArgs).take_front(c.intArgs), reg);
    };
    for (bool more = true; more;) {
      more = false;
      for (auto &[f, s] : handing)
        for (auto &[to, reg] : s.passedOnTo) {
          auto c = (*opts.lift)(to);
          const bool known = c && !onlyGuessed(*c, to, reg);
          if (!known && !further.count(to))
            asked.insert(to);
          if (!known || open.count({to, reg}))
            more |= open.insert({f, reg}).second;
        }
    }
    anew.clear();
    std::vector<std::pair<uint64_t, CallSummary>> settled;
    for (auto &[f, s] : handing) {
      bool differs = false;
      const size_t n = s.passedOnTo.size();
      for (auto it = s.passedOnTo.begin(); it != s.passedOnTo.end();) {
        const auto [to, reg] = *it;
        auto c = (*opts.lift)(to);
        // The call was given the arguments before `reg`: more or fewer?
        if (c && c->argumentsKnown() && !onlyGuessed(*c, to, reg)) {
          const size_t i = llvm::find(ci.intArgs, reg) - ci.intArgs.begin();
          const size_t x = llvm::find(ci.fpArgs, reg) - ci.fpArgs.begin();
          if (i < ci.intArgs.size() ? c->intArgs != i : c->fpArgs != x)
            differs |= tried.insert({f, to, reg}).second;
        }
        it = c && !open.count({to, reg}) ? s.passedOnTo.erase(it) : std::next(it);
      }
      if (differs)
        anew.push_back(f);
      else if (s.passedOnTo.size() != n)
        settled.push_back({f, std::move(s)});
    }
    opts.lift->add(std::move(settled));
    if (round == kMaxRounds || further.size() + asked.size() > kMaxFurther)
      asked.clear(); // (what stays open is said: passedOnTo)
    if ((asked.empty() && anew.empty()) || round > 2 * kMaxRounds)
      break;
    further.insert(asked.begin(), asked.end());
    looked = analyzeGraph(session, opts, progress, further, anew);
  }
  progress.seconds = std::chrono::duration<double>(
                         std::chrono::steady_clock::now() - progress.started)
                         .count();
  {
    std::lock_guard<std::mutex> g(progress.mu);
    progress.phase = progress.cancel ? "cancelled" : "done";
  }
  progress.running = false;
}
