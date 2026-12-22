// See test/Lift/byte-map.test.
#include "ByteMap.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>

using Map = kraftwerk::vm::ByteMap<int64_t, int>;
using Ref = std::map<int64_t, int>;

static void check(bool ok, const char *what) {
  if (!ok) {
    std::printf("wrong: %s\n", what);
    std::exit(1);
  }
}

static void same(const Map &m, const Ref &r) {
  check(m.size() == r.size() && m.empty() == r.empty(), "size");
  auto it = m.begin();
  for (auto &[k, v] : r) {
    check(it != m.end() && it->first == k && it->second == v, "entries");
    ++it;
  }
  check(it == m.end(), "end");
}

int main() {
  std::mt19937 rng(1);
  auto pick = [&](int n) { return int(rng() % n); };
  auto key = [&] { return int64_t(pick(600)) - 300; }; // chunks below 0 too
  constexpr int kCopies = 6;
  Map maps[kCopies];
  Ref refs[kCopies];
  for (int step = 0; step < 60000; ++step) {
    int i = pick(kCopies), j = pick(kCopies);
    Map &m = maps[i];
    Ref &r = refs[i];
    int64_t k = key();
    switch (pick(12)) {
    case 0:
      m = maps[j], r = refs[j];
      break;
    case 1:
    case 2:
      check(m.erase(k) == r.erase(k), "erase");
      break;
    case 3: { // erase while walking, from some key on
      auto it = m.lower_bound(k);
      auto ref = r.lower_bound(k);
      for (int n = 0; n < 20 && it != m.end(); ++n) {
        check(ref != r.end() && it->first == ref->first, "walk");
        if (it->second % 3 == 0)
          it = m.erase(it), ref = r.erase(ref);
        else
          ++it, ++ref;
      }
      break;
    }
    case 4: {
      auto change = [](int v) { return v % 5 ? v : v + 1; };
      m.update(change);
      for (auto &[at, v] : r)
        v = change(v);
      break;
    }
    case 5: {
      auto it = m.find(k);
      auto ref = r.find(k);
      check((it == m.end()) == (ref == r.end()), "find");
      check(m.count(k) == r.count(k), "count");
      if (ref != r.end())
        check(it->second == ref->second, "found");
      break;
    }
    case 6: {
      check((m == maps[j]) == (r == refs[j]), "equal");
      // Every entry in which they differ is among those not shared.
      Ref rest;
      m.eachNotShared(maps[j], [&](int64_t at, int v) {
        rest[at] = v;
        return true;
      });
      for (auto &[at, v] : r) {
        auto there = refs[j].find(at);
        if (there == refs[j].end() || there->second != v)
          check(rest.count(at) && rest[at] == v, "not shared");
      }
      break;
    }
    case 7: { // the union, the first one's values, by chunks where shared
      Map u;
      Ref ur = r;
      ur.insert(refs[j].begin(), refs[j].end());
      auto a = m.begin(), ae = m.end();
      auto c = maps[j].begin(), ce = maps[j].end();
      while (a != ae && c != ce) {
        if (a.sameChunk(c)) {
          u.appendChunk(a);
          a.skipChunk(), c.skipChunk();
        } else if (a->first < c->first) {
          u[a->first] = a->second, ++a;
        } else if (c->first < a->first) {
          u[c->first] = c->second, ++c;
        } else {
          u[a->first] = a->second, ++a, ++c;
        }
      }
      for (; a != ae; ++a)
        u[a->first] = a->second;
      for (; c != ce; ++c)
        u[c->first] = c->second;
      same(u, ur);
      maps[pick(kCopies)] = u; // shares chunks with both
      for (int n = 0; n < kCopies; ++n)
        if (maps[n] == u && maps[n].size() == ur.size())
          refs[n] = ur;
      break;
    }
    case 8:
      if (pick(40) == 0)
        m.clear(), r.clear();
      break;
    default:
      for (int n = pick(30); n >= 0; --n)
        m[k + n] = r[k + n] = pick(1000);
    }
    if (step % 50 == 0)
      for (int n = 0; n < kCopies; ++n)
        same(maps[n], refs[n]);
  }
  std::puts("ok");
}
