//===- ByteMap.h - A map of bytes that is cheap to copy ---------*- C++ -*-===//
//
// The evaluator's memory is a value: every store makes a new one, and many are
// alive at once (each value of each path). With std::map that was a full copy
// per store. Here neighbouring keys share a chunk, and copies share the chunks
// until one is written to.
//
// The interface is std::map's as far as it is used. Iterators read only and
// are invalid after any change, as are references.
//
//===----------------------------------------------------------------------===//
#ifndef KRAFTWERK_LIB_VM_BYTEMAP_H
#define KRAFTWERK_LIB_VM_BYTEMAP_H

#include <algorithm>
#include <memory>
#include <utility>
#include <vector>

namespace kraftwerk::vm {

template <typename K, typename V> class ByteMap {
public:
  using value_type = std::pair<K, V>;

private:
  static constexpr unsigned kChunkBits = 6;
  struct Chunk {
    K id; // the keys' upper bits
    std::vector<value_type> entries; // sorted, never empty in a map
  };
  using ChunkPtr = std::shared_ptr<Chunk>;
  std::vector<ChunkPtr> chunks; // sorted
  size_t count_ = 0;

  static K idOf(K key) { return key >> kChunkBits; }
  size_t chunkAt(K id) const {
    return std::lower_bound(chunks.begin(), chunks.end(), id,
                            [](const ChunkPtr &c, K i) { return c->id < i; }) -
           chunks.begin();
  }
  static size_t entryAt(const Chunk &c, K key) {
    return std::lower_bound(
               c.entries.begin(), c.entries.end(), key,
               [](const value_type &e, K k) { return e.first < k; }) -
           c.entries.begin();
  }
  Chunk &own(size_t c) {
    if (chunks[c].use_count() > 1)
      chunks[c] = std::make_shared<Chunk>(*chunks[c]);
    return *chunks[c];
  }

public:
  class const_iterator {
    friend class ByteMap;
    const ByteMap *map = nullptr;
    size_t chunk = 0, entry = 0;
    const_iterator(const ByteMap *m, size_t c, size_t e)
        : map(m), chunk(c), entry(e) {}

  public:
    const value_type &operator*() const {
      return map->chunks[chunk]->entries[entry];
    }
    const value_type *operator->() const { return &**this; }
    const_iterator &operator++() {
      if (++entry == map->chunks[chunk]->entries.size())
        ++chunk, entry = 0;
      return *this;
    }
    const_iterator operator++(int) {
      const_iterator was = *this;
      ++*this;
      return was;
    }
    bool operator==(const const_iterator &o) const {
      return chunk == o.chunk && entry == o.entry;
    }
    bool operator!=(const const_iterator &o) const { return !(*this == o); }
    /// Whether the same shared chunk starts at both.
    bool sameChunk(const const_iterator &o) const {
      return entry == 0 && o.entry == 0 &&
             map->chunks[chunk] == o.map->chunks[o.chunk];
    }
    void skipChunk() { ++chunk, entry = 0; }
  };
  using iterator = const_iterator;

  const_iterator begin() const { return {this, 0, 0}; }
  const_iterator end() const { return {this, chunks.size(), 0}; }
  size_t size() const { return count_; }
  bool empty() const { return count_ == 0; }
  void clear() { chunks.clear(), count_ = 0; }

  const_iterator lower_bound(K key) const {
    size_t c = chunkAt(idOf(key));
    if (c == chunks.size() || chunks[c]->id != idOf(key))
      return {this, c, 0};
    size_t e = entryAt(*chunks[c], key);
    if (e == chunks[c]->entries.size())
      return {this, c + 1, 0};
    return {this, c, e};
  }
  const_iterator find(K key) const {
    const_iterator it = lower_bound(key);
    return it != end() && it->first == key ? it : end();
  }
  size_t count(K key) const { return find(key) != end(); }

  V &operator[](K key) {
    size_t c = chunkAt(idOf(key));
    if (c == chunks.size() || chunks[c]->id != idOf(key))
      chunks.insert(chunks.begin() + c,
                    std::make_shared<Chunk>(Chunk{idOf(key), {}}));
    Chunk &chunk = own(c);
    size_t e = entryAt(chunk, key);
    if (e == chunk.entries.size() || chunk.entries[e].first != key) {
      chunk.entries.insert(chunk.entries.begin() + e, value_type(key, V()));
      ++count_;
    }
    return chunk.entries[e].second;
  }

  /// Calls `fn` for the values in chunks that `before` does not share.
  template <typename Fn> void forChanged(const ByteMap *before, Fn fn) const {
    size_t other = 0;
    for (const ChunkPtr &c : chunks) {
      if (before) {
        while (other < before->chunks.size() &&
               before->chunks[other]->id < c->id)
          ++other;
        if (other < before->chunks.size() && before->chunks[other] == c)
          continue;
      }
      for (const value_type &e : c->entries)
        fn(e.second);
    }
  }

  size_t erase(K key) {
    const_iterator it = find(key);
    if (it == end())
      return 0;
    --count_;
    if (chunks[it.chunk]->entries.size() == 1) {
      chunks.erase(chunks.begin() + it.chunk);
    } else {
      Chunk &chunk = own(it.chunk);
      chunk.entries.erase(chunk.entries.begin() + it.entry);
    }
    return 1;
  }
  /// The entry behind the erased one.
  const_iterator erase(const_iterator it) {
    K key = it->first;
    erase(key);
    return lower_bound(key);
  }

  /// Replaces every value by `fn(value)`; what stays the same stays shared.
  template <typename Fn> void update(Fn fn) {
    for (size_t c = 0; c < chunks.size(); ++c)
      for (size_t e = 0; e < chunks[c]->entries.size(); ++e) {
        V now = fn(std::as_const(chunks[c]->entries[e].second));
        if (now != chunks[c]->entries[e].second)
          own(c).entries[e].second = std::move(now);
      }
  }

  /// Takes over the chunk that starts at `it`, behind all entries here.
  void appendChunk(const const_iterator &it) {
    chunks.push_back(it.map->chunks[it.chunk]);
    count_ += chunks.back()->entries.size();
  }

  /// Whether both have the same keys, with values `eq` holds for (it must
  /// hold for a value and itself).
  template <typename Eq> bool equals(const ByteMap &o, Eq eq) const {
    if (count_ != o.count_ || chunks.size() != o.chunks.size())
      return false;
    for (size_t c = 0; c < chunks.size(); ++c) {
      if (chunks[c] == o.chunks[c])
        continue;
      const auto &a = chunks[c]->entries, &b = o.chunks[c]->entries;
      if (a.size() != b.size())
        return false;
      for (size_t e = 0; e < a.size(); ++e)
        if (a[e].first != b[e].first || !eq(a[e].second, b[e].second))
          return false;
    }
    return true;
  }
  bool operator==(const ByteMap &o) const {
    return equals(o, [](const V &a, const V &b) { return a == b; });
  }

  /// Calls `fn(key, value)` for the entries, except those in chunks shared
  /// with `o`, until it returns false.
  template <typename Fn> bool eachNotShared(const ByteMap &o, Fn fn) const {
    for (const ChunkPtr &chunk : chunks) {
      size_t c = o.chunkAt(chunk->id);
      if (c < o.chunks.size() && o.chunks[c] == chunk)
        continue;
      for (const value_type &e : chunk->entries)
        if (!fn(e.first, e.second))
          return false;
    }
    return true;
  }
};

} // namespace kraftwerk::vm

#endif // KRAFTWERK_LIB_VM_BYTEMAP_H
