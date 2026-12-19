// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef QUICHE_QUIC_CORE_QPACK_QPACK_HEADER_TABLE_H_
#define QUICHE_QUIC_CORE_QPACK_QPACK_HEADER_TABLE_H_

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <variant>

#include "absl/container/flat_hash_set.h"
#include "absl/hash/hash.h"
#include "absl/strings/string_view.h"
#include "quiche/http2/hpack/hpack_entry.h"
#include "quiche/http2/hpack/hpack_header_table.h"
#include "quiche/quic/platform/api/quic_export.h"
#include "quiche/common/platform/api/quiche_logging.h"
#include "quiche/common/quiche_circular_deque.h"

namespace quic {

using QpackEntry = spdy::HpackEntry;
using QpackLookupEntry = spdy::HpackLookupEntry;
inline constexpr size_t kQpackEntrySizeOverhead = spdy::kHpackEntrySizeOverhead;

// Single-allocation QPACK dynamic table entry storing a compact 16-byte header
// followed immediately by `name_len_ + value_len_` bytes of raw character data.
class QUICHE_EXPORT QpackDynamicEntry {
 public:
  struct QUICHE_NO_EXPORT Deleter {
    void operator()(QpackDynamicEntry* entry) const {
      if (entry != nullptr) {
        const size_t total_size = entry->AllocatedSize();
        entry->~QpackDynamicEntry();
#if defined(__cpp_sized_deallocation)
        ::operator delete(entry, total_size);
#else
        (void)total_size;
        ::operator delete(entry);
#endif
      }
    }
  };

  using Ptr = std::unique_ptr<QpackDynamicEntry, Deleter>;

  static Ptr Create(absl::string_view name, absl::string_view value,
                    uint64_t index);

  QpackDynamicEntry(const QpackDynamicEntry&) = delete;
  QpackDynamicEntry& operator=(const QpackDynamicEntry&) = delete;

  absl::string_view name() const {
    return absl::string_view(data(), name_len_);
  }
  absl::string_view value() const {
    return absl::string_view(data() + name_len_, value_len_);
  }
  uint64_t index() const { return index_; }
  size_t Size() const {
    return static_cast<size_t>(name_len_) + static_cast<size_t>(value_len_) +
           kQpackEntrySizeOverhead;
  }
  size_t AllocatedSize() const {
    return sizeof(QpackDynamicEntry) + static_cast<size_t>(name_len_) +
           static_cast<size_t>(value_len_);
  }

 private:
  QpackDynamicEntry(uint32_t name_len, uint32_t value_len, uint64_t index)
      : index_(index), name_len_(name_len), value_len_(value_len) {}

  const char* data() const {
    return reinterpret_cast<const char*>(this) + sizeof(QpackDynamicEntry);
  }

  uint64_t index_;
  uint32_t name_len_;
  uint32_t value_len_;
};

static_assert(sizeof(QpackDynamicEntry) == 16,
              "QpackDynamicEntry header must remain 16 bytes.");

// Encoder needs pointer stability for |dynamic_index_| and
// |dynamic_name_index_|.  However, it does not need random access.
class QUICHE_NO_EXPORT QpackEncoderDynamicTable {
 public:
  using LegacyDeque = quiche::QuicheCircularDeque<std::unique_ptr<QpackEntry>>;
  using CompactDeque = quiche::QuicheCircularDeque<QpackDynamicEntry::Ptr>;
  using EntryVariant =
      std::variant<std::unique_ptr<QpackEntry>, QpackDynamicEntry::Ptr>;

  explicit QpackEncoderDynamicTable(bool use_compact = false) {
    if (use_compact) {
      entries_.emplace<CompactDeque>();
    }
  }

  bool use_compact() const {
    return std::holds_alternative<CompactDeque>(entries_);
  }
  bool empty() const {
    return std::visit([](const auto& d) { return d.empty(); }, entries_);
  }
  size_t size() const {
    return std::visit([](const auto& d) { return d.size(); }, entries_);
  }
  size_t front_size() const {
    return std::visit([](const auto& d) { return d.front()->Size(); },
                      entries_);
  }
  void pop_front() {
    std::visit([](auto& d) { d.pop_front(); }, entries_);
  }
  void push_back(EntryVariant entry) {
    if (use_compact()) {
      std::get<CompactDeque>(entries_).push_back(
          std::get<QpackDynamicEntry::Ptr>(std::move(entry)));
    } else {
      std::get<LegacyDeque>(entries_).push_back(
          std::get<std::unique_ptr<QpackEntry>>(std::move(entry)));
    }
  }

  const LegacyDeque& legacy_entries() const {
    return std::get<LegacyDeque>(entries_);
  }
  const CompactDeque& compact_entries() const {
    return std::get<CompactDeque>(entries_);
  }

 private:
  std::variant<LegacyDeque, CompactDeque> entries_;
};

// Decoder needs random access for LookupEntry().
// However, it does not need pointer stability.
using QpackDecoderDynamicTable = quiche::QuicheCircularDeque<QpackEntry>;

// This is a base class for encoder and decoder classes that manage the QPACK
// static and dynamic tables.  For dynamic entries, it only has a concept of
// absolute indices.  The caller needs to perform the necessary transformations
// to and from relative indices and post-base indices.
template <typename DynamicEntryTable>
class QUICHE_EXPORT QpackHeaderTableBase {
 public:
  QpackHeaderTableBase();
  QpackHeaderTableBase(const QpackHeaderTableBase&) = delete;
  QpackHeaderTableBase& operator=(const QpackHeaderTableBase&) = delete;

  virtual ~QpackHeaderTableBase() = default;

  // Returns whether an entry with |name| and |value| has a size (including
  // overhead) that is smaller than or equal to the capacity of the dynamic
  // table.
  bool EntryFitsDynamicTableCapacity(absl::string_view name,
                                     absl::string_view value) const;

  // Inserts (name, value) into the dynamic table.  Entry must not be larger
  // than the capacity of the dynamic table.  May evict entries.  |name| and
  // |value| are copied first, therefore it is safe for them to point to an
  // entry in the dynamic table, even if it is about to be evicted, or even if
  // the underlying container might move entries around when resizing for
  // insertion.
  // Returns the absolute index of the inserted dynamic table entry.
  virtual uint64_t InsertEntry(absl::string_view name, absl::string_view value);

  // Change dynamic table capacity to |capacity|.  Returns true on success.
  // Returns false is |capacity| exceeds maximum dynamic table capacity.
  bool SetDynamicTableCapacity(uint64_t capacity);

  // Set |maximum_dynamic_table_capacity_|.  The initial value is zero.  The
  // final value is determined by the decoder and is sent to the encoder as
  // SETTINGS_HEADER_TABLE_SIZE.  Therefore in the decoding context the final
  // value can be set upon connection establishment, whereas in the encoding
  // context it can be set when the SETTINGS frame is received.
  // This method must only be called at most once.
  // Returns true if |maximum_dynamic_table_capacity| is set for the first time
  // or if it doesn't change current value. The setting is not changed when
  // returning false.
  bool SetMaximumDynamicTableCapacity(uint64_t maximum_dynamic_table_capacity);

  uint64_t dynamic_table_size() const { return dynamic_table_size_; }
  uint64_t dynamic_table_capacity() const { return dynamic_table_capacity_; }
  uint64_t maximum_dynamic_table_capacity() const {
    return maximum_dynamic_table_capacity_;
  }
  uint64_t max_entries() const { return max_entries_; }

  // The number of entries inserted to the dynamic table (including ones that
  // were dropped since).  Used for relative indexing on the encoder stream.
  uint64_t inserted_entry_count() const {
    return dynamic_entries_.size() + dropped_entry_count_;
  }

  // The number of entries dropped from the dynamic table.
  uint64_t dropped_entry_count() const { return dropped_entry_count_; }

  void set_dynamic_table_entry_referenced() {
    dynamic_table_entry_referenced_ = true;
  }
  bool dynamic_table_entry_referenced() const {
    return dynamic_table_entry_referenced_;
  }

 protected:
  explicit QpackHeaderTableBase(DynamicEntryTable dynamic_entries);

  // Removes a single entry from the end of the dynamic table, updates
  // |dynamic_table_size_| and |dropped_entry_count_|.
  virtual void RemoveEntryFromEnd();

  const DynamicEntryTable& dynamic_entries() const { return dynamic_entries_; }

 private:
  // Evict entries from the dynamic table until table size is less than or equal
  // to |capacity|.
  void EvictDownToCapacity(uint64_t capacity);

  // Dynamic Table entries.
  DynamicEntryTable dynamic_entries_;

  // Size of the dynamic table.  This is the sum of the size of its entries.
  uint64_t dynamic_table_size_;

  // Dynamic Table Capacity is the maximum allowed value of
  // |dynamic_table_size_|.  Entries are evicted if necessary before inserting a
  // new entry to ensure that dynamic table size never exceeds capacity.
  // Initial value is |maximum_dynamic_table_capacity_|.  Capacity can be
  // changed by the encoder, as long as it does not exceed
  // |maximum_dynamic_table_capacity_|.
  uint64_t dynamic_table_capacity_;

  // Maximum allowed value of |dynamic_table_capacity|.  The initial value is
  // zero.  Can be changed by SetMaximumDynamicTableCapacity().
  uint64_t maximum_dynamic_table_capacity_;

  // MaxEntries, see Section 3.2.2.  Calculated based on
  // |maximum_dynamic_table_capacity_|.  Used on request streams to encode and
  // decode Required Insert Count.
  uint64_t max_entries_;

  // The number of entries dropped from the dynamic table.
  uint64_t dropped_entry_count_;

  // True if any dynamic table entries have been referenced from a header block.
  // Set directly by the encoder or decoder.  Used for stats.
  bool dynamic_table_entry_referenced_;
};

template <typename DynamicEntryTable>
QpackHeaderTableBase<DynamicEntryTable>::QpackHeaderTableBase()
    : QpackHeaderTableBase(DynamicEntryTable()) {}

template <typename DynamicEntryTable>
QpackHeaderTableBase<DynamicEntryTable>::QpackHeaderTableBase(
    DynamicEntryTable dynamic_entries)
    : dynamic_entries_(std::move(dynamic_entries)),
      dynamic_table_size_(0),
      dynamic_table_capacity_(0),
      maximum_dynamic_table_capacity_(0),
      max_entries_(0),
      dropped_entry_count_(0),
      dynamic_table_entry_referenced_(false) {}

template <typename DynamicEntryTable>
bool QpackHeaderTableBase<DynamicEntryTable>::EntryFitsDynamicTableCapacity(
    absl::string_view name, absl::string_view value) const {
  return QpackEntry::Size(name, value) <= dynamic_table_capacity_;
}

namespace internal {

QUICHE_NO_EXPORT inline size_t GetSize(const QpackEntry& entry) {
  return entry.Size();
}

QUICHE_NO_EXPORT inline size_t GetSize(
    const QpackEncoderDynamicTable::EntryVariant& entry) {
  return std::visit([](const auto& e) { return e->Size(); }, entry);
}

QUICHE_NO_EXPORT inline size_t GetFrontSize(const QpackDecoderDynamicTable& t) {
  return t.front().Size();
}

QUICHE_NO_EXPORT inline size_t GetFrontSize(const QpackEncoderDynamicTable& t) {
  return t.front_size();
}

QUICHE_NO_EXPORT inline QpackEncoderDynamicTable::EntryVariant NewEntry(
    absl::string_view name, absl::string_view value, uint64_t index,
    QpackEncoderDynamicTable& t) {
  if (t.use_compact()) {
    return QpackDynamicEntry::Create(name, value, index);
  }
  return std::make_unique<QpackEntry>(std::string(name), std::string(value));
}

QUICHE_NO_EXPORT inline QpackEntry NewEntry(absl::string_view name,
                                            absl::string_view value,
                                            uint64_t /*index*/,
                                            QpackDecoderDynamicTable& /*t*/) {
  return QpackEntry{std::string(name), std::string(value)};
}

}  // namespace internal

template <typename DynamicEntryTable>
uint64_t QpackHeaderTableBase<DynamicEntryTable>::InsertEntry(
    absl::string_view name, absl::string_view value) {
  QUICHE_DCHECK(EntryFitsDynamicTableCapacity(name, value));

  const uint64_t index = dropped_entry_count_ + dynamic_entries_.size();

  // Copy name and value before modifying the container, because evicting
  // entries or even inserting a new one might invalidate |name| or |value| if
  // they point to an entry.
  auto new_entry = internal::NewEntry(name, value, index, dynamic_entries_);
  const size_t entry_size = internal::GetSize(new_entry);
  EvictDownToCapacity(dynamic_table_capacity_ - entry_size);

  dynamic_table_size_ += entry_size;
  dynamic_entries_.push_back(std::move(new_entry));

  return index;
}

template <typename DynamicEntryTable>
bool QpackHeaderTableBase<DynamicEntryTable>::SetDynamicTableCapacity(
    uint64_t capacity) {
  if (capacity > maximum_dynamic_table_capacity_) {
    return false;
  }

  dynamic_table_capacity_ = capacity;
  EvictDownToCapacity(capacity);

  QUICHE_DCHECK_LE(dynamic_table_size_, dynamic_table_capacity_);

  return true;
}

template <typename DynamicEntryTable>
bool QpackHeaderTableBase<DynamicEntryTable>::SetMaximumDynamicTableCapacity(
    uint64_t maximum_dynamic_table_capacity) {
  if (maximum_dynamic_table_capacity_ == 0) {
    maximum_dynamic_table_capacity_ = maximum_dynamic_table_capacity;
    max_entries_ = maximum_dynamic_table_capacity / 32;
    return true;
  }
  // If the value is already set, it should not be changed.
  return maximum_dynamic_table_capacity == maximum_dynamic_table_capacity_;
}

template <typename DynamicEntryTable>
void QpackHeaderTableBase<DynamicEntryTable>::RemoveEntryFromEnd() {
  const uint64_t entry_size = internal::GetFrontSize(dynamic_entries_);
  QUICHE_DCHECK_GE(dynamic_table_size_, entry_size);
  dynamic_table_size_ -= entry_size;

  dynamic_entries_.pop_front();
  ++dropped_entry_count_;
}

template <typename DynamicEntryTable>
void QpackHeaderTableBase<DynamicEntryTable>::EvictDownToCapacity(
    uint64_t capacity) {
  while (dynamic_table_size_ > capacity) {
    QUICHE_DCHECK(!dynamic_entries_.empty());
    RemoveEntryFromEnd();
  }
}

class QUICHE_EXPORT QpackEncoderHeaderTable
    : public QpackHeaderTableBase<QpackEncoderDynamicTable> {
 public:
  // Result of header table lookup.
  enum class MatchType {
    kNameAndValue,  // Returned entry matches name and value.
    kName,          // Returned entry matches name only.
    kNoMatch        // No matching entry found.
  };

  // Return type of FindHeaderField() and FindHeaderName(), describing the
  // nature of the match, and the location and index of the matching entry.
  // The value of `is_static` and `index` is undefined if
  // `match_type == MatchType::kNoMatch`.
  struct MatchResult {
    MatchType match_type;
    bool is_static;
    // `index` is zero-based for both static and dynamic table entries.
    uint64_t index;
  };

  QpackEncoderHeaderTable();
  ~QpackEncoderHeaderTable() override = default;

  uint64_t InsertEntry(absl::string_view name,
                       absl::string_view value) override;

  // FindHeaderField() and FindHeaderName() both prefer static table entries to
  // dynamic ones. They both prefer lower index entries within the static table,
  // and higher index (more recent) entries within the dynamic table.

  // Returns `kNameAndValue` and an entry with matching name and value if such
  // exists.
  // Otherwise, returns `kName` and an entry with matching name is such exists.
  // Otherwise, returns `kNoMatch`.
  MatchResult FindHeaderField(absl::string_view name,
                              absl::string_view value) const;

  // Returns `kName` and an entry with matching name is such exists.
  // Otherwise, returns `kNoMatch`.
  MatchResult FindHeaderName(absl::string_view name) const;

  // Returns the size of the largest entry that could be inserted into the
  // dynamic table without evicting entry |index|.  |index| might be larger than
  // inserted_entry_count(), in which case the capacity of the table is
  // returned.  |index| must not be smaller than dropped_entry_count().
  uint64_t MaxInsertSizeWithoutEvictingGivenEntry(uint64_t index) const;

  // Returns the draining index described at
  // https://rfc-editor.org/rfc/rfc9204.html#section-2.1.1.1.
  // Entries with an index larger than or equal to the draining index take up
  // approximately |1.0 - draining_fraction| of dynamic table capacity.  The
  // remaining capacity is taken up by draining entries and unused space.
  // The returned index might not be the index of a valid entry.
  uint64_t draining_index(float draining_fraction) const;

 protected:
  void RemoveEntryFromEnd() override;

 private:
  using NameValueToEntryMap = spdy::HpackHeaderTable::NameValueToEntryMap;
  using NameToEntryMap = spdy::HpackHeaderTable::NameToEntryMap;

  // Static Table

  // |static_index_| and |static_name_index_| are owned by QpackStaticTable
  // singleton.

  // Tracks the unique static entry for a given header name and value.
  const NameValueToEntryMap& static_index_;

  // Tracks the first static entry for a given header name.
  const NameToEntryMap& static_name_index_;

  // Dynamic Table

  struct QUICHE_NO_EXPORT DynamicEntryNameValueHash {
    using is_transparent = void;
    size_t operator()(const QpackDynamicEntry* entry) const {
      return absl::Hash<QpackLookupEntry>{}(
          QpackLookupEntry{entry->name(), entry->value()});
    }
    size_t operator()(const QpackLookupEntry& entry) const {
      return absl::Hash<QpackLookupEntry>{}(entry);
    }
  };
  struct QUICHE_NO_EXPORT DynamicEntryNameValueEq {
    using is_transparent = void;
    bool operator()(const QpackDynamicEntry* lhs,
                    const QpackDynamicEntry* rhs) const {
      return lhs->name() == rhs->name() && lhs->value() == rhs->value();
    }
    bool operator()(const QpackDynamicEntry* lhs,
                    const QpackLookupEntry& rhs) const {
      return lhs->name() == rhs.name && lhs->value() == rhs.value;
    }
    bool operator()(const QpackLookupEntry& lhs,
                    const QpackDynamicEntry* rhs) const {
      return lhs.name == rhs->name() && lhs.value == rhs->value();
    }
  };

  struct QUICHE_NO_EXPORT DynamicEntryNameHash {
    using is_transparent = void;
    size_t operator()(const QpackDynamicEntry* entry) const {
      return absl::Hash<absl::string_view>{}(entry->name());
    }
    size_t operator()(absl::string_view name) const {
      return absl::Hash<absl::string_view>{}(name);
    }
  };
  struct QUICHE_NO_EXPORT DynamicEntryNameEq {
    using is_transparent = void;
    bool operator()(const QpackDynamicEntry* lhs,
                    const QpackDynamicEntry* rhs) const {
      return lhs->name() == rhs->name();
    }
    bool operator()(const QpackDynamicEntry* lhs, absl::string_view rhs) const {
      return lhs->name() == rhs;
    }
    bool operator()(absl::string_view lhs, const QpackDynamicEntry* rhs) const {
      return lhs == rhs->name();
    }
  };

  using CompactDynamicIndexSet =
      absl::flat_hash_set<const QpackDynamicEntry*, DynamicEntryNameValueHash,
                          DynamicEntryNameValueEq>;
  using CompactDynamicNameIndexSet =
      absl::flat_hash_set<const QpackDynamicEntry*, DynamicEntryNameHash,
                          DynamicEntryNameEq>;

  struct QUICHE_NO_EXPORT LegacyDynamicIndices {
    NameValueToEntryMap dynamic_index;
    NameToEntryMap dynamic_name_index;
  };

  struct QUICHE_NO_EXPORT CompactDynamicIndices {
    CompactDynamicIndexSet dynamic_index;
    CompactDynamicNameIndexSet dynamic_name_index;
  };

  using DynamicIndicesVariant =
      std::variant<LegacyDynamicIndices, CompactDynamicIndices>;

  static DynamicIndicesVariant CreateDynamicIndices(bool use_compact);

  // Tracks the most recently inserted dynamic entry for a given header
  // name+value and header name. Entries point to entries owned by
  // |QpackHeaderTableBase::dynamic_entries_|.
  DynamicIndicesVariant dynamic_indices_;
};

class QUICHE_EXPORT QpackDecoderHeaderTable
    : public QpackHeaderTableBase<QpackDecoderDynamicTable> {
 public:
  // Observer interface for dynamic table insertion.
  class QUICHE_EXPORT Observer {
   public:
    virtual ~Observer() = default;

    // Called when inserted_entry_count() reaches the threshold the Observer was
    // registered with.  After this call the Observer automatically gets
    // deregistered.
    virtual void OnInsertCountReachedThreshold() = 0;

    // Called when QpackDecoderHeaderTable is destroyed to let the Observer know
    // that it must not call UnregisterObserver().
    virtual void Cancel() = 0;
  };

  QpackDecoderHeaderTable();
  ~QpackDecoderHeaderTable() override;

  uint64_t InsertEntry(absl::string_view name,
                       absl::string_view value) override;

  // Returns the entry at absolute index |index| from the static or dynamic
  // table according to |is_static|.  |index| is zero based for both the static
  // and the dynamic table.  The returned pointer is valid until the entry is
  // evicted, even if other entries are inserted into the dynamic table.
  // Returns nullptr if entry does not exist.
  const QpackEntry* LookupEntry(bool is_static, uint64_t index) const;

  // Register an observer to be notified when inserted_entry_count() reaches
  // |required_insert_count|.  After the notification, |observer| automatically
  // gets unregistered.  Each observer must only be registered at most once.
  void RegisterObserver(uint64_t required_insert_count, Observer* observer);

  // Unregister previously registered observer.  Must be called with the same
  // |required_insert_count| value that |observer| was registered with.  Must be
  // called before an observer still waiting for notification is destroyed,
  // unless QpackDecoderHeaderTable already called Observer::Cancel(), in which
  // case this method must not be called.
  void UnregisterObserver(uint64_t required_insert_count, Observer* observer);

 private:
  // Static Table entries.  Owned by QpackStaticTable singleton.
  using StaticEntryTable = spdy::HpackHeaderTable::StaticEntryTable;
  const StaticEntryTable& static_entries_;

  // Observers waiting to be notified, sorted by required insert count.
  std::multimap<uint64_t, Observer*> observers_;
};

}  // namespace quic

#endif  // QUICHE_QUIC_CORE_QPACK_QPACK_HEADER_TABLE_H_
