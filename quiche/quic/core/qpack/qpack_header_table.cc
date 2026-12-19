// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/qpack/qpack_header_table.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <variant>

#include "absl/strings/string_view.h"
#include "quiche/quic/core/qpack/qpack_static_table.h"
#include "quiche/quic/platform/api/quic_flag_utils.h"
#include "quiche/quic/platform/api/quic_flags.h"
#include "quiche/quic/platform/api/quic_logging.h"
#include "quiche/common/platform/api/quiche_logging.h"

namespace quic {

// static
QpackDynamicEntry::Ptr QpackDynamicEntry::Create(absl::string_view name,
                                                 absl::string_view value,
                                                 uint64_t index) {
  QUICHE_CHECK_LE(name.size(), std::numeric_limits<uint32_t>::max());
  QUICHE_CHECK_LE(value.size(), std::numeric_limits<uint32_t>::max());
  static_assert(alignof(QpackDynamicEntry) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__);
  static_assert(kQpackEntrySizeOverhead >= sizeof(QpackDynamicEntry));
  constexpr uint64_t kMaxPayloadSize =
      std::numeric_limits<size_t>::max() - kQpackEntrySizeOverhead;
  QUICHE_CHECK_LE(static_cast<uint64_t>(name.size()) + value.size(),
                  kMaxPayloadSize);
  const size_t total_size =
      sizeof(QpackDynamicEntry) + name.size() + value.size();
  void* mem = ::operator new(total_size);
  auto* entry =
      new (mem) QpackDynamicEntry(static_cast<uint32_t>(name.size()),
                                  static_cast<uint32_t>(value.size()), index);
  char* dst = reinterpret_cast<char*>(mem) + sizeof(QpackDynamicEntry);
  if (!name.empty()) {
    std::memcpy(dst, name.data(), name.size());
  }
  if (!value.empty()) {
    std::memcpy(dst + name.size(), value.data(), value.size());
  }
  return Ptr(entry);
}

// static
QpackEncoderHeaderTable::DynamicIndicesVariant
QpackEncoderHeaderTable::CreateDynamicIndices(bool use_compact) {
  if (use_compact) {
    return DynamicIndicesVariant(std::in_place_type<CompactDynamicIndices>);
  }
  return DynamicIndicesVariant(std::in_place_type<LegacyDynamicIndices>);
}

QpackEncoderHeaderTable::QpackEncoderHeaderTable()
    : QpackHeaderTableBase<QpackEncoderDynamicTable>(QpackEncoderDynamicTable(
          GetQuicReloadableFlag(quic_compact_qpack_encoder_header_table))),
      static_index_(ObtainQpackStaticTable().GetStaticIndex()),
      static_name_index_(ObtainQpackStaticTable().GetStaticNameIndex()),
      dynamic_indices_(CreateDynamicIndices(dynamic_entries().use_compact())) {
  if (dynamic_entries().use_compact()) {
    QUIC_RELOADABLE_FLAG_COUNT(quic_compact_qpack_encoder_header_table);
  }
}

uint64_t QpackEncoderHeaderTable::InsertEntry(absl::string_view name,
                                              absl::string_view value) {
  const uint64_t index =
      QpackHeaderTableBase<QpackEncoderDynamicTable>::InsertEntry(name, value);

  if (dynamic_entries().use_compact()) {
    auto& compact = std::get<CompactDynamicIndices>(dynamic_indices_);
    const QpackDynamicEntry* entry =
        dynamic_entries().compact_entries().back().get();

    auto index_result = compact.dynamic_index.insert(entry);
    if (!index_result.second) {
      // Replace existing entry so dynamic_index tracks the most recent one.
      QUICHE_DCHECK_GT(index, (*index_result.first)->index());
      compact.dynamic_index.erase(index_result.first);
      auto result = compact.dynamic_index.insert(entry);
      QUICHE_CHECK(result.second);
    }

    auto name_result = compact.dynamic_name_index.insert(entry);
    if (!name_result.second) {
      // Replace existing entry so dynamic_name_index tracks the most recent
      // one.
      QUICHE_DCHECK_GT(index, (*name_result.first)->index());
      compact.dynamic_name_index.erase(name_result.first);
      auto result = compact.dynamic_name_index.insert(entry);
      QUICHE_CHECK(result.second);
    }

    return index;
  }

  auto& legacy = std::get<LegacyDynamicIndices>(dynamic_indices_);
  // Make name and value point to the new entry.
  name = dynamic_entries().legacy_entries().back()->name();
  value = dynamic_entries().legacy_entries().back()->value();

  auto index_result = legacy.dynamic_index.insert(
      std::make_pair(QpackLookupEntry{name, value}, index));
  if (!index_result.second) {
    // An entry with the same name and value already exists.  It needs to be
    // replaced, because |dynamic_index_| tracks the most recent entry for a
    // given name and value.
    QUICHE_DCHECK_GT(index, index_result.first->second);
    legacy.dynamic_index.erase(index_result.first);
    auto result = legacy.dynamic_index.insert(
        std::make_pair(QpackLookupEntry{name, value}, index));
    QUICHE_CHECK(result.second);
  }

  auto name_result = legacy.dynamic_name_index.insert({name, index});
  if (!name_result.second) {
    // An entry with the same name already exists.  It needs to be replaced,
    // because |dynamic_name_index_| tracks the most recent entry for a given
    // name.
    QUICHE_DCHECK_GT(index, name_result.first->second);
    legacy.dynamic_name_index.erase(name_result.first);
    auto result = legacy.dynamic_name_index.insert({name, index});
    QUICHE_CHECK(result.second);
  }

  return index;
}

QpackEncoderHeaderTable::MatchResult QpackEncoderHeaderTable::FindHeaderField(
    absl::string_view name, absl::string_view value) const {
  QpackLookupEntry query{name, value};

  // Look for exact match in static table.
  auto index_it = static_index_.find(query);
  if (index_it != static_index_.end()) {
    return {/* match_type = */ MatchType::kNameAndValue,
            /* is_static = */ true,
            /* index = */ index_it->second};
  }

  // Look for exact match in dynamic table.
  if (const auto* compact =
          std::get_if<CompactDynamicIndices>(&dynamic_indices_)) {
    auto compact_it = compact->dynamic_index.find(query);
    if (compact_it != compact->dynamic_index.end()) {
      return {/* match_type = */ MatchType::kNameAndValue,
              /* is_static = */ false,
              /* index = */ (*compact_it)->index()};
    }
  } else {
    const auto* legacy = std::get_if<LegacyDynamicIndices>(&dynamic_indices_);
    index_it = legacy->dynamic_index.find(query);
    if (index_it != legacy->dynamic_index.end()) {
      return {/* match_type = */ MatchType::kNameAndValue,
              /* is_static = */ false,
              /* index = */ index_it->second};
    }
  }

  return FindHeaderName(name);
}

QpackEncoderHeaderTable::MatchResult QpackEncoderHeaderTable::FindHeaderName(
    absl::string_view name) const {
  // Look for name match in static table.
  auto name_index_it = static_name_index_.find(name);
  if (name_index_it != static_name_index_.end()) {
    return {/* match_type = */ MatchType::kName,
            /* is_static = */ true,
            /* index = */ name_index_it->second};
  }

  // Look for name match in dynamic table.
  if (const auto* compact =
          std::get_if<CompactDynamicIndices>(&dynamic_indices_)) {
    auto compact_it = compact->dynamic_name_index.find(name);
    if (compact_it != compact->dynamic_name_index.end()) {
      return {/* match_type = */ MatchType::kName,
              /* is_static = */ false,
              /* index = */ (*compact_it)->index()};
    }
  } else {
    const auto* legacy = std::get_if<LegacyDynamicIndices>(&dynamic_indices_);
    name_index_it = legacy->dynamic_name_index.find(name);
    if (name_index_it != legacy->dynamic_name_index.end()) {
      return {/* match_type = */ MatchType::kName,
              /* is_static = */ false,
              /* index = */ name_index_it->second};
    }
  }

  return {/* match_type = */ MatchType::kNoMatch,
          /* is_static = */ false,
          /* index = */ 0};
}

uint64_t QpackEncoderHeaderTable::MaxInsertSizeWithoutEvictingGivenEntry(
    uint64_t index) const {
  QUICHE_DCHECK_LE(dropped_entry_count(), index);

  if (index > inserted_entry_count()) {
    // All entries are allowed to be evicted.
    return dynamic_table_capacity();
  }

  // Initialize to current available capacity.
  uint64_t max_insert_size = dynamic_table_capacity() - dynamic_table_size();

  uint64_t entry_index = dropped_entry_count();
  if (dynamic_entries().use_compact()) {
    for (const auto& entry : dynamic_entries().compact_entries()) {
      if (entry_index >= index) {
        break;
      }
      ++entry_index;
      max_insert_size += entry->Size();
    }
  } else {
    for (const auto& entry : dynamic_entries().legacy_entries()) {
      if (entry_index >= index) {
        break;
      }
      ++entry_index;
      max_insert_size += entry->Size();
    }
  }

  return max_insert_size;
}

uint64_t QpackEncoderHeaderTable::draining_index(
    float draining_fraction) const {
  QUICHE_DCHECK_LE(0.0, draining_fraction);
  QUICHE_DCHECK_LE(draining_fraction, 1.0);

  const uint64_t required_space = draining_fraction * dynamic_table_capacity();
  uint64_t space_above_draining_index =
      dynamic_table_capacity() - dynamic_table_size();

  if (dynamic_entries().empty() ||
      space_above_draining_index >= required_space) {
    return dropped_entry_count();
  }

  uint64_t entry_index = dropped_entry_count();
  if (dynamic_entries().use_compact()) {
    const auto& entries = dynamic_entries().compact_entries();
    auto it = entries.begin();
    while (space_above_draining_index < required_space) {
      space_above_draining_index += (*it)->Size();
      ++it;
      ++entry_index;
      if (it == entries.end()) {
        return inserted_entry_count();
      }
    }
  } else {
    const auto& entries = dynamic_entries().legacy_entries();
    auto it = entries.begin();
    while (space_above_draining_index < required_space) {
      space_above_draining_index += (*it)->Size();
      ++it;
      ++entry_index;
      if (it == entries.end()) {
        return inserted_entry_count();
      }
    }
  }

  return entry_index;
}

void QpackEncoderHeaderTable::RemoveEntryFromEnd() {
  if (dynamic_entries().use_compact()) {
    auto& compact = std::get<CompactDynamicIndices>(dynamic_indices_);
    const QpackDynamicEntry* const entry =
        dynamic_entries().compact_entries().front().get();

    auto index_it = compact.dynamic_index.find(entry);
    // Remove |dynamic_index| entry only if it points to the evicted entry.
    if (index_it != compact.dynamic_index.end() && *index_it == entry) {
      compact.dynamic_index.erase(index_it);
    }

    auto name_it = compact.dynamic_name_index.find(entry);
    // Remove |dynamic_name_index| entry only if it points to the evicted entry.
    if (name_it != compact.dynamic_name_index.end() && *name_it == entry) {
      compact.dynamic_name_index.erase(name_it);
    }

    QpackHeaderTableBase<QpackEncoderDynamicTable>::RemoveEntryFromEnd();
    // absl::flat_hash_set::erase() does not shrink its backing array, so
    // clear() when empty to free hash table storage.
    if (dynamic_entries().empty()) {
      compact.dynamic_index.clear();
      compact.dynamic_name_index.clear();
    }
    return;
  }

  auto& legacy = std::get<LegacyDynamicIndices>(dynamic_indices_);
  const QpackEntry* const entry =
      dynamic_entries().legacy_entries().front().get();
  const uint64_t index = dropped_entry_count();

  auto index_it = legacy.dynamic_index.find({entry->name(), entry->value()});
  // Remove |dynamic_index_| entry only if it points to the same
  // QpackEntry in dynamic_entries().
  if (index_it != legacy.dynamic_index.end() && index_it->second == index) {
    legacy.dynamic_index.erase(index_it);
  }

  auto name_it = legacy.dynamic_name_index.find(entry->name());
  // Remove |dynamic_name_index_| entry only if it points to the same
  // QpackEntry in dynamic_entries().
  if (name_it != legacy.dynamic_name_index.end() && name_it->second == index) {
    legacy.dynamic_name_index.erase(name_it);
  }

  QpackHeaderTableBase<QpackEncoderDynamicTable>::RemoveEntryFromEnd();
}

QpackDecoderHeaderTable::QpackDecoderHeaderTable()
    : static_entries_(ObtainQpackStaticTable().GetStaticEntries()) {}

QpackDecoderHeaderTable::~QpackDecoderHeaderTable() {
  for (auto& entry : observers_) {
    entry.second->Cancel();
  }
}

uint64_t QpackDecoderHeaderTable::InsertEntry(absl::string_view name,
                                              absl::string_view value) {
  const uint64_t index =
      QpackHeaderTableBase<QpackDecoderDynamicTable>::InsertEntry(name, value);

  // Notify and deregister observers whose threshold is met, if any.
  while (!observers_.empty()) {
    auto it = observers_.begin();
    if (it->first > inserted_entry_count()) {
      break;
    }
    Observer* observer = it->second;
    observers_.erase(it);
    observer->OnInsertCountReachedThreshold();
  }

  return index;
}

const QpackEntry* QpackDecoderHeaderTable::LookupEntry(bool is_static,
                                                       uint64_t index) const {
  if (is_static) {
    if (index >= static_entries_.size()) {
      return nullptr;
    }

    return &static_entries_[index];
  }

  if (index < dropped_entry_count()) {
    return nullptr;
  }

  index -= dropped_entry_count();

  if (index >= dynamic_entries().size()) {
    return nullptr;
  }

  return &dynamic_entries()[index];
}

void QpackDecoderHeaderTable::RegisterObserver(uint64_t required_insert_count,
                                               Observer* observer) {
  QUICHE_DCHECK_GT(required_insert_count, 0u);
  observers_.insert({required_insert_count, observer});
}

void QpackDecoderHeaderTable::UnregisterObserver(uint64_t required_insert_count,
                                                 Observer* observer) {
  auto it = observers_.lower_bound(required_insert_count);
  while (it != observers_.end() && it->first == required_insert_count) {
    if (it->second == observer) {
      observers_.erase(it);
      return;
    }
    ++it;
  }

  // |observer| must have been registered.
  QUICHE_NOTREACHED();
}

}  // namespace quic
