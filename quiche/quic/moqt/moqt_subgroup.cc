// Copyright 2026 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/moqt/moqt_subgroup.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include "absl/algorithm/container.h"
#include "absl/base/nullability.h"
#include "absl/container/fixed_array.h"
#include "absl/container/flat_hash_set.h"
#include "absl/functional/overload.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_types.h"
#include "quiche/quic/moqt/moqt_object.h"
#include "quiche/quic/moqt/moqt_types.h"
#include "quiche/common/platform/api/quiche_logging.h"
#include "quiche/common/quiche_mem_slice.h"
#include "quiche/common/quiche_status_utils.h"
#include "quiche/common/quiche_weak_ptr.h"
#include "quiche/web_transport/web_transport.h"

namespace moqt {
namespace {

absl::Status ValidatePayloadFragment(
    const MoqtSubgroupObjectPayloadFragment& payload,
    const MoqtSubgroupObjectHeader* absl_nullable last_header,
    quic::QuicByteCount current_byte_count) {
  if (last_header == nullptr) {
    return absl::FailedPreconditionError(
        "Adding object payload without a pending object");
  }
  if (payload.payload_bytes.empty()) {
    return absl::InvalidArgumentError(
        "Object payload fragment cannot be empty");
  }
  if (payload.payload_bytes.length() >
      last_header->payload_length - current_byte_count) {
    return absl::InvalidArgumentError(
        "Object payload exceeds declared payload length");
  }
  return absl::OkStatus();
}

absl::Status ValidateObjectHeader(
    const MoqtSubgroupHeader& subgroup_header,
    const MoqtSubgroupObjectHeader& header,
    const MoqtSubgroupObjectHeader* absl_nullable last_header) {
  if (last_header != nullptr) {
    if (last_header->status == MoqtObjectStatus::kEndOfGroup ||
        last_header->status == MoqtObjectStatus::kEndOfTrack) {
      return absl::InvalidArgumentError(
          "Cannot add objects after EndOfGroup or EndOfTrack");
    }
    if (header.object_id <= last_header->object_id) {
      return absl::InvalidArgumentError(
          "Object ID must be strictly increasing within a subgroup");
    }
  }
  if (!subgroup_header.has_properties && !header.properties.empty()) {
    return absl::InvalidArgumentError(
        "Object has properties on a subgroup without PROPERTIES flag");
  }
  if (header.status != MoqtObjectStatus::kNormal &&
      header.payload_length != 0) {
    return absl::InvalidArgumentError(
        "Non-normal object must have zero payload length");
  }
  if (header.status != MoqtObjectStatus::kNormal &&
      !header.properties.empty()) {
    return absl::InvalidArgumentError(
        "Non-normal object must have empty properties");
  }
  return absl::OkStatus();
}

}  // namespace

MoqtSubgroup::MoqtSubgroup(MoqtSubgroupHeader header,
                           const quic::QuicClock* absl_nonnull clock)
    : header_(header), clock_(*clock), weak_factory_(this) {}

MoqtSubgroup::ListenerHandle::ListenerHandle(
    MoqtSubgroup* absl_nonnull subgroup,
    MoqtSubgroupListener* absl_nonnull listener)
    : subgroup_(subgroup->weak_factory_.Create()), listener_(listener) {}

MoqtSubgroup::ListenerHandle& MoqtSubgroup::ListenerHandle::operator=(
    ListenerHandle&& other) {
  if (this == &other) {
    return *this;
  }
  Unregister();
  subgroup_ = std::move(other.subgroup_);
  listener_ = other.listener_;
  return *this;
}

MoqtSubgroup::ListenerHandle::~ListenerHandle() { Unregister(); }

void MoqtSubgroup::ListenerHandle::Unregister() {
  MoqtSubgroup* subgroup = subgroup_.GetIfAvailable();
  if (subgroup == nullptr) {
    return;
  }
  subgroup->active_listeners_.erase(listener_);
  subgroup->all_listeners_.erase(listener_);
  subgroup_ = quiche::QuicheWeakPtr<MoqtSubgroup>();
}

void MoqtSubgroup::ListenerHandle::Reactivate() {
  MoqtSubgroup* subgroup = subgroup_.GetIfAvailable();
  if (subgroup == nullptr) {
    return;
  }
  subgroup->active_listeners_.insert(listener_);
}

MoqtSubgroupItem MoqtSubgroup::ItemFromRetained(
    const MoqtSubgroupItemRetained& item) {
  return std::visit(
      absl::Overload{
          [](const MoqtSubgroupObjectPayloadFragmentRetained& fragment)
              -> MoqtSubgroupItem {
            // Make the deleter for the returned QuicheMemSlice own a shared_ptr
            // to the original slice.
            return MoqtSubgroupObjectPayloadFragment(quiche::QuicheMemSlice(
                fragment.payload_bytes->data(),
                fragment.payload_bytes->length(),
                [p = fragment.payload_bytes](absl::string_view) mutable {
                  p.reset();
                }));
          },
          [](const auto& other) -> MoqtSubgroupItem { return other; }},
      item);
}

MoqtSubgroup::MoqtSubgroupItemRetained MoqtSubgroup::ItemToRetained(
    MoqtSubgroupItem item) {
  return std::visit(
      absl::Overload{
          [](MoqtSubgroupObjectPayloadFragment fragment)
              -> MoqtSubgroupItemRetained {
            return MoqtSubgroupObjectPayloadFragmentRetained{
                .payload_bytes = std::make_shared<quiche::QuicheMemSlice>(
                    std::move(fragment).payload_bytes)};
          },
          [](auto other) -> MoqtSubgroupItemRetained { return other; }},
      std::move(item));
}

MoqtSubgroup::MoqtSubgroupItemIndex MoqtSubgroup::GetFirstItem() const {
  // Currently this is zero since we currently never truncate the front of the
  // subgroup.
  return 0;
}

std::optional<MoqtSubgroup::MoqtSubgroupItemIndex>
MoqtSubgroup::GetFirstItemForObject(uint64_t min_object_id) const {
  auto it = absl::c_lower_bound(
      object_headers_, min_object_id,
      [this](MoqtSubgroupItemIndex index, uint64_t object_id) {
        const MoqtSubgroupObjectHeader* header = GetHeaderItem(index);
        QUICHE_DCHECK(header != nullptr);
        const uint64_t other_object_id =
            header != nullptr ? header->object_id : 0;  // Defense-in-depth.
        return other_object_id < object_id;
      });
  if (it == object_headers_.end()) {
    return std::nullopt;
  }
  return *it;
}

std::optional<MoqtSubgroupItem> MoqtSubgroup::GetItem(
    MoqtSubgroupItemIndex item) const {
  if (item >= items_.size()) {
    return std::nullopt;
  }
  return ItemFromRetained(items_[item]);
}

absl::Status MoqtSubgroup::ValidateNewItems(
    absl::Span<const MoqtSubgroupItem> items) const {
  bool has_fin = has_received_fin();
  const MoqtSubgroupObjectHeader* last_header = GetNewestObjectHeader();
  quic::QuicByteCount byte_count = current_object_byte_count_;

  for (const MoqtSubgroupItem& item : items) {
    if (has_fin) {
      return absl::FailedPreconditionError("Receiving objects after a FIN");
    }

    // Both a new object header and a FIN indicate that the previous object is
    // over.
    if (!std::holds_alternative<MoqtSubgroupObjectPayloadFragment>(item) &&
        last_header != nullptr && byte_count != last_header->payload_length) {
      return absl::InvalidArgumentError(
          "Object actual size mismatched with metadata");
    }

    QUICHE_RETURN_IF_ERROR(std::visit(
        absl::Overload{
            [&](const MoqtSubgroupObjectPayloadFragment& payload)
                -> absl::Status {
              QUICHE_RETURN_IF_ERROR(
                  ValidatePayloadFragment(payload, last_header, byte_count));
              byte_count += payload.payload_bytes.length();
              return absl::OkStatus();
            },
            [&](const MoqtSubgroupObjectHeader& object_header) -> absl::Status {
              QUICHE_RETURN_IF_ERROR(
                  ValidateObjectHeader(header_, object_header, last_header));
              last_header = &object_header;
              byte_count = 0;
              return absl::OkStatus();
            },
            [&](const MoqtSubgroupFin&) -> absl::Status {
              has_fin = true;
              byte_count = 0;
              return absl::OkStatus();
            },
        },
        item));
  }
  return absl::OkStatus();
}

absl::Status MoqtSubgroup::Add(absl::Span<MoqtSubgroupItem> items) {
  if (reset_error_.has_value()) {
    return absl::FailedPreconditionError("Subgroup has been reset");
  }
  if (items.empty()) {
    return absl::OkStatus();
  }
  QUICHE_RETURN_IF_ERROR(ValidateNewItems(items));

  for (MoqtSubgroupItem& item : items) {
    std::visit(absl::Overload{
                   [&](const MoqtSubgroupObjectPayloadFragment& payload) {
                     current_object_byte_count_ +=
                         payload.payload_bytes.length();
                   },
                   [&](const MoqtSubgroupObjectHeader&) {
                     current_object_byte_count_ = 0;
                     object_headers_.push_back(items_.size());
                   },
                   [&](const MoqtSubgroupFin&) {
                     current_object_byte_count_ = 0;
                     fin_received_at_ = clock_.ApproximateNow();
                   },
               },
               item);
    items_.push_back(ItemToRetained(std::move(item)));
  }

  // Notify all subscribers while aggressively defending against the possibility
  // of `this` being deleted or any individual listeners being removed.
  const bool received_fin = has_received_fin();
  quiche::QuicheWeakPtr<MoqtSubgroup> self = weak_factory_.Create();
  NotifyActiveListeners();
  if (!self.IsValid()) {
    return absl::OkStatus();
  }
  if (received_fin) {
    NotifyAllListenersAboutFin();
  }
  return absl::OkStatus();
}

void MoqtSubgroup::NotifyActiveListeners() {
  absl::flat_hash_set<MoqtSubgroupListener*> listeners =
      std::move(active_listeners_);
  active_listeners_.clear();
  quiche::QuicheWeakPtr<MoqtSubgroup> self = weak_factory_.Create();
  for (MoqtSubgroupListener* listener : listeners) {
    if (!all_listeners_.contains(listener)) {
      continue;
    }
    bool reactivate = listener->OnNewItemAvailable();
    if (!self.IsValid()) {
      return;
    }
    if (reactivate && all_listeners_.contains(listener)) {
      active_listeners_.insert(listener);
    }
  }
}

void MoqtSubgroup::NotifyAllListenersAboutFin() {
  // Inactive listeners need to set the timer regardless of whether they are
  // write-blocked or not.
  absl::FixedArray<MoqtSubgroupListener*> listeners(all_listeners_.begin(),
                                                    all_listeners_.end());
  quiche::QuicheWeakPtr<MoqtSubgroup> self = weak_factory_.Create();
  for (MoqtSubgroupListener* listener : listeners) {
    if (!all_listeners_.contains(listener)) {
      continue;
    }
    listener->OnFinAvailable();
    if (!self.IsValid()) {
      return;
    }
  }
}

void MoqtSubgroup::Reset(webtransport::StreamErrorCode error_code) {
  if (reset_error_.has_value()) {
    return;
  }
  reset_error_ = error_code;
  absl::FixedArray<MoqtSubgroupListener*> listeners(all_listeners_.begin(),
                                                    all_listeners_.end());
  quiche::QuicheWeakPtr<MoqtSubgroup> self = weak_factory_.Create();
  for (MoqtSubgroupListener* listener : listeners) {
    if (!all_listeners_.contains(listener)) {
      continue;
    }
    listener->OnReset(error_code);
    if (!self.IsValid()) {
      return;
    }
  }
}

MoqtSubgroup::ListenerHandle MoqtSubgroup::AddListener(
    MoqtSubgroupListener* absl_nonnull listener) {
  QUICHE_DCHECK(!all_listeners_.contains(listener));
  all_listeners_.insert(listener);
  return ListenerHandle(this, listener);
}

const MoqtSubgroupObjectHeader* absl_nullable MoqtSubgroup::GetHeaderItem(
    MoqtSubgroupItemIndex item) const {
  const MoqtSubgroupItemRetained* item_ptr = GetRetainedItem(item);
  return std::get_if<MoqtSubgroupObjectHeader>(item_ptr);
}

PublishedObjectMetadata MoqtSubgroup::ToPublishedObjectMetadata(
    const MoqtSubgroupObjectHeader& header) const {
  const MoqtSubgroupObjectHeader* first_object_header = GetHeaderItem(0);
  const bool is_first_object =
      header_.has_first_object && first_object_header != nullptr &&
      header.object_id == first_object_header->object_id;
  return PublishedObjectMetadata{
      .location = Location(header_.index.group, header.object_id),
      .subgroup = header_.index.subgroup,
      .properties = header.properties,
      .status = header.status,
      .publisher_priority = header_.publisher_priority,
      .first_object_in_subgroup = is_first_object,
      .payload_length = header.payload_length,
      .arrival_time = header.arrival_time,
  };
}

const MoqtSubgroupObjectHeader* absl_nullable
MoqtSubgroup::GetNewestObjectHeader() const {
  if (object_headers_.empty()) {
    return nullptr;
  }
  return GetHeaderItem(object_headers_.back());
}

const MoqtSubgroup::MoqtSubgroupItemRetained* absl_nullable
MoqtSubgroup::GetRetainedItem(MoqtSubgroupItemIndex index) const {
  if (index >= items_.size()) {
    return nullptr;
  }
  return &items_[index];
}

}  // namespace moqt
