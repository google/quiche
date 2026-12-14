// Copyright 2026 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef QUICHE_QUIC_MOQT_MOQT_SUBGROUP_H_
#define QUICHE_QUIC_MOQT_MOQT_SUBGROUP_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

#include "absl/base/nullability.h"
#include "absl/container/flat_hash_set.h"
#include "absl/status/status.h"
#include "absl/types/span.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_time.h"
#include "quiche/quic/core/quic_types.h"
#include "quiche/quic/moqt/moqt_key_value_pair.h"
#include "quiche/quic/moqt/moqt_object.h"
#include "quiche/quic/moqt/moqt_priority.h"
#include "quiche/quic/moqt/moqt_types.h"
#include "quiche/common/platform/api/quiche_export.h"
#include "quiche/common/quiche_mem_slice.h"
#include "quiche/common/quiche_weak_ptr.h"
#include "quiche/web_transport/web_transport.h"

namespace moqt {

struct QUICHE_EXPORT MoqtSubgroupObjectHeader {
  uint64_t object_id = 0;
  ObjectProperties properties = {};
  MoqtObjectStatus status = MoqtObjectStatus::kNormal;
  uint64_t payload_length = 0;
  quic::QuicTime arrival_time = quic::QuicTime::Zero();

  bool operator==(const MoqtSubgroupObjectHeader& other) const = default;
};
struct QUICHE_EXPORT MoqtSubgroupObjectPayloadFragment {
  quiche::QuicheMemSlice payload_bytes;
};
struct QUICHE_EXPORT MoqtSubgroupFin {};

// MoqtSubgroupItem represents things that can occur on the stream: object
// headers, object payload fragments, and a FIN at the end.
using MoqtSubgroupItem =
    std::variant<MoqtSubgroupObjectHeader, MoqtSubgroupObjectPayloadFragment,
                 MoqtSubgroupFin>;

// MoqtSubgroupHeader represents the fields indicated in the subgroup header.
struct QUICHE_EXPORT MoqtSubgroupHeader {
  DataStreamIndex index;
  MoqtPriority publisher_priority = kDefaultPublisherPriority;

  // PROPERTIES header flag. If false, no object in the subgroup contains
  // properties.
  bool has_properties : 1 = false;

  // END_OF_GROUP header flag.  If true, the last object of the subgroup is the
  // last object of the group.
  bool has_end_of_group : 1 = false;

  // FIRST_OBJECT header flag.  If false, this means that the first object of
  // the subgroup is not present, most commonly due to subscribing mid-group.
  bool has_first_object : 1 = true;

  int reserved : 5 = 0;

  bool operator==(const MoqtSubgroupHeader& other) const = default;
};

// MoqtSubgroupListener interface allows downstream subscribers to listen to
// events on an individual subgroup.
//
// A listener starts out in inactive state, where it is not notified about new
// items available; it can mark itself as active by calling `Reactivate()` on
// the ListenerHandle, or returning true from `OnNewItemAvailable`.  This allows
// MoqtSubgroup to avoid notifying listeners that are currently write-blocked.
class QUICHE_EXPORT MoqtSubgroupListener {
 public:
  virtual ~MoqtSubgroupListener() = default;

  // Called if the listener is active, and a new item is available.  If the
  // callback returns true, the listener is added back into the active list.
  virtual bool OnNewItemAvailable() = 0;

  // Called when the FIN is received; unlike `OnNewItemAvailable`, this is
  // always called immediately, allowing the subgroup to set the timeout timer.
  virtual void OnFinAvailable() = 0;

  // Called when the original subgroup is reset, and the reset needs to be
  // propagated.
  virtual void OnReset(webtransport::StreamErrorCode error_code) = 0;
};

// MoqtSubgroup is an in-memory representation of an MOQT subgroup as it is
// retained inside the upstream publisher object.  MoqtSubgroup is responsible
// both for tracking the subgroup state, and all of the downstream listeners of
// the subgroup. Downstream listeners can interact with the subgroup object via
// a ListenerHandle.
//
// Typically, a MoqtTrackPublisher holds an owned read-write instance of
// MoqtSubgroup, and data stream visitors hold a read-only weak pointer (called
// handle).
//
// MoqtSubgroup assumes one linear subgroup; it does not accommodate "split"
// subgroup use cases that can arise from protocol events like the FORWARD flag
// being changed to 0 and then 1.  For those cases, a new subgroup object has to
// be created.
class QUICHE_EXPORT MoqtSubgroup {
 public:
  // ListenerHandle holds a weak pointer to a subgroup.  It will automatically
  // unregister the listener when deleted.
  class QUICHE_EXPORT ListenerHandle final {
   public:
    ListenerHandle() = default;
    ~ListenerHandle();

    ListenerHandle(const ListenerHandle&) = delete;
    ListenerHandle(ListenerHandle&&) = default;
    ListenerHandle& operator=(const ListenerHandle&) = delete;
    ListenerHandle& operator=(ListenerHandle&& other);

    const MoqtSubgroup* absl_nullable Get() const {
      return subgroup_.GetIfAvailable();
    }

    // Marks the listener as active; see `MoqtSubgroupListener` for details.
    void Reactivate();

   private:
    friend class MoqtSubgroup;

    ListenerHandle(MoqtSubgroup* absl_nonnull subgroup,
                   MoqtSubgroupListener* absl_nonnull listener);
    void Unregister();

    quiche::QuicheWeakPtr<MoqtSubgroup> subgroup_;
    MoqtSubgroupListener* absl_nullable listener_ = nullptr;
  };

  // Offset into the queue.  An offset can be directly incremented; do not
  // assume, however, that `0` is always available.
  using MoqtSubgroupItemIndex = size_t;

  MoqtSubgroup(MoqtSubgroupHeader header,
               const quic::QuicClock* absl_nonnull clock);

  // Since other classes retain pointers to MoqtSubgroup, it is neither copyable
  // nor movable.
  MoqtSubgroup(const MoqtSubgroup&) = delete;
  MoqtSubgroup(MoqtSubgroup&&) = delete;
  MoqtSubgroup& operator=(const MoqtSubgroup&) = delete;
  MoqtSubgroup& operator=(MoqtSubgroup&&) = delete;

  // Returns the index of the first available item in the queue.
  MoqtSubgroupItemIndex GetFirstItem() const;

  // Returns the index of the first `MoqtSubgroupObjectHeader` item whose
  // object ID is at least `min_object_id`, or `std::nullopt` if no such
  // object is currently in the subgroup.
  std::optional<MoqtSubgroupItemIndex> GetFirstItemForObject(
      uint64_t min_object_id) const;

  // Returns the item at index `item` if it exists, or `std::nullopt`
  // otherwise.
  std::optional<MoqtSubgroupItem> GetItem(MoqtSubgroupItemIndex item) const;

  // Returns the object header at index `item`, or nullptr if `item` does not
  // exist or is not an object header.
  const MoqtSubgroupObjectHeader* absl_nullable GetHeaderItem(
      MoqtSubgroupItemIndex item) const;

  // Converts `header` into `PublishedObjectMetadata` by filling in the
  // subgroup-level fields from `header_`.
  PublishedObjectMetadata ToPublishedObjectMetadata(
      const MoqtSubgroupObjectHeader& header) const;

  // Subgroup header bits.
  const MoqtSubgroupHeader& header() const { return header_; }
  // Time at which the subgroup FIN has been received, or `std::nullopt` if the
  // FIN has not been received yet.  Used for subgroup timeout handling.
  std::optional<quic::QuicTime> fin_received_at() const {
    return fin_received_at_;
  }
  // If true, FIN has been received for the subgroup.
  bool has_received_fin() const { return fin_received_at_.has_value(); }
  // Stream error code with which the subgroup was reset, or `std::nullopt` if
  // the subgroup has not been reset.
  std::optional<webtransport::StreamErrorCode> reset_error() const {
    return reset_error_;
  }

  // Validates and appends new items to the end of the subgroup.  Moves all
  // values of `items` out and notifies subgroup listeners on success.  If
  // validation fails, returns an error and leaves the subgroup unmodified.
  [[nodiscard]] absl::Status Add(absl::Span<MoqtSubgroupItem> items);

  // Registers `listener` with the subgroup.  The listener will start inactive.
  // If the subgroup has already received FIN and/or RESET, the listener will be
  // added, but no callbacks will be called for those events; the listener has
  // to check the FIN/RESET state manually.
  [[nodiscard]] ListenerHandle AddListener(
      MoqtSubgroupListener* absl_nonnull listener);
  void Reset(webtransport::StreamErrorCode error_code);

 private:
  struct MoqtSubgroupObjectPayloadFragmentRetained {
    std::shared_ptr<quiche::QuicheMemSlice> payload_bytes;
  };
  // Mirror of `MoqtSubgroupItem` that wraps the original application-supplied
  // QuicheMemSlice into a shared_ptr so that it can be passed to the downstream
  // subscriptions without copying.
  using MoqtSubgroupItemRetained =
      std::variant<MoqtSubgroupObjectHeader,
                   MoqtSubgroupObjectPayloadFragmentRetained, MoqtSubgroupFin>;

  static MoqtSubgroupItem ItemFromRetained(
      const MoqtSubgroupItemRetained& item);
  static MoqtSubgroupItemRetained ItemToRetained(MoqtSubgroupItem item);

  const MoqtSubgroupItemRetained* absl_nullable GetRetainedItem(
      MoqtSubgroupItemIndex index) const;
  const MoqtSubgroupObjectHeader* absl_nullable GetNewestObjectHeader() const;
  absl::Status ValidateNewItems(absl::Span<const MoqtSubgroupItem> items) const;

  void NotifyActiveListeners();
  void NotifyAllListenersAboutFin();

  std::vector<MoqtSubgroupItemRetained> items_;
  // Indices in `items_` of all `MoqtSubgroupObjectHeader` entries.
  std::vector<MoqtSubgroupItemIndex> object_headers_;
  const MoqtSubgroupHeader header_;
  const quic::QuicClock& clock_;
  std::optional<quic::QuicTime> fin_received_at_;
  std::optional<webtransport::StreamErrorCode> reset_error_;
  // Payload bytes received so far for the most recently added object; primarily
  // tracked for input validation.
  quic::QuicByteCount current_object_byte_count_ = 0;

  absl::flat_hash_set<MoqtSubgroupListener*> all_listeners_;
  // Subset of `all_listeners_` that will be notified on the next `Add()`.
  absl::flat_hash_set<MoqtSubgroupListener*> active_listeners_;

  // Must be the last member.
  quiche::QuicheWeakPtrFactory<MoqtSubgroup> weak_factory_;
};

}  // namespace moqt

#endif  // QUICHE_QUIC_MOQT_MOQT_SUBGROUP_H_
