// Copyright 2026 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/quic_ack_timestamp_list.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>

#include "absl/types/span.h"
#include "quiche/quic/core/frames/quic_ack_frame.h"
#include "quiche/quic/core/quic_constants.h"
#include "quiche/quic/core/quic_data_writer.h"
#include "quiche/quic/core/quic_packet_number.h"
#include "quiche/quic/core/quic_time.h"
#include "quiche/quic/core/quic_types.h"
#include "quiche/quic/platform/api/quic_bug_tracker.h"
#include "quiche/quic/platform/api/quic_logging.h"
#include "quiche/common/platform/api/quiche_logging.h"
#include "quiche/common/quiche_endian.h"

namespace quic {

namespace {

// The maximum exponent allowed by the specification.
constexpr uint32_t kMaxExponent = 20;

// The maximum value that fits into a single-byte QUIC varint62 (2^6 - 1).
constexpr uint64_t kMaxSingleByteVarint = 63;
static_assert(QuicAckTimestampList::kMaxTimestamps <= kMaxSingleByteVarint);
static_assert(kMaxReceiveTimestampsToSend <=
              QuicAckTimestampList::kMaxTimestamps);

// TimestampDeltaEncoder wraps the timestamp delta encoding parameters
// (`exponent`) to improve readability via Encode/Decode methods.
struct TimestampDeltaEncoder {
  uint32_t exponent;

  uint64_t Encode(QuicTimeDelta delta) {
    return delta.ToMicroseconds() >> exponent;
  }
  uint64_t EncodeWhileRoundingUp(QuicTimeDelta delta) {
    if (delta.IsZero()) {
      // Avoid bitshift arithmetic on negative numbers in the edge case when
      // `delta` is zero.
      return 0;
    }
    return ((delta.ToMicroseconds() - 1) >> exponent) + 1;
  }
  QuicTimeDelta Decode(uint64_t encoded_delta) {
    return QuicTimeDelta::FromMicroseconds(encoded_delta << exponent);
  }
};

QuicByteCount VarintSize(uint64_t value) {
  return static_cast<QuicByteCount>(QuicDataWriter::GetVarInt62Len(value));
}

// Writes `0` as a single-byte varint62 and records the offset where it was
// written.  Returns false on error.
[[nodiscard]] bool WriteZeroVarint(QuicDataWriter& writer, size_t& offset) {
  offset = writer.length();
  return writer.WriteVarInt62(0);
}

// Increments a single-byte varint62 previously written at `offset` by 1.
// Returns false on error.
[[nodiscard]] bool IncrementSingleByteVarint(QuicDataWriter& writer,
                                             size_t offset) {
  if (offset >= writer.length()) {
    QUIC_LOG(DFATAL) << "Offset " << offset
                     << " is out of bounds for writer of length "
                     << writer.length();
    return false;
  }
  char& target = writer.data()[offset];
  if (static_cast<uint8_t>(target) >= kMaxSingleByteVarint) {
    QUIC_LOG(DFATAL) << "Incrementing a single-byte varint would result in it "
                        "going out of range";
    return false;
  }
  ++target;
  return true;
}

}  // namespace

QuicAckTimestampList::QuicAckTimestampList(const QuicAckFrame& ack,
                                           uint32_t max_ack_count,
                                           uint32_t exponent)
    : timestamps_(std::min<size_t>(
          {ack.received_packet_times.size(), max_ack_count, kMaxTimestamps})) {
  if (exponent > kMaxExponent) {
    error_ =
        "The specified exponent exceeds the one allowed by the specification";
    return;
  }
  TimestampDeltaEncoder encoder(exponent);

  // Since the timestamps are delta-encoded and rounded, we need to keep track
  // of what is the latest timestamp written as it would be computed by the
  // decoder.
  QuicTimeDelta effective_previous_time = QuicTimeDelta::Zero();

  for (uint32_t i = 0; i < timestamps_.size(); ++i) {
    // `i` is the index into the output timestamp list; `i_src` is the index
    // into the original list. They differ since `ack.received_packet_times` is
    // sorted in the ascending time order, and the serialization is required
    // to be in descending order. Also, the output range can be smaller than the
    // input range, in which case the newer timestamps are selected as suggested
    // by the spec.
    const size_t i_src = ack.received_packet_times.size() - i - 1;
    const auto [packet_number, timestamp] = ack.received_packet_times[i_src];

    if (packet_number > ack.largest_acked) {
      error_ = "Packet number listed higher than largest_acked";
      return;
    }

    // There is nothing in the logic below that depends on `ack.packets`
    // actually containing the packet in question; furthermore, while the
    // specification requires timestamped packets to be acknowledged, they don't
    // have to be acknowledged in the same ACK packet, and due to memory
    // limitations and reordering, this requirement is effectively not
    // enforceable by the receiver of the ACK.
    // Because of that, we merely log a bug instead of aborting serialization as
    // with the preconditions above.
    QUIC_BUG_IF(quic_ack_timestamp_not_in_ack_frame,
                !ack.packets.Contains(packet_number))
        << "Sending receive timestamp for unacknowledged packet "
        << packet_number;

    bool should_open_new_range;
    if (i >= 1) {
      const auto [prev_packet_number, prev_timestamp] =
          ack.received_packet_times[i_src + 1];
      if (timestamp > prev_timestamp) {
        error_ =
            "Receive timestamps have to be in monotonically ascending order.";
        return;
      }

      should_open_new_range = prev_packet_number != (packet_number + 1);
      timestamps_[i] =
          encoder.Encode(effective_previous_time - timestamp.raw_value());
      effective_previous_time =
          effective_previous_time - encoder.Decode(timestamps_[i]);
    } else {
      should_open_new_range = true;
      timestamps_[i] = encoder.EncodeWhileRoundingUp(timestamp.raw_value());
      effective_previous_time = encoder.Decode(timestamps_[i]);
    }

    if (should_open_new_range) {
      ranges_.push_back(TimestampRange{
          .delta_from_largest_acked = ack.largest_acked - packet_number,
          .first_timestamp = i,
          .timestamp_count = 0});
    }
    ++ranges_.back().timestamp_count;
  }
}

QuicByteCount QuicAckTimestampList::MaxEncodedSize() const {
  if (!error_.empty()) {
    QUIC_LOG(DFATAL) << "MaxEncodedSize() called when error() is non-empty";
    return 0;
  }

  QUICHE_DCHECK_LE(ranges_.size(), kMaxSingleByteVarint);
  QuicByteCount total_size = quiche::VARIABLE_LENGTH_INTEGER_LENGTH_1;
  for (const TimestampRange& range : ranges_) {
    QUICHE_DCHECK_GE(range.timestamp_count, 1u);
    QUICHE_DCHECK_LE(range.timestamp_count - 1, kMaxSingleByteVarint);
    total_size += VarintSize(range.delta_from_largest_acked);
    total_size += quiche::VARIABLE_LENGTH_INTEGER_LENGTH_1;
  }
  // Every element in `timestamps_` belongs to exactly one TimestampRange.
  for (const uint64_t timestamp : timestamps_) {
    total_size += VarintSize(timestamp);
  }
  return total_size;
}

[[nodiscard]] bool QuicAckTimestampList::Write(QuicDataWriter& writer) const {
  if (!error_.empty()) {
    QUIC_LOG(DFATAL) << "Write() called when error() is non-empty";
    return false;
  }

  // The code below assumes both the range and the timestamp counts fit into a
  // single byte; it writes `0` as a placeholder value, and increments it as it
  // goes.
  size_t range_count_offset = 0;
  if (!WriteZeroVarint(writer, range_count_offset)) {
    // `QuicFramer` enforces there is always a single byte available by adding
    // one byte to the minimum ACK size if timestamps are enabled.
    return false;
  }

  for (const TimestampRange& range : ranges_) {
    const absl::Span<const uint64_t> timestamps_in_range(
        timestamps_.begin() + range.first_timestamp, range.timestamp_count);
    if (timestamps_in_range.empty()) {
      QUIC_LOG(DFATAL) << "Empty range encountered";
      return false;
    }

    // Atomically write the range header and the first timestamp, since an empty
    // range is generally unhelpful.
    const QuicByteCount min_range_size =
        VarintSize(range.delta_from_largest_acked) +
        quiche::VARIABLE_LENGTH_INTEGER_LENGTH_1 +
        VarintSize(timestamps_in_range[0]);
    if (writer.remaining() < min_range_size) {
      return true;
    }
    size_t timestamp_count_offset = 0;
    if (!writer.WriteVarInt62(range.delta_from_largest_acked) ||
        !WriteZeroVarint(writer, timestamp_count_offset) ||
        !writer.WriteVarInt62(timestamps_in_range[0]) ||
        !IncrementSingleByteVarint(writer, range_count_offset)) {
      return false;
    }

    // Write the rest of the range, stopping as soon as the next timestamp does
    // not fit.
    for (const uint64_t timestamp : timestamps_in_range.subspan(1)) {
      if (writer.remaining() < VarintSize(timestamp)) {
        return true;
      }
      if (!writer.WriteVarInt62(timestamp) ||
          !IncrementSingleByteVarint(writer, timestamp_count_offset)) {
        return false;
      }
    }
  }

  return true;
}

}  // namespace quic
