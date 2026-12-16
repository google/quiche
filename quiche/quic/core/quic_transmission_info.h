// Copyright (c) 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef QUICHE_QUIC_CORE_QUIC_TRANSMISSION_INFO_H_
#define QUICHE_QUIC_CORE_QUIC_TRANSMISSION_INFO_H_

#include <cstdint>
#include <limits>
#include <string>
#include <type_traits>

#include "quiche/quic/core/frames/quic_frame.h"
#include "quiche/quic/core/quic_ack_listener_interface.h"
#include "quiche/quic/core/quic_types.h"
#include "quiche/quic/platform/api/quic_export.h"

namespace quic {

// Stores details of a single sent packet.
struct QUICHE_EXPORT QuicTransmissionInfo {
  static constexpr uint32_t kMaxFirstSentAfterLossOffset =
      std::numeric_limits<uint32_t>::max();

  // Used by STL when assigning into a map.
  QuicTransmissionInfo();

  // Constructs a Transmission with a new all_transmissions set
  // containing |packet_number|.
  QuicTransmissionInfo(EncryptionLevel level,
                       TransmissionType transmission_type, QuicTime sent_time,
                       QuicPacketLength bytes_sent, bool has_crypto_handshake,
                       bool has_ack_frequency, QuicEcnCodepoint ecn_codepoint);

  QuicTransmissionInfo(const QuicTransmissionInfo& other);
  QuicTransmissionInfo& operator=(const QuicTransmissionInfo& other);
  QuicTransmissionInfo(QuicTransmissionInfo&& other) noexcept;
  QuicTransmissionInfo& operator=(QuicTransmissionInfo&& other) noexcept;

  ~QuicTransmissionInfo();

  std::string DebugString() const;

  // Returns whether a first_sent_after_loss packet number is recorded.
  bool HasFirstSentAfterLoss() const {
    return first_sent_after_loss_offset != 0;
  }

  // Returns the first packet sent after this packet (whose packet number is
  // |packet_number|) was detected lost, or an uninitialized QuicPacketNumber
  // if this packet has not been detected lost.
  QuicPacketNumber GetFirstSentAfterLoss(QuicPacketNumber packet_number) const {
    if (first_sent_after_loss_offset == 0 || !packet_number.IsInitialized()) {
      return QuicPacketNumber();
    }
    return packet_number + first_sent_after_loss_offset;
  }

  // Records the first packet sent after |packet_number| was detected lost.
  void SetFirstSentAfterLoss(QuicPacketNumber packet_number,
                             QuicPacketNumber first_sent_after_loss);

  void ClearFirstSentAfterLoss() { first_sent_after_loss_offset = 0; }

  QuicFrames retransmittable_frames;
  QuicTime sent_time;
  // The largest_acked in the ack frame, if the packet contains an ack.
  QuicPacketNumber largest_acked;
  // Offset from this packet's packet number to the first packet sent after
  // this packet was detected lost. Zero if this packet has not been detected
  // lost. Used to keep a lost packet for another RTT (for potential spurious
  // loss detection).
  uint32_t first_sent_after_loss_offset;
  QuicPacketLength bytes_sent;
  EncryptionLevel encryption_level : 3;
  // True if the packet contains ack frequency frame.
  bool has_ack_frequency : 1;
  // Reason why this packet was transmitted.
  TransmissionType transmission_type : 4;
  // State of this packet.
  SentPacketState state : 4;
  // The ECN codepoint with which this packet was sent.
  QuicEcnCodepoint ecn_codepoint : 2;
  // In flight packets have not been abandoned or lost.
  bool in_flight : 1;
  // True if the packet contains stream data from the crypto stream.
  bool has_crypto_handshake : 1;
};

static_assert(NUM_ENCRYPTION_LEVELS <= 7,
              "EncryptionLevel must fit in an unsigned 3-bit bitfield.");
static_assert(LAST_TRANSMISSION_TYPE <= 7,
              "TransmissionType must fit in a signed 4-bit bitfield.");
static_assert(LAST_PACKET_STATE <= 15,
              "SentPacketState must fit in an unsigned 4-bit bitfield.");
static_assert(ECN_CE <= 3,
              "QuicEcnCodepoint must fit in an unsigned 2-bit bitfield.");
static_assert(sizeof(QuicTransmissionInfo) <= 56,
              "QuicTransmissionInfo should pack into at most 56 bytes.");
static_assert(std::is_nothrow_move_constructible_v<QuicTransmissionInfo>,
              "QuicTransmissionInfo should be nothrow move constructible.");
static_assert(std::is_nothrow_move_assignable_v<QuicTransmissionInfo>,
              "QuicTransmissionInfo should be nothrow move assignable.");

}  // namespace quic

#endif  // QUICHE_QUIC_CORE_QUIC_TRANSMISSION_INFO_H_
