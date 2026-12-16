// Copyright (c) 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/quic_transmission_info.h"

#include <cstdint>
#include <string>

#include "absl/strings/str_cat.h"
#include "quiche/quic/platform/api/quic_bug_tracker.h"

namespace quic {

QuicTransmissionInfo::QuicTransmissionInfo()
    : sent_time(QuicTime::Zero()),
      first_sent_after_loss_offset(0),
      bytes_sent(0),
      encryption_level(ENCRYPTION_INITIAL),
      has_ack_frequency(false),
      transmission_type(NOT_RETRANSMISSION),
      state(OUTSTANDING),
      ecn_codepoint(ECN_NOT_ECT),
      in_flight(false),
      has_crypto_handshake(false) {}

QuicTransmissionInfo::QuicTransmissionInfo(
    EncryptionLevel level, TransmissionType transmission_type,
    QuicTime sent_time, QuicPacketLength bytes_sent, bool has_crypto_handshake,
    bool has_ack_frequency, QuicEcnCodepoint ecn_codepoint)
    : sent_time(sent_time),
      first_sent_after_loss_offset(0),
      bytes_sent(bytes_sent),
      encryption_level(level),
      has_ack_frequency(has_ack_frequency),
      transmission_type(transmission_type),
      state(OUTSTANDING),
      ecn_codepoint(ecn_codepoint),
      in_flight(false),
      has_crypto_handshake(has_crypto_handshake) {}

QuicTransmissionInfo::QuicTransmissionInfo(const QuicTransmissionInfo& other) =
    default;

QuicTransmissionInfo& QuicTransmissionInfo::operator=(
    const QuicTransmissionInfo& other) = default;

QuicTransmissionInfo::QuicTransmissionInfo(
    QuicTransmissionInfo&& other) noexcept = default;

QuicTransmissionInfo& QuicTransmissionInfo::operator=(
    QuicTransmissionInfo&& other) noexcept = default;

QuicTransmissionInfo::~QuicTransmissionInfo() {}

void QuicTransmissionInfo::SetFirstSentAfterLoss(
    QuicPacketNumber packet_number, QuicPacketNumber first_sent_after_loss) {
  if (!first_sent_after_loss.IsInitialized() ||
      !packet_number.IsInitialized() ||
      first_sent_after_loss <= packet_number ||
      (first_sent_after_loss - packet_number) > kMaxFirstSentAfterLossOffset) {
    QUIC_BUG(quic_transmission_info_invalid_first_sent_after_loss)
        << "Invalid first_sent_after_loss=" << first_sent_after_loss
        << " for packet_number=" << packet_number;
    ClearFirstSentAfterLoss();
    return;
  }
  first_sent_after_loss_offset =
      static_cast<uint32_t>(first_sent_after_loss - packet_number);
}

std::string QuicTransmissionInfo::DebugString() const {
  return absl::StrCat(
      "{sent_time: ", sent_time.ToDebuggingValue(),
      ", bytes_sent: ", bytes_sent,
      ", encryption_level: ", EncryptionLevelToString(encryption_level),
      ", transmission_type: ", TransmissionTypeToString(transmission_type),
      ", in_flight: ", in_flight, ", state: ", state,
      ", has_crypto_handshake: ", has_crypto_handshake,
      ", has_ack_frequency: ", has_ack_frequency,
      ", first_sent_after_loss_offset: ", first_sent_after_loss_offset,
      ", largest_acked: ", largest_acked.ToString(),
      ", retransmittable_frames: ", QuicFramesToString(retransmittable_frames),
      "}");
}

}  // namespace quic
