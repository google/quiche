// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/quic_received_packet_manager.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>

#include "quiche/quic/core/congestion_control/rtt_stats.h"
#include "quiche/quic/core/crypto/crypto_protocol.h"
#include "quiche/quic/core/quic_connection_stats.h"
#include "quiche/quic/core/quic_constants.h"
#include "quiche/quic/core/quic_packet_number.h"
#include "quiche/quic/core/quic_receive_time.h"
#include "quiche/quic/core/quic_time.h"
#include "quiche/quic/core/quic_types.h"
#include "quiche/quic/platform/api/quic_expect_bug.h"
#include "quiche/quic/platform/api/quic_flags.h"
#include "quiche/quic/platform/api/quic_test.h"
#include "quiche/quic/test_tools/mock_clock.h"

namespace quic {
namespace test {

class QuicReceivedPacketManagerPeer {
 public:
  static void SetOneImmediateAck(QuicReceivedPacketManager* manager,
                                 bool one_immediate_ack) {
    manager->one_immediate_ack_ = one_immediate_ack;
  }

  static void SetAckDecimationDelay(QuicReceivedPacketManager* manager,
                                    float ack_decimation_delay) {
    manager->ack_decimation_delay_ = ack_decimation_delay;
  }
};

namespace {

const bool kInstigateAck = true;
const QuicTime::Delta kMinRttMs = QuicTime::Delta::FromMilliseconds(40);
const QuicTime::Delta kDelayedAckTime =
    QuicTime::Delta::FromMilliseconds(GetDefaultDelayedAckTimeMs());

class QuicReceivedPacketManagerTest : public QuicTest {
 protected:
  QuicReceivedPacketManagerTest() : received_manager_(&stats_) {
    clock_.AdvanceTime(QuicTime::Delta::FromSeconds(1));
    rtt_stats_.UpdateRtt(kMinRttMs, QuicTime::Delta::Zero(), QuicTime::Zero());
    received_manager_.SaveReceiveTimestamps(
        kMaxReceiveTimestampsToSend,
        QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  }

  void RecordPacketReceipt(uint64_t packet_number) {
    RecordPacketReceipt(packet_number, QuicTime::Zero());
  }

  void RecordPacketReceipt(uint64_t packet_number, QuicTime receipt_time) {
    RecordPacketReceipt(packet_number, receipt_time, ECN_NOT_ECT);
  }

  void RecordPacketReceipt(
      uint64_t packet_number, QuicTime receipt_time,
      QuicEcnCodepoint ecn_codepoint,
      QuicTime kernel_receive_timestamp = QuicTime::Zero()) {
    QuicPacketHeader header;
    header.packet_number = QuicPacketNumber(packet_number);
    received_manager_.RecordPacketReceived(header, receipt_time, ecn_codepoint,
                                           kernel_receive_timestamp);
  }

  void RecordPacketReceiptWithKernelTimestamp(
      uint64_t packet_number, QuicTime receipt_time,
      QuicTime kernel_receive_timestamp) {
    RecordPacketReceipt(packet_number, receipt_time, ECN_NOT_ECT,
                        kernel_receive_timestamp);
  }

  bool HasPendingAck() {
    return received_manager_.ack_timeout().IsInitialized();
  }

  void MaybeUpdateAckTimeout(bool should_last_packet_instigate_acks,
                             uint64_t last_received_packet_number) {
    received_manager_.MaybeUpdateAckTimeout(
        should_last_packet_instigate_acks,
        QuicPacketNumber(last_received_packet_number),
        /*last_packet_receipt_time=*/clock_.ApproximateNow(),
        /*now=*/clock_.ApproximateNow(), &rtt_stats_);
  }

  void CheckAckTimeout(QuicTime time) {
    QUICHE_DCHECK(HasPendingAck());
    QUICHE_DCHECK_EQ(received_manager_.ack_timeout(), time);
    if (time <= clock_.ApproximateNow()) {
      // ACK timeout expires, send an ACK.
      received_manager_.ResetAckStates();
      QUICHE_DCHECK(!HasPendingAck());
    }
  }

  MockClock clock_;
  RttStats rtt_stats_;
  QuicConnectionStats stats_;
  QuicReceivedPacketManager received_manager_;
};

TEST_F(QuicReceivedPacketManagerTest, DontWaitForPacketsBefore) {
  QuicPacketHeader header;
  header.packet_number = QuicPacketNumber(2u);
  received_manager_.RecordPacketReceived(header, QuicTime::Zero(), ECN_NOT_ECT,
                                         QuicTime::Zero());
  header.packet_number = QuicPacketNumber(7u);
  received_manager_.RecordPacketReceived(header, QuicTime::Zero(), ECN_NOT_ECT,
                                         QuicTime::Zero());
  EXPECT_TRUE(received_manager_.IsAwaitingPacket(QuicPacketNumber(3u)));
  EXPECT_TRUE(received_manager_.IsAwaitingPacket(QuicPacketNumber(6u)));
  received_manager_.DontWaitForPacketsBefore(QuicPacketNumber(4));
  EXPECT_FALSE(received_manager_.IsAwaitingPacket(QuicPacketNumber(3u)));
  EXPECT_TRUE(received_manager_.IsAwaitingPacket(QuicPacketNumber(6u)));
}

TEST_F(QuicReceivedPacketManagerTest, GetUpdatedAckFrame) {
  QuicPacketHeader header;
  header.packet_number = QuicPacketNumber(2u);
  QuicTime two_ms =
      clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(2);
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  received_manager_.RecordPacketReceived(header, two_ms, ECN_NOT_ECT,
                                         QuicTime::Zero());
  EXPECT_TRUE(received_manager_.ack_frame_updated());

  QuicFrame ack = received_manager_.GetUpdatedAckFrame(clock_.ApproximateNow());
  received_manager_.ResetAckStates();
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  // When UpdateReceivedPacketInfo with a time earlier than the time of the
  // largest observed packet, make sure that the delta is 0, not negative.
  EXPECT_EQ(QuicTime::Delta::Zero(), ack.ack_frame->ack_delay_time);
  EXPECT_EQ(1u, ack.ack_frame->received_packet_times.size());

  QuicTime four_ms =
      clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(4);
  ack = received_manager_.GetUpdatedAckFrame(four_ms);
  received_manager_.ResetAckStates();
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  // When UpdateReceivedPacketInfo after not having received a new packet,
  // the delta should still be accurate.
  EXPECT_EQ(QuicTime::Delta::FromMilliseconds(2),
            ack.ack_frame->ack_delay_time);
  // And received packet times won't have change.
  EXPECT_EQ(1u, ack.ack_frame->received_packet_times.size());

  header.packet_number = QuicPacketNumber(999u);
  received_manager_.RecordPacketReceived(header, two_ms, ECN_NOT_ECT,
                                         QuicTime::Zero());
  header.packet_number = QuicPacketNumber(4u);
  received_manager_.RecordPacketReceived(header, two_ms, ECN_NOT_ECT,
                                         QuicTime::Zero());
  header.packet_number = QuicPacketNumber(1000u);
  received_manager_.RecordPacketReceived(header, two_ms, ECN_NOT_ECT,
                                         QuicTime::Zero());
  EXPECT_TRUE(received_manager_.ack_frame_updated());
  ack = received_manager_.GetUpdatedAckFrame(two_ms);
  received_manager_.ResetAckStates();
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  // IETF ACK_RECEIVE_TIMESTAMPS encodes deltas as 62-bit varints, so all 3
  // timestamps are retained.
  EXPECT_EQ(3u, ack.ack_frame->received_packet_times.size());
}

TEST_F(QuicReceivedPacketManagerTest, UpdateReceivedConnectionStats) {
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  RecordPacketReceipt(1);
  EXPECT_TRUE(received_manager_.ack_frame_updated());
  RecordPacketReceipt(6);
  RecordPacketReceipt(2,
                      QuicTime::Zero() + QuicTime::Delta::FromMilliseconds(1));

  EXPECT_EQ(4u, stats_.max_sequence_reordering);
  EXPECT_EQ(1000, stats_.max_time_reordering_us);
  EXPECT_EQ(1u, stats_.packets_reordered);
}

TEST_F(QuicReceivedPacketManagerTest, LimitAckRanges) {
  received_manager_.set_max_ack_ranges(10);
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  for (int i = 0; i < 100; ++i) {
    RecordPacketReceipt(1 + 2 * i);
    EXPECT_TRUE(received_manager_.ack_frame_updated());
    received_manager_.GetUpdatedAckFrame(QuicTime::Zero());
    EXPECT_GE(10u, received_manager_.ack_frame().packets.NumIntervals());
    EXPECT_EQ(QuicPacketNumber(1u + 2 * i),
              received_manager_.ack_frame().packets.Max());
    for (int j = 0; j < std::min(10, i + 1); ++j) {
      ASSERT_GE(i, j);
      EXPECT_TRUE(received_manager_.ack_frame().packets.Contains(
          QuicPacketNumber(1 + (i - j) * 2)));
      if (i > j) {
        EXPECT_FALSE(received_manager_.ack_frame().packets.Contains(
            QuicPacketNumber((i - j) * 2)));
      }
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest, TrimAckRangesEarly) {
  const size_t kMaxAckRanges = 10;
  received_manager_.set_max_ack_ranges(kMaxAckRanges);
  for (size_t i = 0; i < kMaxAckRanges + 10; ++i) {
    RecordPacketReceipt(1 + 2 * i);
    if (i < kMaxAckRanges) {
      EXPECT_EQ(i + 1, received_manager_.ack_frame().packets.NumIntervals());
    } else {
      EXPECT_EQ(kMaxAckRanges,
                received_manager_.ack_frame().packets.NumIntervals());
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest, TrimmedAckRangesRemovedFromTimestamps) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  received_manager_.set_max_ack_ranges(2);

  RecordPacketReceipt(
      3, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(1));
  RecordPacketReceipt(
      5, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(2));
  received_manager_.GetUpdatedAckFrame(clock_.ApproximateNow());
  EXPECT_EQ(2u, received_manager_.ack_frame().packets.NumIntervals());
  EXPECT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());

  // Receiving packet 7 creates a 3rd interval, trimming interval [3, 4) and
  // pruning packet 3's timestamp.
  RecordPacketReceipt(
      7, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(3));
  received_manager_.GetUpdatedAckFrame(clock_.ApproximateNow());
  EXPECT_EQ(2u, received_manager_.ack_frame().packets.NumIntervals());
  EXPECT_EQ(QuicPacketNumber(5), received_manager_.ack_frame().packets.Min());
  ASSERT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(5),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(QuicPacketNumber(7),
            received_manager_.ack_frame().received_packet_times[1].first);

  // Receiving an out-of-order packet 1 creates a new smallest interval [1, 2)
  // that is immediately trimmed along with its timestamp.
  RecordPacketReceipt(
      1, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(4));
  received_manager_.GetUpdatedAckFrame(clock_.ApproximateNow());
  EXPECT_EQ(2u, received_manager_.ack_frame().packets.NumIntervals());
  EXPECT_EQ(QuicPacketNumber(5), received_manager_.ack_frame().packets.Min());
  ASSERT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(5),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(QuicPacketNumber(7),
            received_manager_.ack_frame().received_packet_times[1].first);
}

TEST_F(QuicReceivedPacketManagerTest, IgnoreOutOfOrderTimestamps) {
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  RecordPacketReceipt(1, clock_.ApproximateNow());
  EXPECT_TRUE(received_manager_.ack_frame_updated());
  EXPECT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  RecordPacketReceipt(
      2, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(1));
  EXPECT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
  RecordPacketReceipt(3, clock_.ApproximateNow());
  EXPECT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
}

TEST_F(QuicReceivedPacketManagerTest,
       ReceiveTimestampBasisAllowsInitialReordering) {
  const QuicTime first_time =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  // First recorded packet initializes basis to first_time - 1s (9s).
  RecordPacketReceipt(1, first_time);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(1),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(1)),
            received_manager_.ack_frame().received_packet_times[0].second);

  // Flush the ACK so subsequent packets are not rejected by the per-ACK
  // monotonicity guard.
  received_manager_.ResetAckStates();

  // A packet arriving up to 1s earlier than the first packet is accepted.
  RecordPacketReceipt(2, first_time - QuicTime::Delta::FromMilliseconds(500));
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(2),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(
      *QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromMilliseconds(500)),
      received_manager_.ack_frame().received_packet_times[0].second);

  received_manager_.ResetAckStates();

  // Exactly 1s earlier than the first packet equals the basis (delta 0).
  RecordPacketReceipt(3, first_time - QuicTime::Delta::FromSeconds(1));
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(3),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::Zero()),
            received_manager_.ack_frame().received_packet_times[0].second);

  received_manager_.ResetAckStates();

  // Timestamps more than 1s earlier than the first packet are before the basis
  // and ignored.
  RecordPacketReceipt(4, first_time - QuicTime::Delta::FromSeconds(1) -
                             QuicTime::Delta::FromMicroseconds(1));
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());
}

TEST_F(QuicReceivedPacketManagerTest,
       IgnoreInvalidTimestampsWithoutSettingBasis) {
  // Sentinel/invalid timestamps are ignored and do not latch the basis.
  RecordPacketReceipt(1, QuicTime::Zero());
  RecordPacketReceipt(2,
                      QuicTime::Zero() - QuicTime::Delta::FromMilliseconds(1));
  RecordPacketReceipt(3, QuicTime::Infinite());
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());

  // The first valid packet latches the basis to first_time - 1s.
  const QuicTime first_time =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  RecordPacketReceipt(4, first_time);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(4),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(1)),
            received_manager_.ack_frame().received_packet_times[0].second);
}

TEST_F(QuicReceivedPacketManagerTest, ReceiveTimestampBasisClampedToZero) {
  const QuicTime first_time =
      QuicTime::Zero() + QuicTime::Delta::FromMilliseconds(10);
  // first_time - 1s would be negative, so basis clamps to QuicTime::Zero().
  RecordPacketReceipt(1, first_time);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(
      *QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromMilliseconds(10)),
      received_manager_.ack_frame().received_packet_times[0].second);

  received_manager_.ResetAckStates();

  // Earlier positive timestamps are still accepted relative to
  // QuicTime::Zero().
  RecordPacketReceipt(2,
                      QuicTime::Zero() + QuicTime::Delta::FromMilliseconds(5));
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(
      *QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromMilliseconds(5)),
      received_manager_.ack_frame().received_packet_times[0].second);

  received_manager_.ResetAckStates();

  // Uninitialized timestamps are still ignored when basis is QuicTime::Zero().
  RecordPacketReceipt(3, QuicTime::Zero());
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());
}

TEST_F(QuicReceivedPacketManagerTest,
       ReceiveTimestampBasisExactZeroDoesNotRelatch) {
  // First packet at exactly 1s produces basis == QuicTime::Zero().
  const QuicTime first_time =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(1);
  RecordPacketReceipt(1, first_time);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(1)),
            received_manager_.ack_frame().received_packet_times[0].second);

  // Subsequent packet must reuse the QuicTime::Zero() basis instead of
  // re-latching to second_time - 1s.
  const QuicTime second_time = first_time + QuicTime::Delta::FromSeconds(5);
  RecordPacketReceipt(2, second_time);
  ASSERT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(6)),
            received_manager_.ack_frame().received_packet_times[1].second);
}

TEST_F(QuicReceivedPacketManagerTest,
       ReceiveTimestampBasisLatchedOnlyWhenSavingTimestamps) {
  received_manager_.SaveReceiveTimestamps(
      0, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  RecordPacketReceipt(1, QuicTime::Zero() + QuicTime::Delta::FromSeconds(5));
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());

  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  RecordPacketReceipt(2, QuicTime::Zero() + QuicTime::Delta::FromSeconds(20));
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(2),
            received_manager_.ack_frame().received_packet_times[0].first);
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(1)),
            received_manager_.ack_frame().received_packet_times[0].second);
}

TEST_F(QuicReceivedPacketManagerTest, IgnoreTimestampsExceedingMaxDelta) {
  const QuicTime first_time =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  const QuicTime basis = first_time - QuicTime::Delta::FromSeconds(1);

  constexpr QuicTime::Delta kMaxDelta = QuicTime::Delta::FromMicroseconds(
      kMaxIetfVarInt - ((uint64_t{1} << kMaxReceiveTimestampsExponent) - 1));

  // First packet latches basis = 9s.
  RecordPacketReceipt(1, first_time);
  // Timestamps at the maximum safe delta are accepted.
  RecordPacketReceipt(2, basis + kMaxDelta);
  ASSERT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(2),
            received_manager_.ack_frame().received_packet_times[1].first);

  // Timestamps exceeding the maximum safe delta are ignored.
  RecordPacketReceipt(3,
                      basis + kMaxDelta + QuicTime::Delta::FromMicroseconds(1));
  RecordPacketReceipt(4, QuicTime::Infinite());
  EXPECT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
}

TEST_F(QuicReceivedPacketManagerTest, SaveOutOfOrderPackets) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  EXPECT_FALSE(received_manager_.ack_frame_updated());
  RecordPacketReceipt(1, clock_.ApproximateNow());
  EXPECT_TRUE(received_manager_.ack_frame_updated());
  EXPECT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  RecordPacketReceipt(
      4, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(1));
  EXPECT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());

  RecordPacketReceipt(
      3, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(3));
  EXPECT_EQ(3u, received_manager_.ack_frame().received_packet_times.size());
}

TEST_F(QuicReceivedPacketManagerTest, EvictOldestTimestampsWhenLimitExceeded) {
  constexpr size_t kMaxTimestamps = 3;
  received_manager_.SaveReceiveTimestamps(
      kMaxTimestamps, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);

  for (uint64_t i = 1; i <= 5; ++i) {
    RecordPacketReceipt(
        i, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(i));
  }

  // Only the 3 most recent timestamps (packets 3, 4, 5) should be retained.
  const auto& timestamps = received_manager_.ack_frame().received_packet_times;
  ASSERT_EQ(kMaxTimestamps, timestamps.size());
  EXPECT_EQ(QuicPacketNumber(3), timestamps[0].first);
  EXPECT_EQ(QuicPacketNumber(4), timestamps[1].first);
  EXPECT_EQ(QuicPacketNumber(5), timestamps[2].first);
}

TEST_F(QuicReceivedPacketManagerTest, TruncateExistingTimestampsOnLowerLimit) {
  received_manager_.SaveReceiveTimestamps(
      5, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  for (uint64_t i = 1; i <= 5; ++i) {
    RecordPacketReceipt(
        i, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(i));
  }
  EXPECT_EQ(5u, received_manager_.ack_frame().received_packet_times.size());

  received_manager_.SaveReceiveTimestamps(
      2, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  const auto& timestamps = received_manager_.ack_frame().received_packet_times;
  ASSERT_EQ(2u, timestamps.size());
  EXPECT_EQ(QuicPacketNumber(4), timestamps[0].first);
  EXPECT_EQ(QuicPacketNumber(5), timestamps[1].first);

  received_manager_.SaveReceiveTimestamps(
      0, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  EXPECT_FALSE(received_manager_.save_timestamps());
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());

  RecordPacketReceipt(
      6, clock_.ApproximateNow() + QuicTime::Delta::FromMilliseconds(6));
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());
}

TEST_F(QuicReceivedPacketManagerTest, DoNotRecordTimestampsWhenDisabled) {
  received_manager_.SaveReceiveTimestamps(
      0, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  ASSERT_FALSE(received_manager_.save_timestamps());
  RecordPacketReceipt(1, clock_.ApproximateNow());
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kUnknown);
}

TEST_F(QuicReceivedPacketManagerTest, DefaultClockOnlyIgnoresKernelTimestamps) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kUnknown);

  const QuicTime default_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  const QuicTime default_t2 = default_t1 + QuicTime::Delta::FromMilliseconds(5);
  const QuicTime kernel_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(500);
  const QuicTime kernel_t2 = kernel_t1 + QuicTime::Delta::FromMilliseconds(20);

  RecordPacketReceiptWithKernelTimestamp(1, default_t1, kernel_t1);
  RecordPacketReceiptWithKernelTimestamp(2, default_t2, kernel_t2);

  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kDefaultClock);
  EXPECT_THAT(received_manager_.ack_frame().received_packet_times,
              testing::ElementsAre(
                  testing::Pair(QuicPacketNumber(1),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromSeconds(1))),
                  testing::Pair(QuicPacketNumber(2),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromMilliseconds(1005)))));
}

TEST_F(QuicReceivedPacketManagerTest, KernelTimestampsOnlyUsesKernelClock) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsOnly);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kUnknown);

  const QuicTime default_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  const QuicTime default_t2 = default_t1 + QuicTime::Delta::FromMilliseconds(5);
  const QuicTime kernel_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(500);
  const QuicTime kernel_t2 = kernel_t1 + QuicTime::Delta::FromMilliseconds(20);

  RecordPacketReceiptWithKernelTimestamp(1, default_t1, kernel_t1);
  RecordPacketReceiptWithKernelTimestamp(2, default_t2, kernel_t2);

  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);
  EXPECT_THAT(received_manager_.ack_frame().received_packet_times,
              testing::ElementsAre(
                  testing::Pair(QuicPacketNumber(1),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromSeconds(1))),
                  testing::Pair(QuicPacketNumber(2),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromMilliseconds(1020)))));

  // ACK delay continues to use QuicClock receipt_time rather than the kernel
  // timestamp.
  QuicFrame ack = received_manager_.GetUpdatedAckFrame(
      default_t2 + QuicTime::Delta::FromMilliseconds(3));
  EXPECT_EQ(QuicTime::Delta::FromMilliseconds(3),
            ack.ack_frame->ack_delay_time);
}

TEST_F(QuicReceivedPacketManagerTest,
       KernelTimestampsOnlySkipsMissingAndInvalidKernelTimestamps) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsOnly);

  const QuicTime default_time =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  // Missing, negative, and infinite kernel timestamps do not record or latch
  // the source.
  RecordPacketReceiptWithKernelTimestamp(1, default_time, QuicTime::Zero());
  RecordPacketReceiptWithKernelTimestamp(
      2, default_time + QuicTime::Delta::FromMilliseconds(1),
      QuicTime::Zero() - QuicTime::Delta::FromMicroseconds(100));
  RecordPacketReceiptWithKernelTimestamp(
      3, default_time + QuicTime::Delta::FromMilliseconds(2),
      QuicTime::Infinite());
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kUnknown);

  // Once a valid kernel timestamp arrives, source and basis latch.
  const QuicTime kernel_t4 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(500);
  RecordPacketReceiptWithKernelTimestamp(
      4, default_time + QuicTime::Delta::FromMilliseconds(3), kernel_t4);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);

  // A subsequent packet missing a kernel timestamp is skipped without falling
  // back to the default clock.
  RecordPacketReceiptWithKernelTimestamp(
      5, default_time + QuicTime::Delta::FromMilliseconds(4), QuicTime::Zero());
  RecordPacketReceiptWithKernelTimestamp(
      6, default_time + QuicTime::Delta::FromMilliseconds(5),
      kernel_t4 + QuicTime::Delta::FromMilliseconds(7));
  EXPECT_THAT(received_manager_.ack_frame().received_packet_times,
              testing::ElementsAre(
                  testing::Pair(QuicPacketNumber(4),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromSeconds(1))),
                  testing::Pair(QuicPacketNumber(6),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromMilliseconds(1007)))));
}

TEST_F(QuicReceivedPacketManagerTest,
       KernelTimestampBasisReorderingClampingAndLimits) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsOnly);

  const QuicTime kernel_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  const QuicTime expected_basis = kernel_t1 - QuicTime::Delta::FromSeconds(1);

  RecordPacketReceiptWithKernelTimestamp(1, QuicTime::Zero(), kernel_t1);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(1)),
            received_manager_.ack_frame().received_packet_times[0].second);

  received_manager_.ResetAckStates();

  // Up to 1s earlier than the first packet is accepted.
  RecordPacketReceiptWithKernelTimestamp(
      2, QuicTime::Zero(), kernel_t1 - QuicTime::Delta::FromMilliseconds(500));
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(
      *QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromMilliseconds(500)),
      received_manager_.ack_frame().received_packet_times[0].second);

  received_manager_.ResetAckStates();

  // Earlier than the basis is ignored.
  RecordPacketReceiptWithKernelTimestamp(
      3, QuicTime::Zero(),
      expected_basis - QuicTime::Delta::FromMicroseconds(1));
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());

  // Exceeding the maximum safe delta is ignored.
  constexpr QuicTime::Delta kMaxDelta = QuicTime::Delta::FromMicroseconds(
      kMaxIetfVarInt - ((uint64_t{1} << kMaxReceiveTimestampsExponent) - 1));
  RecordPacketReceiptWithKernelTimestamp(4, QuicTime::Zero(),
                                         expected_basis + kMaxDelta);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(QuicPacketNumber(4),
            received_manager_.ack_frame().received_packet_times[0].first);

  RecordPacketReceiptWithKernelTimestamp(
      5, QuicTime::Zero(),
      expected_basis + kMaxDelta + QuicTime::Delta::FromMicroseconds(1));
  EXPECT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
}

TEST_F(QuicReceivedPacketManagerTest,
       KernelTimestampBasisClampedToZeroDoesNotRelatch) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsOnly);

  // First packet at exactly 1s produces basis == QuicTime::Zero().
  const QuicTime kernel_t1 = QuicTime::Zero() + QuicTime::Delta::FromSeconds(1);
  RecordPacketReceiptWithKernelTimestamp(1, QuicTime::Zero(), kernel_t1);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);
  ASSERT_EQ(1u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(1)),
            received_manager_.ack_frame().received_packet_times[0].second);

  // Subsequent packet reuses the Zero() basis rather than re-latching.
  RecordPacketReceiptWithKernelTimestamp(
      2, QuicTime::Zero(), kernel_t1 + QuicTime::Delta::FromSeconds(5));
  ASSERT_EQ(2u, received_manager_.ack_frame().received_packet_times.size());
  EXPECT_EQ(*QuicReceiveTime::FromPeerTime(QuicTime::Delta::FromSeconds(6)),
            received_manager_.ack_frame().received_packet_times[1].second);
}

TEST_F(QuicReceivedPacketManagerTest,
       KernelTimestampsPreferredUsesKernelAndNeverMixesClocks) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsPreferred);

  const QuicTime default_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  const QuicTime kernel_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(500);
  RecordPacketReceiptWithKernelTimestamp(1, default_t1, kernel_t1);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);

  // Packet 2 lacks a kernel timestamp: skip it rather than mixing default_t2.
  RecordPacketReceiptWithKernelTimestamp(
      2, default_t1 + QuicTime::Delta::FromMilliseconds(5), QuicTime::Zero());
  // Packet 3 has a kernel timestamp again: record it relative to kernel basis.
  RecordPacketReceiptWithKernelTimestamp(
      3, default_t1 + QuicTime::Delta::FromMilliseconds(10),
      kernel_t1 + QuicTime::Delta::FromMilliseconds(30));

  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);
  EXPECT_THAT(received_manager_.ack_frame().received_packet_times,
              testing::ElementsAre(
                  testing::Pair(QuicPacketNumber(1),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromSeconds(1))),
                  testing::Pair(QuicPacketNumber(3),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromMilliseconds(1030)))));
}

TEST_F(QuicReceivedPacketManagerTest,
       KernelTimestampsPreferredFallsBackToDefaultClockAndNeverSwitches) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsPreferred);

  const QuicTime default_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  // First packet has no kernel timestamp, so latch kDefaultClock.
  RecordPacketReceiptWithKernelTimestamp(1, default_t1, QuicTime::Zero());
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kDefaultClock);

  // Second packet has a kernel timestamp, but the latched default clock must
  // still be used.
  RecordPacketReceiptWithKernelTimestamp(
      2, default_t1 + QuicTime::Delta::FromMilliseconds(5),
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(500));
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kDefaultClock);
  EXPECT_THAT(received_manager_.ack_frame().received_packet_times,
              testing::ElementsAre(
                  testing::Pair(QuicPacketNumber(1),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromSeconds(1))),
                  testing::Pair(QuicPacketNumber(2),
                                *QuicReceiveTime::FromPeerTime(
                                    QuicTime::Delta::FromMilliseconds(1005)))));
}

TEST_F(QuicReceivedPacketManagerTest,
       KernelTimestampsPreferredIgnoresBothInvalidWithoutLatching) {
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsPreferred);

  RecordPacketReceiptWithKernelTimestamp(1, QuicTime::Zero(), QuicTime::Zero());
  RecordPacketReceiptWithKernelTimestamp(
      2, QuicTime::Infinite(),
      QuicTime::Zero() - QuicTime::Delta::FromMicroseconds(1));
  EXPECT_TRUE(received_manager_.ack_frame().received_packet_times.empty());
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kUnknown);

  // A valid kernel timestamp latches kKernelTimestamp even when receipt_time is
  // QuicTime::Zero().
  const QuicTime kernel_t3 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(20);
  RecordPacketReceiptWithKernelTimestamp(3, QuicTime::Zero(), kernel_t3);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);
  EXPECT_THAT(received_manager_.ack_frame().received_packet_times,
              testing::ElementsAre(testing::Pair(
                  QuicPacketNumber(3), *QuicReceiveTime::FromPeerTime(
                                           QuicTime::Delta::FromSeconds(1)))));
}

TEST_F(QuicReceivedPacketManagerTest, SaveReceiveTimestampsPolicyChanges) {
  // Policy can be changed freely while source is still kUnknown.
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  received_manager_.SaveReceiveTimestamps(
      kMaxReceiveTimestampsToSend,
      QuicReceiveTimestampSourcePolicy::kKernelTimestampsPreferred);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kUnknown);

  const QuicTime default_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(10);
  const QuicTime kernel_t1 =
      QuicTime::Zero() + QuicTime::Delta::FromSeconds(500);
  RecordPacketReceiptWithKernelTimestamp(1, default_t1, kernel_t1);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);

  // Adjusting max_timestamps with the same policy is allowed.
  received_manager_.SaveReceiveTimestamps(
      4, QuicReceiveTimestampSourcePolicy::kKernelTimestampsPreferred);
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);

  // Disabling with max_timestamps == 0 does not emit QUIC_BUG even with a
  // different policy, and does not reset the latched source/basis.
  received_manager_.SaveReceiveTimestamps(
      0, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly);
  EXPECT_FALSE(received_manager_.save_timestamps());
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);

  // Re-enabling with a different policy after latching emits QUIC_BUG and keeps
  // the latched kernel source and basis.
  EXPECT_QUIC_BUG(received_manager_.SaveReceiveTimestamps(
                      4, QuicReceiveTimestampSourcePolicy::kDefaultClockOnly),
                  "Cannot change receive timestamp source policy");
  EXPECT_EQ(received_manager_.receive_timestamp_source(),
            QuicReceiveTimestampSource::kKernelTimestamp);

  RecordPacketReceiptWithKernelTimestamp(
      2, default_t1 + QuicTime::Delta::FromMilliseconds(5),
      kernel_t1 + QuicTime::Delta::FromMilliseconds(25));
  EXPECT_THAT(
      received_manager_.ack_frame().received_packet_times,
      testing::ElementsAre(testing::Pair(
          QuicPacketNumber(2), *QuicReceiveTime::FromPeerTime(
                                   QuicTime::Delta::FromMilliseconds(1025)))));
}

TEST_F(QuicReceivedPacketManagerTest, HasMissingPackets) {
  EXPECT_QUIC_BUG(received_manager_.PeerFirstSendingPacketNumber(),
                  "No packets have been received yet");
  RecordPacketReceipt(4, QuicTime::Zero());
  EXPECT_EQ(QuicPacketNumber(4),
            received_manager_.PeerFirstSendingPacketNumber());
  EXPECT_FALSE(received_manager_.HasMissingPackets());
  RecordPacketReceipt(3, QuicTime::Zero());
  EXPECT_FALSE(received_manager_.HasMissingPackets());
  EXPECT_EQ(QuicPacketNumber(3),
            received_manager_.PeerFirstSendingPacketNumber());
  RecordPacketReceipt(1, QuicTime::Zero());
  EXPECT_EQ(QuicPacketNumber(1),
            received_manager_.PeerFirstSendingPacketNumber());
  EXPECT_TRUE(received_manager_.HasMissingPackets());
  RecordPacketReceipt(2, QuicTime::Zero());
  EXPECT_EQ(QuicPacketNumber(1),
            received_manager_.PeerFirstSendingPacketNumber());
  EXPECT_FALSE(received_manager_.HasMissingPackets());
}

TEST_F(QuicReceivedPacketManagerTest, OutOfOrderReceiptCausesAckSent) {
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  // Delayed ack is scheduled.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);

  RecordPacketReceipt(5, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 5);
  // Immediate ack is sent.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(6, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 6);
  // Immediate ack is scheduled, because 4 is still missing.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2);
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 1);
  // Should ack immediately, since this fills the last hole.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(7, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 7);
  // Immediate ack is scheduled, because 4 is still missing.
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest, OutOfOrderReceiptCausesAckSent1Ack) {
  QuicReceivedPacketManagerPeer::SetOneImmediateAck(&received_manager_, true);
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  // Delayed ack is scheduled.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);

  RecordPacketReceipt(5, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 5);
  // Immediate ack is sent.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(6, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 6);
  // Delayed ack is scheduled.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);

  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2);
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 1);
  // Should ack immediately, since this fills the last hole.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(7, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 7);
  // Delayed ack is scheduled, even though 4 is still missing.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest, OutOfOrderAckReceiptCausesNoAck) {
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(!kInstigateAck, 2);
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(!kInstigateAck, 1);
  EXPECT_FALSE(HasPendingAck());
}

TEST_F(QuicReceivedPacketManagerTest, AckReceiptCausesAckSend) {
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(!kInstigateAck, 1);
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(!kInstigateAck, 2);
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  // Delayed ack is scheduled.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  clock_.AdvanceTime(kDelayedAckTime);
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(4, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(!kInstigateAck, 4);
  EXPECT_FALSE(HasPendingAck());

  RecordPacketReceipt(5, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(!kInstigateAck, 5);
  EXPECT_FALSE(HasPendingAck());
}

TEST_F(QuicReceivedPacketManagerTest, AckSentEveryNthPacket) {
  EXPECT_FALSE(HasPendingAck());
  received_manager_.set_ack_frequency(3);

  // Receives packets 1 - 39.
  for (size_t i = 1; i <= 39; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 3 == 0) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest, AckDecimationReducesAcks) {
  EXPECT_FALSE(HasPendingAck());

  // Start ack decimation from 10th packet.
  received_manager_.set_min_received_before_ack_decimation(10);

  // Receives packets 1 - 29.
  for (size_t i = 1; i <= 29; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i <= 10) {
      // For packets 1-10, ack every 2 packets.
      if (i % 2 == 0) {
        CheckAckTimeout(clock_.ApproximateNow());
      } else {
        CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
      }
      continue;
    }
    // ack at 20.
    if (i == 20) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kMinRttMs * 0.25);
    }
  }

  // We now receive the 30th packet, and so we send an ack.
  RecordPacketReceipt(30, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 30);
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       AckDecimationUsesMaxRetransmittablePacketsBeforeAckFlag) {
  SetQuicFlag(quic_max_retransmittable_packets_before_ack, 2);
  EXPECT_FALSE(HasPendingAck());

  // Start ack decimation from 10th packet.
  received_manager_.set_min_received_before_ack_decimation(10);

  // Receives packets 1 - 30. Before and after decimation starts, an immediate
  // ack is sent every 2 packets; otherwise the ack timeout is the decimation
  // delay once decimation starts.
  for (size_t i = 1; i <= 30; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else if (i <= 10) {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kMinRttMs * 0.25);
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest,
       AckDecimationUsesMaxRetransmittablePacketsBeforeAckFlagOfFour) {
  SetQuicFlag(quic_max_retransmittable_packets_before_ack, 4);
  received_manager_.set_min_received_before_ack_decimation(10);

  // Before decimation starts, ack every 2 packets. After it starts at packet
  // 10, ack every 4 packets (14, 18, ...).
  for (size_t i = 1; i <= 22; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i <= 10) {
      if (i % 2 == 0) {
        CheckAckTimeout(clock_.ApproximateNow());
      } else {
        CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
      }
    } else if ((i - 10) % 4 == 0) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kMinRttMs * 0.25);
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest,
       MaxRetransmittablePacketsBeforeAckFlagIsAtLeastTwo) {
  SetQuicFlag(quic_max_retransmittable_packets_before_ack, 1);
  received_manager_.set_min_received_before_ack_decimation(10);

  // A value below 2 still acks every 2 packets after decimation starts.
  for (size_t i = 1; i <= 20; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else if (i <= 10) {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kMinRttMs * 0.25);
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest, SendDelayedAckDecimation) {
  EXPECT_FALSE(HasPendingAck());
  // The ack time should be based on min_rtt * 1/4, since it's less than the
  // default delayed ack time.
  QuicTime ack_time = clock_.ApproximateNow() + kMinRttMs * 0.25;

  // Process all the packets in order so there aren't missing packets.
  uint64_t kFirstDecimatedPacket = 101;
  for (uint64_t i = 1; i < kFirstDecimatedPacket; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      // Ack every 2 packets by default.
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }

  RecordPacketReceipt(kFirstDecimatedPacket, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket);
  CheckAckTimeout(ack_time);

  // The 10th received packet causes an ack to be sent.
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kFirstDecimatedPacket + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest, SendDelayedAckDecimationMin1ms) {
  EXPECT_FALSE(HasPendingAck());
  // Seed the min_rtt with a kAlarmGranularity signal, while smoothed_rtt
  // remains above 1ms (from the initial 40ms sample in the fixture).
  rtt_stats_.UpdateRtt(kAlarmGranularity, QuicTime::Delta::Zero(),
                       clock_.ApproximateNow());
  ASSERT_GT(rtt_stats_.smoothed_rtt(), kAlarmGranularity);
  // The ack time should be based on kAlarmGranularity, since min_rtt * 0.25 is
  // less than 1ms and smoothed_rtt > 1ms.
  QuicTime ack_time = clock_.ApproximateNow() + kAlarmGranularity;

  // Process all the packets in order so there aren't missing packets.
  uint64_t kFirstDecimatedPacket = 101;
  for (uint64_t i = 1; i < kFirstDecimatedPacket; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      // Ack every 2 packets by default.
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }

  RecordPacketReceipt(kFirstDecimatedPacket, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket);
  CheckAckTimeout(ack_time);

  // The 10th received packet causes an ack to be sent.
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kFirstDecimatedPacket + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       SendDelayedAckDecimationSubMsSmoothedRtt) {
  EXPECT_FALSE(HasPendingAck());
  rtt_stats_.OnConnectionMigration();
  const QuicTime::Delta kSubMsRtt = QuicTime::Delta::FromMicroseconds(400);
  rtt_stats_.UpdateRtt(kSubMsRtt, QuicTime::Delta::Zero(),
                       clock_.ApproximateNow());
  ASSERT_EQ(rtt_stats_.smoothed_rtt(), kSubMsRtt);

  // Process all the packets in order so there aren't missing packets.
  uint64_t kFirstDecimatedPacket = 101;
  for (uint64_t i = 1; i < kFirstDecimatedPacket; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      // Ack every 2 packets by default.
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }

  // Without kAKDF, the floor is 1ms (kAlarmGranularity) even when the flag is
  // true.
  SetQuicReloadableFlag(quic_ack_delay_floor_smoothed_rtt, true);
  RecordPacketReceipt(kFirstDecimatedPacket, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket);
  CheckAckTimeout(clock_.ApproximateNow() + kAlarmGranularity);
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kFirstDecimatedPacket + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());

  // On the server, when kAKDF is received and the flag is false, the floor
  // remains 1ms (kAlarmGranularity).
  SetQuicReloadableFlag(quic_ack_delay_floor_smoothed_rtt, false);
  QuicConfig server_config;
  server_config.SetInitialReceivedConnectionOptions({kAKDF});
  received_manager_.SetFromConfig(server_config, Perspective::IS_SERVER);
  uint64_t kSecondDecimatedBatch = kFirstDecimatedPacket + 10;
  RecordPacketReceipt(kSecondDecimatedBatch, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kSecondDecimatedBatch);
  CheckAckTimeout(clock_.ApproximateNow() + kAlarmGranularity);
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kSecondDecimatedBatch + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kSecondDecimatedBatch + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());

  // On the server, when kAKDF is received and the flag is true, the floor is
  // min(1ms, SmoothedRTT) = 400us.
  SetQuicReloadableFlag(quic_ack_delay_floor_smoothed_rtt, true);
  received_manager_.SetFromConfig(server_config, Perspective::IS_SERVER);
  uint64_t kThirdDecimatedBatch = kSecondDecimatedBatch + 10;
  RecordPacketReceipt(kThirdDecimatedBatch, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kThirdDecimatedBatch);
  CheckAckTimeout(clock_.ApproximateNow() + kSubMsRtt);
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kThirdDecimatedBatch + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kThirdDecimatedBatch + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       SendDelayedAckDecimationSubMsSmoothedRttClient) {
  EXPECT_FALSE(HasPendingAck());
  // On the client, kAKDF enables the min(1ms, SmoothedRTT) floor even when the
  // server reloadable flag is false.
  SetQuicReloadableFlag(quic_ack_delay_floor_smoothed_rtt, false);
  QuicConfig client_config;
  client_config.SetConnectionOptionsToSend({kAKDF});
  received_manager_.SetFromConfig(client_config, Perspective::IS_CLIENT);

  rtt_stats_.OnConnectionMigration();
  const QuicTime::Delta kSubMsRtt = QuicTime::Delta::FromMicroseconds(400);
  rtt_stats_.UpdateRtt(kSubMsRtt, QuicTime::Delta::Zero(),
                       clock_.ApproximateNow());
  ASSERT_EQ(rtt_stats_.smoothed_rtt(), kSubMsRtt);

  uint64_t kFirstDecimatedPacket = 101;
  for (uint64_t i = 1; i < kFirstDecimatedPacket; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }

  RecordPacketReceipt(kFirstDecimatedPacket, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket);
  CheckAckTimeout(clock_.ApproximateNow() + kSubMsRtt);
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kFirstDecimatedPacket + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       SendDelayedAckDecimationUnlimitedAggregation) {
  EXPECT_FALSE(HasPendingAck());
  QuicConfig config;
  QuicTagVector connection_options;
  // No limit on the number of packets received before sending an ack.
  connection_options.push_back(kAKDU);
  config.SetConnectionOptionsToSend(connection_options);
  received_manager_.SetFromConfig(config, Perspective::IS_CLIENT);

  // The ack time should be based on min_rtt/4, since it's less than the
  // default delayed ack time.
  QuicTime ack_time = clock_.ApproximateNow() + kMinRttMs * 0.25;

  // Process all the initial packets in order so there aren't missing packets.
  uint64_t kFirstDecimatedPacket = 101;
  for (uint64_t i = 1; i < kFirstDecimatedPacket; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      // Ack every 2 packets by default.
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }

  RecordPacketReceipt(kFirstDecimatedPacket, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket);
  CheckAckTimeout(ack_time);

  // 18 packets will not cause an ack to be sent.  19 will because when
  // stop waiting frames are in use, we ack every 20 packets no matter what.
  for (int i = 1; i <= 18; ++i) {
    RecordPacketReceipt(kFirstDecimatedPacket + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket + i);
  }
  CheckAckTimeout(ack_time);
}

TEST_F(QuicReceivedPacketManagerTest, SendDelayedAckDecimationEighthRtt) {
  EXPECT_FALSE(HasPendingAck());
  QuicReceivedPacketManagerPeer::SetAckDecimationDelay(&received_manager_,
                                                       0.125);

  // The ack time should be based on min_rtt/8, since it's less than the
  // default delayed ack time.
  QuicTime ack_time = clock_.ApproximateNow() + kMinRttMs * 0.125;

  // Process all the packets in order so there aren't missing packets.
  uint64_t kFirstDecimatedPacket = 101;
  for (uint64_t i = 1; i < kFirstDecimatedPacket; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 2 == 0) {
      // Ack every 2 packets by default.
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }

  RecordPacketReceipt(kFirstDecimatedPacket, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket);
  CheckAckTimeout(ack_time);

  // The 10th received packet causes an ack to be sent.
  for (uint64_t i = 1; i < 10; ++i) {
    RecordPacketReceipt(kFirstDecimatedPacket + i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, kFirstDecimatedPacket + i);
  }
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       UpdateMaxAckDelayAndAckFrequencyFromAckFrequencyFrame) {
  EXPECT_FALSE(HasPendingAck());

  QuicAckFrequencyFrame frame;
  frame.requested_max_ack_delay = QuicTime::Delta::FromMilliseconds(10);
  frame.ack_eliciting_threshold = 4;
  received_manager_.OnAckFrequencyFrame(frame);

  for (int i = 1; i <= 50; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % (frame.ack_eliciting_threshold + 1) == 0) {
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      CheckAckTimeout(clock_.ApproximateNow() + frame.requested_max_ack_delay);
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest,
       DisableOutOfOrderAckByIgnoreOrderFromAckFrequencyFrame) {
  EXPECT_FALSE(HasPendingAck());

  QuicAckFrequencyFrame frame;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1;
  frame.reordering_threshold = 0;
  received_manager_.OnAckFrequencyFrame(frame);

  RecordPacketReceipt(4, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 4);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  RecordPacketReceipt(5, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 5);
  // Immediate ack is sent as this is the 2nd packet of every two packets.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  // Don't ack as ignore_order is set by AckFrequencyFrame.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);

  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2);
  // Immediate ack is sent as this is the 2nd packet of every two packets.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 1);
  // Don't ack as ignore_order is set by AckFrequencyFrame.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest,
       DisableMissingPacketsAckByIgnoreOrderFromAckFrequencyFrame) {
  EXPECT_FALSE(HasPendingAck());
  QuicAckFrequencyFrame frame;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1;
  frame.reordering_threshold = 0;
  received_manager_.OnAckFrequencyFrame(frame);

  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 1);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2);
  // Immediate ack is sent as this is the 2nd packet of every two packets.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(4, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 4);
  // Don't ack even if packet 3 is newly missing as ignore_order is set by
  // AckFrequencyFrame.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);

  RecordPacketReceipt(5, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 5);
  // Immediate ack is sent as this is the 2nd packet of every two packets.
  CheckAckTimeout(clock_.ApproximateNow());

  RecordPacketReceipt(7, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 7);
  // Don't ack as AckFrequencyFrame says to ignore ordering.
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest,
       AckFrequencyFrameChangesReorderingThreshold) {
  EXPECT_FALSE(HasPendingAck());
  QuicConfig config;
  received_manager_.SetFromConfig(config, Perspective::IS_CLIENT);

  QuicAckFrequencyFrame frame;
  frame.sequence_number = 0;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 10;  // No non-reordering acks.
  frame.reordering_threshold = 2;
  received_manager_.OnAckFrequencyFrame(frame);
  RecordPacketReceipt(0, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 0);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  // No ack after gap.
  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  // Hit the reordering threshold, send ACK.
  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  CheckAckTimeout(clock_.ApproximateNow());
  // Already reported, do not ack again.
  RecordPacketReceipt(4, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 4);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  // Filling the hole is acked.
  RecordPacketReceipt(1, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 1);
  CheckAckTimeout(clock_.ApproximateNow());
}

// There is a different code path if there is no ACK range before the missing
// packet.
TEST_F(QuicReceivedPacketManagerTest, ReorderingThresholdNoRangeBeforeMissing) {
  EXPECT_FALSE(HasPendingAck());
  QuicConfig config;
  received_manager_.SetFromConfig(config, Perspective::IS_CLIENT);

  QuicAckFrequencyFrame frame;
  frame.sequence_number = 0;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 10;  // No non-reordering acks.
  frame.reordering_threshold = 2;
  received_manager_.OnAckFrequencyFrame(frame);
  received_manager_.DontWaitForPacketsBefore(QuicPacketNumber(2));
  // No ack after gap.
  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  // Hit the reordering threshold, send ACK.
  RecordPacketReceipt(4, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 4);
  CheckAckTimeout(clock_.ApproximateNow());
  // Second packet ignored.
  RecordPacketReceipt(5, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 5);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  // Filling the hole is acked.
  RecordPacketReceipt(2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2);
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest, MaxAckRangesPromptsAck) {
  EXPECT_FALSE(HasPendingAck());
  QuicConfig config;
  received_manager_.SetFromConfig(config, Perspective::IS_CLIENT);

  QuicAckFrequencyFrame frame;
  frame.sequence_number = 0;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 1000;
  received_manager_.OnAckFrequencyFrame(frame);
  const int max_ack_ranges = 10;
  received_manager_.set_max_ack_ranges(max_ack_ranges);
  // create ack ranges
  for (int i = 0; i < (max_ack_ranges - 1); ++i) {
    RecordPacketReceipt(2 * i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, 2 * i);
    CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  }
  // Send the max, forcing an ack.
  RecordPacketReceipt(max_ack_ranges * 2, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 2 * max_ack_ranges - 1);
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       AckDecimationDisabledWhenAckFrequencyFrameIsReceived) {
  EXPECT_FALSE(HasPendingAck());

  QuicAckFrequencyFrame frame;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 2;
  frame.reordering_threshold = 0;
  received_manager_.OnAckFrequencyFrame(frame);

  // Process all the packets in order so there aren't missing packets.
  uint64_t kFirstDecimatedPacket = 101;
  uint64_t FiftyPacketsAfterAckDecimation = kFirstDecimatedPacket + 50;
  for (uint64_t i = 1; i < FiftyPacketsAfterAckDecimation; ++i) {
    RecordPacketReceipt(i, clock_.ApproximateNow());
    MaybeUpdateAckTimeout(kInstigateAck, i);
    if (i % 3 == 0) {
      // Ack every 3 packets as decimation is disabled.
      CheckAckTimeout(clock_.ApproximateNow());
    } else {
      // Ack at default delay as decimation is disabled.
      CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
    }
  }
}

TEST_F(QuicReceivedPacketManagerTest, UpdateAckTimeoutOnPacketReceiptTime) {
  EXPECT_FALSE(HasPendingAck());

  // Received packets 3 and 4.
  QuicTime packet_receipt_time3 = clock_.ApproximateNow();
  // Packet 3 gets processed after 10ms.
  clock_.AdvanceTime(QuicTime::Delta::FromMilliseconds(10));
  RecordPacketReceipt(3, packet_receipt_time3);
  received_manager_.MaybeUpdateAckTimeout(
      kInstigateAck, QuicPacketNumber(3),
      /*last_packet_receipt_time=*/packet_receipt_time3,
      clock_.ApproximateNow(), &rtt_stats_);
  // Make sure ACK timeout is based on receipt time.
  CheckAckTimeout(packet_receipt_time3 + kDelayedAckTime);

  RecordPacketReceipt(4, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 4);
  // Immediate ack is sent.
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       UpdateAckTimeoutOnPacketReceiptTimeLongerQueuingTime) {
  EXPECT_FALSE(HasPendingAck());

  // Received packets 3 and 4.
  QuicTime packet_receipt_time3 = clock_.ApproximateNow();
  // Packet 3 gets processed after 100ms.
  clock_.AdvanceTime(QuicTime::Delta::FromMilliseconds(100));
  RecordPacketReceipt(3, packet_receipt_time3);
  received_manager_.MaybeUpdateAckTimeout(
      kInstigateAck, QuicPacketNumber(3),
      /*last_packet_receipt_time=*/packet_receipt_time3,
      clock_.ApproximateNow(), &rtt_stats_);
  // Given 100ms > ack delay, verify immediate ACK.
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest, CountEcnPackets) {
  EXPECT_FALSE(HasPendingAck());
  RecordPacketReceipt(3, QuicTime::Zero(), ECN_NOT_ECT);
  RecordPacketReceipt(4, QuicTime::Zero(), ECN_ECT0);
  RecordPacketReceipt(5, QuicTime::Zero(), ECN_ECT1);
  RecordPacketReceipt(6, QuicTime::Zero(), ECN_CE);
  QuicFrame ack = received_manager_.GetUpdatedAckFrame(QuicTime::Zero());
  EXPECT_TRUE(ack.ack_frame->ecn_counters.has_value());
  EXPECT_EQ(ack.ack_frame->ecn_counters->ect0, 1);
  EXPECT_EQ(ack.ack_frame->ecn_counters->ect1, 1);
  EXPECT_EQ(ack.ack_frame->ecn_counters->ce, 1);
}

TEST_F(QuicReceivedPacketManagerTest, NewCeTriggersImmediateAck) {
  EXPECT_FALSE(HasPendingAck());
  RecordPacketReceipt(3, QuicTime::Zero(), ECN_ECT1);
  MaybeUpdateAckTimeout(kInstigateAck, 3);
  EXPECT_TRUE(HasPendingAck());
  EXPECT_GT(received_manager_.ack_timeout(), clock_.ApproximateNow());
  // Ack is triggered by kDefaultRetransmittablePacketsBeforeAck.
  RecordPacketReceipt(4, QuicTime::Zero(), ECN_ECT1);
  MaybeUpdateAckTimeout(kInstigateAck, 4);
  CheckAckTimeout(clock_.ApproximateNow());
  // New CE triggers immediate ACK.
  RecordPacketReceipt(5, QuicTime::Zero(), ECN_CE);
  MaybeUpdateAckTimeout(kInstigateAck, 5);
  CheckAckTimeout(clock_.ApproximateNow());
  // Do not ack consecutive CE.
  RecordPacketReceipt(6, QuicTime::Zero(), ECN_CE);
  MaybeUpdateAckTimeout(kInstigateAck, 6);
  EXPECT_TRUE(HasPendingAck());
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
  // Non-CE packet is second, triggers ACK.
  RecordPacketReceipt(7, QuicTime::Zero(), ECN_ECT1);
  MaybeUpdateAckTimeout(kInstigateAck, 7);
  CheckAckTimeout(clock_.ApproximateNow());
  // New non-consecutive CE triggers immediate ACK.
  RecordPacketReceipt(8, QuicTime::Zero(), ECN_CE);
  MaybeUpdateAckTimeout(kInstigateAck, 8);
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest, ReorderingThresholdTriggersImmediateAck) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 10;
  received_manager_.OnAckFrequencyFrame(frame);

  RecordPacketReceipt(100, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());

  // This sets last_sent_largest_acked_ = 100
  received_manager_.ResetAckStates();

  // Receive Packet 90 (Matches boundary: 100 - 10 = 90)
  RecordPacketReceipt(90, clock_.ApproximateNow());

  MaybeUpdateAckTimeout(kInstigateAck, 90);
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       ReorderingThresholdDelaysAckForRecentPackets) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 10;
  received_manager_.OnAckFrequencyFrame(frame);

  RecordPacketReceipt(100, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());

  // Simulate that the ACK for 100 was actually SENT.
  received_manager_.ResetAckStates();

  // Receive a packet RECENT (inside boundary)
  // Packet 95 > (100 - 10 = 90). Should NOT trigger immediate ACK.
  RecordPacketReceipt(95, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 95);

  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest, ReorderingThresholdUnderflowGuard) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 10;
  received_manager_.OnAckFrequencyFrame(frame);

  // Largest Acked (5) is SMALLER than threshold (10)
  RecordPacketReceipt(5, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());

  received_manager_.ResetAckStates();

  // (5 > 10) -> FALSE. Boundary stays 0.
  // (3 <= 0) -> FALSE.
  // Result: Delayed ACK.
  RecordPacketReceipt(3, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 3);

  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest, ReorderingThresholdOneTriggersAck) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 1;
  received_manager_.OnAckFrequencyFrame(frame);

  RecordPacketReceipt(100, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());
  received_manager_.ResetAckStates();

  // Receive Packet 99 (100 - 1 = 99). Should trigger immediate ACK.
  // Condition: 99 <= (100 - 1) -> True.
  RecordPacketReceipt(99, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 99);
  CheckAckTimeout(clock_.ApproximateNow());

  // Packet 101 is missing; receiving Packet 102 hits reordering_threshold = 1
  // and triggers a single immediate ACK via ReorderingExceedsThreshold().
  RecordPacketReceipt(102, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 102);
  CheckAckTimeout(clock_.ApproximateNow());

  // Packet 101 was already reported missing, so Packet 103 does not trigger
  // another immediate ACK.
  RecordPacketReceipt(103, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 103);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);

  // Filling the hole (Packet 101) triggers an immediate ACK.
  RecordPacketReceipt(101, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 101);
  CheckAckTimeout(clock_.ApproximateNow());
}

TEST_F(QuicReceivedPacketManagerTest,
       ReorderingThresholdBoundaryPlusOneDelaysAck) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 10;
  received_manager_.OnAckFrequencyFrame(frame);

  RecordPacketReceipt(100, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());
  received_manager_.ResetAckStates();

  // Receive Packet 91 (100 - 10 = 90). 91 > 90.
  // Should NOT trigger immediate ACK.
  RecordPacketReceipt(91, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 91);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest,
       ReorderingThresholdUnderflowGuardsPacketZero) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 10;
  received_manager_.OnAckFrequencyFrame(frame);

  // Largest Acked = 5. Threshold = 10.
  // Effective Boundary = 5 - 10 = -5.
  RecordPacketReceipt(5, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());
  received_manager_.ResetAckStates();

  // Receive Packet 0.
  // Condition: 0 <= -5 -> False.
  // Should NOT trigger immediate ACK.
  RecordPacketReceipt(0, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 0);
  CheckAckTimeout(clock_.ApproximateNow() + kDelayedAckTime);
}

TEST_F(QuicReceivedPacketManagerTest,
       ReorderingThresholdExactZeroBoundaryTriggersAck) {
  QuicAckFrequencyFrame frame;
  frame.sequence_number = 1;
  frame.requested_max_ack_delay = kDelayedAckTime;
  frame.ack_eliciting_threshold = 1000;
  frame.reordering_threshold = 10;
  received_manager_.OnAckFrequencyFrame(frame);

  // Largest Acked = 10. Threshold = 10.
  // Effective Boundary = 10 - 10 = 0.
  RecordPacketReceipt(10, clock_.ApproximateNow());
  received_manager_.GetUpdatedAckFrame(QuicTime::Zero());
  received_manager_.ResetAckStates();

  // Receive Packet 0.
  // Condition: 0 <= 0 -> True.
  // Should trigger immediate ACK.
  RecordPacketReceipt(0, clock_.ApproximateNow());
  MaybeUpdateAckTimeout(kInstigateAck, 0);
  CheckAckTimeout(clock_.ApproximateNow());
}

}  // namespace

}  // namespace test
}  // namespace quic
