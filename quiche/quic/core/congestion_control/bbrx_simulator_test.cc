// Copyright 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "absl/strings/str_cat.h"
#include "quiche/quic/core/congestion_control/bbr2_misc.h"
#include "quiche/quic/core/congestion_control/bbr2_sender.h"
#include "quiche/quic/core/congestion_control/bbr3_sender.h"
#include "quiche/quic/core/congestion_control/bbr_sender.h"
#include "quiche/quic/core/congestion_control/tcp_cubic_sender_bytes.h"
#include "quiche/quic/core/quic_bandwidth.h"
#include "quiche/quic/core/quic_packet_number.h"
#include "quiche/quic/core/quic_receive_time.h"
#include "quiche/quic/core/quic_types.h"
#include "quiche/quic/platform/api/quic_expect_bug.h"
#include "quiche/quic/platform/api/quic_flags.h"
#include "quiche/quic/platform/api/quic_logging.h"
#include "quiche/quic/platform/api/quic_test.h"
#include "quiche/quic/test_tools/quic_config_peer.h"
#include "quiche/quic/test_tools/quic_connection_peer.h"
#include "quiche/quic/test_tools/quic_sent_packet_manager_peer.h"
#include "quiche/quic/test_tools/quic_test_utils.h"
#include "quiche/quic/test_tools/send_algorithm_test_result.pb.h"
#include "quiche/quic/test_tools/send_algorithm_test_utils.h"
#include "quiche/quic/test_tools/simulator/link.h"
#include "quiche/quic/test_tools/simulator/quic_endpoint.h"
#include "quiche/quic/test_tools/simulator/simulator.h"
#include "quiche/quic/test_tools/simulator/switch.h"
#include "quiche/quic/test_tools/simulator/traffic_policer.h"
#include "quiche/common/platform/api/quiche_command_line_flags.h"

using testing::AllOf;
using testing::Ge;
using testing::Le;

DEFINE_QUICHE_COMMAND_LINE_FLAG(
    std::string, quic_bbrx_test_regression_mode, "",
    "One of a) 'record' to record test result (one file per test), or "
    "b) 'regress' to regress against recorded results, or "
    "c) <anything else> for non-regression mode.");

namespace quic {
namespace test {
namespace {

// Use the initial CWND of 10, as 32 is too much for the test network.
const uint32_t kDefaultInitialCwndPackets = 10;
const uint32_t kDefaultInitialCwndBytes =
    kDefaultInitialCwndPackets * kDefaultTCPMSS;

struct LinkParams {
  LinkParams(int64_t kilo_bits_per_sec, int64_t delay_us)
      : bandwidth(QuicBandwidth::FromKBitsPerSecond(kilo_bits_per_sec)),
        delay(QuicTime::Delta::FromMicroseconds(delay_us)) {}
  QuicBandwidth bandwidth;
  QuicTime::Delta delay;
};

struct TrafficPolicerParams {
  std::string name = "policer";
  QuicByteCount initial_burst_size;
  QuicByteCount max_bucket_size;
  QuicBandwidth target_bandwidth = QuicBandwidth::Zero();
};

// A non-owning pointer to a sender of the BBR version under test. Bbr2Sender
// and Bbr3Sender have the same BBR-specific accessors, but no common base class
// other than SendAlgorithmInterface.
using BbrSenderPtr = std::variant<Bbr2Sender*, Bbr3Sender*>;

// All BbrDefaultTopologyTests use the default network topology:
//
//            Sender
//               |
//               |  <-- local_link
//               |
//        Network switch
//               *  <-- the bottleneck queue in the direction
//               |          of the receiver
//               |
//               |  <-- test_link
//               |
//               |
//           Receiver
class DefaultTopologyParams {
 public:
  LinkParams local_link = {10000, 2000};
  LinkParams test_link = {4000, 30000};

  const simulator::SwitchPortNumber switch_port_count = 2;
  // Network switch queue capacity, in number of BDPs.
  float switch_queue_capacity_in_bdp = 2;

  std::optional<TrafficPolicerParams> sender_policer_params;

  QuicBandwidth BottleneckBandwidth() const {
    return std::min(local_link.bandwidth, test_link.bandwidth);
  }

  // Round trip time of a single full size packet.
  QuicTime::Delta RTT() const {
    return 2 * (local_link.delay + test_link.delay +
                local_link.bandwidth.TransferTime(kMaxOutgoingPacketSize) +
                test_link.bandwidth.TransferTime(kMaxOutgoingPacketSize));
  }

  QuicByteCount BDP() const { return BottleneckBandwidth() * RTT(); }

  QuicByteCount SwitchQueueCapacity() const {
    return switch_queue_capacity_in_bdp * BDP();
  }

  std::string ToString() const {
    std::ostringstream os;
    os << "{ BottleneckBandwidth: " << BottleneckBandwidth()
       << " RTT: " << RTT() << " BDP: " << BDP()
       << " BottleneckQueueSize: " << SwitchQueueCapacity() << "}";
    return os.str();
  }
};

// Returns a new BBRv2 or BBRv3 sender, as specified by `type`, for `endpoint`.
// The caller is responsible for installing it on the endpoint.
BbrSenderPtr NewBbrSender(CongestionControlType type,
                          simulator::QuicEndpoint* endpoint, QuicRandom* random,
                          BbrSender* old_sender) {
  QuicConnection* connection = endpoint->connection();
  const QuicTime now = connection->clock()->Now();
  const RttStats* rtt_stats = connection->sent_packet_manager().GetRttStats();
  const QuicUnackedPacketMap* unacked_packets =
      QuicSentPacketManagerPeer::GetUnackedPacketMap(
          QuicConnectionPeer::GetSentPacketManager(connection));
  QuicConnectionStats* stats = QuicConnectionPeer::GetStats(connection);
  if (type == kBBRv3) {
    return new Bbr3Sender(
        now, rtt_stats, unacked_packets, kDefaultInitialCwndPackets,
        GetQuicFlag(quic_max_congestion_window), random, stats, old_sender);
  }
  QUICHE_DCHECK_EQ(type, kBBRv2);
  return new Bbr2Sender(
      now, rtt_stats, unacked_packets, kDefaultInitialCwndPackets,
      GetQuicFlag(quic_max_congestion_window), random, stats, old_sender);
}

SendAlgorithmInterface* AsSendAlgorithm(BbrSenderPtr sender) {
  return std::visit([](auto* s) -> SendAlgorithmInterface* { return s; },
                    sender);
}

std::string BbrVersionToString(
    const testing::TestParamInfo<CongestionControlType>& info) {
  return CongestionControlTypeToString(info.param);
}

// Base fixture for tests that run against both BBRv2 and BBRv3. The test
// parameter is the version of BBR under test (kBBRv2 or kBBRv3).
class BbrSimulatorTest : public QuicTestWithParam<CongestionControlType> {
 protected:
  BbrSimulatorTest() : simulator_(&random_) {
    // Prevent the server(receiver), which only sends acks, from closing
    // connection due to too many outstanding packets.
    SetQuicFlag(quic_max_tracked_packet_count, 1000000);
  }

  void SetUp() override {
    if (quiche::GetQuicheCommandLineFlag(
            FLAGS_quic_bbrx_test_regression_mode) == "regress") {
      SendAlgorithmTestResult expected;
      ASSERT_TRUE(LoadSendAlgorithmTestResult(&expected));
      random_seed_ = expected.random_seed();
    } else {
      random_seed_ = QuicRandom::GetInstance()->RandUint64();
    }
    random_.set_seed(random_seed_);
    QUIC_LOG(INFO) << "Using random seed: " << random_seed_;
  }

  ~BbrSimulatorTest() override {
    const std::string regression_mode =
        quiche::GetQuicheCommandLineFlag(FLAGS_quic_bbrx_test_regression_mode);
    const QuicTime::Delta simulated_duration =
        SimulatedNow() - QuicTime::Zero();
    if (regression_mode == "record") {
      RecordSendAlgorithmTestResult(random_seed_,
                                    simulated_duration.ToMicroseconds());
    } else if (regression_mode == "regress") {
      CompareSendAlgorithmTestResult(simulated_duration.ToMicroseconds());
    }
  }

  QuicTime SimulatedNow() const { return simulator_.GetClock()->Now(); }

  bool IsBbr3() const { return GetParam() == kBBRv3; }

  uint64_t random_seed_;
  SimpleRandom random_;
  simulator::Simulator simulator_;
};

class BbrDefaultTopologyTest : public BbrSimulatorTest {
 protected:
  BbrDefaultTopologyTest()
      : sender_endpoint_(&simulator_, "Sender", "Receiver",
                         Perspective::IS_CLIENT, TestConnectionId(42)),
        receiver_endpoint_(&simulator_, "Receiver", "Sender",
                           Perspective::IS_SERVER, TestConnectionId(42)) {
    SetupSenderUnderTest(/*old_sender=*/nullptr);
  }

  ~BbrDefaultTopologyTest() {
    const auto* test_info =
        ::testing::UnitTest::GetInstance()->current_test_info();
    const Bbr2DebugState& debug_state = sender_debug_state();
    QUIC_LOG(INFO) << test_info->test_suite_name() << "." << test_info->name()
                   << " completed at simulated time: "
                   << SimulatedNow().ToDebuggingValue() / 1e6
                   << " sec. packet loss:"
                   << sender_loss_rate_in_packets() * 100
                   << "%, bw_hi:" << debug_state.bandwidth_hi;
  }

  QuicUnackedPacketMap* GetUnackedMap(QuicConnection* connection) {
    return QuicSentPacketManagerPeer::GetUnackedPacketMap(
        QuicConnectionPeer::GetSentPacketManager(connection));
  }

  // Replaces `sender_` with a new sender of the BBR version under test.
  void SetupSenderUnderTest(BbrSender* old_sender) {
    bbr_sender_ =
        NewBbrSender(GetParam(), &sender_endpoint_, &random_, old_sender);
    sender_ = AsSendAlgorithm(bbr_sender_);
    // Ownership of the sender will be overtaken by the endpoint.
    QuicConnectionPeer::SetSendAlgorithm(sender_endpoint_.connection(),
                                         sender_);
    const int kTestMaxPacketSize = 1350;
    sender_endpoint_.connection()->SetMaxPacketLength(kTestMaxPacketSize);
    sender_endpoint_.RecordTrace();
  }

  void CreateNetwork(const DefaultTopologyParams& params) {
    QUIC_LOG(INFO) << "CreateNetwork with parameters: " << params.ToString();
    switch_ = std::make_unique<simulator::Switch>(&simulator_, "Switch",
                                                  params.switch_port_count,
                                                  params.SwitchQueueCapacity());

    // WARNING: The order to add links to network_links_ matters, because some
    // tests adjusts the link bandwidth on the fly.

    // Local link connects sender and port 1.
    network_links_.push_back(std::make_unique<simulator::SymmetricLink>(
        &sender_endpoint_, switch_->port(1), params.local_link.bandwidth,
        params.local_link.delay));

    // Test link connects receiver and port 2.
    if (params.sender_policer_params.has_value()) {
      const TrafficPolicerParams& policer_params =
          params.sender_policer_params.value();
      sender_policer_ = std::make_unique<simulator::TrafficPolicer>(
          &simulator_, policer_params.name, policer_params.initial_burst_size,
          policer_params.max_bucket_size, policer_params.target_bandwidth,
          switch_->port(2));
      network_links_.push_back(std::make_unique<simulator::SymmetricLink>(
          &receiver_endpoint_, sender_policer_.get(),
          params.test_link.bandwidth, params.test_link.delay));
    } else {
      network_links_.push_back(std::make_unique<simulator::SymmetricLink>(
          &receiver_endpoint_, switch_->port(2), params.test_link.bandwidth,
          params.test_link.delay));
    }
  }

  simulator::SymmetricLink* TestLink() { return network_links_[1].get(); }

  void DoSimpleTransfer(QuicByteCount transfer_size, QuicTime::Delta timeout) {
    sender_endpoint_.AddBytesToTransfer(transfer_size);
    // TODO(wub): consider rewriting this to run until the receiver actually
    // receives the intended amount of bytes.
    bool simulator_result = simulator_.RunUntilOrTimeout(
        [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
        timeout);
    EXPECT_TRUE(simulator_result)
        << "Simple transfer failed.  Bytes remaining: "
        << sender_endpoint_.bytes_to_transfer();
    QUIC_LOG(INFO) << "Simple transfer state: " << sender_debug_state();
  }

  // Drive the simulator by sending enough data to enter PROBE_BW.
  void DriveOutOfStartup(const DefaultTopologyParams& params) {
    ASSERT_FALSE(sender_debug_state().startup.full_bandwidth_reached);
    DoSimpleTransfer(1024 * 1024, QuicTime::Delta::FromSeconds(15));
    EXPECT_EQ(Bbr2Mode::PROBE_BW, sender_debug_state().mode);
    EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                     sender_debug_state().bandwidth_hi, 0.02f);
  }

  // Send |bytes|-sized bursts of data |number_of_bursts| times, waiting for
  // |wait_time| between each burst.
  void SendBursts(const DefaultTopologyParams& params, size_t number_of_bursts,
                  QuicByteCount bytes, QuicTime::Delta wait_time) {
    ASSERT_EQ(0u, sender_endpoint_.bytes_to_transfer());
    for (size_t i = 0; i < number_of_bursts; i++) {
      sender_endpoint_.AddBytesToTransfer(bytes);

      // Transfer data and wait for three seconds between each transfer.
      simulator_.RunFor(wait_time);

      // Ensure the connection did not time out.
      ASSERT_TRUE(sender_endpoint_.connection()->connected());
      ASSERT_TRUE(receiver_endpoint_.connection()->connected());
    }

    simulator_.RunFor(wait_time + params.RTT());
    ASSERT_EQ(0u, sender_endpoint_.bytes_to_transfer());
  }

  template <class TerminationPredicate>
  bool SendUntilOrTimeout(TerminationPredicate termination_predicate,
                          QuicTime::Delta timeout) {
    EXPECT_EQ(0u, sender_endpoint_.bytes_to_transfer());
    const QuicTime deadline = SimulatedNow() + timeout;
    do {
      sender_endpoint_.AddBytesToTransfer(4 * kDefaultTCPMSS);
      if (simulator_.RunUntilOrTimeout(
              [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
              deadline - SimulatedNow()) &&
          termination_predicate()) {
        return true;
      }
    } while (SimulatedNow() < deadline);
    return false;
  }

  void EnableAggregation(QuicByteCount aggregation_bytes,
                         QuicTime::Delta aggregation_timeout) {
    switch_->port_queue(1)->EnableAggregation(aggregation_bytes,
                                              aggregation_timeout);
  }

  void SetConnectionOption(QuicTag option) {
    SetConnectionOption(std::move(option), sender_);
  }

  void SetConnectionOptions(const QuicTagVector& options) {
    SetConnectionOptions(options, sender_);
  }

  void SetConnectionOption(QuicTag option, SendAlgorithmInterface* sender) {
    SetConnectionOptions({option}, sender);
  }

  void SetConnectionOptions(const QuicTagVector& options,
                            SendAlgorithmInterface* sender) {
    QuicConfig config;
    QuicConfigPeer::SetReceivedConnectionOptions(&config, options);
    sender->SetFromConfig(config, Perspective::IS_SERVER);
  }

  bool Bbr2ModeIsOneOf(const std::vector<Bbr2Mode>& expected_modes) const {
    const Bbr2Mode mode = sender_debug_state().mode;
    for (Bbr2Mode expected_mode : expected_modes) {
      if (mode == expected_mode) {
        return true;
      }
    }
    return false;
  }

  const RttStats* rtt_stats() {
    return sender_endpoint_.connection()->sent_packet_manager().GetRttStats();
  }

  QuicConnection* sender_connection() { return sender_endpoint_.connection(); }

  Bbr2DebugState sender_debug_state() const {
    return std::visit([](auto* sender) { return sender->ExportDebugState(); },
                      bbr_sender_);
  }

  const Bbr2NetworkModel& sender_network_model() const {
    return std::visit(
        [](auto* sender) -> const Bbr2NetworkModel& {
          return sender->GetNetworkModel();
        },
        bbr_sender_);
  }

  const Bbr2Params& sender_params() const {
    return std::visit(
        [](auto* sender) -> const Bbr2Params& { return sender->Params(); },
        bbr_sender_);
  }

  const QuicConnectionStats& sender_connection_stats() {
    return sender_connection()->GetStats();
  }

  QuicUnackedPacketMap* sender_unacked_map() {
    return GetUnackedMap(sender_connection());
  }

  float sender_loss_rate_in_packets() {
    return static_cast<float>(sender_connection_stats().packets_lost) /
           sender_connection_stats().packets_sent;
  }

  simulator::QuicEndpoint sender_endpoint_;
  simulator::QuicEndpoint receiver_endpoint_;
  // The sender under test, owned by `sender_endpoint_`.
  SendAlgorithmInterface* sender_;
  // The same sender as `sender_`, for access to BBR-specific methods.
  BbrSenderPtr bbr_sender_;

  std::unique_ptr<simulator::Switch> switch_;
  std::unique_ptr<simulator::TrafficPolicer> sender_policer_;
  std::vector<std::unique_ptr<simulator::SymmetricLink>> network_links_;
};

INSTANTIATE_TEST_SUITE_P(BbrSimulatorTests, BbrDefaultTopologyTest,
                         testing::Values(kBBRv2, kBBRv3), BbrVersionToString);

// Tests of features that only apply to BBRv2.
class Bbr2DefaultTopologyTest : public BbrDefaultTopologyTest {};

INSTANTIATE_TEST_SUITE_P(BbrSimulatorTests, Bbr2DefaultTopologyTest,
                         testing::Values(kBBRv2), BbrVersionToString);

// Tests of features that only apply to BBRv3.
class Bbr3DefaultTopologyTest : public BbrDefaultTopologyTest {
 protected:
  Bbr3Sender* bbr3_sender() const { return std::get<Bbr3Sender*>(bbr_sender_); }
};

INSTANTIATE_TEST_SUITE_P(BbrSimulatorTests, Bbr3DefaultTopologyTest,
                         testing::Values(kBBRv3), BbrVersionToString);

TEST_P(BbrDefaultTopologyTest, NormalStartup) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw * 1.001 < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  EXPECT_EQ(3u, debug_state.round_trip_count - max_bw_round);
  EXPECT_EQ(3u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_EQ(0u, sender_connection_stats().packets_lost);
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(), debug_state.bandwidth_hi,
                   0.01f);
  EXPECT_FALSE(debug_state.last_sample_is_app_limited);
}

TEST_P(Bbr2DefaultTopologyTest, NormalStartupB207) {
  SetConnectionOption(kB207);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  EXPECT_EQ(1u, debug_state.round_trip_count - max_bw_round);
  EXPECT_EQ(1u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(), debug_state.bandwidth_hi,
                   0.01f);
  EXPECT_EQ(0u, sender_connection_stats().packets_lost);
}

// Add extra_acked to CWND in STARTUP and exit STARTUP on a persistent queue.
TEST_P(Bbr2DefaultTopologyTest, NormalStartupB207andB205) {
  SetConnectionOption(kB205);
  SetConnectionOption(kB207);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  EXPECT_EQ(1u, debug_state.round_trip_count - max_bw_round);
  EXPECT_EQ(2u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(), debug_state.bandwidth_hi,
                   0.01f);
  EXPECT_EQ(0u, sender_connection_stats().packets_lost);
}

// Add extra_acked to CWND in STARTUP and exit STARTUP on a persistent queue.
TEST_P(Bbr2DefaultTopologyTest, NormalStartupBB2S) {
  SetConnectionOption(kBB2S);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw * 1.001 < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  // BB2S reduces 3 rounds without bandwidth growth to 2.
  EXPECT_EQ(2u, debug_state.round_trip_count - max_bw_round);
  EXPECT_EQ(2u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(), debug_state.bandwidth_hi,
                   0.01f);
  EXPECT_EQ(0u, sender_connection_stats().packets_lost);
}

// Test a simple long data transfer in the default setup.
TEST_P(BbrDefaultTopologyTest, SimpleTransfer) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  // At startup make sure we are at the default.
  EXPECT_EQ(kDefaultInitialCwndBytes, sender_->GetCongestionWindow());
  // At startup make sure we can send.
  EXPECT_TRUE(sender_->CanSend(0));
  // And that window is un-affected.
  EXPECT_EQ(kDefaultInitialCwndBytes, sender_->GetCongestionWindow());

  // Verify that Sender is in slow start.
  EXPECT_TRUE(sender_->InSlowStart());

  // Verify that pacing rate is based on the initial RTT.
  QuicBandwidth expected_pacing_rate = QuicBandwidth::FromBytesAndTimeDelta(
      2.885 * kDefaultInitialCwndBytes, rtt_stats()->initial_rtt());
  EXPECT_APPROX_EQ(expected_pacing_rate.ToBitsPerSecond(),
                   sender_->PacingRate(0).ToBitsPerSecond(), 0.01f);

  ASSERT_GE(params.BDP(), kDefaultInitialCwndBytes + kDefaultTCPMSS);

  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(30));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  EXPECT_EQ(0u, sender_connection_stats().packets_lost);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);

  // The margin here is quite high, since there exists a possibility that the
  // connection just exited high gain cycle.
  EXPECT_GE(params.RTT() * 2.5, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferB2RC) {
  SetConnectionOption(kB2RC);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferB206) {
  SetConnectionOption(kB206);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(Bbr2DefaultTopologyTest, SimpleTransferB207) {
  SetConnectionOption(kB207);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferBBRB) {
  SetConnectionOption(kBBRB);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferBS1S) {
  SetQuicReloadableFlag(quic_bbr_one_bw_sample_per_ack, true);
  SetConnectionOption(kBS1S);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferBBR4) {
  SetQuicReloadableFlag(quic_bbr2_extra_acked_window, true);
  SetConnectionOption(kBBR4);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferBBR5) {
  SetQuicReloadableFlag(quic_bbr2_extra_acked_window, true);
  SetConnectionOption(kBBR5);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferBBQ1) {
  SetConnectionOption(kBBQ1);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 4, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferSmallBuffer) {
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(30));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.02f);
  EXPECT_GE(sender_connection_stats().packets_lost, 0u);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferSmallBufferB2H2) {
  SetConnectionOption(kB2H2);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(30));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.02f);
  EXPECT_GE(sender_connection_stats().packets_lost, 0u);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransfer2RTTAggregationBytes) {
  SetConnectionOption(kBSAO);
  DefaultTopologyParams params;
  CreateNetwork(params);
  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), IsBbr3() ? 0.01 : 0.0);
  // The margin here is high, because both link level aggregation and ack
  // decimation can greatly increase smoothed rtt.
  EXPECT_GE(params.RTT() * 5, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.2f);
}

TEST_P(BbrDefaultTopologyTest, SimpleTransferAckDecimation) {
  SetConnectionOption(kBSAO);
  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer 12MB.
  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(35));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);

  EXPECT_LE(sender_loss_rate_in_packets(), 0.001);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);
  // The margin here is high, because the aggregation greatly increases
  // smoothed rtt.
  EXPECT_GE(params.RTT() * 3, rtt_stats()->smoothed_rtt());
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->min_rtt(), 0.1f);
}

// Test BBR's reaction to a 100x bandwidth decrease during a transfer.
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthDecrease)) {
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(20 * 1024 * 1024);

  // We can transfer ~12MB in the first 10 seconds. The rest ~8MB needs about
  // 640 seconds.
  simulator_.RunFor(QuicTime::Delta::FromSeconds(10));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth decreasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_EQ(0u, sender_connection_stats().packets_lost);

  // Now decrease the bottleneck bandwidth from 10Mbps to 100Kbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(800));
  EXPECT_TRUE(simulator_result);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B203
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseB203)) {
  SetConnectionOption(kB203);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(20 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.02f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BBQ0
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseBBQ0)) {
  SetConnectionOption(kBBQ0);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.02f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BBQ0
// in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseBBQ0Aggregation)) {
  SetConnectionOption(kBBQ0);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  // TODO(ianswett) Make these bound tighter once overestimation is reduced.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.6f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.35);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 10% of full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.90f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B202
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseB202)) {
  SetConnectionOption(kB202);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.1f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B202
// in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseB202Aggregation)) {
  SetConnectionOption(kB202);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est,
                   (IsBbr3() ? 0.8f : 0.6f));
  EXPECT_LE(sender_loss_rate_in_packets(), 0.35);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 10% of full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.92f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer.
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncrease)) {
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.02f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer in the
// presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseAggregation)) {
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.60f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.35);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 10% of full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.91f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BBHI
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseBBHI)) {
  SetConnectionOption(kBBHI);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.02f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BBHI
// in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseBBHIAggregation)) {
  SetConnectionOption(kBBHI);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est,
                   (IsBbr3() ? 0.80f : 0.60f));
  EXPECT_LE(sender_loss_rate_in_packets(), 0.35);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.90f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BBHI
// and B202, which changes the exit criteria to be based on
// min_bytes_in_flight_in_round, in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseBBHI_B202Aggregation)) {
  SetConnectionOption(kBBHI);
  SetConnectionOption(kB202);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est,
                   (IsBbr3() ? 0.80f : 0.60f));
  EXPECT_LE(sender_loss_rate_in_packets(), 0.35);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 18% of the bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi,
                   (IsBbr3() ? 0.90f : 0.85f));
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B204
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseB204)) {
  SetConnectionOption(kB204);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.25);
  EXPECT_LE(sender_debug_state().max_ack_height, 2000u);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.02f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B204
// in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseB204Aggregation)) {
  SetConnectionOption(kB204);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present, and B204 actually
  // is increasing overestimation, which is surprising.
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.60f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.35);
  EXPECT_LE(sender_debug_state().max_ack_height, 10000u);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 10% of full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.95f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B205
TEST_P(Bbr2DefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseB205)) {
  SetConnectionOption(kB205);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.10);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.1f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with B205
// in the presence of ACK aggregation.
TEST_P(Bbr2DefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseB205Aggregation)) {
  SetConnectionOption(kB205);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 2MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(2 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.45f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.15);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 5% of full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.9f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BB2U
TEST_P(BbrDefaultTopologyTest, QUIC_SLOW_TEST(BandwidthIncreaseBB2U)) {
  SetConnectionOption(kBB2U);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(10 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est, 0.1f);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.25);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure the full bandwidth is discovered.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.1f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BB2U
// in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseBB2UAggregation)) {
  SetConnectionOption(kBB2U);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 5MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(5 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est,
                   (IsBbr3() ? 0.8f : 0.45f));
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 15% of the full bandwidth is observed.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.85f);
}

// Test BBR's reaction to a 100x bandwidth increase during a transfer with BB2U
// and BBHI in the presence of ACK aggregation.
TEST_P(BbrDefaultTopologyTest,
       QUIC_SLOW_TEST(BandwidthIncreaseBB2UandBBHIAggregation)) {
  SetConnectionOption(kBB2U);
  SetConnectionOption(kBBHI);
  DefaultTopologyParams params;
  params.local_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(15000);
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(100);
  CreateNetwork(params);

  // 2 RTTs of aggregation, with a max of 10kb.
  EnableAggregation(10 * 1024, 2 * params.RTT());

  // Reduce the payload to 5MB because 10MB takes too long.
  sender_endpoint_.AddBytesToTransfer(5 * 1024 * 1024);

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  QUIC_LOG(INFO) << "Bandwidth increasing at time " << SimulatedNow();

  // This is much farther off when aggregation is present,
  // Ideally BSAO or another option would fix this.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_est,
                   (IsBbr3() ? 0.80f : 0.45f));
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);

  // Now increase the bottleneck bandwidth from 100Kbps to 10Mbps.
  params.test_link.bandwidth = QuicBandwidth::FromKBitsPerSecond(10000);
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_endpoint_.bytes_to_transfer() == 0; },
      QuicTime::Delta::FromSeconds(50));
  EXPECT_TRUE(simulator_result);
  // Ensure at least 15% of the full bandwidth is observed.
  EXPECT_APPROX_EQ(params.test_link.bandwidth,
                   sender_debug_state().bandwidth_hi, 0.85f);
}

// Test the number of losses incurred by the startup phase in a situation when
// the buffer is less than BDP.
TEST_P(BbrDefaultTopologyTest, PacketLossOnSmallBufferStartup) {
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  // Packet loss is smaller with a CWND gain of 2 than 2.889.
  EXPECT_LE(sender_loss_rate_in_packets(), 0.05);
}

// Test the number of losses decreases with packet-conservation pacing.
TEST_P(BbrDefaultTopologyTest, PacketLossBBQ6SmallBufferStartup) {
  SetConnectionOption(kBBQ2);  // Increase CWND gain.
  SetConnectionOption(kBBQ6);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  EXPECT_LE(sender_loss_rate_in_packets(), IsBbr3() ? 0.1 : 0.0575);
  // bandwidth_lo is cleared exiting STARTUP.
  EXPECT_EQ(sender_debug_state().bandwidth_lo, QuicBandwidth::Infinite());
}

// Test the number of losses decreases with min_rtt packet-conservation pacing.
TEST_P(BbrDefaultTopologyTest, PacketLossBBQ7SmallBufferStartup) {
  SetConnectionOption(kBBQ2);  // Increase CWND gain.
  SetConnectionOption(kBBQ7);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  EXPECT_LE(sender_loss_rate_in_packets(), 0.06);
  // bandwidth_lo is cleared exiting STARTUP.
  EXPECT_EQ(sender_debug_state().bandwidth_lo, QuicBandwidth::Infinite());
}

// Test the number of losses decreases with Inflight packet-conservation pacing.
TEST_P(BbrDefaultTopologyTest, PacketLossBBQ8SmallBufferStartup) {
  SetConnectionOption(kBBQ2);  // Increase CWND gain.
  SetConnectionOption(kBBQ8);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  EXPECT_LE(sender_loss_rate_in_packets(), IsBbr3() ? 0.085 : 0.065);
  // bandwidth_lo is cleared exiting STARTUP.
  EXPECT_EQ(sender_debug_state().bandwidth_lo, QuicBandwidth::Infinite());
}

// Test the number of losses decreases with CWND packet-conservation pacing.
TEST_P(BbrDefaultTopologyTest, PacketLossBBQ9SmallBufferStartup) {
  SetConnectionOption(kBBQ2);  // Increase CWND gain.
  SetConnectionOption(kBBQ9);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  EXPECT_LE(sender_loss_rate_in_packets(), IsBbr3() ? 0.085 : 0.065);
  // bandwidth_lo is cleared exiting STARTUP.
  EXPECT_EQ(sender_debug_state().bandwidth_lo, QuicBandwidth::Infinite());
}

// Verify the behavior of the algorithm in the case when the connection sends
// small bursts of data after sending continuously for a while.
TEST_P(BbrDefaultTopologyTest, ApplicationLimitedBursts) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  EXPECT_FALSE(sender_->HasGoodBandwidthEstimateForResumption());
  DriveOutOfStartup(params);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);
  EXPECT_TRUE(sender_->HasGoodBandwidthEstimateForResumption());

  SendBursts(params, 20, 512, QuicTime::Delta::FromSeconds(3));
  EXPECT_TRUE(sender_debug_state().last_sample_is_app_limited);
  EXPECT_TRUE(sender_->HasGoodBandwidthEstimateForResumption());
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);
}

// Verify the behavior of the algorithm in the case when the connection sends
// small bursts of data and then starts sending continuously.
TEST_P(BbrDefaultTopologyTest, ApplicationLimitedBurstsWithoutPrior) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  SendBursts(params, 40, 512, QuicTime::Delta::FromSeconds(3));
  EXPECT_TRUE(sender_debug_state().last_sample_is_app_limited);

  DriveOutOfStartup(params);
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.01f);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);
}

// Verify that the DRAIN phase works correctly.
TEST_P(BbrDefaultTopologyTest, Drain) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(10);
  // Get the queue at the bottleneck, which is the outgoing queue at the port to
  // which the receiver is connected.
  const simulator::Queue* queue = switch_->port_queue(2);
  bool simulator_result;

  // We have no intention of ever finishing this transfer.
  sender_endpoint_.AddBytesToTransfer(100 * 1024 * 1024);

  // Run the startup, and verify that it fills up the queue.
  ASSERT_EQ(Bbr2Mode::STARTUP, sender_debug_state().mode);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode != Bbr2Mode::STARTUP; },
      timeout);
  ASSERT_TRUE(simulator_result);
  ASSERT_EQ(Bbr2Mode::DRAIN, sender_debug_state().mode);
  EXPECT_APPROX_EQ(
      sender_->BandwidthEstimate() * sender_params().drain_pacing_gain,
      sender_->PacingRate(0), 0.01f);

  // BBR uses CWND gain of 2 during STARTUP, hence it will fill the buffer with
  // approximately 1 BDP.  Here, we use 0.95 to give some margin for error.
  EXPECT_GE(queue->bytes_queued(), 0.95 * params.BDP());

  // Observe increased RTT due to bufferbloat.
  const QuicTime::Delta queueing_delay =
      params.test_link.bandwidth.TransferTime(queue->bytes_queued());
  EXPECT_APPROX_EQ(params.RTT() + queueing_delay, rtt_stats()->latest_rtt(),
                   0.1f);

  // Transition to the drain phase and verify that it makes the queue
  // have at most a BDP worth of packets.
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode != Bbr2Mode::DRAIN; },
      timeout);
  ASSERT_TRUE(simulator_result);
  ASSERT_EQ(Bbr2Mode::PROBE_BW, sender_debug_state().mode);
  EXPECT_LE(queue->bytes_queued(), params.BDP());

  // Wait for a few round trips and ensure we're in appropriate phase of gain
  // cycling before taking an RTT measurement.
  const QuicRoundTripCount start_round_trip =
      sender_debug_state().round_trip_count;
  simulator_result = simulator_.RunUntilOrTimeout(
      [this, start_round_trip]() {
        const auto& debug_state = sender_debug_state();
        QuicRoundTripCount rounds_passed =
            debug_state.round_trip_count - start_round_trip;
        return rounds_passed >= 4 && debug_state.mode == Bbr2Mode::PROBE_BW &&
               debug_state.probe_bw.phase == ProbePhase::PROBE_REFILL;
      },
      timeout);
  ASSERT_TRUE(simulator_result);

  // Observe the bufferbloat go away.
  EXPECT_APPROX_EQ(params.RTT(), rtt_stats()->smoothed_rtt(), 0.1f);
}

// Verify the flow exits DRAIN after 3 rounds no matter what.
TEST_P(Bbr3DefaultTopologyTest, DrainExitDueTo3RoundLimit) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(10);
  // Get the queue at the bottleneck, which is the outgoing queue at the port to
  // which the receiver is connected.
  const simulator::Queue* queue = switch_->port_queue(2);

  // We have no intention of ever finishing this transfer.
  sender_endpoint_.AddBytesToTransfer(100 * 1024 * 1024);

  // Run the startup, and verify that it fills up the queue.
  ASSERT_EQ(Bbr2Mode::STARTUP, sender_debug_state().mode);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode != Bbr2Mode::STARTUP; },
      timeout);
  ASSERT_TRUE(simulator_result);
  ASSERT_EQ(Bbr2Mode::DRAIN, sender_debug_state().mode);
  EXPECT_APPROX_EQ(sender_->BandwidthEstimate() * 0.5f, sender_->PacingRate(0),
                   0.01f);

  // BBR uses CWND gain of 2 during STARTUP, hence it will fill the buffer with
  // approximately 1 BDP.  Here, we use 0.95 to give some margin for error.
  EXPECT_GE(queue->bytes_queued(), 0.95 * params.BDP());

  // Observe increased RTT due to bufferbloat.
  const QuicTime::Delta queueing_delay =
      params.test_link.bandwidth.TransferTime(queue->bytes_queued());
  EXPECT_APPROX_EQ(params.RTT() + queueing_delay, rtt_stats()->latest_rtt(),
                   0.1f);

  // Transition to the drain phase and verify that it makes the queue
  // have at most a BDP worth of packets.
  const QuicRoundTripCount round_count_at_drain_entry =
      sender_debug_state().round_trip_count;
  // Half the bottleneck bandwidth so we never drain the queue.
  params.test_link.bandwidth = params.BottleneckBandwidth() * 0.5f;
  TestLink()->set_bandwidth(params.test_link.bandwidth);

  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode != Bbr2Mode::DRAIN; },
      timeout);
  ASSERT_TRUE(simulator_result);
  ASSERT_EQ(Bbr2Mode::PROBE_BW, sender_debug_state().mode);
  // Verify we are exiting DRAIN with bytes_in_flight > DrainTarget(), which
  // means we exited due to drain_rounds > 3.
  EXPECT_GT(sender_unacked_map()->bytes_in_flight(),
            sender_debug_state().drain.drain_target);
  EXPECT_EQ(sender_debug_state().round_trip_count,
            round_count_at_drain_entry + 3);
}

TEST_P(Bbr3DefaultTopologyTest, SimpleTransferSmallBufferB3NP) {
  SetConnectionOption(kB3NP);
  EXPECT_FALSE(sender_params().enable_precautionary_probing);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  DoSimpleTransfer(12 * 1024 * 1024, QuicTime::Delta::FromSeconds(30));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.02f);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);
}

// Verify Precautionary Bandwidth Probing decelerates early at inflight_hi after
// a lossy probe, and immediately accelerates back to PROBE_REFILL -> PROBE_UP
// one round trip later (even if PROBE_DOWN transitioned to PROBE_CRUISE early)
// when no excessive loss occurs.
TEST_P(Bbr3DefaultTopologyTest, PrecautionaryProbingAcceleratesWhenSafe) {
  DefaultTopologyParams params;
  CreateNetwork(params);
  DriveOutOfStartup(params);

  const QuicTime::Delta probe_wait =
      sender_params().probe_bw_probe_base_duration +
      sender_params().probe_bw_probe_max_rand_duration +
      QuicTime::Delta::FromMilliseconds(100);

  AckedPacketVector acked_packets;
  QuicPacketNumber acked_packet_number =
      sender_unacked_map()->GetLeastUnacked();
  for (const auto& info : *sender_unacked_map()) {
    acked_packets.emplace_back(acked_packet_number++, info.bytes_sent,
                               std::nullopt);
  }

  // Advance time past probe_wait_time to enter PROBE_REFILL.
  QuicTime now = SimulatedNow() + probe_wait;
  QuicPacketNumber next_packet_number =
      sender_unacked_map()->largest_sent_packet() + 1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, sender_unacked_map()->bytes_in_flight(), now,
      acked_packets, {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  // Send and ACK one packet to exit app-limited and enter PROBE_UP.
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Send 5 non-app-limited packets: ACK the first to advance the round boundary
  // to the 5th packet, then incur 2 loss events in that round to exit PROBE_UP
  // due to excessive loss, setting inflight_hi and prev_probe_too_high.
  for (uint64_t i = 0; i < 5; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  now = now + params.RTT() * 0.4;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 5 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 5, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 4 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 3, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 4, kDefaultMaxPacketSize)}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 2 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 2, kDefaultMaxPacketSize)}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_DOWN, sender_debug_state().probe_bw.phase);

  const QuicByteCount inflight_hi = sender_debug_state().inflight_hi;
  ASSERT_LT(inflight_hi, Bbr2NetworkModel::inflight_hi_default());
  ASSERT_LT(inflight_hi, params.BDP());

  // Advance past probe_wait_time to enter the next PROBE_REFILL -> PROBE_UP.
  now = now + probe_wait;
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Send enough packets to reach inflight_hi.
  const uint64_t packets_for_inflight_hi =
      (inflight_hi + kDefaultMaxPacketSize - 1) / kDefaultMaxPacketSize;
  const QuicPacketNumber first_probe_packet = next_packet_number;
  for (uint64_t i = 0; i < packets_for_inflight_hi; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  QuicByteCount bytes_in_flight =
      packets_for_inflight_hi * kDefaultMaxPacketSize;

  // Precautionary Bandwidth Probing: Deceleration stops PROBE_UP immediately
  // once prior_bytes_in_flight >= inflight_hi.
  now = now + params.RTT() * 0.5;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, bytes_in_flight, now,
      {AckedPacket(first_probe_packet, kDefaultMaxPacketSize, std::nullopt)},
      {}, 0, 0);
  bytes_in_flight -= kDefaultMaxPacketSize;
  ASSERT_EQ(ProbePhase::PROBE_DOWN, sender_debug_state().probe_bw.phase);

  // Send one sentinel packet in PROBE_DOWN, then ACK the rest of the probe
  // flight so bytes_in_flight drains and transitions early to PROBE_CRUISE.
  const QuicPacketNumber post_stop_packet = next_packet_number++;
  sender_->OnPacketSent(now, bytes_in_flight, post_stop_packet,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  bytes_in_flight += kDefaultMaxPacketSize;

  AckedPacketVector remaining_probe_acks;
  for (uint64_t i = 1; i < packets_for_inflight_hi; ++i) {
    remaining_probe_acks.emplace_back(first_probe_packet + i,
                                      kDefaultMaxPacketSize, std::nullopt);
  }
  now = now + params.RTT() * 0.2;
  sender_->OnCongestionEvent(/*rtt_updated=*/true, bytes_in_flight, now,
                             remaining_probe_acks, {}, 0, 0);
  bytes_in_flight = kDefaultMaxPacketSize;
  ASSERT_EQ(ProbePhase::PROBE_CRUISE, sender_debug_state().probe_bw.phase);

  // Completing the round trip without excessive loss triggers Precautionary
  // Bandwidth Probing: Acceleration directly into PROBE_REFILL.
  now = now + params.RTT() * 0.8;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, bytes_in_flight, now,
      {AckedPacket(post_stop_packet, kDefaultMaxPacketSize, std::nullopt)}, {},
      0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  // Advance one round into the follow-up PROBE_UP and verify it now persists
  // at inflight_hi instead of stopping early.
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  const QuicPacketNumber second_probe_first_packet = next_packet_number;
  for (uint64_t i = 0; i < packets_for_inflight_hi; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  now = now + params.RTT() * 0.5;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, packets_for_inflight_hi * kDefaultMaxPacketSize,
      now,
      {AckedPacket(second_probe_first_packet, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  EXPECT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);
}

// Verify Precautionary Bandwidth Probing does NOT re-accelerate into
// PROBE_REFILL if the precautionary probe itself suffers excessive loss
// detected after transitioning out of PROBE_UP.
TEST_P(Bbr3DefaultTopologyTest, PrecautionaryProbingDoesNotAccelerateOnLoss) {
  DefaultTopologyParams params;
  CreateNetwork(params);
  DriveOutOfStartup(params);

  const QuicTime::Delta probe_wait =
      sender_params().probe_bw_probe_base_duration +
      sender_params().probe_bw_probe_max_rand_duration +
      QuicTime::Delta::FromMilliseconds(100);

  AckedPacketVector acked_packets;
  QuicPacketNumber acked_packet_number =
      sender_unacked_map()->GetLeastUnacked();
  for (const auto& info : *sender_unacked_map()) {
    acked_packets.emplace_back(acked_packet_number++, info.bytes_sent,
                               std::nullopt);
  }

  QuicTime now = SimulatedNow() + probe_wait;
  QuicPacketNumber next_packet_number =
      sender_unacked_map()->largest_sent_packet() + 1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, sender_unacked_map()->bytes_in_flight(), now,
      acked_packets, {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Trigger excessive loss in PROBE_UP to set inflight_hi and
  // prev_probe_too_high.
  for (uint64_t i = 0; i < 5; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  now = now + params.RTT() * 0.4;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 5 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 5, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 4 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 3, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 4, kDefaultMaxPacketSize)}, 0, 0);
  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 2 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 2, kDefaultMaxPacketSize)}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_DOWN, sender_debug_state().probe_bw.phase);
  const QuicByteCount inflight_hi = sender_debug_state().inflight_hi;

  // Enter the next PROBE_REFILL -> PROBE_UP.
  now = now + probe_wait;
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Reach inflight_hi to trigger Precautionary Deceleration into PROBE_DOWN.
  const uint64_t packets_for_inflight_hi =
      (inflight_hi + kDefaultMaxPacketSize - 1) / kDefaultMaxPacketSize;
  ASSERT_GE(packets_for_inflight_hi, 5u);
  const QuicPacketNumber first_probe_packet = next_packet_number;
  for (uint64_t i = 0; i < packets_for_inflight_hi; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  QuicByteCount bytes_in_flight =
      packets_for_inflight_hi * kDefaultMaxPacketSize;

  now = now + params.RTT() * 0.5;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, bytes_in_flight, now,
      {AckedPacket(first_probe_packet, kDefaultMaxPacketSize, std::nullopt)},
      {}, 0, 0);
  bytes_in_flight -= kDefaultMaxPacketSize;
  ASSERT_EQ(ProbePhase::PROBE_DOWN, sender_debug_state().probe_bw.phase);

  const QuicPacketNumber post_stop_packet = next_packet_number++;
  sender_->OnPacketSent(now, bytes_in_flight, post_stop_packet,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  bytes_in_flight += kDefaultMaxPacketSize;

  // Report 2 loss events (>2% loss) on the packets sent during the
  // precautionary probe while in PROBE_DOWN.
  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, bytes_in_flight, now,
      {AckedPacket(first_probe_packet + 2, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(first_probe_packet + 1, kDefaultMaxPacketSize)}, 0, 0);
  bytes_in_flight -= 2 * kDefaultMaxPacketSize;

  AckedPacketVector remaining_probe_acks;
  for (uint64_t i = 4; i < packets_for_inflight_hi; ++i) {
    remaining_probe_acks.emplace_back(first_probe_packet + i,
                                      kDefaultMaxPacketSize, std::nullopt);
  }
  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, bytes_in_flight, now, remaining_probe_acks,
      {LostPacket(first_probe_packet + 3, kDefaultMaxPacketSize)}, 0, 0);
  bytes_in_flight = kDefaultMaxPacketSize;

  // Finish the stopping round: because the precautionary probe suffered excess
  // loss, BBRv3 must stay in PROBE_CRUISE rather than re-entering PROBE_REFILL.
  now = now + params.RTT() * 0.8;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, bytes_in_flight, now,
      {AckedPacket(post_stop_packet, kDefaultMaxPacketSize, std::nullopt)}, {},
      0, 0);
  EXPECT_EQ(ProbePhase::PROBE_CRUISE, sender_debug_state().probe_bw.phase);
}

// Verify the B3NP connection option disables Precautionary Bandwidth Probing.
TEST_P(Bbr3DefaultTopologyTest, PrecautionaryProbingDisabledByB3NP) {
  SetConnectionOption(kB3NP);
  ASSERT_FALSE(sender_params().enable_precautionary_probing);

  DefaultTopologyParams params;
  CreateNetwork(params);
  DriveOutOfStartup(params);

  const QuicTime::Delta probe_wait =
      sender_params().probe_bw_probe_base_duration +
      sender_params().probe_bw_probe_max_rand_duration +
      QuicTime::Delta::FromMilliseconds(100);

  AckedPacketVector acked_packets;
  QuicPacketNumber acked_packet_number =
      sender_unacked_map()->GetLeastUnacked();
  for (const auto& info : *sender_unacked_map()) {
    acked_packets.emplace_back(acked_packet_number++, info.bytes_sent,
                               std::nullopt);
  }

  QuicTime now = SimulatedNow() + probe_wait;
  QuicPacketNumber next_packet_number =
      sender_unacked_map()->largest_sent_packet() + 1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, sender_unacked_map()->bytes_in_flight(), now,
      acked_packets, {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Trigger excessive loss in PROBE_UP to set inflight_hi and
  // prev_probe_too_high.
  for (uint64_t i = 0; i < 5; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  now = now + params.RTT() * 0.4;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 5 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 5, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 4 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 3, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 4, kDefaultMaxPacketSize)}, 0, 0);
  now = now + params.RTT() * 0.1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 2 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 2, kDefaultMaxPacketSize)}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_DOWN, sender_debug_state().probe_bw.phase);
  const QuicByteCount inflight_hi = sender_debug_state().inflight_hi;

  // Enter the next PROBE_REFILL -> PROBE_UP.
  now = now + probe_wait;
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Reach inflight_hi: with B3NP set, BBRv3 must NOT exit PROBE_UP early.
  const uint64_t packets_for_inflight_hi =
      (inflight_hi + kDefaultMaxPacketSize - 1) / kDefaultMaxPacketSize;
  const QuicPacketNumber first_probe_packet = next_packet_number;
  for (uint64_t i = 0; i < packets_for_inflight_hi; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  now = now + params.RTT() * 0.5;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, packets_for_inflight_hi * kDefaultMaxPacketSize,
      now,
      {AckedPacket(first_probe_packet, kDefaultMaxPacketSize, std::nullopt)},
      {}, 0, 0);
  EXPECT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);
}

// Ensure that a connection that is app-limited and is at sufficiently low
// bandwidth will not exit high gain phase, and similarly ensure that the
// connection will exit low gain early if the number of bytes in flight is low.
TEST_P(BbrDefaultTopologyTest, InFlightAwareGainCycling) {
  DefaultTopologyParams params;
  CreateNetwork(params);
  DriveOutOfStartup(params);

  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(5);
  bool simulator_result;

  // Start a few cycles prior to the high gain one.
  simulator_result = SendUntilOrTimeout(
      [this]() {
        return sender_debug_state().probe_bw.phase == ProbePhase::PROBE_REFILL;
      },
      timeout);
  ASSERT_TRUE(simulator_result);

  // Send at 10% of available rate.  Run for 3 seconds, checking in the middle
  // and at the end.  The pacing gain should be high throughout.
  QuicBandwidth target_bandwidth = 0.1f * params.BottleneckBandwidth();
  QuicTime::Delta burst_interval = QuicTime::Delta::FromMilliseconds(300);
  for (int i = 0; i < 2; i++) {
    SendBursts(params, 5, target_bandwidth * burst_interval, burst_interval);
    EXPECT_EQ(Bbr2Mode::PROBE_BW, sender_debug_state().mode);
    EXPECT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);
    EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                     sender_debug_state().bandwidth_hi, 0.02f);
  }

  if (GetQuicReloadableFlag(quic_pacing_remove_non_initial_burst)) {
    QuicSentPacketManagerPeer::GetPacingSender(
        &sender_connection()->sent_packet_manager())
        ->SetBurstTokens(10);
  }

  // Now that in-flight is almost zero and the pacing gain is still above 1,
  // send approximately 1.4 BDPs worth of data. This should cause the PROBE_BW
  // mode to enter low gain cycle(PROBE_DOWN), and exit it earlier than one
  // min_rtt due to running out of data to send.
  sender_endpoint_.AddBytesToTransfer(1.4 * params.BDP());
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return sender_debug_state().probe_bw.phase == ProbePhase::PROBE_DOWN;
      },
      timeout);
  ASSERT_TRUE(simulator_result);
  simulator_.RunFor(0.75 * sender_debug_state().min_rtt);
  EXPECT_EQ(Bbr2Mode::PROBE_BW, sender_debug_state().mode);
  EXPECT_EQ(ProbePhase::PROBE_CRUISE, sender_debug_state().probe_bw.phase);
}

// Test exiting STARTUP earlier upon loss due to loss.
TEST_P(BbrDefaultTopologyTest, ExitStartupDueToLoss) {
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  EXPECT_GE(2u, debug_state.round_trip_count - max_bw_round);
  EXPECT_EQ(1u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_NE(0u, sender_connection_stats().packets_lost);
  EXPECT_FALSE(debug_state.last_sample_is_app_limited);

  EXPECT_GT(debug_state.inflight_hi, 1.2f * params.BDP());
}

// Test exiting STARTUP earlier upon loss due to loss when connection option
// B2SL is used.
TEST_P(BbrDefaultTopologyTest, ExitStartupDueToLossB2SL) {
  SetConnectionOption(kB2SL);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.5;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  EXPECT_GE(2u, debug_state.round_trip_count - max_bw_round);
  EXPECT_EQ(1u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_NE(0u, sender_connection_stats().packets_lost);
  EXPECT_FALSE(debug_state.last_sample_is_app_limited);

  EXPECT_APPROX_EQ(debug_state.inflight_hi, params.BDP(), 0.1f);
}

// Verifies that in STARTUP, if we exceed loss threshold in a round, we exit
// STARTUP at the end of the round even if there's enough bandwidth growth.
TEST_P(BbrDefaultTopologyTest, ExitStartupDueToLossB2NE) {
  // Set up flags such that any loss will be considered "too high".
  SetQuicFlag(quic_bbr2_default_startup_full_loss_count, 0);
  SetQuicFlag(quic_bbr2_default_loss_threshold, 0.0);

  SetupSenderUnderTest(/*old_sender=*/nullptr);

  SetConnectionOption(kB2NE);
  DefaultTopologyParams params;
  params.switch_queue_capacity_in_bdp = IsBbr3() ? 0.1 : 0.5;
  CreateNetwork(params);

  // Run until the full bandwidth is reached and check how many rounds it was.
  sender_endpoint_.AddBytesToTransfer(12 * 1024 * 1024);
  QuicRoundTripCount max_bw_round = 0;
  QuicBandwidth max_bw(QuicBandwidth::Zero());
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this, &max_bw, &max_bw_round]() {
        const auto debug_state = sender_debug_state();
        if (max_bw < debug_state.bandwidth_hi) {
          max_bw = debug_state.bandwidth_hi;
          max_bw_round = debug_state.round_trip_count;
        }
        return debug_state.startup.full_bandwidth_reached;
      },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);
  const auto debug_state = sender_debug_state();
  EXPECT_EQ(Bbr2Mode::DRAIN, debug_state.mode);
  if (!IsBbr3()) {
    EXPECT_EQ(debug_state.round_trip_count, max_bw_round);
  }
  EXPECT_EQ(0u, debug_state.startup.round_trips_without_bandwidth_growth);
  EXPECT_NE(0u, sender_connection_stats().packets_lost);
}

TEST_P(BbrDefaultTopologyTest, SenderPoliced) {
  DefaultTopologyParams params;
  params.sender_policer_params = TrafficPolicerParams();
  params.sender_policer_params->initial_burst_size = 1000 * 10;
  params.sender_policer_params->max_bucket_size = 1000 * 100;
  params.sender_policer_params->target_bandwidth =
      params.BottleneckBandwidth() * 0.25;

  CreateNetwork(params);

  ASSERT_GE(params.BDP(), kDefaultInitialCwndBytes + kDefaultTCPMSS);

  DoSimpleTransfer(3 * 1024 * 1024, QuicTime::Delta::FromSeconds(30));
  EXPECT_TRUE(Bbr2ModeIsOneOf({Bbr2Mode::PROBE_BW, Bbr2Mode::PROBE_RTT}));
  // TODO(wub): Fix (long-term) bandwidth overestimation in policer mode, then
  // reduce the loss rate upper bound.
  EXPECT_LE(sender_loss_rate_in_packets(), 0.30);
}

// TODO(wub): Add other slowstart stats to BBRv2.
TEST_P(BbrDefaultTopologyTest, StartupStats) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  ASSERT_FALSE(sender_->InSlowStart());

  const QuicConnectionStats& stats = sender_connection_stats();
  // The test explicitly replaces the default-created send algorithm with the
  // one created by the test. slowstart_count increaments every time a BBR
  // sender is created.
  EXPECT_GE(stats.slowstart_count, 1u);
  EXPECT_FALSE(stats.slowstart_duration.IsRunning());
  EXPECT_THAT(stats.slowstart_duration.GetTotalElapsedTime(),
              AllOf(Ge(QuicTime::Delta::FromMilliseconds(500)),
                    Le(QuicTime::Delta::FromMilliseconds(1500))));
  EXPECT_EQ(stats.slowstart_duration.GetTotalElapsedTime(),
            QuicConnectionPeer::GetSentPacketManager(sender_connection())
                ->GetSlowStartDuration());
}

TEST_P(BbrDefaultTopologyTest, ProbeUpAdaptInflightHiGradually) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  DriveOutOfStartup(params);

  AckedPacketVector acked_packets;
  QuicPacketNumber acked_packet_number =
      sender_unacked_map()->GetLeastUnacked();
  for (auto& info : *sender_unacked_map()) {
    acked_packets.emplace_back(acked_packet_number++, info.bytes_sent,
                               std::nullopt);
  }

  // Advance time significantly so the OnCongestionEvent enters PROBE_REFILL.
  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(5);
  auto next_packet_number = sender_unacked_map()->largest_sent_packet() + 1;
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, sender_unacked_map()->bytes_in_flight(), now,
      acked_packets, {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_REFILL, sender_debug_state().probe_bw.phase);

  // Send and Ack one packet to exit app limited and enter PROBE_UP.
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {}, 0, 0);
  ASSERT_EQ(ProbePhase::PROBE_UP, sender_debug_state().probe_bw.phase);

  // Send 2 packets and lose the first one(50% loss) to exit PROBE_UP.
  for (uint64_t i = 0; i < 2; ++i) {
    sender_->OnPacketSent(now, /*bytes_in_flight=*/i * kDefaultMaxPacketSize,
                          next_packet_number++, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
  }
  now = now + params.RTT();
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 2 * kDefaultMaxPacketSize, now,
      {AckedPacket(next_packet_number - 1, kDefaultMaxPacketSize,
                   std::nullopt)},
      {LostPacket(next_packet_number - 2, kDefaultMaxPacketSize)}, 0, 0);

  QuicByteCount inflight_hi = sender_debug_state().inflight_hi;
  EXPECT_LT(2 * kDefaultMaxPacketSize, inflight_hi);
}

// Ensures bandwidth estimate does not change after a loss only event.
TEST_P(BbrDefaultTopologyTest, LossOnlyCongestionEvent) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  DriveOutOfStartup(params);
  EXPECT_FALSE(sender_debug_state().last_sample_is_app_limited);

  // Send some bursts, each burst increments round count by 1, since it only
  // generates small, app-limited samples, the max_bandwidth_filter_ will not be
  // updated.
  SendBursts(params, 20, 512, QuicTime::Delta::FromSeconds(3));

  // Run until we have something in flight.
  sender_endpoint_.AddBytesToTransfer(50 * 1024 * 1024);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [&]() { return sender_unacked_map()->bytes_in_flight() > 0; },
      QuicTime::Delta::FromSeconds(5));
  ASSERT_TRUE(simulator_result);

  const QuicBandwidth prior_bandwidth_estimate = sender_->BandwidthEstimate();
  EXPECT_APPROX_EQ(params.BottleneckBandwidth(), prior_bandwidth_estimate,
                   0.01f);

  // Lose the least unacked packet.
  LostPacketVector lost_packets;
  lost_packets.emplace_back(
      sender_connection()->sent_packet_manager().GetLeastUnacked(),
      kDefaultMaxPacketSize);

  QuicTime now = simulator_.GetClock()->Now() + params.RTT() * 0.25;
  sender_->OnCongestionEvent(false, sender_unacked_map()->bytes_in_flight(),
                             now, {}, lost_packets, 0, 0);

  // Bandwidth estimate should not change for the loss only event.
  EXPECT_EQ(prior_bandwidth_estimate, sender_->BandwidthEstimate());
}

// Simulate the case where a packet is considered lost but then acked.
TEST_P(BbrDefaultTopologyTest, SpuriousLossEvent) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  DriveOutOfStartup(params);

  // Make sure we have something in flight.
  if (sender_unacked_map()->bytes_in_flight() == 0) {
    sender_endpoint_.AddBytesToTransfer(50 * 1024 * 1024);
    bool simulator_result = simulator_.RunUntilOrTimeout(
        [&]() { return sender_unacked_map()->bytes_in_flight() > 0; },
        QuicTime::Delta::FromSeconds(5));
    ASSERT_TRUE(simulator_result);
  }

  // Lose all in flight packets.
  QuicTime now = simulator_.GetClock()->Now() + params.RTT() * 0.25;
  const QuicByteCount prior_inflight = sender_unacked_map()->bytes_in_flight();
  LostPacketVector lost_packets;
  for (QuicPacketNumber packet_number = sender_unacked_map()->GetLeastUnacked();
       sender_unacked_map()->HasInFlightPackets(); packet_number++) {
    const auto& info = sender_unacked_map()->GetTransmissionInfo(packet_number);
    if (!info.in_flight) {
      continue;
    }
    lost_packets.emplace_back(packet_number, info.bytes_sent);
    sender_unacked_map()->RemoveFromInFlight(packet_number);
  }
  ASSERT_FALSE(lost_packets.empty());
  sender_->OnCongestionEvent(false, prior_inflight, now, {}, lost_packets, 0,
                             0);

  // Pretend the first lost packet number is acked.
  now = now + params.RTT() * 0.5;
  AckedPacketVector acked_packets;
  acked_packets.emplace_back(lost_packets[0].packet_number, 0, std::nullopt);
  acked_packets.back().spurious_loss = true;
  EXPECT_EQ(sender_unacked_map()->bytes_in_flight(), 0);
  sender_->OnCongestionEvent(false, sender_unacked_map()->bytes_in_flight(),
                             now, acked_packets, {}, 0, 0);

  EXPECT_EQ(sender_network_model().total_bytes_sent(),
            sender_network_model().total_bytes_acked() +
                sender_network_model().total_bytes_lost());
}

// After quiescence, if the sender is in PROBE_RTT, it should transition to
// PROBE_BW immediately on the first sent packet after quiescence.
TEST_P(BbrDefaultTopologyTest, ProbeRttAfterQuiescenceImmediatelyExits) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  DriveOutOfStartup(params);

  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(15);
  bool simulator_result;

  // Keep sending until reach PROBE_RTT.
  simulator_result = SendUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_RTT; },
      timeout);
  ASSERT_TRUE(simulator_result);

  // Wait for entering a quiescence of 5 seconds.
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() {
        return sender_unacked_map()->bytes_in_flight() == 0 &&
               sender_debug_state().mode == Bbr2Mode::PROBE_RTT;
      },
      timeout));

  simulator_.RunFor(QuicTime::Delta::FromSeconds(5));

  // Send one packet to exit quiescence.
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  sender_->OnPacketSent(SimulatedNow(), /*bytes_in_flight=*/0,
                        sender_unacked_map()->largest_sent_packet() + 1,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);

  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
}

TEST_P(BbrDefaultTopologyTest, ProbeBwAfterQuiescencePostponeMinRttTimestamp) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  DriveOutOfStartup(params);

  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(5);
  bool simulator_result;

  // Keep sending until reach PROBE_REFILL.
  simulator_result = SendUntilOrTimeout(
      [this]() {
        return sender_debug_state().probe_bw.phase == ProbePhase::PROBE_REFILL;
      },
      timeout);
  ASSERT_TRUE(simulator_result);

  const QuicTime min_rtt_timestamp_before_idle =
      sender_debug_state().min_rtt_timestamp;

  // Wait for entering a quiescence of 15 seconds.
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_unacked_map()->bytes_in_flight() == 0; },
      params.RTT() + timeout));

  simulator_.RunFor(QuicTime::Delta::FromSeconds(15));

  // Send some data to exit quiescence.
  SendBursts(params, 1, kDefaultTCPMSS, QuicTime::Delta::Zero());
  const QuicTime min_rtt_timestamp_after_idle =
      sender_debug_state().min_rtt_timestamp;

  EXPECT_LT(min_rtt_timestamp_before_idle + QuicTime::Delta::FromSeconds(14),
            min_rtt_timestamp_after_idle);
}

TEST_P(BbrDefaultTopologyTest, SwitchToBbrMidConnection) {
  QuicTime now = QuicTime::Zero();
  BbrSender old_sender(sender_connection()->clock()->Now(),
                       sender_connection()->sent_packet_manager().GetRttStats(),
                       GetUnackedMap(sender_connection()),
                       kDefaultInitialCwndPackets + 1,
                       GetQuicFlag(quic_max_congestion_window), &random_,
                       QuicConnectionPeer::GetStats(sender_connection()));

  QuicPacketNumber next_packet_number(1);

  // Send packets 1-4.
  while (next_packet_number < QuicPacketNumber(5)) {
    now = now + QuicTime::Delta::FromMilliseconds(10);

    old_sender.OnPacketSent(now, /*bytes_in_flight=*/0, next_packet_number++,
                            /*bytes=*/1350, HAS_RETRANSMITTABLE_DATA);
  }

  // Switch from |old_sender| to |sender_|.
  const QuicByteCount old_sender_cwnd = old_sender.GetCongestionWindow();
  SetupSenderUnderTest(&old_sender);
  EXPECT_EQ(old_sender_cwnd, sender_->GetCongestionWindow());

  // Send packets 5-7.
  now = now + QuicTime::Delta::FromMilliseconds(10);
  sender_->OnPacketSent(now, /*bytes_in_flight=*/1350, next_packet_number++,
                        /*bytes=*/23, NO_RETRANSMITTABLE_DATA);

  now = now + QuicTime::Delta::FromMilliseconds(10);
  sender_->OnPacketSent(now, /*bytes_in_flight=*/1350, next_packet_number++,
                        /*bytes=*/767, HAS_RETRANSMITTABLE_DATA);

  QuicByteCount bytes_in_flight = 767;
  while (next_packet_number < QuicPacketNumber(30)) {
    now = now + QuicTime::Delta::FromMilliseconds(10);
    bytes_in_flight += 1350;
    sender_->OnPacketSent(now, bytes_in_flight, next_packet_number++,
                          /*bytes=*/1350, HAS_RETRANSMITTABLE_DATA);
  }

  // Ack 1 & 2.
  AckedPacketVector acked = {
      AckedPacket(QuicPacketNumber(1), /*bytes_acked=*/0, std::nullopt),
      AckedPacket(QuicPacketNumber(2), /*bytes_acked=*/0, std::nullopt),
  };
  now = now + QuicTime::Delta::FromMilliseconds(2000);
  sender_->OnCongestionEvent(true, bytes_in_flight, now, acked, {}, 0, 0);

  // Send 30-41.
  while (next_packet_number < QuicPacketNumber(42)) {
    now = now + QuicTime::Delta::FromMilliseconds(10);
    bytes_in_flight += 1350;
    sender_->OnPacketSent(now, bytes_in_flight, next_packet_number++,
                          /*bytes=*/1350, HAS_RETRANSMITTABLE_DATA);
  }

  // Ack 3.
  acked = {
      AckedPacket(QuicPacketNumber(3), /*bytes_acked=*/0, std::nullopt),
  };
  now = now + QuicTime::Delta::FromMilliseconds(2000);
  sender_->OnCongestionEvent(true, bytes_in_flight, now, acked, {}, 0, 0);

  // Send 42.
  now = now + QuicTime::Delta::FromMilliseconds(10);
  bytes_in_flight += 1350;
  sender_->OnPacketSent(now, bytes_in_flight, next_packet_number++,
                        /*bytes=*/1350, HAS_RETRANSMITTABLE_DATA);

  // Ack 4-7.
  acked = {
      AckedPacket(QuicPacketNumber(4), /*bytes_acked=*/0, std::nullopt),
      AckedPacket(QuicPacketNumber(5), /*bytes_acked=*/0, std::nullopt),
      AckedPacket(QuicPacketNumber(6), /*bytes_acked=*/767, std::nullopt),
      AckedPacket(QuicPacketNumber(7), /*bytes_acked=*/1350, std::nullopt),
  };
  now = now + QuicTime::Delta::FromMilliseconds(2000);
  sender_->OnCongestionEvent(true, bytes_in_flight, now, acked, {}, 0, 0);
  EXPECT_FALSE(sender_->BandwidthEstimate().IsZero());
}

TEST_P(BbrDefaultTopologyTest, AdjustNetworkParameters) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  QUIC_LOG(INFO) << "Initial cwnd: " << sender_debug_state().congestion_window
                 << "\nInitial pacing rate: " << sender_->PacingRate(0)
                 << "\nInitial bandwidth estimate: "
                 << sender_->BandwidthEstimate()
                 << "\nInitial rtt: " << sender_debug_state().min_rtt;

  sender_connection()->AdjustNetworkParameters(
      SendAlgorithmInterface::NetworkParams(params.BottleneckBandwidth(),
                                            params.RTT(),
                                            /*allow_cwnd_to_decrease=*/false));

  EXPECT_EQ(params.BDP(), sender_debug_state().congestion_window);

  EXPECT_EQ(params.BottleneckBandwidth(),
            sender_->PacingRate(/*bytes_in_flight=*/0));
  EXPECT_NE(params.BottleneckBandwidth(), sender_->BandwidthEstimate());

  EXPECT_APPROX_EQ(params.RTT(), sender_debug_state().min_rtt, 0.01f);

  DriveOutOfStartup(params);
}

TEST_P(BbrDefaultTopologyTest,
       200InitialCongestionWindowWithNetworkParameterAdjusted) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(1 * 1024 * 1024);

  // Wait until an ACK comes back.
  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(5);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return !sender_debug_state().min_rtt.IsZero(); }, timeout);
  ASSERT_TRUE(simulator_result);

  // Bootstrap cwnd by a overly large bandwidth sample.
  sender_connection()->AdjustNetworkParameters(
      SendAlgorithmInterface::NetworkParams(1024 * params.BottleneckBandwidth(),
                                            QuicTime::Delta::Zero(), false));

  // Verify cwnd is capped at 200.
  EXPECT_EQ(200 * kDefaultTCPMSS, sender_debug_state().congestion_window);
  EXPECT_GT(1024 * params.BottleneckBandwidth(), sender_->PacingRate(0));
}

TEST_P(BbrDefaultTopologyTest, 100InitialCongestionWindowFromNetworkParameter) {
  DefaultTopologyParams params;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(1 * 1024 * 1024);
  // Wait until an ACK comes back.
  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(5);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return !sender_debug_state().min_rtt.IsZero(); }, timeout);
  ASSERT_TRUE(simulator_result);

  // Bootstrap cwnd by a overly large bandwidth sample.
  SendAlgorithmInterface::NetworkParams network_params(
      1024 * params.BottleneckBandwidth(), QuicTime::Delta::Zero(), false);
  network_params.max_initial_congestion_window = 100;
  sender_connection()->AdjustNetworkParameters(network_params);

  // Verify cwnd is capped at 100.
  EXPECT_EQ(100 * kDefaultTCPMSS, sender_debug_state().congestion_window);
  EXPECT_GT(1024 * params.BottleneckBandwidth(), sender_->PacingRate(0));
}

TEST_P(BbrDefaultTopologyTest,
       100InitialCongestionWindowWithNetworkParameterAdjusted) {
  SetConnectionOption(kICW1);
  DefaultTopologyParams params;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(1 * 1024 * 1024);
  // Wait until an ACK comes back.
  const QuicTime::Delta timeout = QuicTime::Delta::FromSeconds(5);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() { return !sender_debug_state().min_rtt.IsZero(); }, timeout);
  ASSERT_TRUE(simulator_result);

  // Bootstrap cwnd by a overly large bandwidth sample.
  sender_connection()->AdjustNetworkParameters(
      SendAlgorithmInterface::NetworkParams(1024 * params.BottleneckBandwidth(),
                                            QuicTime::Delta::Zero(), false));

  // Verify cwnd is capped at 100.
  EXPECT_EQ(100 * kDefaultTCPMSS, sender_debug_state().congestion_window);
  EXPECT_GT(1024 * params.BottleneckBandwidth(), sender_->PacingRate(0));
}

// All BbrMultiSenderTests use the following network topology:
//
//   Sender 0  (A sender of the BBR version under test)
//       |
//       | <-- local_links[0]
//       |
//       |  Sender N (1 <= N < kNumLocalLinks) (May or may not be a BBR sender)
//       |      |
//       |      | <-- local_links[N]
//       |      |
//    Network switch
//           *  <-- the bottleneck queue in the direction
//           |          of the receiver
//           |
//           |  <-- test_link
//           |
//           |
//       Receiver
class MultiSenderTopologyParams {
 public:
  static constexpr size_t kNumLocalLinks = 8;
  std::array<LinkParams, kNumLocalLinks> local_links = {
      LinkParams(10000, 1987), LinkParams(10000, 1993), LinkParams(10000, 1997),
      LinkParams(10000, 1999), LinkParams(10000, 2003), LinkParams(10000, 2011),
      LinkParams(10000, 2017), LinkParams(10000, 2027),
  };

  LinkParams test_link = LinkParams(4000, 30000);

  const simulator::SwitchPortNumber switch_port_count = kNumLocalLinks + 1;

  // Network switch queue capacity, in number of BDPs.
  float switch_queue_capacity_in_bdp = 2;

  QuicBandwidth BottleneckBandwidth() const {
    // Make sure all local links have a higher bandwidth than the test link.
    for (size_t i = 0; i < local_links.size(); ++i) {
      QUICHE_CHECK_GT(local_links[i].bandwidth, test_link.bandwidth);
    }
    return test_link.bandwidth;
  }

  // Sender n's round trip time of a single full size packet.
  QuicTime::Delta Rtt(size_t n) const {
    return 2 * (local_links[n].delay + test_link.delay +
                local_links[n].bandwidth.TransferTime(kMaxOutgoingPacketSize) +
                test_link.bandwidth.TransferTime(kMaxOutgoingPacketSize));
  }

  QuicByteCount Bdp(size_t n) const { return BottleneckBandwidth() * Rtt(n); }

  QuicByteCount SwitchQueueCapacity() const {
    return switch_queue_capacity_in_bdp * Bdp(1);
  }

  std::string ToString() const {
    std::ostringstream os;
    os << "{ BottleneckBandwidth: " << BottleneckBandwidth();
    for (size_t i = 0; i < local_links.size(); ++i) {
      os << " RTT_" << i << ": " << Rtt(i) << " BDP_" << i << ": " << Bdp(i);
    }
    os << " BottleneckQueueSize: " << SwitchQueueCapacity() << "}";
    return os.str();
  }
};

class BbrMultiSenderTest : public BbrSimulatorTest {
 protected:
  BbrMultiSenderTest() {
    uint64_t first_connection_id = 42;
    std::vector<simulator::QuicEndpointBase*> receiver_endpoint_pointers;
    for (size_t i = 0; i < MultiSenderTopologyParams::kNumLocalLinks; ++i) {
      std::string sender_name = absl::StrCat("Sender", i + 1);
      std::string receiver_name = absl::StrCat("Receiver", i + 1);
      sender_endpoints_.push_back(std::make_unique<simulator::QuicEndpoint>(
          &simulator_, sender_name, receiver_name, Perspective::IS_CLIENT,
          TestConnectionId(first_connection_id + i)));
      receiver_endpoints_.push_back(std::make_unique<simulator::QuicEndpoint>(
          &simulator_, receiver_name, sender_name, Perspective::IS_SERVER,
          TestConnectionId(first_connection_id + i)));
      receiver_endpoint_pointers.push_back(receiver_endpoints_.back().get());
    }
    receiver_multiplexer_ =
        std::make_unique<simulator::QuicEndpointMultiplexer>(
            "Receiver multiplexer", receiver_endpoint_pointers);
    sender_0_ = SetupSenderUnderTest(sender_endpoints_[0].get());
  }

  ~BbrMultiSenderTest() {
    const auto* test_info =
        ::testing::UnitTest::GetInstance()->current_test_info();
    QUIC_LOG(INFO) << test_info->test_suite_name() << "." << test_info->name()
                   << " completed at simulated time: "
                   << SimulatedNow().ToDebuggingValue() / 1e6
                   << " sec. Per sender stats:";
    for (size_t i = 0; i < sender_endpoints_.size(); ++i) {
      QUIC_LOG(INFO) << "sender[" << i << "]: "
                     << sender_connection(i)
                            ->sent_packet_manager()
                            .GetSendAlgorithm()
                            ->GetCongestionControlType()
                     << ", packet_loss:"
                     << 100.0 * sender_loss_rate_in_packets(i) << "%";
    }
  }

  // Installs a sender of the BBR version under test on `endpoint`.
  SendAlgorithmInterface* SetupSenderUnderTest(
      simulator::QuicEndpoint* endpoint) {
    // Ownership of the sender will be overtaken by the endpoint.
    SendAlgorithmInterface* sender = AsSendAlgorithm(
        NewBbrSender(GetParam(), endpoint, &random_, /*old_sender=*/nullptr));
    // TODO(ianswett): Add dedicated tests for this option until it becomes
    // the default behavior.
    SetConnectionOption(sender, kBBRA);

    QuicConnectionPeer::SetSendAlgorithm(endpoint->connection(), sender);
    endpoint->RecordTrace();
    return sender;
  }

  BbrSender* SetupBbrSender(simulator::QuicEndpoint* endpoint) {
    // Ownership of the sender will be overtaken by the endpoint.
    BbrSender* sender = new BbrSender(
        endpoint->connection()->clock()->Now(),
        endpoint->connection()->sent_packet_manager().GetRttStats(),
        QuicSentPacketManagerPeer::GetUnackedPacketMap(
            QuicConnectionPeer::GetSentPacketManager(endpoint->connection())),
        kDefaultInitialCwndPackets, GetQuicFlag(quic_max_congestion_window),
        &random_, QuicConnectionPeer::GetStats(endpoint->connection()));
    QuicConnectionPeer::SetSendAlgorithm(endpoint->connection(), sender);
    endpoint->RecordTrace();
    return sender;
  }

  // reno => Reno. !reno => Cubic.
  TcpCubicSenderBytes* SetupTcpSender(simulator::QuicEndpoint* endpoint,
                                      bool reno) {
    // Ownership of the sender will be overtaken by the endpoint.
    TcpCubicSenderBytes* sender = new TcpCubicSenderBytes(
        endpoint->connection()->clock(),
        endpoint->connection()->sent_packet_manager().GetRttStats(), reno,
        kDefaultInitialCwndPackets, GetQuicFlag(quic_max_congestion_window),
        QuicConnectionPeer::GetStats(endpoint->connection()));
    QuicConnectionPeer::SetSendAlgorithm(endpoint->connection(), sender);
    endpoint->RecordTrace();
    return sender;
  }

  void SetConnectionOption(SendAlgorithmInterface* sender, QuicTag option) {
    QuicConfig config;
    QuicTagVector options;
    options.push_back(option);
    QuicConfigPeer::SetReceivedConnectionOptions(&config, options);
    sender->SetFromConfig(config, Perspective::IS_SERVER);
  }

  void CreateNetwork(const MultiSenderTopologyParams& params) {
    QUIC_LOG(INFO) << "CreateNetwork with parameters: " << params.ToString();
    switch_ = std::make_unique<simulator::Switch>(&simulator_, "Switch",
                                                  params.switch_port_count,
                                                  params.SwitchQueueCapacity());

    network_links_.push_back(std::make_unique<simulator::SymmetricLink>(
        receiver_multiplexer_.get(), switch_->port(1),
        params.test_link.bandwidth, params.test_link.delay));
    for (size_t i = 0; i < MultiSenderTopologyParams::kNumLocalLinks; ++i) {
      simulator::SwitchPortNumber port_number = i + 2;
      network_links_.push_back(std::make_unique<simulator::SymmetricLink>(
          sender_endpoints_[i].get(), switch_->port(port_number),
          params.local_links[i].bandwidth, params.local_links[i].delay));
    }
  }

  QuicConnection* sender_connection(size_t which) {
    return sender_endpoints_[which]->connection();
  }

  const QuicConnectionStats& sender_connection_stats(size_t which) {
    return sender_connection(which)->GetStats();
  }

  float sender_loss_rate_in_packets(size_t which) {
    return static_cast<float>(sender_connection_stats(which).packets_lost) /
           sender_connection_stats(which).packets_sent;
  }

  std::vector<std::unique_ptr<simulator::QuicEndpoint>> sender_endpoints_;
  std::vector<std::unique_ptr<simulator::QuicEndpoint>> receiver_endpoints_;
  std::unique_ptr<simulator::QuicEndpointMultiplexer> receiver_multiplexer_;
  SendAlgorithmInterface* sender_0_;

  std::unique_ptr<simulator::Switch> switch_;
  std::vector<std::unique_ptr<simulator::SymmetricLink>> network_links_;
};

INSTANTIATE_TEST_SUITE_P(BbrSimulatorTests, BbrMultiSenderTest,
                         testing::Values(kBBRv2, kBBRv3), BbrVersionToString);

TEST_P(BbrMultiSenderTest, BbrVsBbr) {
  SetupSenderUnderTest(sender_endpoints_[1].get());

  MultiSenderTopologyParams params;
  CreateNetwork(params);

  const QuicByteCount transfer_size = 10 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time;

  // Transfer 10% of data in first transfer.
  sender_endpoints_[0]->AddBytesToTransfer(transfer_size);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() >= 0.1 * transfer_size;
      },
      transfer_time);
  ASSERT_TRUE(simulator_result);

  // Start the second transfer and wait until both finish.
  sender_endpoints_[1]->AddBytesToTransfer(transfer_size);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() == transfer_size &&
               receiver_endpoints_[1]->bytes_received() == transfer_size;
      },
      3 * transfer_time);
  ASSERT_TRUE(simulator_result);
}

TEST_P(BbrMultiSenderTest, QUIC_SLOW_TEST(MultipleBbrs)) {
  const int kTotalNumSenders = 6;
  for (int i = 1; i < kTotalNumSenders; ++i) {
    SetupSenderUnderTest(sender_endpoints_[i].get());
  }

  MultiSenderTopologyParams params;
  CreateNetwork(params);

  const QuicByteCount transfer_size = 10 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time
                 << ". Now: " << SimulatedNow();

  // Start all transfers.
  for (int i = 0; i < kTotalNumSenders; ++i) {
    if (i != 0) {
      const QuicTime sender_start_time =
          SimulatedNow() + QuicTime::Delta::FromSeconds(2);
      bool simulator_result = simulator_.RunUntilOrTimeout(
          [&]() { return SimulatedNow() >= sender_start_time; }, transfer_time);
      ASSERT_TRUE(simulator_result);
    }

    sender_endpoints_[i]->AddBytesToTransfer(transfer_size);
  }

  // Wait for all transfers to finish.
  QuicTime::Delta expected_total_transfer_time_upper_bound =
      QuicTime::Delta::FromMicroseconds(kTotalNumSenders *
                                        transfer_time.ToMicroseconds() * 1.1);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        for (int i = 0; i < kTotalNumSenders; ++i) {
          if (receiver_endpoints_[i]->bytes_received() < transfer_size) {
            return false;
          }
        }
        return true;
      },
      expected_total_transfer_time_upper_bound);
  ASSERT_TRUE(simulator_result)
      << "Expected upper bound: " << expected_total_transfer_time_upper_bound;
}

/* The first 11 packets are sent at the same time, but the duration between the
 * acks of the 1st and the 11th packet is 49 milliseconds, causing very low bw
 * samples. This happens for both large and small buffers.
 */
/*
TEST_P(BbrMultiSenderTest, BbrVsBbrLargeRttTinyBuffer) {
  SetupSenderUnderTest(sender_endpoints_[1].get());

  MultiSenderTopologyParams params;
  params.switch_queue_capacity_in_bdp = 0.05;
  params.test_link.delay = QuicTime::Delta::FromSeconds(1);
  CreateNetwork(params);

  const QuicByteCount transfer_size = 10 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time;

  // Transfer 10% of data in first transfer.
  sender_endpoints_[0]->AddBytesToTransfer(transfer_size);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() >= 0.1 * transfer_size;
      },
      transfer_time);
  ASSERT_TRUE(simulator_result);

  // Start the second transfer and wait until both finish.
  sender_endpoints_[1]->AddBytesToTransfer(transfer_size);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() == transfer_size &&
               receiver_endpoints_[1]->bytes_received() == transfer_size;
      },
      3 * transfer_time);
  ASSERT_TRUE(simulator_result);
}
*/

TEST_P(BbrMultiSenderTest, BbrVsBbr1) {
  SetupBbrSender(sender_endpoints_[1].get());

  MultiSenderTopologyParams params;
  CreateNetwork(params);

  const QuicByteCount transfer_size = 10 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time;

  // Transfer 10% of data in first transfer.
  sender_endpoints_[0]->AddBytesToTransfer(transfer_size);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() >= 0.1 * transfer_size;
      },
      transfer_time);
  ASSERT_TRUE(simulator_result);

  // Start the second transfer and wait until both finish.
  sender_endpoints_[1]->AddBytesToTransfer(transfer_size);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() == transfer_size &&
               receiver_endpoints_[1]->bytes_received() == transfer_size;
      },
      3 * transfer_time);
  ASSERT_TRUE(simulator_result);
}

TEST_P(BbrMultiSenderTest, QUIC_SLOW_TEST(BbrVsReno)) {
  SetupTcpSender(sender_endpoints_[1].get(), /*reno=*/true);

  MultiSenderTopologyParams params;
  CreateNetwork(params);

  const QuicByteCount transfer_size = 10 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time;

  // Transfer 10% of data in first transfer.
  sender_endpoints_[0]->AddBytesToTransfer(transfer_size);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() >= 0.1 * transfer_size;
      },
      transfer_time);
  ASSERT_TRUE(simulator_result);

  // Start the second transfer and wait until both finish.
  sender_endpoints_[1]->AddBytesToTransfer(transfer_size);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() == transfer_size &&
               receiver_endpoints_[1]->bytes_received() == transfer_size;
      },
      3 * transfer_time);
  ASSERT_TRUE(simulator_result);
}

TEST_P(BbrMultiSenderTest, QUIC_SLOW_TEST(BbrVsRenoB2RC)) {
  SetConnectionOption(sender_0_, kB2RC);
  SetupTcpSender(sender_endpoints_[1].get(), /*reno=*/true);

  MultiSenderTopologyParams params;
  CreateNetwork(params);

  const QuicByteCount transfer_size = 10 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time;

  // Transfer 10% of data in first transfer.
  sender_endpoints_[0]->AddBytesToTransfer(transfer_size);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() >= 0.1 * transfer_size;
      },
      transfer_time);
  ASSERT_TRUE(simulator_result);

  // Start the second transfer and wait until both finish.
  sender_endpoints_[1]->AddBytesToTransfer(transfer_size);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() == transfer_size &&
               receiver_endpoints_[1]->bytes_received() == transfer_size;
      },
      3 * transfer_time);
  ASSERT_TRUE(simulator_result);
}

TEST_P(BbrMultiSenderTest, QUIC_SLOW_TEST(BbrVsCubic)) {
  SetupTcpSender(sender_endpoints_[1].get(), /*reno=*/false);

  MultiSenderTopologyParams params;
  CreateNetwork(params);

  const QuicByteCount transfer_size = 50 * 1024 * 1024;
  const QuicTime::Delta transfer_time =
      params.BottleneckBandwidth().TransferTime(transfer_size);
  QUIC_LOG(INFO) << "Single flow transfer time: " << transfer_time;

  // Transfer 10% of data in first transfer.
  sender_endpoints_[0]->AddBytesToTransfer(transfer_size);
  bool simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() >= 0.1 * transfer_size;
      },
      transfer_time);
  ASSERT_TRUE(simulator_result);

  // Start the second transfer and wait until both finish.
  sender_endpoints_[1]->AddBytesToTransfer(transfer_size);
  simulator_result = simulator_.RunUntilOrTimeout(
      [this]() {
        return receiver_endpoints_[0]->bytes_received() == transfer_size &&
               receiver_endpoints_[1]->bytes_received() == transfer_size;
      },
      3 * transfer_time);
  ASSERT_TRUE(simulator_result);
}

TEST(MinRttFilter, BadRttSample) {
  auto time_in_seconds = [](int64_t seconds) {
    return QuicTime::Zero() + QuicTime::Delta::FromSeconds(seconds);
  };

  MinRttFilter filter(QuicTime::Delta::FromMilliseconds(10),
                      time_in_seconds(100));
  ASSERT_EQ(filter.Get(), QuicTime::Delta::FromMilliseconds(10));

  filter.Update(QuicTime::Delta::FromMilliseconds(-1), time_in_seconds(150));

  EXPECT_EQ(filter.Get(), QuicTime::Delta::FromMilliseconds(10));
  EXPECT_EQ(filter.GetTimestamp(), time_in_seconds(100));

  filter.ForceUpdate(QuicTime::Delta::FromMilliseconds(-2),
                     time_in_seconds(200));

  EXPECT_EQ(filter.Get(), QuicTime::Delta::FromMilliseconds(10));
  EXPECT_EQ(filter.GetTimestamp(), time_in_seconds(100));
}

// Drives `sender` through a warm-up at 20ms/packet (to establish an initial
// receive timestamp) followed by 10ms/packet sends and acks while peer receive
// timestamps continue advancing at 20ms/packet.
void SendPacketsWithSlowerReceiveTimestamps(SendAlgorithmInterface* sender,
                                            QuicTime start_time) {
  constexpr QuicByteCount kPacketSize = 1280;
  constexpr QuicTimeDelta kSlowInterval = QuicTimeDelta::FromMilliseconds(20);
  constexpr QuicTimeDelta kFastInterval = QuicTimeDelta::FromMilliseconds(10);

  QuicTime now = start_time;
  QuicTimeDelta peer_time = QuicTimeDelta::FromSeconds(10);
  QuicByteCount bytes_in_flight = 0;

  sender->OnPacketSent(now, bytes_in_flight, QuicPacketNumber(1), kPacketSize,
                       HAS_RETRANSMITTABLE_DATA);
  bytes_in_flight += kPacketSize;

  for (uint64_t i = 2; i <= 10; ++i) {
    const QuicTimeDelta local_step = i <= 3 ? kSlowInterval : kFastInterval;
    now = now + local_step;
    peer_time = peer_time + kSlowInterval;
    sender->OnPacketSent(now, bytes_in_flight, QuicPacketNumber(i), kPacketSize,
                         HAS_RETRANSMITTABLE_DATA);
    bytes_in_flight += kPacketSize;

    AckedPacketVector acked_packets;
    acked_packets.emplace_back(QuicPacketNumber(i - 1), kPacketSize,
                               QuicReceiveTime::FromPeerTime(peer_time));
    sender->OnCongestionEvent(/*rtt_updated=*/true, bytes_in_flight, now,
                              acked_packets, /*lost_packets=*/{},
                              /*num_ect=*/0, /*num_ce=*/0);
    bytes_in_flight -= kPacketSize;
  }
}

TEST_P(BbrDefaultTopologyTest, ReceiveTimestampsClampingDisabledByDefault) {
  SendPacketsWithSlowerReceiveTimestamps(
      sender_, SimulatedNow() + QuicTime::Delta::FromSeconds(1));
  EXPECT_EQ(sender_->BandwidthEstimate(),
            QuicBandwidth::FromBytesPerSecond(1280 * 100));
}

TEST_P(BbrDefaultTopologyTest, ReceiveTimestampsClampingEnabledWithBTSC) {
  SetConnectionOption(kBTSC);
  SendPacketsWithSlowerReceiveTimestamps(
      sender_, SimulatedNow() + QuicTime::Delta::FromSeconds(1));
  EXPECT_EQ(sender_->BandwidthEstimate(),
            QuicBandwidth::FromBytesPerSecond(1280 * 50));
}

// Drives `sender` through a burst followed by an aggregated ACK where packet 4
// has an inflated sample (1280 * 120 B/s) while the newest packet 5 reflects
// the full flight (1280 * 100 B/s).
void SendBurstWithAggregatedAck(SendAlgorithmInterface* sender,
                                QuicTime start_time) {
  constexpr QuicByteCount kPacketSize = 1280;
  QuicTime now = start_time;

  sender->OnPacketSent(now, /*bytes_in_flight=*/0, QuicPacketNumber(1),
                       kPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(15);
  sender->OnPacketSent(now, kPacketSize, QuicPacketNumber(2), kPacketSize,
                       HAS_RETRANSMITTABLE_DATA);
  sender->OnCongestionEvent(
      /*rtt_updated=*/true, 2 * kPacketSize, now,
      {AckedPacket(QuicPacketNumber(1), kPacketSize, std::nullopt)}, {}, 0, 0);

  sender->OnPacketSent(now, kPacketSize, QuicPacketNumber(3), kPacketSize,
                       HAS_RETRANSMITTABLE_DATA);
  sender->OnPacketSent(now, 2 * kPacketSize, QuicPacketNumber(4), kPacketSize,
                       HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(25);
  sender->OnPacketSent(now, 3 * kPacketSize, QuicPacketNumber(5), kPacketSize,
                       HAS_RETRANSMITTABLE_DATA);
  sender->OnCongestionEvent(
      /*rtt_updated=*/true, 4 * kPacketSize, now,
      {AckedPacket(QuicPacketNumber(2), kPacketSize, std::nullopt),
       AckedPacket(QuicPacketNumber(3), kPacketSize, std::nullopt),
       AckedPacket(QuicPacketNumber(4), kPacketSize, std::nullopt),
       AckedPacket(QuicPacketNumber(5), kPacketSize, std::nullopt)},
      {}, 0, 0);
}

TEST_P(BbrDefaultTopologyTest, OneBwSamplePerAckDisabledByDefault) {
  SendBurstWithAggregatedAck(sender_,
                             SimulatedNow() + QuicTime::Delta::FromSeconds(1));
  EXPECT_EQ(sender_->BandwidthEstimate(),
            QuicBandwidth::FromBytesPerSecond(1280 * 120));
}

TEST_P(BbrDefaultTopologyTest, OneBwSamplePerAckEnabledWithBS1S) {
  SetQuicReloadableFlag(quic_bbr_one_bw_sample_per_ack, true);
  SetConnectionOption(kBS1S);
  SendBurstWithAggregatedAck(sender_,
                             SimulatedNow() + QuicTime::Delta::FromSeconds(1));
  EXPECT_EQ(sender_->BandwidthEstimate(),
            QuicBandwidth::FromBytesPerSecond(1280 * 100));
}

TEST_P(BbrDefaultTopologyTest, OneBwSamplePerAckFlagDisabledWithBS1S) {
  SetQuicReloadableFlag(quic_bbr_one_bw_sample_per_ack, false);
  SetConnectionOption(kBS1S);
  SendBurstWithAggregatedAck(sender_,
                             SimulatedNow() + QuicTime::Delta::FromSeconds(1));
  const QuicBandwidth expected =
      IsBbr3() ? QuicBandwidth::FromBytesPerSecond(1280 * 100)
               : QuicBandwidth::FromBytesPerSecond(1280 * 120);
  EXPECT_EQ(sender_->BandwidthEstimate(), expected);
}

TEST_P(Bbr3DefaultTopologyTest, ProbeRttB3P7Uses75PercentBdpTarget) {
  SetConnectionOption(kB3P7);
  EXPECT_FLOAT_EQ(sender_params().probe_rtt_inflight_target_bdp_fraction,
                  0.75f);

  DefaultTopologyParams params;
  CreateNetwork(params);

  // Transfer continuously for 25s to traverse multiple 10s PROBE_RTT windows.
  sender_endpoint_.AddBytesToTransfer(16 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(25));
  // If the fixed 25s window ended during a periodic PROBE_RTT drain (after
  // MaybeExpireMinRtt overwrote min_rtt with a queued sample), wait for
  // PROBE_RTT to finish draining back to PROBE_BW before checking min_rtt.
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_BW; },
      QuicTime::Delta::FromSeconds(2)));

  EXPECT_APPROX_EQ(params.BottleneckBandwidth(),
                   sender_debug_state().bandwidth_hi, 0.05f);
  EXPECT_APPROX_EQ(params.RTT(), sender_debug_state().min_rtt, 0.15f);
  EXPECT_APPROX_EQ(
      sender_network_model().BDP(sender_debug_state().bandwidth_hi, 0.75f),
      sender_debug_state().probe_rtt.inflight_target, 0.05f);
}

TEST_P(Bbr3DefaultTopologyTest, EarlyMinRttIncreaseB3RIRecoversFromRttStepUp) {
  SetConnectionOption(kB3RI);
  EXPECT_TRUE(sender_params().detect_early_min_rtt_increase);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms base RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  // Saturate for 3s to establish ~20ms min_rtt and ~10 Mbps max_bw.
  sender_endpoint_.AddBytesToTransfer(30 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));

  // Jump propagation RTT from ~20ms to ~80ms at t = 3s (well before 10s
  // PROBE_RTT expiry).
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));
  simulator_.RunFor(QuicTime::Delta::FromSeconds(2));

  // Measure goodput over t = 5..8s (still before 10s PROBE_RTT expiry).
  const QuicByteCount bytes_before = receiver_endpoint_.bytes_received();
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  const QuicByteCount bytes_after = receiver_endpoint_.bytes_received();
  const QuicBandwidth post_goodput = QuicBandwidth::FromBytesAndTimeDelta(
      bytes_after - bytes_before, QuicTime::Delta::FromSeconds(3));

  EXPECT_GE(bbr3_sender()->early_min_rtt_increases(), 1u);
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
  EXPECT_LE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(90));
  EXPECT_GT(post_goodput, QuicBandwidth::FromKBitsPerSecond(7500));
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyMinRttIncreaseB3RINoFalseTriggerOnBandwidthStepDown) {
  SetConnectionOption(kB3RI);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {16000, 9000};  // ~20ms RTT, 16 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(30 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);

  // Step bottleneck bandwidth down 4x (16 Mbps -> 4 Mbps).
  TestLink()->set_bandwidth(QuicBandwidth::FromKBitsPerSecond(4000));
  simulator_.RunFor(QuicTime::Delta::FromSeconds(4));

  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);
  EXPECT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));
}

TEST_P(Bbr3DefaultTopologyTest, EarlyMinRttIncreaseB3RICombinedWithB3P7) {
  SetConnectionOptions({kB3P7, kB3RI});
  EXPECT_FLOAT_EQ(sender_params().probe_rtt_inflight_target_bdp_fraction,
                  0.75f);
  EXPECT_TRUE(sender_params().detect_early_min_rtt_increase);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};
  params.switch_queue_capacity_in_bdp = 8.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(100 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));
  simulator_.RunFor(QuicTime::Delta::FromSeconds(25));
  // Wait for any in-progress periodic PROBE_RTT to finish draining so min_rtt
  // reflects the post-drain RTT rather than the pre-drain expiration sample.
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_BW; },
      QuicTime::Delta::FromSeconds(2)));

  EXPECT_GE(bbr3_sender()->early_min_rtt_increases(), 1u);
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
  EXPECT_LE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(95));
}

TEST_F(QuicTest, EarlyMinRttIncreaseB3RIResistsCompetingFlowQueue) {
  SetQuicFlag(quic_max_tracked_packet_count, 1000000);
  SimpleRandom rng;
  rng.set_seed(42);
  simulator::Simulator sim(&rng);
  const QuicBandwidth btl_bw = QuicBandwidth::FromKBitsPerSecond(10000);
  const QuicTime::Delta prop_delay = QuicTime::Delta::FromMilliseconds(19);
  const QuicTime::Delta local_delay = QuicTime::Delta::FromMilliseconds(1);
  const QuicByteCount queue_bytes =
      btl_bw * QuicTime::Delta::FromMilliseconds(40) * 2;
  simulator::Switch sw(&sim, "Switch", 3, queue_bytes);
  simulator::QuicEndpoint s0(&sim, "S0", "R0", Perspective::IS_CLIENT,
                             TestConnectionId(100));
  simulator::QuicEndpoint s1(&sim, "S1", "R1", Perspective::IS_CLIENT,
                             TestConnectionId(101));
  simulator::QuicEndpoint r0(&sim, "R0", "S0", Perspective::IS_SERVER,
                             TestConnectionId(100));
  simulator::QuicEndpoint r1(&sim, "R1", "S1", Perspective::IS_SERVER,
                             TestConnectionId(101));
  simulator::QuicEndpointMultiplexer mux("Mux", {&r0, &r1});
  simulator::SymmetricLink l0(
      &s0, sw.port(1), QuicBandwidth::FromKBitsPerSecond(50000), local_delay);
  simulator::SymmetricLink l1(
      &s1, sw.port(2), QuicBandwidth::FromKBitsPerSecond(50000), local_delay);
  simulator::SymmetricLink btl(&mux, sw.port(3), btl_bw, prop_delay);

  Bbr3Sender* b0 =
      std::get<Bbr3Sender*>(NewBbrSender(kBBRv3, &s0, &rng, nullptr));
  Bbr3Sender* b1 =
      std::get<Bbr3Sender*>(NewBbrSender(kBBRv3, &s1, &rng, nullptr));
  QuicConnectionPeer::SetSendAlgorithm(s0.connection(), b0);
  QuicConnectionPeer::SetSendAlgorithm(s1.connection(), b1);
  s0.connection()->SetMaxPacketLength(1350);
  s1.connection()->SetMaxPacketLength(1350);
  QuicConfig config;
  QuicConfigPeer::SetReceivedConnectionOptions(&config, {kB3RI});
  b0->SetFromConfig(config, Perspective::IS_SERVER);
  b1->SetFromConfig(config, Perspective::IS_SERVER);

  s0.AddBytesToTransfer(100 * 1024 * 1024);
  sim.RunFor(QuicTime::Delta::FromSeconds(3));
  s1.AddBytesToTransfer(100 * 1024 * 1024);
  sim.RunFor(QuicTime::Delta::FromSeconds(15));

  EXPECT_EQ(b0->early_min_rtt_increases(), 0u);
  EXPECT_EQ(b1->early_min_rtt_increases(), 0u);
  EXPECT_LT(b0->ExportDebugState().min_rtt,
            QuicTime::Delta::FromMilliseconds(50));
  EXPECT_LT(b1->ExportDebugState().min_rtt,
            QuicTime::Delta::FromMilliseconds(50));
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyProbeRttB3RIKeepsPriorMinRttWhileDraining) {
  SetConnectionOption(kB3RI);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms base RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  // Run to steady state (~3s, well before 10s min_rtt expiry), then raise
  // propagation RTT to ~80ms to trigger early PROBE_RTT.
  sender_endpoint_.AddBytesToTransfer(30 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  const QuicTime::Delta prior_min_rtt = sender_debug_state().min_rtt;
  ASSERT_LT(prior_min_rtt, QuicTime::Delta::FromMilliseconds(30));
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));

  const bool entered_probe_rtt = simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_RTT; },
      QuicTime::Delta::FromSeconds(3));
  ASSERT_TRUE(entered_probe_rtt);

  // While draining in early PROBE_RTT, min_rtt must stay anchored to
  // prior_min_rtt rather than immediately adopting the elevated RTT.
  EXPECT_EQ(sender_debug_state().min_rtt, prior_min_rtt);

  // Run until early PROBE_RTT exits and commits the drained ~80ms min_rtt.
  const bool exited_probe_rtt = simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_BW; },
      QuicTime::Delta::FromSeconds(2));
  ASSERT_TRUE(exited_probe_rtt);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 1u);
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyMinRttIncreaseB3RIRejectsDrainingQueueOnExit) {
  SetConnectionOption(kB3RI);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(20 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(1));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  // Wait for a fresh PROBE_DOWN -> PROBE_CRUISE transition so PROBE_CRUISE has
  // ample rounds before the next bandwidth probe.
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() {
        return sender_debug_state().probe_bw.phase == ProbePhase::PROBE_DOWN;
      },
      QuicTime::Delta::FromSeconds(3)));
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() {
        return sender_debug_state().probe_bw.phase == ProbePhase::PROBE_CRUISE;
      },
      QuicTime::Delta::FromSeconds(1)));
  const QuicTime::Delta prior_min_rtt = sender_debug_state().min_rtt;
  ASSERT_LT(prior_min_rtt, QuicTime::Delta::FromMilliseconds(30));

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromMilliseconds(5);
  QuicPacketNumber next_pn = sender_unacked_map()->largest_sent_packet() + 1;
  const QuicByteCount high_inflight = 100 * kDefaultMaxPacketSize;

  // Flush the in-progress round, then feed 3 lossless elevated rounds (80ms)
  // at >= BDP inflight in PROBE_CRUISE to trigger early PROBE_RTT.
  for (int i = 0; i < 6 && sender_debug_state().mode != Bbr2Mode::PROBE_RTT;
       ++i) {
    const QuicTime sent_t = now;
    sender_->OnPacketSent(sent_t, high_inflight, next_pn, kDefaultMaxPacketSize,
                          HAS_RETRANSMITTABLE_DATA);
    now = sent_t + QuicTime::Delta::FromMilliseconds(80);
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true, high_inflight, now,
        {AckedPacket(next_pn, kDefaultMaxPacketSize, std::nullopt)}, {}, 0, 0);
    ++next_pn;
  }
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  EXPECT_EQ(sender_debug_state().min_rtt, prior_min_rtt);

  // Drain to target and observe RTT dropping back to 25ms (draining queue, not
  // a flat propagation floor): exiting PROBE_RTT must reject the 80ms increase.
  sender_->OnPacketSent(now, kDefaultMaxPacketSize, next_pn,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(25);
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_pn, kDefaultMaxPacketSize, std::nullopt)}, {}, 0, 0);
  ++next_pn;
  ASSERT_GT(sender_debug_state().probe_rtt.exit_time, QuicTime::Zero());

  const QuicTime exit_t = sender_debug_state().probe_rtt.exit_time +
                          QuicTime::Delta::FromMilliseconds(10);
  sender_->OnPacketSent(exit_t - QuicTime::Delta::FromMilliseconds(25),
                        kDefaultMaxPacketSize, next_pn, kDefaultMaxPacketSize,
                        HAS_RETRANSMITTABLE_DATA);
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, exit_t,
      {AckedPacket(next_pn, kDefaultMaxPacketSize, std::nullopt)}, {}, 0, 0);

  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);
  EXPECT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyMinRttIncreaseB3RIIgnoresLowInflightAppLimitedRounds) {
  SetConnectionOption(kB3RI);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(20 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));

  // Complete the current round, then feed 6 low-inflight (< BDP) app-limited
  // rounds at 80ms; B3RI must ignore them so a low-rate app-limited flow
  // sharing a queued bottleneck does not falsely trigger early PROBE_RTT.
  QuicTime now = SimulatedNow() + QuicTime::Delta::FromMilliseconds(5);
  QuicPacketNumber next_pn = sender_unacked_map()->largest_sent_packet() + 1;
  sender_->OnPacketSent(now, kDefaultMaxPacketSize, next_pn,
                        kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(20);
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
      {AckedPacket(next_pn, kDefaultMaxPacketSize, std::nullopt)}, {}, 0, 0);
  ++next_pn;

  for (int round = 0; round < 6; ++round) {
    sender_->OnApplicationLimited(kDefaultMaxPacketSize);
    const QuicTime sent_t = now;
    sender_->OnPacketSent(sent_t, kDefaultMaxPacketSize, next_pn,
                          kDefaultMaxPacketSize, HAS_RETRANSMITTABLE_DATA);
    now = sent_t + QuicTime::Delta::FromMilliseconds(80);
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true, kDefaultMaxPacketSize, now,
        {AckedPacket(next_pn, kDefaultMaxPacketSize, std::nullopt)}, {}, 0, 0);
    ++next_pn;
  }

  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);
  EXPECT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));
}

TEST_F(QuicTest, EarlyMinRttIncreaseB3RITwoFlowsDeepBufferNoInflation) {
  SetQuicFlag(quic_max_tracked_packet_count, 1000000);
  SimpleRandom rng;
  rng.set_seed(42);
  simulator::Simulator sim(&rng);
  const QuicBandwidth btl_bw = QuicBandwidth::FromKBitsPerSecond(10000);
  const QuicTime::Delta prop_delay = QuicTime::Delta::FromMilliseconds(19);
  const QuicTime::Delta local_delay = QuicTime::Delta::FromMilliseconds(1);
  // 5x BDP deep buffer where two BBRv3 flows can build lossless queues.
  const QuicByteCount queue_bytes =
      btl_bw * QuicTime::Delta::FromMilliseconds(40) * 5;
  simulator::Switch sw(&sim, "Switch", 3, queue_bytes);
  simulator::QuicEndpoint s0(&sim, "S0", "R0", Perspective::IS_CLIENT,
                             TestConnectionId(200));
  simulator::QuicEndpoint s1(&sim, "S1", "R1", Perspective::IS_CLIENT,
                             TestConnectionId(201));
  simulator::QuicEndpoint r0(&sim, "R0", "S0", Perspective::IS_SERVER,
                             TestConnectionId(200));
  simulator::QuicEndpoint r1(&sim, "R1", "S1", Perspective::IS_SERVER,
                             TestConnectionId(201));
  simulator::QuicEndpointMultiplexer mux("Mux", {&r0, &r1});
  simulator::SymmetricLink l0(
      &s0, sw.port(1), QuicBandwidth::FromKBitsPerSecond(50000), local_delay);
  simulator::SymmetricLink l1(
      &s1, sw.port(2), QuicBandwidth::FromKBitsPerSecond(50000), local_delay);
  simulator::SymmetricLink btl(&mux, sw.port(3), btl_bw, prop_delay);

  Bbr3Sender* b0 =
      std::get<Bbr3Sender*>(NewBbrSender(kBBRv3, &s0, &rng, nullptr));
  Bbr3Sender* b1 =
      std::get<Bbr3Sender*>(NewBbrSender(kBBRv3, &s1, &rng, nullptr));
  QuicConnectionPeer::SetSendAlgorithm(s0.connection(), b0);
  QuicConnectionPeer::SetSendAlgorithm(s1.connection(), b1);
  s0.connection()->SetMaxPacketLength(1350);
  s1.connection()->SetMaxPacketLength(1350);
  QuicConfig config;
  QuicConfigPeer::SetReceivedConnectionOptions(&config, {kB3RI});
  b0->SetFromConfig(config, Perspective::IS_SERVER);
  b1->SetFromConfig(config, Perspective::IS_SERVER);

  s0.AddBytesToTransfer(100 * 1024 * 1024);
  s1.AddBytesToTransfer(100 * 1024 * 1024);
  sim.RunFor(QuicTime::Delta::FromSeconds(35));

  EXPECT_EQ(b0->early_min_rtt_increases(), 0u);
  EXPECT_EQ(b1->early_min_rtt_increases(), 0u);
  EXPECT_LT(b0->ExportDebugState().min_rtt,
            QuicTime::Delta::FromMilliseconds(55));
  EXPECT_LT(b1->ExportDebugState().min_rtt,
            QuicTime::Delta::FromMilliseconds(55));
}

TEST_P(Bbr3DefaultTopologyTest, EarlyMinRttIncreaseB3RIResistsAckAggregation) {
  SetConnectionOption(kB3RI);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);
  // 25ms ACK aggregation on a 20ms RTT link inflates raw RTT above 2.25x
  // min_rtt; B3RI's extra_acked delay margin must avoid repeated early drains.
  EnableAggregation(25 * 1024, QuicTime::Delta::FromMilliseconds(25));

  sender_endpoint_.AddBytesToTransfer(50 * 1024 * 1024);
  const QuicByteCount bytes_before = receiver_endpoint_.bytes_received();
  simulator_.RunFor(QuicTime::Delta::FromSeconds(25));
  const QuicByteCount bytes_received =
      receiver_endpoint_.bytes_received() - bytes_before;
  const QuicBandwidth goodput = QuicBandwidth::FromBytesAndTimeDelta(
      bytes_received, QuicTime::Delta::FromSeconds(25));

  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);
  EXPECT_GT(goodput, QuicBandwidth::FromKBitsPerSecond(8000));
  EXPECT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(35));
}

TEST_P(Bbr3DefaultTopologyTest,
       ProbeRttB3P7UsesPreExpirationCwndDuringPeriodicDrain) {
  SetConnectionOption(kB3P7);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms base RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(50 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));

  // Step propagation RTT to ~80ms before the 10s periodic PROBE_RTT expiry.
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_RTT; },
      QuicTime::Delta::FromSeconds(12)));

  // Per draft-ietf-ccwg-bbr (PR #125), MaybeExpireMinRtt updates min_rtt on
  // entry, while BBR.probe_rtt_cwnd keeps the 0.75x BDP drain target bounded
  // to prior BDP (~19 KB) rather than inflating 4x (~75 KB).
  const QuicTime entry_stamp = sender_network_model().MinRttTimestamp();
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
  EXPECT_LT(sender_debug_state().probe_rtt.inflight_target, 35u * 1024u);

  // After draining for max(200ms, 1 round), exit refreshes min_rtt_timestamp.
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_BW; },
      QuicTime::Delta::FromSeconds(2)));
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
  EXPECT_LE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(90));
  EXPECT_GT(sender_network_model().MinRttTimestamp(), entry_stamp);
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyMinRttIncreaseB3RIRefreshesMinRttTimestampOnCleanDrain) {
  SetConnectionOption(kB3RI);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms base RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(50 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  const QuicTime::Delta initial_min_rtt = sender_debug_state().min_rtt;
  const QuicTime initial_stamp = sender_network_model().MinRttTimestamp();
  ASSERT_LT(initial_min_rtt, QuicTime::Delta::FromMilliseconds(30));

  // Trigger early PROBE_RTT via an 80ms RTT spike, then drop propagation RTT to
  // ~22ms (within 1.25x of prior ~20ms) as PROBE_RTT begins draining.
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_RTT; },
      QuicTime::Delta::FromSeconds(3)));
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(10));

  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_BW; },
      QuicTime::Delta::FromSeconds(2)));
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);
  EXPECT_EQ(sender_debug_state().min_rtt, initial_min_rtt);
  EXPECT_GT(sender_network_model().MinRttTimestamp(), initial_stamp);
}

TEST_P(Bbr3DefaultTopologyTest, EarlyProbeRttAndStreakQuiescenceHandling) {
  constexpr QuicByteCount kPkt = 1280;
  auto drive_round =
      [this, kPkt](QuicTime& now, uint64_t& pn, int pkts, QuicTime::Delta rtt,
                   QuicByteCount extra_in_flight, bool first_packet_from_idle) {
        AckedPacketVector acked;
        acked.reserve(pkts);
        for (int i = 0; i < pkts; ++i) {
          const QuicByteCount in_flight =
              ((first_packet_from_idle || pn == 1) && i == 0)
                  ? 0
                  : extra_in_flight + static_cast<QuicByteCount>(i) * kPkt;
          sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                                HAS_RETRANSMITTABLE_DATA);
          acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
          ++pn;
          now = now + QuicTime::Delta::FromMicroseconds(500);
        }
        now = now + rtt;
        const QuicByteCount prior_in_flight =
            extra_in_flight + static_cast<QuicByteCount>(pkts) * kPkt;
        sender_->OnCongestionEvent(/*rtt_updated=*/true, prior_in_flight, now,
                                   acked, /*lost_packets=*/{}, /*num_ect=*/0,
                                   /*num_ce=*/0);
      };

  auto enter_early_probe_rtt = [&](QuicTime& now, uint64_t& pn,
                                   QuicByteCount trigger_extra_in_flight) {
    for (int i = 0; i < 10; ++i) {
      drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20), kPkt,
                  /*first_packet_from_idle=*/false);
    }
    drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), kPkt,
                /*first_packet_from_idle=*/false);
    if (sender_debug_state().mode != Bbr2Mode::PROBE_BW) {
      return false;
    }
    // Feed 3 lossless elevated rounds at 80ms; on the 3rd round, end with
    // `trigger_extra_in_flight` remaining in flight so exit_time arms on entry.
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), 40 * kPkt,
                /*first_packet_from_idle=*/false);
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), 40 * kPkt,
                /*first_packet_from_idle=*/false);
    drive_round(now, pn, 40, QuicTime::Delta::FromMilliseconds(80),
                trigger_extra_in_flight, /*first_packet_from_idle=*/false);
    return sender_debug_state().mode == Bbr2Mode::PROBE_RTT;
  };

  // 1. Quiescence before a post-drain round completes must keep early
  //    PROBE_RTT active rather than exiting without sampling.
  SetConnectionOption(kB3RI);
  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  ASSERT_TRUE(enter_early_probe_rtt(now, pn, /*trigger_extra_in_flight=*/0));
  ASSERT_NE(sender_debug_state().probe_rtt.exit_time, QuicTime::Zero());
  now = now + QuicTime::Delta::FromMilliseconds(300);
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, QuicPacketNumber(pn++),
                        kPkt, HAS_RETRANSMITTABLE_DATA);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);

  // 2. Quiescence after a post-drain round completes exits early PROBE_RTT
  //    via OnExitQuiescence and commits the drained 80ms min_rtt.
  SetupSenderUnderTest(/*old_sender=*/nullptr);
  SetConnectionOption(kB3RI);
  now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  pn = 1;
  ASSERT_TRUE(enter_early_probe_rtt(now, pn, /*trigger_extra_in_flight=*/kPkt));
  ASSERT_NE(sender_debug_state().probe_rtt.exit_time, QuicTime::Zero());
  // Complete 1 post-drain round at 80ms (< 200ms exit_time) and go quiescent.
  drive_round(now, pn, 1, QuicTime::Delta::FromMilliseconds(80),
              /*extra_in_flight=*/0, /*first_packet_from_idle=*/false);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  now = now + QuicTime::Delta::FromMilliseconds(300);
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, QuicPacketNumber(pn++),
                        kPkt, HAS_RETRANSMITTABLE_DATA);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 1u);
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(80));

  // 3. Long quiescence (>= probe_rtt_duration) resets early_probe_rtt_ streak.
  SetupSenderUnderTest(/*old_sender=*/nullptr);
  SetConnectionOption(kB3RI);
  now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  pn = 1;
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20), kPkt,
                /*first_packet_from_idle=*/false);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), kPkt,
              /*first_packet_from_idle=*/false);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  // Accumulate 2 elevated rounds and enter quiescence on the second round.
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), kPkt,
              /*first_packet_from_idle=*/false);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*extra_in_flight=*/0, /*first_packet_from_idle=*/false);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  // Pause >= 200ms: OnExitQuiescence resets elevated_rounds so 1 elevated round
  // afterward must not trigger early PROBE_RTT.
  now = now + QuicTime::Delta::FromMilliseconds(300);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), kPkt,
              /*first_packet_from_idle=*/true);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  // Two more consecutive elevated rounds (3 total post-idle) trigger PROBE_RTT.
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), kPkt,
              /*first_packet_from_idle=*/false);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), kPkt,
              /*first_packet_from_idle=*/false);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
}

TEST_P(Bbr3DefaultTopologyTest, EarlyMinRttIncreaseB3RILossResetAndCooldown) {
  SetConnectionOption(kB3RI);
  constexpr QuicByteCount kPkt = 1280;
  auto drive_round = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                  QuicTime::Delta rtt, bool drop_last_packet) {
    AckedPacketVector acked;
    LostPacketVector lost;
    for (int i = 0; i < pkts; ++i) {
      const QuicByteCount in_flight =
          (pn == 1 && i == 0) ? 0 : (1 + static_cast<QuicByteCount>(i)) * kPkt;
      sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      if (drop_last_packet && i == pkts - 1) {
        lost.emplace_back(QuicPacketNumber(pn), kPkt);
      } else {
        acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      }
      ++pn;
      now = now + QuicTime::Delta::FromMicroseconds(500);
    }
    now = now + rtt;
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true, (1 + static_cast<QuicByteCount>(pkts)) * kPkt,
        now, acked, lost, /*num_ect=*/0, /*num_ce=*/0);
  };

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20),
                /*drop_last_packet=*/false);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20),
              /*drop_last_packet=*/false);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);

  // 1. Packet loss resets elevated_rounds: 2 lossless elevated rounds, 1 lossy
  //    elevated round, and 2 more lossless elevated rounds must not trigger
  //    early PROBE_RTT until a 3rd consecutive lossless round completes.
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*drop_last_packet=*/false);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*drop_last_packet=*/false);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*drop_last_packet=*/true);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*drop_last_packet=*/false);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*drop_last_packet=*/false);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
              /*drop_last_packet=*/false);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);

  // 2. Reject the early drain at 25ms (within 1.25x of 20ms prior), arming the
  //    2.5s cooldown (0.25 * probe_rtt_period). Back-to-back elevated rounds
  //    during cooldown must stay in PROBE_BW, and elevated rounds after the
  //    cooldown expires must trigger early PROBE_RTT again.
  for (int i = 0; i < 15 && sender_debug_state().mode == Bbr2Mode::PROBE_RTT;
       ++i) {
    drive_round(now, pn, 1, QuicTime::Delta::FromMilliseconds(25),
                /*drop_last_packet=*/false);
  }
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);

  for (int i = 0; i < 5; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
                /*drop_last_packet=*/false);
    EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  }

  // Advance past the 2.5s cooldown (still well within the 10s periodic window).
  now = now + QuicTime::Delta::FromMilliseconds(2600);
  for (int i = 0; i < 5 && sender_debug_state().mode != Bbr2Mode::PROBE_RTT;
       ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80),
                /*drop_last_packet=*/false);
  }
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
}

TEST_P(Bbr3DefaultTopologyTest, ProbeRttDefaultUsesPreExpirationCwndPerDraft) {
  // Even without B3P7 or B3RI, default BBRv3 follows draft-ietf-ccwg-bbr
  // PR #125: BBR.probe_rtt_cwnd snapshots 0.5x pre-expiration BDP before
  // MaybeExpireMinRtt overwrites min_rtt, and CheckProbeRTTDone refreshes
  // min_rtt_timestamp on exit.
  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms base RTT, 10 Mbps.
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(50 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));

  // Step propagation RTT to ~80ms before the 10s periodic PROBE_RTT expiry.
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_RTT; },
      QuicTime::Delta::FromSeconds(12)));
  const QuicTime entry_stamp = sender_network_model().MinRttTimestamp();
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
  // 0.5x pre-expiration BDP (~12.5 KB), NOT 0.5x of 80ms (~50 KB).
  EXPECT_LT(sender_debug_state().probe_rtt.inflight_target, 25u * 1024u);

  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_BW; },
      QuicTime::Delta::FromSeconds(2)));
  EXPECT_GT(sender_network_model().MinRttTimestamp(), entry_stamp);
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyMinRttIncreaseB3RIUsesRoundMaxBandwidthNotClosingSample) {
  SetConnectionOption(kB3RI);
  constexpr QuicByteCount kPkt = 1280;
  auto send_flight = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                  QuicTime::Delta spacing,
                                  QuicByteCount base_in_flight) {
    AckedPacketVector acked;
    acked.reserve(pkts);
    for (int i = 0; i < pkts; ++i) {
      const QuicByteCount in_flight =
          (pn == 1 && i == 0)
              ? 0
              : base_in_flight + static_cast<QuicByteCount>(i) * kPkt;
      sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      ++pn;
      now = now + spacing;
    }
    return acked;
  };
  auto drive_round = [&](QuicTime& now, uint64_t& pn, int pkts,
                         QuicTime::Delta spacing, QuicTime::Delta rtt,
                         QuicByteCount base_in_flight) {
    AckedPacketVector acked =
        send_flight(now, pn, pkts, spacing, base_in_flight);
    now = now + rtt;
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true,
        base_in_flight + static_cast<QuicByteCount>(pkts) * kPkt, now, acked,
        /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  };

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  // Establish PROBE_BW with ~20ms min_rtt and ~20 Mbps max bandwidth.
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMicroseconds(500),
                QuicTime::Delta::FromMilliseconds(20), kPkt);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMicroseconds(500),
              QuicTime::Delta::FromMilliseconds(20), kPkt);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(25));

  // Feed 2 elevated rounds at 80ms (~10 Mbps). Send the 3rd elevated round's
  // main flight before the 2nd round's ACK so end_of_round_trip advances to the
  // end of that flight, letting us split the 3rd round into a ~10 Mbps
  // mid-round ACK followed by a low-bandwidth (~50 kbps) round-closing ACK.
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(1),
              QuicTime::Delta::FromMilliseconds(80), 40 * kPkt);
  AckedPacketVector round2 =
      send_flight(now, pn, 20, QuicTime::Delta::FromMilliseconds(1), 40 * kPkt);
  now = now + QuicTime::Delta::FromMilliseconds(60);
  AckedPacketVector round3_main =
      send_flight(now, pn, 20, QuicTime::Delta::FromMilliseconds(1), 40 * kPkt);
  // Complete round 2 (~80ms after round2 finished sending).
  sender_->OnCongestionEvent(/*rtt_updated=*/true, 60 * kPkt, now, round2,
                             /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);

  // Mid-round ACK of round3_main (~2.5 Mbps delivery rate, end_of_round_trip is
  // false because largest acked == end_of_round_trip).
  now = now + QuicTime::Delta::FromMilliseconds(80);
  sender_->OnCongestionEvent(/*rtt_updated=*/true, 40 * kPkt, now, round3_main,
                             /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  const QuicBandwidth expected_round_bw =
      sender_network_model().bandwidth_latest();
  ASSERT_GT(expected_round_bw, QuicBandwidth::FromKBitsPerSecond(2000));
  ASSERT_LT(expected_round_bw, sender_network_model().MaxBandwidth());

  // Send and ACK one delayed tail packet to close round 3 with a very low
  // bandwidth sample (~50 kbps) that overwrites model_.bandwidth_latest().
  AckedPacketVector round3_tail =
      send_flight(now, pn, 1, QuicTime::Delta::FromMilliseconds(1), 40 * kPkt);
  now = now + QuicTime::Delta::FromMilliseconds(200);
  sender_->OnCongestionEvent(/*rtt_updated=*/true, 41 * kPkt, now, round3_tail,
                             /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);

  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  // Verify the closing sample overwrote bandwidth_latest_ to <10% of the
  // round's max bandwidth, while early PROBE_RTT's inflight target preserved
  // the round's max bandwidth (rather than the closing sample or MaxBandwidth).
  EXPECT_LT(sender_network_model().bandwidth_latest(),
            expected_round_bw * 0.1f);
  EXPECT_EQ(sender_debug_state().probe_rtt.inflight_target,
            sender_network_model().BDP(expected_round_bw, 0.5f));
}

TEST_P(Bbr3DefaultTopologyTest,
       ProbeRttHoldsUntilRoundCompletesWhenRttExceedsDuration) {
  constexpr QuicByteCount kPkt = 1280;
  auto drive_round = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                  QuicTime::Delta rtt,
                                  QuicByteCount extra_in_flight) {
    AckedPacketVector acked;
    acked.reserve(pkts);
    for (int i = 0; i < pkts; ++i) {
      const QuicByteCount in_flight =
          (pn == 1 && i == 0)
              ? 0
              : extra_in_flight + static_cast<QuicByteCount>(i) * kPkt;
      sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      ++pn;
      now = now + QuicTime::Delta::FromMicroseconds(500);
    }
    now = now + rtt;
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true,
        extra_in_flight + static_cast<QuicByteCount>(pkts) * kPkt, now, acked,
        /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  };

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20), kPkt);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), kPkt);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);

  // Expire min_rtt and advance to PROBE_DOWN.
  now = now + QuicTime::Delta::FromSeconds(11);
  for (int i = 0;
       i < 20 && sender_debug_state().probe_bw.phase != ProbePhase::PROBE_DOWN;
       ++i) {
    const QuicByteCount extra =
        sender_debug_state().probe_bw.phase == ProbePhase::PROBE_UP ? 100 * kPkt
                                                                    : kPkt;
    drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(300), extra);
  }
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_EQ(sender_debug_state().probe_bw.phase, ProbePhase::PROBE_DOWN);

  // Send p_trigger followed by p_mid, then ACK only p_trigger with 300ms RTT
  // so PROBE_DOWN exits into PROBE_RTT, arms exit_time (+200ms), and restarts
  // the post-drain round with end_of_round_trip == p_mid.
  const QuicPacketNumber p_trigger(pn++);
  sender_->OnPacketSent(now, kPkt, p_trigger, kPkt, HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(1);
  const QuicPacketNumber p_mid(pn++);
  sender_->OnPacketSent(now, 2 * kPkt, p_mid, kPkt, HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(300);
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, 2 * kPkt, now,
      {AckedPacket(p_trigger, kPkt, std::nullopt)}, /*lost_packets=*/{},
      /*num_ect=*/0, /*num_ce=*/0);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  const QuicTime exit_time = sender_debug_state().probe_rtt.exit_time;
  ASSERT_NE(exit_time, QuicTime::Zero());

  // Send p_end after RestartRoundEarly so p_end closes the post-drain round.
  const QuicPacketNumber p_end(pn++);
  sender_->OnPacketSent(now, kPkt, p_end, kPkt, HAS_RETRANSMITTABLE_DATA);

  // Mid-round ACK of p_mid at +250ms (> 200ms probe_rtt_duration) must hold
  // PROBE_RTT because probe_rtt_.round_done is still false.
  now = now + QuicTime::Delta::FromMilliseconds(250);
  ASSERT_GT(now, exit_time);
  sender_->OnCongestionEvent(/*rtt_updated=*/true, 2 * kPkt, now,
                             {AckedPacket(p_mid, kPkt, std::nullopt)},
                             /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);

  // Round-closing ACK of p_end at +300ms completes the round and exits
  // PROBE_RTT, refreshing min_rtt_timestamp.
  now = now + QuicTime::Delta::FromMilliseconds(50);
  sender_->OnCongestionEvent(/*rtt_updated=*/true, kPkt, now,
                             {AckedPacket(p_end, kPkt, std::nullopt)},
                             /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  EXPECT_EQ(sender_network_model().MinRttTimestamp(), now);
}

TEST_P(Bbr3DefaultTopologyTest, ProbeRttB3PAAdaptsCwndBetweenHalfAndFullBdp) {
  SetConnectionOption(kB3PA);
  EXPECT_TRUE(sender_params().adaptive_probe_rtt_cwnd);

  constexpr QuicByteCount kPkt = 1280;
  auto drive_round = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                  QuicTime::Delta rtt,
                                  QuicByteCount extra_in_flight) {
    AckedPacketVector acked;
    acked.reserve(pkts);
    for (int i = 0; i < pkts; ++i) {
      const QuicByteCount in_flight =
          (pn == 1 && i == 0)
              ? 0
              : extra_in_flight + static_cast<QuicByteCount>(i) * kPkt;
      sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      ++pn;
      now = now + QuicTime::Delta::FromMicroseconds(500);
    }
    now = now + rtt;
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true,
        extra_in_flight + static_cast<QuicByteCount>(pkts) * kPkt, now, acked,
        /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  };

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  // Establish PROBE_BW with ~20ms min_rtt and ~20 Mbps max bandwidth (~50 KB
  // BDP).
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20), kPkt);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), kPkt);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  const QuicTime::Delta pre_entry_min_rtt = sender_debug_state().min_rtt;

  // Expire min_rtt and enter periodic PROBE_RTT from PROBE_DOWN on a clean
  // ~20ms RTT flight delivering ~2x BDP bytes: adaptive cwnd must clamp to
  // 1.0x BDP rather than cutting to 0.5x BDP.
  now = now + QuicTime::Delta::FromSeconds(11);
  for (int i = 0;
       i < 20 && sender_debug_state().probe_bw.phase != ProbePhase::PROBE_DOWN;
       ++i) {
    const QuicByteCount extra =
        sender_debug_state().probe_bw.phase == ProbePhase::PROBE_UP ? 100 * kPkt
                                                                    : kPkt;
    drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), extra);
  }
  ASSERT_EQ(sender_debug_state().probe_bw.phase, ProbePhase::PROBE_DOWN);

  auto send_and_ack_flight = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                          QuicTime::Delta rtt) {
    AckedPacketVector acked;
    acked.reserve(pkts);
    for (int i = 0; i < pkts; ++i) {
      sender_->OnPacketSent(now, (50 + static_cast<QuicByteCount>(i)) * kPkt,
                            QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      ++pn;
      now = now + QuicTime::Delta::FromMicroseconds(500);
    }
    now = now + rtt;
    // Keep bytes_in_flight > full_bdp after acking so we remain in PROBE_RTT
    // across clean, mildly queued, heavily queued, and loss-only events.
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true, (50 + static_cast<QuicByteCount>(pkts)) * kPkt,
        now, acked, /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  };

  send_and_ack_flight(now, pn, 40, QuicTime::Delta::FromMilliseconds(20));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  const QuicByteCount full_bdp =
      sender_network_model().MaxBandwidth() * pre_entry_min_rtt;
  const QuicByteCount half_bdp =
      std::max(static_cast<QuicByteCount>(full_bdp * 0.5f),
               bbr3_sender()->GetMinimumCongestionWindow());
  ASSERT_GT(full_bdp, 2 * half_bdp - 2 * kPkt);
  EXPECT_EQ(sender_debug_state().probe_rtt.inflight_target, full_bdp);

  // On a mildly queued BDP-scale flight (~1.3x min_rtt), adaptive cwnd scales
  // smoothly between 0.5x and 1.0x BDP.
  send_and_ack_flight(now, pn, 20, QuicTime::Delta::FromMilliseconds(26));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  EXPECT_GT(sender_debug_state().probe_rtt.inflight_target, half_bdp);
  EXPECT_LT(sender_debug_state().probe_rtt.inflight_target, full_bdp);

  // On a heavily queued BDP-scale flight (~3x long-term min_rtt), adaptive
  // cwnd drops down to the 0.5x BDP floor.
  send_and_ack_flight(now, pn, 20, QuicTime::Delta::FromMilliseconds(60));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  EXPECT_EQ(sender_debug_state().probe_rtt.inflight_target, half_bdp);

  // On a loss-only event (no valid RTT sample), adaptive cwnd clamps to the
  // 0.5x BDP floor instead of dropping to zero.
  const QuicPacketNumber p_lost(pn++);
  sender_->OnPacketSent(now, 60 * kPkt, p_lost, kPkt, HAS_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(10);
  sender_->OnCongestionEvent(/*rtt_updated=*/false, 60 * kPkt, now,
                             /*acked_packets=*/{}, {LostPacket(p_lost, kPkt)},
                             /*num_ect=*/0, /*num_ce=*/0);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  EXPECT_EQ(sender_debug_state().probe_rtt.inflight_target, half_bdp);
}

TEST_P(Bbr3DefaultTopologyTest,
       ProbeRttB3PAExpiresLongTermMinRttAfterFiveMinutes) {
  SetConnectionOption(kB3PA);
  ASSERT_TRUE(sender_params().adaptive_probe_rtt_cwnd);

  constexpr QuicByteCount kPkt = 1280;
  auto drive_round = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                  QuicTime::Delta rtt,
                                  QuicByteCount extra_in_flight) {
    AckedPacketVector acked;
    acked.reserve(pkts);
    for (int i = 0; i < pkts; ++i) {
      const QuicByteCount in_flight =
          (pn == 1 && i == 0)
              ? 0
              : extra_in_flight + static_cast<QuicByteCount>(i) * kPkt;
      sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      ++pn;
      now = now + QuicTime::Delta::FromMicroseconds(500);
    }
    now = now + rtt;
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true,
        extra_in_flight + static_cast<QuicByteCount>(pkts) * kPkt, now, acked,
        /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  };

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  // Establish PROBE_BW with ~20ms long-term min_rtt.
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20), kPkt);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), kPkt);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  const QuicTime::Delta initial_min_rtt = sender_debug_state().min_rtt;

  // After 11s (< 300s long-term filter window), a higher 60ms RTT must NOT
  // expire long_term_min_rtt_filter_, so B3PA still drains to 0.5x of the
  // ~20ms BDP on entering PROBE_RTT.
  now = now + QuicTime::Delta::FromSeconds(11);
  for (int i = 0; i < 20 && sender_debug_state().mode != Bbr2Mode::PROBE_RTT;
       ++i) {
    const QuicByteCount extra =
        sender_debug_state().probe_bw.phase == ProbePhase::PROBE_UP ? 100 * kPkt
                                                                    : kPkt;
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(60), extra);
  }
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  const QuicByteCount pre_expiry_bdp =
      sender_network_model().MaxBandwidth() * initial_min_rtt;
  const QuicByteCount pre_expiry_half_bdp =
      std::max(static_cast<QuicByteCount>(pre_expiry_bdp * 0.5f),
               bbr3_sender()->GetMinimumCongestionWindow());
  EXPECT_EQ(sender_debug_state().probe_rtt.inflight_target,
            pre_expiry_half_bdp);

  // Exit PROBE_RTT cleanly with a 60ms RTT sample after probe_rtt_duration.
  now = now + QuicTime::Delta::FromMilliseconds(200);
  drive_round(now, pn, 1, QuicTime::Delta::FromMilliseconds(60), kPkt);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);

  // Advance past the 300s kLongTermMinRttPeriod window: long_term_min_rtt_
  // must expire and update to the higher ~60ms RTT sample, so the next
  // periodic PROBE_RTT targets 1.0x of the new ~60ms BDP (> 2x the old BDP).
  now = now + QuicTime::Delta::FromSeconds(301);
  for (int i = 0; i < 20 && sender_debug_state().mode != Bbr2Mode::PROBE_RTT;
       ++i) {
    const QuicByteCount extra =
        sender_debug_state().probe_bw.phase == ProbePhase::PROBE_UP ? 100 * kPkt
                                                                    : kPkt;
    drive_round(now, pn, 40, QuicTime::Delta::FromMilliseconds(60), extra);
  }
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  const QuicTime::Delta updated_min_rtt = sender_debug_state().min_rtt;
  ASSERT_GE(updated_min_rtt, QuicTime::Delta::FromMilliseconds(55));
  const QuicByteCount old_bdp =
      sender_network_model().MaxBandwidth() * initial_min_rtt;
  const QuicByteCount updated_bdp =
      sender_network_model().MaxBandwidth() * updated_min_rtt;
  EXPECT_GT(updated_bdp, 2 * old_bdp);
  EXPECT_EQ(sender_debug_state().probe_rtt.inflight_target, updated_bdp);
}

TEST_P(Bbr3DefaultTopologyTest,
       ProbeRttB3PACombinedWithB3RIResetsLongTermMinRttOnEarlyCommit) {
  SetConnectionOptions({kB3PA, kB3RI});
  EXPECT_TRUE(sender_params().adaptive_probe_rtt_cwnd);
  EXPECT_TRUE(sender_params().detect_early_min_rtt_increase);

  DefaultTopologyParams params;
  params.local_link = {50000, 1000};
  params.test_link = {10000, 9000};  // ~20ms base RTT, 10 Mbps (~25 KB BDP).
  params.switch_queue_capacity_in_bdp = 2.0f;
  CreateNetwork(params);

  sender_endpoint_.AddBytesToTransfer(80 * 1024 * 1024);
  simulator_.RunFor(QuicTime::Delta::FromSeconds(3));
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  ASSERT_LT(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(30));

  // Step propagation RTT to ~80ms (~100 KB BDP) and wait for B3RI early commit.
  TestLink()->set_propagation_delay(QuicTime::Delta::FromMilliseconds(39));
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return bbr3_sender()->early_min_rtt_increases() >= 1u; },
      QuicTime::Delta::FromSeconds(4)));
  ASSERT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));

  // Wait for the next periodic PROBE_RTT (~10s later, well inside the 5-minute
  // long-term filter window). Because B3RI updated long_term_min_rtt_filter_ on
  // commit, B3PA must target the new ~80ms BDP (~50-100 KB), NOT the stale 20ms
  // BDP (~12.5-25 KB).
  ASSERT_TRUE(simulator_.RunUntilOrTimeout(
      [this]() { return sender_debug_state().mode == Bbr2Mode::PROBE_RTT; },
      QuicTime::Delta::FromSeconds(14)));
  EXPECT_GT(sender_debug_state().probe_rtt.inflight_target, 45u * 1024u);
}

TEST_P(Bbr3DefaultTopologyTest,
       EarlyMinRttIncreaseB3RIDoesNotExitOnAckOnlyRoundClose) {
  SetConnectionOption(kB3RI);
  constexpr QuicByteCount kPkt = 1280;
  auto drive_round = [this, kPkt](QuicTime& now, uint64_t& pn, int pkts,
                                  QuicTime::Delta rtt,
                                  QuicByteCount extra_in_flight) {
    AckedPacketVector acked;
    acked.reserve(pkts);
    for (int i = 0; i < pkts; ++i) {
      const QuicByteCount in_flight =
          (pn == 1 && i == 0)
              ? 0
              : extra_in_flight + static_cast<QuicByteCount>(i) * kPkt;
      sender_->OnPacketSent(now, in_flight, QuicPacketNumber(pn), kPkt,
                            HAS_RETRANSMITTABLE_DATA);
      acked.emplace_back(QuicPacketNumber(pn), kPkt, std::nullopt);
      ++pn;
      now = now + QuicTime::Delta::FromMicroseconds(500);
    }
    now = now + rtt;
    sender_->OnCongestionEvent(
        /*rtt_updated=*/true,
        extra_in_flight + static_cast<QuicByteCount>(pkts) * kPkt, now, acked,
        /*lost_packets=*/{}, /*num_ect=*/0, /*num_ce=*/0);
  };

  QuicTime now = SimulatedNow() + QuicTime::Delta::FromSeconds(1);
  uint64_t pn = 1;
  for (int i = 0; i < 10; ++i) {
    drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(20), kPkt);
  }
  drive_round(now, pn, 4, QuicTime::Delta::FromMilliseconds(20), kPkt);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);

  // Trigger early PROBE_RTT after 3 consecutive elevated rounds at 80ms. Using
  // extra_in_flight = 0 on the 3rd round drains bytes_in_flight to 0 on entry
  // so exit_time is armed immediately while min_rtt_sample remains Infinite().
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), kPkt);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), kPkt);
  drive_round(now, pn, 20, QuicTime::Delta::FromMilliseconds(80), 0);
  ASSERT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);

  // Send and ACK a non-retransmittable (ACK-only) packet past exit_time: it
  // closes the round (end_of_round_trip = true) without producing a bandwidth
  // sampler RTT sample, so early PROBE_RTT must NOT exit yet.
  const QuicPacketNumber ack_only_pn(pn++);
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, ack_only_pn, 32,
                        NO_RETRANSMITTABLE_DATA);
  now = now + QuicTime::Delta::FromMilliseconds(250);
  sender_->OnCongestionEvent(
      /*rtt_updated=*/false, /*prior_in_flight=*/0, now,
      {AckedPacket(ack_only_pn, 0, std::nullopt)}, /*lost_packets=*/{},
      /*num_ect=*/0, /*num_ce=*/0);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 0u);

  // Exiting quiescence via a new data packet must also stay in PROBE_RTT until
  // a valid post-drain RTT sample is collected.
  const QuicPacketNumber data_pn(pn++);
  now = now + QuicTime::Delta::FromMilliseconds(250);
  sender_->OnPacketSent(now, /*bytes_in_flight=*/0, data_pn, kPkt,
                        HAS_RETRANSMITTABLE_DATA);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_RTT);

  // ACKing the post-drain data packet supplies the valid 80ms RTT sample,
  // exiting early PROBE_RTT and committing the upward min_rtt shift.
  now = now + QuicTime::Delta::FromMilliseconds(80);
  sender_->OnCongestionEvent(
      /*rtt_updated=*/true, kPkt, now,
      {AckedPacket(data_pn, kPkt, std::nullopt)}, /*lost_packets=*/{},
      /*num_ect=*/0, /*num_ce=*/0);
  EXPECT_EQ(sender_debug_state().mode, Bbr2Mode::PROBE_BW);
  EXPECT_EQ(bbr3_sender()->early_min_rtt_increases(), 1u);
  EXPECT_GE(sender_debug_state().min_rtt,
            QuicTime::Delta::FromMilliseconds(75));
}

}  // namespace
}  // namespace test
}  // namespace quic
