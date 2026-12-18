// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/qbone/bonnet/tcp_segment_merger.h"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <sys/uio.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "quiche/quic/platform/api/quic_test.h"
#include "quiche/quic/qbone/bonnet/tcp_segment_merger_test_utils.h"
#include "quiche/quic/qbone/platform/reference_tcp_packets.h"
#include "quiche/quic/qbone/platform/virtio_net_header.h"
#include "quiche/common/internet_checksum.h"
#include "quiche/common/platform/api/quiche_fuzztest.h"

namespace quic::test {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::testing::ElementsAre;
using ::testing::ElementsAreArray;
using ::testing::IsEmpty;
using ::testing::Not;
using ::testing::SizeIs;

constexpr size_t kTcpFlagsOffset = sizeof(ip6_hdr) + 13;
constexpr size_t kTcpChecksumOffset = sizeof(ip6_hdr) + 16;
// The default limits.
constexpr int kMaxSegments = TcpSegmentMerger::Options().max_segments;
constexpr int kMaxFlows = TcpSegmentMerger::Options().max_flows;

// One call to the Writer.
struct Write {
  virtio_net_hdr vnet_hdr{};
  // The bytes written after the header.
  std::string packet;
  // The packets that the write stands for, and where the merger had them.
  std::vector<std::string> segments;
  std::vector<const std::byte*> segment_addresses;
};

// Records what the merger writes.
class RecordingWriter {
 public:
  // The callback for the merger to write with.
  TcpSegmentMerger::WritePacketCallback Callback() {
    return [this](const virtio_net_hdr& vnet_hdr,
                  absl::Span<const struct iovec> packet,
                  absl::Span<const absl::Span<const std::byte>> segments) {
      Write write;
      write.vnet_hdr = vnet_hdr;
      for (const struct iovec& iov : packet) {
        write.packet.append(static_cast<const char*>(iov.iov_base),
                            iov.iov_len);
      }
      for (absl::Span<const std::byte> segment : segments) {
        write.segments.emplace_back(
            reinterpret_cast<const char*>(segment.data()), segment.size());
        write.segment_addresses.push_back(segment.data());
      }
      writes_.push_back(std::move(write));
    };
  }

  std::vector<Write>& writes() { return writes_; }

 private:
  std::vector<Write> writes_;
};

// Cuts the packet of `write` into TCP segments, like the kernel would.
absl::StatusOr<std::vector<std::string>> Resegment(const Write& write) {
  return SegmentLikeTheKernel(write.vnet_hdr, write.packet);
}

// Returns two segments of 100 bytes for each of `count` flows, which differ by
// their source port: 1000, 1001, and so on.
std::vector<std::vector<std::string>> TwoSegmentsPerFlow(int count) {
  std::vector<std::vector<std::string>> flows;
  for (int i = 0; i < count; ++i) {
    flows.push_back(SerializeTcpSegments(
        {.source_port = static_cast<uint16_t>(1000 + i)}, /*count=*/2,
        /*payload_size=*/100));
  }
  return flows;
}

class TcpSegmentMergerTest : public QuicTest {
 protected:
  // Adds `packets` in order, returning success if the merger took each one.
  testing::AssertionResult AddAll(const std::vector<std::string>& packets) {
    for (size_t i = 0; i < packets.size(); ++i) {
      if (!merger_.Add(AsBytes(packets[i]))) {
        return testing::AssertionFailure()
               << "Add() returned false for packet " << i;
      }
    }
    return testing::AssertionSuccess();
  }

  RecordingWriter writer_;
  TcpSegmentMerger merger_{writer_.Callback(), TcpSegmentMerger::Options()};
};

TEST_F(TcpSegmentMergerTest, MergesSegmentsInSequence) {
  const std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/1000);
  EXPECT_TRUE(AddAll(packets));
  // Nothing is written until Flush().
  EXPECT_THAT(writer_.writes(), IsEmpty());
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  const Write& write = writer_.writes()[0];
  EXPECT_EQ(write.vnet_hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
  EXPECT_EQ(write.vnet_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
  EXPECT_EQ(write.vnet_hdr.hdr_len, sizeof(ip6_hdr) + sizeof(tcphdr));
  EXPECT_EQ(write.vnet_hdr.gso_size, 1000);
  // The headers of the first segment, then the three payloads.
  EXPECT_EQ(write.packet.size(), sizeof(ip6_hdr) + sizeof(tcphdr) + 3000);
  EXPECT_EQ(write.packet.substr(sizeof(ip6_hdr) + sizeof(tcphdr)),
            absl::StrCat(std::string(1000, 'a'), std::string(1000, 'b'),
                         std::string(1000, 'c')));
  EXPECT_THAT(write.segments, ElementsAreArray(packets));
  // Cut back into segments, the merged packet gives the packets added.
  EXPECT_THAT(Resegment(write), IsOkAndHolds(ElementsAreArray(packets)));

  // A second flush has nothing to write.
  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(1));
}

TEST_F(TcpSegmentMergerTest, WritesSingleSegmentUnchanged) {
  const std::string packet = SerializeTcpPacket({.payload = "some data"});
  EXPECT_TRUE(merger_.Add(AsBytes(packet)));
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  const Write& write = writer_.writes()[0];
  EXPECT_EQ(write.vnet_hdr.flags, 0);
  EXPECT_EQ(write.vnet_hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
  EXPECT_EQ(write.packet, packet);
  EXPECT_THAT(write.segments, ElementsAre(packet));
}

TEST_F(TcpSegmentMergerTest, MergesSegmentsWithOptionsAndOddSizes) {
  // Timestamps, as Linux sends them.
  const TestTcpPacket first = {
      .options =
          std::string("\x01\x01\x08\x0a\x11\x22\x33\x44\x55\x66\x77\x88", 12)};
  const std::vector<std::string> packets =
      SerializeTcpSegments(first, /*count=*/5, /*payload_size=*/1207);
  EXPECT_TRUE(AddAll(packets));
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_EQ(writer_.writes()[0].vnet_hdr.hdr_len,
            sizeof(ip6_hdr) + sizeof(tcphdr) + 12);
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));
}

TEST_F(TcpSegmentMergerTest, DoesNotTakePacketsThatAreNotTcp) {
  std::string udp_packet = SerializeTcpPacket({.payload = "data"});
  udp_packet[6] = IPPROTO_UDP;
  EXPECT_FALSE(merger_.Add(AsBytes(udp_packet)));

  std::string ipv4_packet = SerializeTcpPacket({.payload = "data"});
  ipv4_packet[0] = 0x45;
  EXPECT_FALSE(merger_.Add(AsBytes(ipv4_packet)));

  const std::string short_packet =
      SerializeTcpPacket({.payload = "data"}).substr(0, 50);
  EXPECT_FALSE(merger_.Add(AsBytes(short_packet)));
  EXPECT_FALSE(merger_.Add({}));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), IsEmpty());
}

TEST_F(TcpSegmentMergerTest, DoesNotTakeSegmentsWithoutData) {
  EXPECT_FALSE(merger_.Add(AsBytes(SerializeTcpPacket({.flags = kTcpAck}))));
  merger_.Flush();
  EXPECT_THAT(writer_.writes(), IsEmpty());
}

TEST_F(TcpSegmentMergerTest, DoesNotTakeSegmentsWithOtherFlags) {
  for (uint8_t flags : {kTcpFin, kTcpSyn, kTcpRst, kTcpUrg, kTcpCwr}) {
    SCOPED_TRACE(static_cast<int>(flags));
    EXPECT_FALSE(merger_.Add(AsBytes(
        SerializeTcpPacket({.flags = static_cast<uint8_t>(kTcpAck | flags),
                            .payload = "some data"}))));
  }
  // A segment has to acknowledge something to be merged.
  EXPECT_FALSE(merger_.Add(
      AsBytes(SerializeTcpPacket({.flags = 0, .payload = "some data"}))));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), IsEmpty());
}

TEST_F(TcpSegmentMergerTest, DoesNotTakeMalformedSegments) {
  const std::vector<std::string> held =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/2, /*payload_size=*/1000);
  EXPECT_TRUE(AddAll(held));

  // An IPv6 payload length beyond the packet, and one smaller than the TCP
  // header.
  std::string packet =
      SerializeTcpPacket({.sequence_number = 2000, .payload = "some data"});
  packet[5] += 1;
  EXPECT_FALSE(merger_.Add(AsBytes(packet)));
  packet[5] = sizeof(tcphdr) - 1;
  EXPECT_FALSE(merger_.Add(AsBytes(packet)));

  // A TCP header length below the minimum, and one beyond the packet.
  packet =
      SerializeTcpPacket({.sequence_number = 2000, .payload = "some data"});
  packet[sizeof(ip6_hdr) + 12] = 4 << 4;
  EXPECT_FALSE(merger_.Add(AsBytes(packet)));
  packet[sizeof(ip6_hdr) + 12] = 15 << 4;
  EXPECT_FALSE(merger_.Add(AsBytes(packet)));

  // Malformed headers are dropped by the kernel and do not flush held segments.
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // Trailing padding (IPv6 payload length smaller than packet, at least the TCP
  // header) is trimmed and delivered by Linux, so it must flush held segments.
  packet =
      SerializeTcpPacket({.sequence_number = 2000, .payload = "some data"});
  packet.push_back('\0');
  EXPECT_FALSE(merger_.Add(AsBytes(packet)));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(held)));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(1));
}

// A segment with a wrong checksum is for the kernel to drop.
TEST_F(TcpSegmentMergerTest, DoesNotTakeSegmentsWithWrongChecksum) {
  std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/1000);

  // As the first segment of a flow.
  std::string corrupt = packets[0];
  corrupt.back() ^= 1;
  EXPECT_FALSE(merger_.Add(AsBytes(corrupt)));
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // Behind others, which are written first.
  EXPECT_TRUE(merger_.Add(AsBytes(packets[0])));
  EXPECT_TRUE(merger_.Add(AsBytes(packets[1])));
  corrupt = packets[2];
  corrupt[kTcpChecksumOffset] ^= 1;
  EXPECT_FALSE(merger_.Add(AsBytes(corrupt)));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments,
              ElementsAre(packets[0], packets[1]));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(1));
}

// The packets of the other tests get their checksums from
// PseudoHeaderChecksum(), so they can't catch a mistake in it. The reference
// SYN's checksum was computed without it.
TEST_F(TcpSegmentMergerTest, PseudoHeaderChecksumMatchesReferenceSyn) {
  const size_t tcp_size = sizeof(kReferenceTCPSYNPacket) - sizeof(ip6_hdr);
  quiche::InternetChecksum checksum = TcpSegmentMerger::PseudoHeaderChecksum(
      absl::MakeConstSpan(
          reinterpret_cast<const std::byte*>(kReferenceTCPSYNPacket),
          sizeof(kReferenceTCPSYNPacket)),
      tcp_size);
  checksum.Update(kReferenceTCPSYNPacket + sizeof(ip6_hdr), tcp_size);
  // Value() is the complement of the folded sum (which should be all ones), so
  // it should be 0.
  EXPECT_EQ(checksum.Value(), 0);
}

// PSH marks the last segment of a merged packet, which is then complete.
TEST_F(TcpSegmentMergerTest, WritesMergedPacketOnPush) {
  std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/2, /*payload_size=*/1000);
  packets.push_back(SerializeTcpPacket({.sequence_number = 2000,
                                        .flags = kTcpAck | kTcpPsh,
                                        .payload = std::string(1000, 'c')}));
  EXPECT_TRUE(AddAll(packets));

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  const Write& write = writer_.writes()[0];
  EXPECT_EQ(write.packet[kTcpFlagsOffset], kTcpAck | kTcpPsh);
  EXPECT_THAT(Resegment(write), IsOkAndHolds(ElementsAreArray(packets)));

  // The next segment starts another packet.
  const std::string next = SerializeTcpPacket(
      {.sequence_number = 3000, .payload = std::string(1000, 'd')});
  EXPECT_TRUE(merger_.Add(AsBytes(next)));
  merger_.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(next));
}

// Nothing can be merged behind a segment with PSH, so holding one would only
// delay it.
TEST_F(TcpSegmentMergerTest, DoesNotTakeFirstSegmentWithPush) {
  EXPECT_FALSE(merger_.Add(AsBytes(SerializeTcpPacket(
      {.flags = kTcpAck | kTcpPsh, .payload = "some data"}))));
  merger_.Flush();
  EXPECT_THAT(writer_.writes(), IsEmpty());
}

// Linux's TCP_MIN_GSO_SIZE is 8 bytes, so a smaller segment cannot start a
// merged packet, though it can still end one.
TEST_F(TcpSegmentMergerTest, EnforcesMinGsoPayloadSize) {
  // Too small to start a merged packet (with or without TCP options).
  EXPECT_FALSE(merger_.Add(
      AsBytes(SerializeTcpPacket({.payload = std::string(7, 'a')}))));
  EXPECT_FALSE(merger_.Add(AsBytes(SerializeTcpPacket(
      {.options =
           std::string("\x01\x01\x08\x0a\x11\x22\x33\x44\x55\x66\x77\x88", 12),
       .payload = std::string(4, 'a')}))));
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // 8 bytes is large enough to start a merged packet, and a smaller segment
  // can finish it.
  const std::vector<std::string> packets = {
      SerializeTcpPacket(
          {.sequence_number = 0, .payload = std::string(8, 'a')}),
      SerializeTcpPacket(
          {.sequence_number = 8, .payload = std::string(4, 'b')}),
  };
  EXPECT_TRUE(AddAll(packets));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_EQ(writer_.writes()[0].vnet_hdr.gso_size, 8);
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));
}

// A segment with PSH that can't join the segments held for its flow can't
// start a merged packet either. Those held are written first.
TEST_F(TcpSegmentMergerTest, DoesNotTakePushSegmentThatCannotBeAppended) {
  const std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/2, /*payload_size=*/1000);
  EXPECT_TRUE(AddAll(packets));
  // One segment is missing before it.
  const std::string push =
      SerializeTcpPacket({.sequence_number = 3000,
                          .flags = kTcpAck | kTcpPsh,
                          .payload = std::string(1000, 'd')});
  EXPECT_FALSE(merger_.Add(AsBytes(push)));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, ElementsAreArray(packets));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(1));
}

// A segment with less payload than the others can only be the last one.
TEST_F(TcpSegmentMergerTest, WritesMergedPacketOnShorterSegment) {
  std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/2, /*payload_size=*/1000);
  packets.push_back(SerializeTcpPacket(
      {.sequence_number = 2000, .payload = std::string(999, 'c')}));
  EXPECT_TRUE(AddAll(packets));

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  const Write& write = writer_.writes()[0];
  EXPECT_EQ(write.vnet_hdr.gso_size, 1000);
  EXPECT_THAT(Resegment(write), IsOkAndHolds(ElementsAreArray(packets)));
}

TEST_F(TcpSegmentMergerTest, DoesNotMergeLargerSegment) {
  const std::vector<std::string> packets = {
      SerializeTcpPacket(
          {.sequence_number = 0, .payload = std::string(1000, 'a')}),
      SerializeTcpPacket(
          {.sequence_number = 1000, .payload = std::string(1001, 'b')}),
      SerializeTcpPacket(
          {.sequence_number = 2001, .payload = std::string(1001, 'c')}),
  };
  EXPECT_TRUE(AddAll(packets));
  // The larger segment starts a packet of its own.
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(packets[0]));

  merger_.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(Resegment(writer_.writes()[1]),
              IsOkAndHolds(ElementsAre(packets[1], packets[2])));
}

TEST_F(TcpSegmentMergerTest, DoesNotMergeSegmentsOutOfSequence) {
  const std::vector<std::string> packets = {
      SerializeTcpPacket(
          {.sequence_number = 0, .payload = std::string(1000, 'a')}),
      SerializeTcpPacket(
          {.sequence_number = 1000, .payload = std::string(1000, 'b')}),
      // One segment is missing.
      SerializeTcpPacket(
          {.sequence_number = 3000, .payload = std::string(1000, 'c')}),
      SerializeTcpPacket(
          {.sequence_number = 4000, .payload = std::string(1000, 'd')}),
      // A retransmission.
      SerializeTcpPacket(
          {.sequence_number = 0, .payload = std::string(1000, 'a')}),
  };
  EXPECT_TRUE(AddAll(packets));
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(3));
  EXPECT_THAT(writer_.writes()[0].segments,
              ElementsAre(packets[0], packets[1]));
  EXPECT_THAT(writer_.writes()[1].segments,
              ElementsAre(packets[2], packets[3]));
  EXPECT_THAT(writer_.writes()[2].segments, ElementsAre(packets[4]));
}

TEST_F(TcpSegmentMergerTest, MergesAcrossSequenceNumberWraparound) {
  // 1024 below the wraparound.
  const TestTcpPacket first = {.sequence_number = 0xfffffc00};
  const std::vector<std::string> packets =
      SerializeTcpSegments(first, /*count=*/4, /*payload_size=*/1000);
  EXPECT_TRUE(AddAll(packets));
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));
}

// Segments are only merged if all that tells them apart can be worked out from
// the merged packet.
TEST_F(TcpSegmentMergerTest, DoesNotMergeSegmentsWithDifferentHeaders) {
  const TestTcpPacket first = {.payload = std::string(1000, 'a')};
  std::vector<TestTcpPacket> others(9, first);
  for (TestTcpPacket& other : others) {
    other.sequence_number = 1000;
  }
  others[0].traffic_class = 3;  // Such as an ECN mark.
  others[1].flow_label = 0x54321;
  others[2].hop_limit = 63;
  others[3].ack_number = 7001;
  others[4].window = 4097;
  others[5].flags = kTcpAck | kTcpEce;
  others[6].options = std::string("\x01\x01\x01\x01", 4);
  // A different size of options, with the same total size.
  others[7].options = std::string("\x01\x01\x01\x01", 4);
  others[7].payload = std::string(996, 'a');
  others[8].urgent_pointer = 1;  // Without URG.

  for (size_t i = 0; i < others.size(); ++i) {
    SCOPED_TRACE(i);
    const std::string first_packet = SerializeTcpPacket(first);
    const std::string other_packet = SerializeTcpPacket(others[i]);
    EXPECT_TRUE(merger_.Add(AsBytes(first_packet)));
    EXPECT_TRUE(merger_.Add(AsBytes(other_packet)));
    merger_.Flush();

    ASSERT_THAT(writer_.writes(), SizeIs(2));
    EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(first_packet));
    EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(other_packet));
    writer_.writes().clear();
  }

  // Same-length TCP options with different option bytes (e.g. different
  // timestamps).
  {
    const TestTcpPacket first_with_options = {
        .options =
            std::string("\x01\x01\x08\x0a\x11\x22\x33\x44\x55\x66\x77\x88", 12),
        .payload = std::string(1000, 'a')};
    TestTcpPacket other_with_options = first_with_options;
    other_with_options.sequence_number = 1000;
    other_with_options.options[7] = '\x45';
    const std::string first_packet = SerializeTcpPacket(first_with_options);
    const std::string other_packet = SerializeTcpPacket(other_with_options);
    EXPECT_TRUE(merger_.Add(AsBytes(first_packet)));
    EXPECT_TRUE(merger_.Add(AsBytes(other_packet)));
    merger_.Flush();

    ASSERT_THAT(writer_.writes(), SizeIs(2));
    EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(first_packet));
    EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(other_packet));
    writer_.writes().clear();
  }

  // Different TCP reserved / AE bits (lower 4 bits of byte 12).
  {
    const std::string first_packet = SerializeTcpPacket(first);
    std::string other_packet = SerializeTcpPacket(
        {.sequence_number = 1000, .payload = std::string(1000, 'a')});
    other_packet[sizeof(ip6_hdr) + 12] |= 0x01;
    memset(&other_packet[kTcpChecksumOffset], 0, sizeof(uint16_t));
    const size_t tcp_size = other_packet.size() - sizeof(ip6_hdr);
    quiche::InternetChecksum checksum =
        TcpSegmentMerger::PseudoHeaderChecksum(AsBytes(other_packet), tcp_size);
    checksum.Update(
        reinterpret_cast<const uint8_t*>(other_packet.data() + sizeof(ip6_hdr)),
        tcp_size);
    const uint16_t sum = checksum.Value();
    memcpy(&other_packet[kTcpChecksumOffset], &sum, sizeof(sum));

    EXPECT_TRUE(merger_.Add(AsBytes(first_packet)));
    EXPECT_TRUE(merger_.Add(AsBytes(other_packet)));
    merger_.Flush();

    ASSERT_THAT(writer_.writes(), SizeIs(2));
    EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(first_packet));
    EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(other_packet));
  }
}

// ECE stays set on every segment for as long as the sender echoes congestion.
TEST_F(TcpSegmentMergerTest, MergesSegmentsThatAllHaveEce) {
  const TestTcpPacket first = {.flags = kTcpAck | kTcpEce};
  const std::vector<std::string> packets =
      SerializeTcpSegments(first, /*count=*/3, /*payload_size=*/1000);
  EXPECT_TRUE(AddAll(packets));
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));
}

TEST_F(TcpSegmentMergerTest, MergesEachFlowSeparately) {
  const TestTcpPacket flow_b = {.source_port = 1001};
  const TestTcpPacket flow_c = {.destination = "2001:db8::3"};
  const std::vector<std::string> a =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/1000);
  const std::vector<std::string> b =
      SerializeTcpSegments(flow_b, /*count=*/3, /*payload_size=*/500);
  const std::vector<std::string> c =
      SerializeTcpSegments(flow_c, /*count=*/3, /*payload_size=*/1200);
  EXPECT_TRUE(AddAll({a[0], b[0], c[0], a[1], b[1], c[1], c[2], b[2], a[2]}));
  merger_.Flush();

  // One merged packet per flow, in the order in which the flows showed up.
  ASSERT_THAT(writer_.writes(), SizeIs(3));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(a)));
  EXPECT_THAT(Resegment(writer_.writes()[1]),
              IsOkAndHolds(ElementsAreArray(b)));
  EXPECT_THAT(Resegment(writer_.writes()[2]),
              IsOkAndHolds(ElementsAreArray(c)));
}

// When the merger doesn't take a packet, the caller writes it right away. The
// earlier packets of its flow must be written by then.
TEST_F(TcpSegmentMergerTest, WritesHeldSegmentsOfFlowBeforeLeavingPacket) {
  const TestTcpPacket flow_b = {.source_port = 1001};
  const std::vector<std::string> a =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/2, /*payload_size=*/1000);
  const std::vector<std::string> b =
      SerializeTcpSegments(flow_b, /*count=*/2, /*payload_size=*/1000);
  EXPECT_TRUE(AddAll({a[0], b[0], a[1], b[1]}));

  const std::string fin = SerializeTcpPacket(
      {.sequence_number = 2000, .flags = kTcpAck | kTcpFin, .payload = "bye"});
  EXPECT_FALSE(merger_.Add(AsBytes(fin)));
  // Only the segments of the first flow.
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(a)));

  // A packet that is not TCP has no flow to keep in order.
  std::string udp_packet = SerializeTcpPacket({.payload = "data"});
  udp_packet[6] = IPPROTO_UDP;
  EXPECT_FALSE(merger_.Add(AsBytes(udp_packet)));
  EXPECT_THAT(writer_.writes(), SizeIs(1));

  // A pure ACK on flow B carries no payload, so it isn't taken and must flush
  // flow B first.
  const std::string pure_ack = SerializeTcpPacket(
      {.source_port = flow_b.source_port, .sequence_number = 2000});
  EXPECT_FALSE(merger_.Add(AsBytes(pure_ack)));
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(Resegment(writer_.writes()[1]),
              IsOkAndHolds(ElementsAreArray(b)));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(2));
}

TEST_F(TcpSegmentMergerTest, LimitsSegmentsPerMergedPacket) {
  const std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), kMaxSegments + 1,
                           /*payload_size=*/100);
  EXPECT_TRUE(AddAll(packets));
  // The segment that didn't fit starts another packet.
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, SizeIs(kMaxSegments));

  merger_.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(packets.back()));
  EXPECT_THAT(
      Resegment(writer_.writes()[0]),
      IsOkAndHolds(ElementsAreArray(packets.begin(), packets.end() - 1)));
}

TEST_F(TcpSegmentMergerTest, LimitsSizeOfMergedPacket) {
  // 54 segments make a packet of 65,400 bytes. One more would not fit in the
  // 65,535 that a packet can have.
  const std::vector<std::string> packets = SerializeTcpSegments(
      TestTcpPacket(), /*count=*/55, /*payload_size=*/1210);
  EXPECT_TRUE(AddAll(packets));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, SizeIs(54));
  EXPECT_EQ(writer_.writes()[0].packet.size(), 60 + 54 * 1210);
  EXPECT_THAT(
      Resegment(writer_.writes()[0]),
      IsOkAndHolds(ElementsAreArray(packets.begin(), packets.end() - 1)));

  merger_.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(packets.back()));
}

TEST_F(TcpSegmentMergerTest, UsesLimitsFromOptions) {
  TcpSegmentMerger merger(writer_.Callback(),
                          {.max_segments = 2, .max_flows = 1});
  const TestTcpPacket flow_b = {.source_port = 1001};
  const std::vector<std::string> a =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/100);
  const std::vector<std::string> b =
      SerializeTcpSegments(flow_b, /*count=*/1, /*payload_size=*/100);

  // A merged packet takes 2 segments, so the second finishes it immediately
  // and the third starts another.
  EXPECT_TRUE(merger.Add(AsBytes(a[0])));
  EXPECT_TRUE(merger.Add(AsBytes(a[1])));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(a[0], a[1]));
  EXPECT_TRUE(merger.Add(AsBytes(a[2])));
  EXPECT_THAT(writer_.writes(), SizeIs(1));

  // Segments are held for 1 flow at a time, so `b` takes the place of `a`.
  EXPECT_TRUE(merger.Add(AsBytes(b[0])));
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(a[2]));

  merger.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(3));
  EXPECT_THAT(writer_.writes()[2].segments, ElementsAre(b[0]));
}

TEST_F(TcpSegmentMergerTest, DoesNotTakeSegmentsWhenMaxSegmentsIsOne) {
  TcpSegmentMerger merger(writer_.Callback(), {.max_segments = 1});
  EXPECT_FALSE(merger.Add(
      AsBytes(SerializeTcpPacket({.payload = std::string(100, 'a')}))));
  merger.Flush();
  EXPECT_THAT(writer_.writes(), IsEmpty());
}

// The limit applies whether the merger copies the packets or not.
TEST_F(TcpSegmentMergerTest, WritesEverythingOnceMaxBytesAreHeld) {
  const TestTcpPacket flow_b = {.source_port = 1001};
  const std::vector<std::string> a =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/1000);
  const std::vector<std::string> b =
      SerializeTcpSegments(flow_b, /*count=*/3, /*payload_size=*/1000);

  for (bool packets_outlive_merge : {false, true}) {
    SCOPED_TRACE(packets_outlive_merge);
    writer_.writes().clear();
    // Room for 4 packets of 1,060 bytes, but not for 5.
    TcpSegmentMerger merger(writer_.Callback(),
                            {.packets_outlive_merge = packets_outlive_merge,
                             .max_held_bytes = 5000});
    for (const std::string* packet : {&a[0], &b[0], &a[1], &b[1]}) {
      EXPECT_TRUE(merger.Add(AsBytes(*packet)));
    }
    EXPECT_THAT(writer_.writes(), IsEmpty());

    // The fifth packet makes the merger write the four held, and is held
    // itself.
    EXPECT_TRUE(merger.Add(AsBytes(a[2])));
    ASSERT_THAT(writer_.writes(), SizeIs(2));
    EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(a[0], a[1]));
    EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(b[0], b[1]));

    EXPECT_TRUE(merger.Add(AsBytes(b[2])));
    merger.Flush();
    ASSERT_THAT(writer_.writes(), SizeIs(4));
    EXPECT_THAT(writer_.writes()[2].segments, ElementsAre(a[2]));
    EXPECT_THAT(writer_.writes()[3].segments, ElementsAre(b[2]));
  }
}

TEST_F(TcpSegmentMergerTest, DoesNotTakePacketLargerThanMaxBytes) {
  TcpSegmentMerger merger(writer_.Callback(), {.max_held_bytes = 1000});
  EXPECT_FALSE(merger.Add(
      AsBytes(SerializeTcpPacket({.payload = std::string(1000, 'a')}))));
  merger.Flush();
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // An oversized packet on another flow leaves held segments of other flows
  // untouched, while one on the same flow flushes its own flow first.
  const std::string small =
      SerializeTcpPacket({.payload = std::string(100, 'a')});
  EXPECT_TRUE(merger.Add(AsBytes(small)));
  EXPECT_FALSE(merger.Add(AsBytes(SerializeTcpPacket(
      {.source_port = 1001, .payload = std::string(1000, 'b')}))));
  EXPECT_THAT(writer_.writes(), IsEmpty());

  EXPECT_FALSE(merger.Add(AsBytes(SerializeTcpPacket(
      {.sequence_number = 100, .payload = std::string(1000, 'c')}))));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(small));
}

TEST_F(TcpSegmentMergerTest, PushSegmentOverMaxBytesOnlyWritesItsOwnFlow) {
  // Room for 2 packets of 1,060 bytes, but not 3.
  TcpSegmentMerger merger(writer_.Callback(), {.max_held_bytes = 2500});
  const TestTcpPacket flow_b = {.source_port = 1001};
  const std::string a0 =
      SerializeTcpPacket({.payload = std::string(1000, 'a')});
  const std::string b0 = SerializeTcpPacket(
      {.source_port = flow_b.source_port, .payload = std::string(1000, 'b')});
  EXPECT_TRUE(merger.Add(AsBytes(a0)));
  EXPECT_TRUE(merger.Add(AsBytes(b0)));
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // A PSH segment on flow A doesn't fit in `max_held_bytes`, so flow A is
  // written and the PSH segment is returned to the caller while flow B stays
  // held.
  const std::string a1_push =
      SerializeTcpPacket({.sequence_number = 1000,
                          .flags = kTcpAck | kTcpPsh,
                          .payload = std::string(1000, 'c')});
  EXPECT_FALSE(merger.Add(AsBytes(a1_push)));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, ElementsAre(a0));

  merger.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(writer_.writes()[1].segments, ElementsAre(b0));
}

TEST_F(TcpSegmentMergerTest, WritesFlowToMakeRoomForAnother) {
  // As many flows as the merger tracks, and one more.
  const std::vector<std::vector<std::string>> flows =
      TwoSegmentsPerFlow(kMaxFlows + 1);
  for (int i = 0; i < kMaxFlows; ++i) {
    EXPECT_TRUE(AddAll(flows[i]));
  }
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // The last flow takes the place of the first.
  EXPECT_TRUE(AddAll(flows.back()));
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(flows[0])));

  // The first flow now takes the place of the second, and so on.
  const std::string more = SerializeTcpPacket(
      {.sequence_number = 200, .payload = std::string(100, 'c')});
  EXPECT_TRUE(merger_.Add(AsBytes(more)));
  ASSERT_THAT(writer_.writes(), SizeIs(2));
  EXPECT_THAT(Resegment(writer_.writes()[1]),
              IsOkAndHolds(ElementsAreArray(flows[1])));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(2 + kMaxFlows));
}

// The flows written to make room for others go in turn, from the first place
// to the last and then from the first again. Flush() starts the turn over.
TEST_F(TcpSegmentMergerTest, WritesFlowsToMakeRoomInTurn) {
  // Two segments for each flow, so that every place holds some.
  const std::vector<std::vector<std::string>> flows =
      TwoSegmentsPerFlow(3 * kMaxFlows + 2);
  for (int i = 0; i < kMaxFlows; ++i) {
    EXPECT_TRUE(AddAll(flows[i]));
  }
  EXPECT_THAT(writer_.writes(), IsEmpty());

  // Each new flow takes the place of the flow in the next place in turn: up to
  // the last place, and then the first place again, which flows[kMaxFlows]
  // took over.
  for (int i = kMaxFlows; i <= 2 * kMaxFlows; ++i) {
    EXPECT_TRUE(AddAll(flows[i]));
    ASSERT_THAT(writer_.writes(), SizeIs(i - kMaxFlows + 1));
    EXPECT_THAT(Resegment(writer_.writes().back()),
                IsOkAndHolds(ElementsAreArray(flows[i - kMaxFlows])));
  }

  merger_.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(2 * kMaxFlows + 1));

  // After Flush(), the first flow written to make room is again the one in the
  // first place.
  for (int i = 2 * kMaxFlows + 1; i <= 3 * kMaxFlows + 1; ++i) {
    EXPECT_TRUE(AddAll(flows[i]));
  }
  ASSERT_THAT(writer_.writes(), SizeIs(2 * kMaxFlows + 2));
  EXPECT_THAT(Resegment(writer_.writes().back()),
              IsOkAndHolds(ElementsAreArray(flows[2 * kMaxFlows + 1])));
}

// A flow whose segments were written keeps its place, with nothing held. A
// new flow takes such a place before that of a flow with segments held.
TEST_F(TcpSegmentMergerTest, NewFlowReplacesFlowWithNothingHeld) {
  const std::vector<std::vector<std::string>> flows =
      TwoSegmentsPerFlow(kMaxFlows + 1);
  for (int i = 0; i < kMaxFlows; ++i) {
    EXPECT_TRUE(AddAll(flows[i]));
  }
  // The segments of the fourth flow get written.
  const std::string fin = SerializeTcpPacket({.source_port = 1003,
                                              .sequence_number = 200,
                                              .flags = kTcpAck | kTcpFin});
  EXPECT_FALSE(merger_.Add(AsBytes(fin)));
  ASSERT_THAT(writer_.writes(), SizeIs(1));

  EXPECT_TRUE(AddAll(flows.back()));
  EXPECT_THAT(writer_.writes(), SizeIs(1));

  merger_.Flush();
  EXPECT_THAT(writer_.writes(), SizeIs(1 + kMaxFlows));
}

// By default, the packets added only have to be valid during the call.
TEST_F(TcpSegmentMergerTest, CopiesPackets) {
  const std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/1000);
  for (const std::string& packet : packets) {
    std::string buffer = packet;
    EXPECT_TRUE(merger_.Add(AsBytes(buffer)));
    memset(buffer.data(), 0, buffer.size());
  }
  merger_.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(writer_.writes()[0].segments, ElementsAreArray(packets));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));
}

TEST_F(TcpSegmentMergerTest, RefersToPacketsThatOutliveMerge) {
  TcpSegmentMerger merger(writer_.Callback(), {.packets_outlive_merge = true});
  const std::vector<std::string> packets =
      SerializeTcpSegments(TestTcpPacket(), /*count=*/3, /*payload_size=*/1000);
  for (const std::string& packet : packets) {
    EXPECT_TRUE(merger.Add(AsBytes(packet)));
  }
  merger.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(
      writer_.writes()[0].segment_addresses,
      ElementsAre(AsBytes(packets[0]).data(), AsBytes(packets[1]).data(),
                  AsBytes(packets[2]).data()));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));
}

TEST_F(TcpSegmentMergerTest, ShiftsVnetHdrOffsetsForL2Header) {
  TcpSegmentMerger merger(writer_.Callback(), {.l2_header_size = ETH_HLEN});
  const TestTcpPacket first = {.options = std::string(8, '\x01')};
  const std::vector<std::string> packets =
      SerializeTcpSegments(first, /*count=*/3, /*payload_size=*/1000);
  for (const std::string& packet : packets) {
    EXPECT_TRUE(merger.Add(AsBytes(packet)));
  }
  merger.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(1));
  const Write& merged = writer_.writes()[0];
  EXPECT_EQ(merged.vnet_hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
  EXPECT_EQ(merged.vnet_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
  EXPECT_EQ(merged.vnet_hdr.csum_start, ETH_HLEN + sizeof(ip6_hdr));
  EXPECT_EQ(merged.vnet_hdr.hdr_len,
            ETH_HLEN + sizeof(ip6_hdr) + sizeof(tcphdr) + 8);
  EXPECT_EQ(merged.vnet_hdr.csum_offset, offsetof(tcphdr, th_sum));
  EXPECT_EQ(merged.vnet_hdr.gso_size, 1000);
  EXPECT_THAT(SegmentLikeTheKernel(merged.vnet_hdr, merged.packet, ETH_HLEN),
              IsOkAndHolds(ElementsAreArray(packets)));
  EXPECT_THAT(Resegment(merged), Not(IsOk()));

  // A single unmerged segment keeps an all-zero virtio_net_hdr.
  const std::string single =
      SerializeTcpPacket({.payload = std::string(100, 'z')});
  EXPECT_TRUE(merger.Add(AsBytes(single)));
  merger.Flush();

  ASSERT_THAT(writer_.writes(), SizeIs(2));
  const Write& unmerged = writer_.writes()[1];
  EXPECT_EQ(unmerged.vnet_hdr.flags, 0);
  EXPECT_EQ(unmerged.vnet_hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
  EXPECT_EQ(unmerged.vnet_hdr.hdr_len, 0);
  EXPECT_EQ(unmerged.vnet_hdr.csum_start, 0);
  EXPECT_THAT(
      SegmentLikeTheKernel(unmerged.vnet_hdr, unmerged.packet, ETH_HLEN),
      IsOkAndHolds(ElementsAre(single)));
}

TEST_F(TcpSegmentMergerTest, CountsL2HeaderSizeTowardMaxMergedPacketSize) {
  // 40 (IPv6) + 20 (TCP) + 2 * 32731 = 65522 <= 65535 for TUN, whereas adding
  // ETH_HLEN (14) gives 65536 (one byte over 65535) for TAP.
  const std::vector<std::string> packets = SerializeTcpSegments(
      TestTcpPacket(), /*count=*/2, /*payload_size=*/32731);

  EXPECT_TRUE(AddAll(packets));
  merger_.Flush();
  ASSERT_THAT(writer_.writes(), SizeIs(1));
  EXPECT_THAT(Resegment(writer_.writes()[0]),
              IsOkAndHolds(ElementsAreArray(packets)));

  RecordingWriter tap_writer;
  TcpSegmentMerger tap_merger(tap_writer.Callback(),
                              {.l2_header_size = ETH_HLEN});
  for (const std::string& packet : packets) {
    EXPECT_TRUE(tap_merger.Add(AsBytes(packet)));
  }
  tap_merger.Flush();
  ASSERT_THAT(tap_writer.writes(), SizeIs(2));
  EXPECT_THAT(SegmentLikeTheKernel(tap_writer.writes()[0].vnet_hdr,
                                   tap_writer.writes()[0].packet, ETH_HLEN),
              IsOkAndHolds(ElementsAre(packets[0])));
  EXPECT_THAT(SegmentLikeTheKernel(tap_writer.writes()[1].vnet_hdr,
                                   tap_writer.writes()[1].packet, ETH_HLEN),
              IsOkAndHolds(ElementsAre(packets[1])));

  // Dropping one payload byte lands at 14 + 40 + 20 + 65461 = 65535 and merges
  // into a single TAP write.
  tap_writer.writes().clear();
  const std::vector<std::string> exact_fit = {
      packets[0],
      SerializeTcpPacket(
          {.sequence_number = 32731, .payload = std::string(32730, 'b')}),
  };
  for (const std::string& packet : exact_fit) {
    EXPECT_TRUE(tap_merger.Add(AsBytes(packet)));
  }
  tap_merger.Flush();
  ASSERT_THAT(tap_writer.writes(), SizeIs(1));
  EXPECT_THAT(SegmentLikeTheKernel(tap_writer.writes()[0].vnet_hdr,
                                   tap_writer.writes()[0].packet, ETH_HLEN),
              IsOkAndHolds(ElementsAreArray(exact_fit)));
}

// Property-based fuzz tests for TcpSegmentMerger.
//
// Both tests run randomized sequences of Add() and Flush() calls across fuzzed
// Options (`packets_outlive_merge`, `max_segments`, `max_flows`,
// `max_held_bytes`) and verify core merger invariants:
//  - Parsing arbitrary/malformed wire bytes never crashes or reads out of
//    bounds.
//  - Every merged packet written to the callback is valid for the kernel's
//    virtio-net TCPv6 GSO path and re-segments via SegmentLikeTheKernel() back
//    into the exact original segments reported in `write.segments`.
//  - Packet conservation: every input packet is emitted exactly once (either
//    returned to the caller when Add() returns false, or written through the
//    callback).
//  - Per-flow ordering: within each TCP flow, segments emerge in their exact
//    input order and byte-for-byte unchanged.
//  - Copy-buffer isolation: when `packets_outlive_merge` is false, overwriting
//    the caller's input buffer immediately after Add() does not corrupt held
//    segments.
//
// Two fuzz targets complement each other:
//  1. FuzzArbitraryPackets feeds unstructured byte strings (hammering header
//     validation and rejection paths).
//  2. FuzzStructuredTcpSegments constructs valid IPv6 TCP flows with valid
//     checksums so execution reaches deep merging, flow eviction,
//     `max_held_bytes`, and `kMaxMergedPacketSize` (65,535-byte) boundaries.

// Feeds arbitrary raw byte strings (with `std::nullopt` representing a Flush()
// call) to verify crash safety, GSO round-tripping, copy isolation, and packet
// conservation.
void FuzzArbitraryPackets(
    bool packets_outlive_merge, int max_segments, int max_flows,
    size_t max_held_bytes,
    const std::vector<std::optional<std::string>>& actions) {
  RecordingWriter writer;
  TcpSegmentMerger merger(writer.Callback(),
                          {.packets_outlive_merge = packets_outlive_merge,
                           .max_segments = max_segments,
                           .max_flows = max_flows,
                           .max_held_bytes = max_held_bytes});
  std::vector<std::string> input_packets;
  std::vector<std::string> emitted_packets;
  size_t next_write = 0;

  auto drain_writes = [&]() {
    for (; next_write < writer.writes().size(); ++next_write) {
      const Write& write = writer.writes()[next_write];
      EXPECT_THAT(Resegment(write),
                  IsOkAndHolds(ElementsAreArray(write.segments)));
      emitted_packets.insert(emitted_packets.end(), write.segments.begin(),
                             write.segments.end());
    }
  };

  for (const std::optional<std::string>& action : actions) {
    if (!action.has_value()) {
      merger.Flush();
      drain_writes();
      continue;
    }
    input_packets.push_back(*action);
    bool taken = false;
    if (packets_outlive_merge) {
      taken = merger.Add(AsBytes(*action));
    } else {
      // Poison the caller's buffer immediately after Add() to verify the
      // merger holds its own copy.
      std::string copy = *action;
      taken = merger.Add(AsBytes(copy));
      if (!copy.empty()) {
        memset(copy.data(), 0, copy.size());
      }
    }
    drain_writes();
    if (!taken) {
      emitted_packets.push_back(*action);
    }
  }
  merger.Flush();
  drain_writes();

  // Different flows may be flushed in any relative order, so compare multisets.
  std::sort(emitted_packets.begin(), emitted_packets.end());
  std::sort(input_packets.begin(), input_packets.end());
  EXPECT_EQ(emitted_packets, input_packets);
}

FUZZ_TEST(TcpSegmentMergerFuzzTest, FuzzArbitraryPackets)
    .WithDomains(fuzztest::Arbitrary<bool>(), fuzztest::InRange(1, 8),
                 fuzztest::InRange(1, 4), fuzztest::InRange<size_t>(0, 8192),
                 fuzztest::VectorOf(
                     fuzztest::OptionalOf(
                         fuzztest::Arbitrary<std::string>().WithMaxSize(2000)))
                     .WithMaxSize(64));

// One structured TCP segment action for FuzzStructuredTcpSegments.
struct FuzzSegment {
  // Selects one of 5 flows (source port `1000 + flow_id`) to exceed small
  // `max_flows` limits and exercise flow eviction.
  uint8_t flow_id = 0;
  // Offset from the flow's expected next sequence number (0 = in sequence;
  // non-zero = gap or overlap).
  int8_t seq_delta = 0;
  // TCP flags (biased toward mergeable ACK and terminating ACK|PSH).
  uint8_t flags = 0;
  // Number of 4-byte TCP option words (0 or 12 bytes).
  uint8_t options_words = 0;
  // Byte value repeated across TCP options to test same-length option
  // mismatches.
  uint8_t options_byte = 0;
  // Payload length, covering 0, sub-TCP_MIN_GSO_SIZE (< 8), boundary (8),
  // typical MSS sizes, and large segments that reach the 65,535-byte cap.
  uint16_t payload_size = 0;
  // If true, flips a bit in the TCP checksum so Add() must reject the segment.
  bool corrupt_checksum = false;
  // If true, calls Flush() after processing this segment.
  bool flush_after = false;
};

// Feeds serialized IPv6 TCP segments across 5 flows and verifies that, after
// kernel-equivalent GSO re-segmentation, every flow's output segments match its
// input segments in exact order and byte content.
void FuzzStructuredTcpSegments(bool packets_outlive_merge, int max_segments,
                               int max_flows, size_t max_held_bytes,
                               const std::vector<FuzzSegment>& inputs) {
  constexpr size_t kNumFlows = 5;
  constexpr uint16_t kBasePort = 1000;

  RecordingWriter writer;
  TcpSegmentMerger merger(writer.Callback(),
                          {.packets_outlive_merge = packets_outlive_merge,
                           .max_segments = max_segments,
                           .max_flows = max_flows,
                           .max_held_bytes = max_held_bytes});

  std::array<uint32_t, kNumFlows> next_seq = {};
  std::array<std::vector<std::string>, kNumFlows> expected_per_flow;
  std::array<std::vector<std::string>, kNumFlows> actual_per_flow;
  // Keep serialized packets alive across Add() calls when
  // `packets_outlive_merge` is true.
  std::vector<std::string> owned_packets;
  owned_packets.reserve(inputs.size());
  size_t next_write = 0;

  auto flow_index = [](absl::string_view packet) -> size_t {
    uint16_t sport_net;
    memcpy(&sport_net, packet.data() + sizeof(ip6_hdr), sizeof(sport_net));
    return ntohs(sport_net) - kBasePort;
  };

  auto drain_writes = [&]() {
    for (; next_write < writer.writes().size(); ++next_write) {
      const Write& write = writer.writes()[next_write];
      const absl::StatusOr<std::vector<std::string>> segments =
          Resegment(write);
      EXPECT_THAT(segments, IsOkAndHolds(ElementsAreArray(write.segments)));
      if (!segments.ok()) {
        continue;
      }
      for (const std::string& segment : *segments) {
        if (segment.size() >= sizeof(ip6_hdr) + sizeof(uint16_t)) {
          const size_t idx = flow_index(segment);
          if (idx < kNumFlows) {
            actual_per_flow[idx].push_back(segment);
          }
        }
      }
    }
  };

  for (size_t i = 0; i < inputs.size(); ++i) {
    const FuzzSegment& input = inputs[i];
    const size_t flow = input.flow_id;
    TestTcpPacket pkt;
    pkt.source_port = kBasePort + flow;
    pkt.sequence_number =
        next_seq[flow] + static_cast<uint32_t>(input.seq_delta);
    pkt.flags = input.flags;
    pkt.options = std::string(static_cast<size_t>(input.options_words) * 4,
                              static_cast<char>(input.options_byte));
    // Vary the payload fill byte per input so swapped or duplicated segment
    // payloads are caught even when adjacent segments have the same length.
    pkt.payload =
        std::string(input.payload_size, static_cast<char>('a' + i % 26));
    next_seq[flow] = pkt.sequence_number + input.payload_size;

    std::string raw = SerializeTcpPacket(pkt);
    if (input.corrupt_checksum) {
      raw[kTcpChecksumOffset] ^= 1;
    }
    expected_per_flow[flow].push_back(raw);
    owned_packets.push_back(std::move(raw));
    const std::string& packet = owned_packets.back();

    bool taken = false;
    if (packets_outlive_merge) {
      taken = merger.Add(AsBytes(packet));
    } else {
      std::string copy = packet;
      taken = merger.Add(AsBytes(copy));
      memset(copy.data(), 0, copy.size());
    }
    // Drain writes triggered inside Add() before recording a rejected packet so
    // per-flow ordering reflects what the caller would write to the TUN device.
    drain_writes();
    if (!taken) {
      actual_per_flow[flow].push_back(packet);
    }
    if (input.flush_after) {
      merger.Flush();
      drain_writes();
    }
  }
  merger.Flush();
  drain_writes();

  for (size_t flow = 0; flow < kNumFlows; ++flow) {
    EXPECT_EQ(actual_per_flow[flow], expected_per_flow[flow]);
  }
}

// Domains are intentionally discrete and biased toward the common mergeable
// case (contiguous sequence numbers, ACK, matching options, valid checksums) so
// fuzz runs regularly build multi-segment GSO packets instead of rejecting
// almost every segment. `max_held_bytes` includes 128 KiB so 16,000-byte
// segments can also hit the 65,535-byte IPv6 merged-packet cap.
FUZZ_TEST(TcpSegmentMergerFuzzTest, FuzzStructuredTcpSegments)
    .WithDomains(
        fuzztest::Arbitrary<bool>(), fuzztest::InRange(1, 8),
        fuzztest::InRange(1, 4),
        fuzztest::OneOf(fuzztest::InRange<size_t>(0, 8192),
                        fuzztest::Just<size_t>(128 * 1024)),
        fuzztest::VectorOf(
            fuzztest::StructOf<FuzzSegment>(
                fuzztest::InRange<uint8_t>(0, 4),
                fuzztest::ElementOf<int8_t>({0, 0, 0, 1, -1}),
                fuzztest::ElementOf<uint8_t>(
                    {kTcpAck, kTcpAck, kTcpAck, kTcpAck | kTcpPsh,
                     kTcpAck | kTcpFin, kTcpAck | kTcpEce}),
                fuzztest::ElementOf<uint8_t>({0, 0, 3}),
                fuzztest::ElementOf<uint8_t>({0, 1}),
                fuzztest::ElementOf<uint16_t>({0, 4, 8, 100, 1000, 16000}),
                fuzztest::ElementOf({false, false, false, false, true}),
                fuzztest::ElementOf({false, false, false, false, true})))
            .WithMaxSize(64));

}  // namespace
}  // namespace quic::test
