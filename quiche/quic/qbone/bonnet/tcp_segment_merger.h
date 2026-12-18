// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef QUICHE_QUIC_QBONE_BONNET_TCP_SEGMENT_MERGER_H_
#define QUICHE_QUIC_QBONE_BONNET_TCP_SEGMENT_MERGER_H_

#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <sys/uio.h>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "absl/base/nullability.h"
#include "absl/types/span.h"
#include "quiche/quic/qbone/platform/virtio_net_header.h"
#include "quiche/common/internet_checksum.h"
#include "quiche/common/quiche_callbacks.h"

namespace quic {

// Merges TCP segments into large packets, for a TUN or TAP device that was
// opened with IFF_VNET_HDR.
//
// Only IPv6 TCP segments that carry data are merged, each with the segments
// that follow it in sequence in the same flow (with at least 8 bytes of data
// in the first segment, matching Linux's TCP_MIN_GSO_SIZE). Their headers must
// be the same apart from the sequence number, the checksum and the PSH flag,
// and they must all have the same payload size, except that the last one may
// have less. Each segment's checksum is verified before it is merged, and a
// segment that fails is left for the kernel to drop.
//
// To use it, pass each packet to Add() rather than writing it and call Flush()
// once there are no more packets to add for now. The merger does the writes of
// what it took through its WritePacketCallback and keeps the packets of a flow
// in order.
//
// Not thread-safe.
class TcpSegmentMerger {
 public:
  // Writes one packet to the TUN or TAP device. `packet` is one or more
  // segments merged into a large IPv6 packet, preceded by `vnet_hdr` (whose
  // `hdr_len` and `csum_start` include `l2_header_size`, for any L2 header the
  // caller prepends between `vnet_hdr` and `packet`). `segments` holds the
  // original segments merged into `packet`, in order (aliasing the caller's
  // spans if `Options::packets_outlive_merge` is true, or internal copies
  // otherwise).
  //
  // The arguments are only valid during the call, and the callback must not
  // call the merger.
  using WritePacketCallback = quiche::MultiUseCallback<void(
      const virtio_net_hdr& vnet_hdr, absl::Span<const struct iovec> packet,
      absl::Span<const absl::Span<const std::byte>> segments)>;

  struct Options {
    // Whether each packet passed to Add() stays valid and unchanged until the
    // merger has written it. If not, the merger copies and buffers each packet
    // that it takes.
    bool packets_outlive_merge = false;
    // The max number of segments that go in one merged packet. At least 1.
    int max_segments = 64;
    // The max number of flows that have segments held at a time. At least 1.
    int max_flows = 32;
    // The max number of bytes taken between flushes. A packet that would go
    // over it makes the merger first write all the packets that it holds.
    size_t max_held_bytes = 256 * 1024;
    // Size in bytes of any L2 header prepended by the caller between `vnet_hdr`
    // and `packet` (0 for TUN, ETH_HLEN for TAP). Added to `vnet_hdr.hdr_len`
    // and `vnet_hdr.csum_start` for merged packets, because Linux parses
    // `virtio_net_hdr` before stripping the Ethernet header on TAP devices.
    // Single-segment packets keep an all-zero `virtio_net_hdr`.
    size_t l2_header_size = 0;
  };

  TcpSegmentMerger(WritePacketCallback write_packet, const Options& options);
  TcpSegmentMerger(const TcpSegmentMerger&) = delete;
  TcpSegmentMerger& operator=(const TcpSegmentMerger&) = delete;

  // Takes `packet` if it is a TCP segment that can be merged, and returns
  // whether it took it. The merger writes the packets it takes later by the end
  // of the next Flush() at the latest. If `Options::packets_outlive_merge` is
  // false, the merger copies the packet, otherwise it only holds a reference.
  //
  // If it returns false, the caller must write `packet` itself.
  [[nodiscard]] bool Add(absl::Span<const std::byte> packet);

  // Writes the packets held.
  void Flush();

  // Returns the checksum of the pseudo-header of a TCP segment of `tcp_size`
  // bytes, with the addresses from `ipv6_header` (which must be at least
  // `sizeof(ip6_hdr)` bytes). The segment's own bytes can be added to it.
  static quiche::InternetChecksum PseudoHeaderChecksum(
      absl::Span<const std::byte> ipv6_header, size_t tcp_size);

 private:
  // The segments held for one flow, which make up one merged packet to write.
  struct Flow {
    // The source and destination IPv6 addresses.
    in6_addr source_address{};
    in6_addr destination_address{};
    // The source and destination TCP ports (in network byte order).
    uint16_t source_port = 0;
    uint16_t destination_port = 0;
    // How many segments are held for the next merged packet, up to
    // `max_segments`. The fields below are only valid when this is not 0.
    int num_segments = 0;
    // The size of the IPv6 and TCP headers of the first segment held, which
    // all the segments held share.
    size_t headers_size = 0;
    // The payload size of the first segment held. Only segments with a payload
    // no larger are merged with it, and a smaller one ends the merged packet.
    size_t segment_payload_size = 0;
    // The payload size of all the segments together.
    size_t payload_size = 0;
    // The sequence number that comes after the last segment.
    uint32_t next_sequence_number = 0;
    // Has room for `max_segments`. The segments held are the first
    // `num_segments`, pointing into `copies_` when
    // `Options::packets_outlive_merge` is false or the caller's buffers
    // otherwise.
    std::vector<absl::Span<const std::byte>> segments;
  };

  // Returns the flow for the given IPv6 and TCP headers, or nullptr if none.
  Flow* absl_nullable FindFlow(const ip6_hdr& ip_header,
                               const tcphdr& tcp_header);
  // Returns a flow with no segments for the given IPv6 and TCP headers, writing
  // the segments of another flow to make room if needed.
  Flow* absl_nonnull AllocateFlow(const ip6_hdr& ip_header,
                                  const tcphdr& tcp_header);
  // Adds `packet` to the segments of `flow`.
  void Hold(Flow& flow, absl::Span<const std::byte> packet,
            size_t payload_size);
  // Writes the segments of `flow`, which then has none.
  void WriteFlow(Flow& flow);

  WritePacketCallback write_packet_;
  const Options options_;

  // The number of flows in use.
  int num_flows_ = 0;
  // A vector of size `options_.max_flows`. The flows in use are the first
  // `num_flows_`.
  std::vector<Flow> flows_;
  // The flow to write and evict from `flows_` when the number of flows reaches
  // `options_.max_flows`.
  int next_flow_to_evict_ = 0;

  // The bytes of the packets taken since the last Flush().
  size_t held_bytes_ = 0;
  // If `options_.packets_outlive_merge` is false, holds the copies of the
  // packets taken.
  std::vector<std::byte> copies_;
  // The pieces of the merged packet that WriteFlow() passes to `write_packet_`.
  std::vector<struct iovec> iov_;
};

}  // namespace quic

#endif  // QUICHE_QUIC_QBONE_BONNET_TCP_SEGMENT_MERGER_H_
