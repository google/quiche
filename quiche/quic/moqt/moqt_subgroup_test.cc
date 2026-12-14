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

#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "quiche/quic/core/quic_time.h"
#include "quiche/quic/moqt/moqt_key_value_pair.h"
#include "quiche/quic/moqt/moqt_object.h"
#include "quiche/quic/moqt/moqt_types.h"
#include "quiche/quic/test_tools/mock_clock.h"
#include "quiche/common/platform/api/quiche_test.h"
#include "quiche/common/quiche_mem_slice.h"
#include "quiche/common/test_tools/quiche_test_utils.h"
#include "quiche/web_transport/web_transport.h"

namespace moqt::test {
namespace {

using ::quiche::test::IsOk;
using ::quiche::test::StatusIs;
using ::testing::Optional;
using ::testing::Return;
using ::testing::StrictMock;

class MockSubgroupListener : public MoqtSubgroupListener {
 public:
  MOCK_METHOD(bool, OnNewItemAvailable, (), (override));
  MOCK_METHOD(void, OnFinAvailable, (), (override));
  MOCK_METHOD(void, OnReset, (webtransport::StreamErrorCode error_code),
              (override));
};

MoqtSubgroupObjectHeader MakeObjectHeader(
    uint64_t object_id, uint64_t payload_length,
    MoqtObjectStatus status = MoqtObjectStatus::kNormal) {
  return MoqtSubgroupObjectHeader{
      .object_id = object_id,
      .status = status,
      .payload_length = payload_length,
  };
}

MoqtSubgroupItem MakePayloadFragment(absl::string_view data) {
  return MoqtSubgroupObjectPayloadFragment{quiche::QuicheMemSlice::Copy(data)};
}

TEST(MoqtSubgroupTest, BasicObjectsAndFinAtZeroClock) {
  quic::MockClock clock;
  ASSERT_EQ(clock.ApproximateNow(), quic::QuicTime::Zero());

  MoqtSubgroupHeader header{
      .index = DataStreamIndex(2, 1),
      .publisher_priority = 64,
      .has_properties = false,
      .has_end_of_group = true,
      .has_first_object = true,
  };
  MoqtSubgroup subgroup(header, &clock);
  EXPECT_EQ(subgroup.header(), header);
  EXPECT_EQ(subgroup.GetFirstItem(), 0u);
  EXPECT_FALSE(subgroup.has_received_fin());
  EXPECT_EQ(subgroup.fin_received_at(), std::nullopt);
  EXPECT_EQ(subgroup.reset_error(), std::nullopt);
  EXPECT_EQ(subgroup.GetItem(0), std::nullopt);
  EXPECT_EQ(subgroup.GetHeaderItem(0), nullptr);
  EXPECT_EQ(subgroup.GetFirstItemForObject(0), std::nullopt);

  std::vector<MoqtSubgroupItem> items;
  items.push_back(MakeObjectHeader(0, 11, MoqtObjectStatus::kNormal));
  items.push_back(MakePayloadFragment("hello "));
  items.push_back(MakePayloadFragment("world"));
  items.push_back(MakeObjectHeader(3, 0, MoqtObjectStatus::kEndOfGroup));
  items.push_back(MoqtSubgroupFin{});
  ASSERT_THAT(subgroup.Add(absl::MakeSpan(items)), IsOk());

  // Fin received at MockClock's initial QuicTime::Zero() must be recorded.
  EXPECT_TRUE(subgroup.has_received_fin());
  EXPECT_THAT(subgroup.fin_received_at(), Optional(quic::QuicTime::Zero()));

  EXPECT_THAT(subgroup.GetFirstItemForObject(0), Optional(0u));
  EXPECT_THAT(subgroup.GetFirstItemForObject(1), Optional(3u));
  EXPECT_THAT(subgroup.GetFirstItemForObject(3), Optional(3u));
  EXPECT_EQ(subgroup.GetFirstItemForObject(4), std::nullopt);

  std::optional<MoqtSubgroupItem> item0 = subgroup.GetItem(0);
  ASSERT_TRUE(item0.has_value());
  ASSERT_TRUE(std::holds_alternative<MoqtSubgroupObjectHeader>(*item0));
  EXPECT_EQ(std::get<MoqtSubgroupObjectHeader>(*item0).object_id, 0u);
  ASSERT_NE(subgroup.GetHeaderItem(0), nullptr);
  EXPECT_EQ(subgroup.ToPublishedObjectMetadata(*subgroup.GetHeaderItem(0)),
            (PublishedObjectMetadata{
                .location = Location(2, 0),
                .subgroup = 1,
                .properties = ObjectProperties(),
                .status = MoqtObjectStatus::kNormal,
                .publisher_priority = 64,
                .first_object_in_subgroup = true,
                .payload_length = 11,
                .arrival_time = quic::QuicTime::Zero(),
            }));

  std::optional<MoqtSubgroupItem> item1 = subgroup.GetItem(1);
  ASSERT_TRUE(item1.has_value());
  ASSERT_TRUE(
      std::holds_alternative<MoqtSubgroupObjectPayloadFragment>(*item1));
  EXPECT_EQ(std::get<MoqtSubgroupObjectPayloadFragment>(*item1)
                .payload_bytes.AsStringView(),
            "hello ");
  EXPECT_EQ(subgroup.GetHeaderItem(1), nullptr);

  std::optional<MoqtSubgroupItem> item2 = subgroup.GetItem(2);
  ASSERT_TRUE(item2.has_value());
  ASSERT_TRUE(
      std::holds_alternative<MoqtSubgroupObjectPayloadFragment>(*item2));
  EXPECT_EQ(std::get<MoqtSubgroupObjectPayloadFragment>(*item2)
                .payload_bytes.AsStringView(),
            "world");

  std::optional<MoqtSubgroupItem> item3 = subgroup.GetItem(3);
  ASSERT_TRUE(item3.has_value());
  ASSERT_TRUE(std::holds_alternative<MoqtSubgroupObjectHeader>(*item3));
  EXPECT_EQ(std::get<MoqtSubgroupObjectHeader>(*item3).object_id, 3u);
  ASSERT_NE(subgroup.GetHeaderItem(3), nullptr);
  EXPECT_EQ(subgroup.ToPublishedObjectMetadata(*subgroup.GetHeaderItem(3)),
            (PublishedObjectMetadata{
                .location = Location(2, 3),
                .subgroup = 1,
                .properties = ObjectProperties(),
                .status = MoqtObjectStatus::kEndOfGroup,
                .publisher_priority = 64,
                .first_object_in_subgroup = false,
                .payload_length = 0,
                .arrival_time = quic::QuicTime::Zero(),
            }));

  std::optional<MoqtSubgroupItem> item4 = subgroup.GetItem(4);
  ASSERT_TRUE(item4.has_value());
  EXPECT_TRUE(std::holds_alternative<MoqtSubgroupFin>(*item4));

  EXPECT_EQ(subgroup.GetItem(5), std::nullopt);
}

TEST(MoqtSubgroupTest, ListenerActivationAndNotifications) {
  quic::MockClock clock;
  clock.AdvanceTime(quic::QuicTimeDelta::FromMilliseconds(50));
  MoqtSubgroup subgroup(MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)},
                        &clock);

  StrictMock<MockSubgroupListener> listener1;
  StrictMock<MockSubgroupListener> listener2;
  MoqtSubgroup::ListenerHandle handle1 = subgroup.AddListener(&listener1);
  MoqtSubgroup::ListenerHandle handle2 = subgroup.AddListener(&listener2);

  // Listeners start inactive: adding an object header notifies neither.
  {
    MoqtSubgroupItem item = MakeObjectHeader(0, 5);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }

  // Activate listener1; empty Add({}) does not notify it.
  handle1.Reactivate();
  {
    std::vector<MoqtSubgroupItem> empty;
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(empty)), IsOk());
  }

  // Adding a fragment notifies listener1; returning true keeps it active.
  EXPECT_CALL(listener1, OnNewItemAvailable()).WillOnce(Return(true));
  {
    MoqtSubgroupItem item = MakePayloadFragment("hello");
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }

  // Returning false deactivates listener1.
  EXPECT_CALL(listener1, OnNewItemAvailable()).WillOnce(Return(false));
  {
    MoqtSubgroupItem item = MakeObjectHeader(1, 0);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }

  // Adding FIN notifies all listeners via OnFinAvailable(), even inactive ones.
  EXPECT_CALL(listener1, OnFinAvailable());
  EXPECT_CALL(listener2, OnFinAvailable());
  {
    MoqtSubgroupItem item = MoqtSubgroupFin{};
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
}

TEST(MoqtSubgroupTest, ListenerHandleMoveAndUnregister) {
  quic::MockClock clock;
  MoqtSubgroup subgroup(MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)},
                        &clock);

  MoqtSubgroup::ListenerHandle empty_handle;
  EXPECT_EQ(empty_handle.Get(), nullptr);
  empty_handle.Reactivate();

  StrictMock<MockSubgroupListener> listener1;
  StrictMock<MockSubgroupListener> listener2;
  MoqtSubgroup::ListenerHandle handle1 = subgroup.AddListener(&listener1);
  handle1.Reactivate();
  EXPECT_EQ(handle1.Get(), &subgroup);

  // Move construct into moved_handle.
  MoqtSubgroup::ListenerHandle moved_handle(std::move(handle1));
  EXPECT_EQ(handle1.Get(), nullptr);  // NOLINT(bugprone-use-after-move)
  EXPECT_EQ(moved_handle.Get(), &subgroup);

  // Move assign listener2's handle over moved_handle, unregistering listener1.
  MoqtSubgroup::ListenerHandle handle2 = subgroup.AddListener(&listener2);
  handle2.Reactivate();
  moved_handle = std::move(handle2);

  EXPECT_CALL(listener2, OnNewItemAvailable()).WillOnce(Return(false));
  {
    MoqtSubgroupItem item = MakeObjectHeader(0, 0);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
}

TEST(MoqtSubgroupTest, ListenerUnregistersDuringCallback) {
  quic::MockClock clock;
  MoqtSubgroup subgroup(MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)},
                        &clock);

  StrictMock<MockSubgroupListener> listener1;
  StrictMock<MockSubgroupListener> listener2;
  MoqtSubgroup::ListenerHandle handle1 = subgroup.AddListener(&listener1);
  MoqtSubgroup::ListenerHandle handle2 = subgroup.AddListener(&listener2);
  handle1.Reactivate();
  handle2.Reactivate();

  // First listener invoked unregisters both itself and the peer listener inside
  // OnNewItemAvailable() while returning true.
  int calls = 0;
  auto unregister_both_active = [&]() {
    ++calls;
    handle1 = MoqtSubgroup::ListenerHandle();
    handle2 = MoqtSubgroup::ListenerHandle();
    return true;
  };
  EXPECT_CALL(listener1, OnNewItemAvailable())
      .Times(testing::AtMost(1))
      .WillRepeatedly(unregister_both_active);
  EXPECT_CALL(listener2, OnNewItemAvailable())
      .Times(testing::AtMost(1))
      .WillRepeatedly(unregister_both_active);
  {
    MoqtSubgroupItem item = MakeObjectHeader(0, 0);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
  EXPECT_EQ(calls, 1);

  // Subsequent Add() must not call the unregistered listeners.
  {
    MoqtSubgroupItem item = MakeObjectHeader(1, 0);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }

  // First listener invoked unregisters both inside OnFinAvailable().
  handle1 = subgroup.AddListener(&listener1);
  handle2 = subgroup.AddListener(&listener2);
  calls = 0;
  auto unregister_both = [&]() {
    ++calls;
    handle1 = MoqtSubgroup::ListenerHandle();
    handle2 = MoqtSubgroup::ListenerHandle();
  };
  EXPECT_CALL(listener1, OnFinAvailable())
      .Times(testing::AtMost(1))
      .WillRepeatedly(unregister_both);
  EXPECT_CALL(listener2, OnFinAvailable())
      .Times(testing::AtMost(1))
      .WillRepeatedly(unregister_both);
  {
    MoqtSubgroupItem item = MoqtSubgroupFin{};
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
  EXPECT_EQ(calls, 1);

  // First listener invoked unregisters both inside OnReset().
  handle1 = subgroup.AddListener(&listener1);
  handle2 = subgroup.AddListener(&listener2);
  calls = 0;
  EXPECT_CALL(listener1, OnReset(42))
      .Times(testing::AtMost(1))
      .WillRepeatedly(testing::WithoutArgs(unregister_both));
  EXPECT_CALL(listener2, OnReset(42))
      .Times(testing::AtMost(1))
      .WillRepeatedly(testing::WithoutArgs(unregister_both));
  subgroup.Reset(42);
  EXPECT_EQ(calls, 1);
}

TEST(MoqtSubgroupTest, SubgroupDestroyedDuringCallback) {
  quic::MockClock clock;

  // Destroy the subgroup inside OnNewItemAvailable() when Add() also has a FIN.
  {
    auto subgroup = std::make_unique<MoqtSubgroup>(
        MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)}, &clock);
    StrictMock<MockSubgroupListener> listener;
    MoqtSubgroup::ListenerHandle handle = subgroup->AddListener(&listener);
    handle.Reactivate();

    EXPECT_CALL(listener, OnNewItemAvailable()).WillOnce([&]() {
      subgroup.reset();
      return true;
    });
    std::vector<MoqtSubgroupItem> items;
    items.push_back(MakeObjectHeader(0, 0));
    items.push_back(MoqtSubgroupFin{});
    EXPECT_THAT(subgroup->Add(absl::MakeSpan(items)), IsOk());
    EXPECT_EQ(handle.Get(), nullptr);
  }

  // Destroy the subgroup inside OnFinAvailable().
  {
    auto subgroup = std::make_unique<MoqtSubgroup>(
        MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)}, &clock);
    StrictMock<MockSubgroupListener> listener;
    MoqtSubgroup::ListenerHandle handle = subgroup->AddListener(&listener);

    EXPECT_CALL(listener, OnFinAvailable()).WillOnce([&]() {
      subgroup.reset();
    });
    MoqtSubgroupItem item = MoqtSubgroupFin{};
    EXPECT_THAT(subgroup->Add(absl::MakeSpan(&item, 1)), IsOk());
    EXPECT_EQ(handle.Get(), nullptr);
  }

  // Destroy the subgroup inside OnReset().
  {
    auto subgroup = std::make_unique<MoqtSubgroup>(
        MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)}, &clock);
    StrictMock<MockSubgroupListener> listener;
    MoqtSubgroup::ListenerHandle handle = subgroup->AddListener(&listener);

    EXPECT_CALL(listener, OnReset(42)).WillOnce([&]() { subgroup.reset(); });
    subgroup->Reset(42);
    EXPECT_EQ(handle.Get(), nullptr);
  }
}

TEST(MoqtSubgroupTest, ResetPersistence) {
  quic::MockClock clock;
  MoqtSubgroup subgroup(MoqtSubgroupHeader{.index = DataStreamIndex(0, 0)},
                        &clock);

  StrictMock<MockSubgroupListener> listener;
  MoqtSubgroup::ListenerHandle handle = subgroup.AddListener(&listener);

  EXPECT_CALL(listener, OnReset(42));
  subgroup.Reset(42);
  EXPECT_THAT(subgroup.reset_error(), Optional(42u));

  // Duplicate Reset() is a no-op.
  subgroup.Reset(99);
  EXPECT_THAT(subgroup.reset_error(), Optional(42u));

  // Add() after Reset() fails.
  MoqtSubgroupItem item = MakeObjectHeader(0, 0);
  EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(MoqtSubgroupTest, ValidationErrorsLeaveSubgroupUnmodified) {
  quic::MockClock clock;
  MoqtSubgroup subgroup(
      MoqtSubgroupHeader{
          .index = DataStreamIndex(1, 2),
          .has_properties = false,
      },
      &clock);

  StrictMock<MockSubgroupListener> listener;
  MoqtSubgroup::ListenerHandle handle = subgroup.AddListener(&listener);
  handle.Reactivate();

  // Payload without pending object header.
  {
    MoqtSubgroupItem item = MakePayloadFragment("abc");
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
                StatusIs(absl::StatusCode::kFailedPrecondition));
  }

  // Properties present when !header.has_properties.
  {
    MoqtSubgroupObjectHeader header = MakeObjectHeader(0, 0);
    header.properties = ObjectProperties({{0, 1ULL}});
    MoqtSubgroupItem item = header;
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Non-normal object with non-zero payload length.
  {
    MoqtSubgroupItem item =
        MakeObjectHeader(0, 5, MoqtObjectStatus::kEndOfGroup);
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Empty payload fragment.
  {
    std::vector<MoqtSubgroupItem> items;
    items.push_back(MakeObjectHeader(0, 3));
    items.push_back(
        MoqtSubgroupObjectPayloadFragment{quiche::QuicheMemSlice()});
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(items)),
                StatusIs(absl::StatusCode::kInvalidArgument));
    // Strong error guarantee: item 0 was not committed.
    EXPECT_EQ(subgroup.GetItem(0), std::nullopt);
  }

  // Payload overflow (exceeds declared payload_length).
  {
    std::vector<MoqtSubgroupItem> items;
    items.push_back(MakeObjectHeader(0, 3));
    items.push_back(MakePayloadFragment("abcd"));
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(items)),
                StatusIs(absl::StatusCode::kInvalidArgument));
    EXPECT_EQ(subgroup.GetItem(0), std::nullopt);
  }

  // Payload underflow before next object header.
  {
    std::vector<MoqtSubgroupItem> items;
    items.push_back(MakeObjectHeader(0, 3));
    items.push_back(MakePayloadFragment("ab"));
    items.push_back(MakeObjectHeader(1, 0));
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(items)),
                StatusIs(absl::StatusCode::kInvalidArgument));
    EXPECT_EQ(subgroup.GetItem(0), std::nullopt);
  }

  // Valid object 2, followed by non-increasing object ID.
  EXPECT_CALL(listener, OnNewItemAvailable()).WillOnce(Return(true));
  {
    MoqtSubgroupItem item = MakeObjectHeader(2, 0);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
  {
    MoqtSubgroupItem item = MakeObjectHeader(2, 0);
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Object after kEndOfGroup is rejected.
  EXPECT_CALL(listener, OnNewItemAvailable()).WillOnce(Return(true));
  {
    MoqtSubgroupItem item =
        MakeObjectHeader(3, 0, MoqtObjectStatus::kEndOfGroup);
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
  {
    MoqtSubgroupItem item = MakeObjectHeader(4, 0);
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Items after FIN are rejected.
  EXPECT_CALL(listener, OnNewItemAvailable()).WillOnce(Return(true));
  EXPECT_CALL(listener, OnFinAvailable());
  {
    MoqtSubgroupItem item = MoqtSubgroupFin{};
    ASSERT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)), IsOk());
  }
  {
    MoqtSubgroupItem item = MoqtSubgroupFin{};
    EXPECT_THAT(subgroup.Add(absl::MakeSpan(&item, 1)),
                StatusIs(absl::StatusCode::kFailedPrecondition));
  }
}

}  // namespace
}  // namespace moqt::test
