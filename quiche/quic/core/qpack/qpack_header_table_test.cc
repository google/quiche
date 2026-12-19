// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/qpack/qpack_header_table.h"

#include <memory>
#include <tuple>
#include <utility>

#include "absl/base/macros.h"
#include "absl/strings/string_view.h"
#include "quiche/http2/hpack/hpack_entry.h"
#include "quiche/quic/core/qpack/qpack_static_table.h"
#include "quiche/quic/platform/api/quic_flags.h"
#include "quiche/quic/platform/api/quic_test.h"

namespace quic {
namespace test {
namespace {

using ::testing::_;
using ::testing::FieldsAre;
using ::testing::Mock;
using ::testing::StrictMock;

constexpr uint64_t kMaximumDynamicTableCapacityForTesting = 1024 * 1024;
// Values for `is_static` argument.
constexpr bool kStaticEntry = true;
constexpr bool kDynamicEntry = false;

template <typename T>
class QpackHeaderTableTest : public QuicTest {
 protected:
  ~QpackHeaderTableTest() override = default;

  void SetUp() override {
    ASSERT_TRUE(table_.SetMaximumDynamicTableCapacity(
        kMaximumDynamicTableCapacityForTesting));
    ASSERT_TRUE(
        table_.SetDynamicTableCapacity(kMaximumDynamicTableCapacityForTesting));
  }

  bool EntryFitsDynamicTableCapacity(absl::string_view name,
                                     absl::string_view value) const {
    return table_.EntryFitsDynamicTableCapacity(name, value);
  }

  void InsertEntry(absl::string_view name, absl::string_view value) {
    table_.InsertEntry(name, value);
  }

  bool SetDynamicTableCapacity(uint64_t capacity) {
    return table_.SetDynamicTableCapacity(capacity);
  }

  uint64_t max_entries() const { return table_.max_entries(); }
  uint64_t inserted_entry_count() const {
    return table_.inserted_entry_count();
  }
  uint64_t dropped_entry_count() const { return table_.dropped_entry_count(); }

  T table_;
};

using MyTypes =
    ::testing::Types<QpackEncoderHeaderTable, QpackDecoderHeaderTable>;
TYPED_TEST_SUITE(QpackHeaderTableTest, MyTypes);

// MaxEntries is determined by maximum dynamic table capacity,
// which is set at construction time.
TYPED_TEST(QpackHeaderTableTest, MaxEntries) {
  TypeParam table1;
  table1.SetMaximumDynamicTableCapacity(1024);
  EXPECT_EQ(32u, table1.max_entries());

  TypeParam table2;
  table2.SetMaximumDynamicTableCapacity(500);
  EXPECT_EQ(15u, table2.max_entries());
}

TYPED_TEST(QpackHeaderTableTest, SetDynamicTableCapacity) {
  // Dynamic table capacity does not affect MaxEntries.
  EXPECT_TRUE(this->SetDynamicTableCapacity(1024));
  EXPECT_EQ(32u * 1024, this->max_entries());

  EXPECT_TRUE(this->SetDynamicTableCapacity(500));
  EXPECT_EQ(32u * 1024, this->max_entries());

  // Dynamic table capacity cannot exceed maximum dynamic table capacity.
  EXPECT_FALSE(this->SetDynamicTableCapacity(
      2 * kMaximumDynamicTableCapacityForTesting));
}

TYPED_TEST(QpackHeaderTableTest, EntryFitsDynamicTableCapacity) {
  EXPECT_TRUE(this->SetDynamicTableCapacity(39));

  EXPECT_TRUE(this->EntryFitsDynamicTableCapacity("foo", "bar"));
  EXPECT_TRUE(this->EntryFitsDynamicTableCapacity("foo", "bar2"));
  EXPECT_FALSE(this->EntryFitsDynamicTableCapacity("foo", "bar12"));
}

class QpackEncoderHeaderTableTest
    : public QpackHeaderTableTest<QpackEncoderHeaderTable> {
 protected:
  // Redefine MatchType with values identical to
  // QpackEncoderHeaderTable::MatchType for brevity.
  // (Using declarations cannot be used with enum class until C++20.)
  enum MatchType { kNameAndValue, kName, kNoMatch };

  ~QpackEncoderHeaderTableTest() override = default;

  std::tuple<MatchType, bool, uint64_t> FindHeaderField(
      absl::string_view name, absl::string_view value) const {
    QpackEncoderHeaderTable::MatchResult match_result =
        table_.FindHeaderField(name, value);

    return {static_cast<MatchType>(match_result.match_type),
            match_result.is_static, match_result.index};
  }

  std::tuple<MatchType, bool, uint64_t> FindHeaderName(
      absl::string_view name) const {
    QpackEncoderHeaderTable::MatchResult match_result =
        table_.FindHeaderName(name);

    return {static_cast<MatchType>(match_result.match_type),
            match_result.is_static, match_result.index};
  }

  uint64_t MaxInsertSizeWithoutEvictingGivenEntry(uint64_t index) const {
    return table_.MaxInsertSizeWithoutEvictingGivenEntry(index);
  }

  uint64_t draining_index(float draining_fraction) const {
    return table_.draining_index(draining_fraction);
  }
};

TEST_F(QpackEncoderHeaderTableTest, FindStaticHeaderField) {
  // A header name that has multiple entries with different values.
  EXPECT_THAT(FindHeaderField(":method", "GET"),
              FieldsAre(kNameAndValue, kStaticEntry, 17u));

  EXPECT_THAT(FindHeaderField(":method", "POST"),
              FieldsAre(kNameAndValue, kStaticEntry, 20u));

  // ":method: TRACE" does not exist in the static table.
  // Both following calls return the lowest index with key ":method".
  EXPECT_THAT(FindHeaderField(":method", "TRACE"),
              FieldsAre(kName, kStaticEntry, 15u));

  EXPECT_THAT(FindHeaderName(":method"), FieldsAre(kName, kStaticEntry, 15u));

  // A header name that has a single entry with non-empty value.
  EXPECT_THAT(FindHeaderField("accept-encoding", "gzip, deflate, br"),
              FieldsAre(kNameAndValue, kStaticEntry, 31u));

  EXPECT_THAT(FindHeaderField("accept-encoding", "compress"),
              FieldsAre(kName, kStaticEntry, 31u));

  EXPECT_THAT(FindHeaderField("accept-encoding", ""),
              FieldsAre(kName, kStaticEntry, 31u));

  EXPECT_THAT(FindHeaderName("accept-encoding"),
              FieldsAre(kName, kStaticEntry, 31u));

  // A header name that has a single entry with empty value.
  EXPECT_THAT(FindHeaderField("location", ""),
              FieldsAre(kNameAndValue, kStaticEntry, 12u));

  EXPECT_THAT(FindHeaderField("location", "foo"),
              FieldsAre(kName, kStaticEntry, 12u));

  EXPECT_THAT(FindHeaderName("location"), FieldsAre(kName, kStaticEntry, 12u));

  // No matching header name.
  EXPECT_THAT(FindHeaderField("foo", ""), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderField("foo", "bar"), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderName("foo"), FieldsAre(kNoMatch, _, _));
}

TEST_F(QpackEncoderHeaderTableTest, FindDynamicHeaderField) {
  // Dynamic table is initially entry.
  EXPECT_THAT(FindHeaderField("foo", "bar"), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderField("foo", "baz"), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderName("foo"), FieldsAre(kNoMatch, _, _));

  // Insert one entry.
  InsertEntry("foo", "bar");

  // Match name and value.
  EXPECT_THAT(FindHeaderField("foo", "bar"),
              FieldsAre(kNameAndValue, kDynamicEntry, 0u));

  // Match name only.
  EXPECT_THAT(FindHeaderField("foo", "baz"),
              FieldsAre(kName, kDynamicEntry, 0u));
  EXPECT_THAT(FindHeaderName("foo"), FieldsAre(kName, kDynamicEntry, 0u));

  // Insert an identical entry.  FindHeaderField() should return the index of
  // the most recently inserted matching entry.
  InsertEntry("foo", "bar");

  // Match name and value.
  EXPECT_THAT(FindHeaderField("foo", "bar"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));

  // Match name only.
  EXPECT_THAT(FindHeaderField("foo", "baz"),
              FieldsAre(kName, kDynamicEntry, 1u));
  EXPECT_THAT(FindHeaderName("foo"), FieldsAre(kName, kDynamicEntry, 1u));
}

TEST_F(QpackEncoderHeaderTableTest, FindHeaderFieldPrefersStaticTable) {
  // Insert an entry to the dynamic table that exists in the static table.
  InsertEntry(":method", "GET");

  // FindHeaderField() prefers static table if both tables have name-and-value
  // match.
  EXPECT_THAT(FindHeaderField(":method", "GET"),
              FieldsAre(kNameAndValue, kStaticEntry, 17u));

  // FindHeaderField() prefers static table if both tables have name match but
  // no value match, and prefers the first entry with matching name.
  EXPECT_THAT(FindHeaderField(":method", "TRACE"),
              FieldsAre(kName, kStaticEntry, 15u));

  // FindHeaderName() prefers static table if both tables have a match, and
  // prefers the first entry with matching name.
  EXPECT_THAT(FindHeaderName(":method"), FieldsAre(kName, kStaticEntry, 15u));

  // Add new entry to the dynamic table.
  InsertEntry(":method", "TRACE");

  // FindHeaderField prefers name-and-value match in dynamic table over name
  // only match in static table.
  EXPECT_THAT(FindHeaderField(":method", "TRACE"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));
}

TEST_F(QpackEncoderHeaderTableTest, EvictByInsertion) {
  EXPECT_TRUE(SetDynamicTableCapacity(40));

  // Entry size is 3 + 3 + 32 = 38.
  InsertEntry("foo", "bar");
  EXPECT_EQ(1u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "bar"),
              FieldsAre(kNameAndValue, kDynamicEntry, 0u));

  // Inserting second entry evicts the first one.
  InsertEntry("baz", "qux");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "bar"), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderField("baz", "qux"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));
}

TEST_F(QpackEncoderHeaderTableTest, EvictByUpdateTableSize) {
  // Entry size is 3 + 3 + 32 = 38.
  InsertEntry("foo", "bar");
  InsertEntry("baz", "qux");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "bar"),
              FieldsAre(kNameAndValue, kDynamicEntry, 0u));
  EXPECT_THAT(FindHeaderField("baz", "qux"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));

  EXPECT_TRUE(SetDynamicTableCapacity(40));
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "bar"), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderField("baz", "qux"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));

  EXPECT_TRUE(SetDynamicTableCapacity(20));
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(2u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "bar"), FieldsAre(kNoMatch, _, _));
  EXPECT_THAT(FindHeaderField("baz", "qux"), FieldsAre(kNoMatch, _, _));
}

TEST_F(QpackEncoderHeaderTableTest, EvictOldestOfIdentical) {
  EXPECT_TRUE(SetDynamicTableCapacity(80));

  // Entry size is 3 + 3 + 32 = 38.
  // Insert same entry twice.
  InsertEntry("foo", "bar");
  InsertEntry("foo", "bar");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  // Find most recently inserted entry.
  EXPECT_THAT(FindHeaderField("foo", "bar"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));

  // Inserting third entry evicts the first one, not the second.
  InsertEntry("baz", "qux");
  EXPECT_EQ(3u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "bar"),
              FieldsAre(kNameAndValue, kDynamicEntry, 1u));
  EXPECT_THAT(FindHeaderField("baz", "qux"),
              FieldsAre(kNameAndValue, kDynamicEntry, 2u));
}

TEST_F(QpackEncoderHeaderTableTest, EvictOldestOfSameName) {
  EXPECT_TRUE(SetDynamicTableCapacity(80));

  // Entry size is 3 + 3 + 32 = 38.
  // Insert two entries with same name but different values.
  InsertEntry("foo", "bar");
  InsertEntry("foo", "baz");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  // Find most recently inserted entry with matching name.
  EXPECT_THAT(FindHeaderField("foo", "foo"),
              FieldsAre(kName, kDynamicEntry, 1u));

  // Inserting third entry evicts the first one, not the second.
  InsertEntry("baz", "qux");
  EXPECT_EQ(3u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  EXPECT_THAT(FindHeaderField("foo", "foo"),
              FieldsAre(kName, kDynamicEntry, 1u));
  EXPECT_THAT(FindHeaderField("baz", "qux"),
              FieldsAre(kNameAndValue, kDynamicEntry, 2u));
}

// Returns the size of the largest entry that could be inserted into the
// dynamic table without evicting entry |index|.
TEST_F(QpackEncoderHeaderTableTest, MaxInsertSizeWithoutEvictingGivenEntry) {
  const uint64_t dynamic_table_capacity = 100;
  EXPECT_TRUE(SetDynamicTableCapacity(dynamic_table_capacity));

  // Empty table can take an entry up to its capacity.
  EXPECT_EQ(dynamic_table_capacity, MaxInsertSizeWithoutEvictingGivenEntry(0));

  const uint64_t entry_size1 = QpackEntry::Size("foo", "bar");
  InsertEntry("foo", "bar");
  EXPECT_EQ(dynamic_table_capacity - entry_size1,
            MaxInsertSizeWithoutEvictingGivenEntry(0));
  // Table can take an entry up to its capacity if all entries are allowed to be
  // evicted.
  EXPECT_EQ(dynamic_table_capacity, MaxInsertSizeWithoutEvictingGivenEntry(1));

  const uint64_t entry_size2 = QpackEntry::Size("baz", "foobar");
  InsertEntry("baz", "foobar");
  // Table can take an entry up to its capacity if all entries are allowed to be
  // evicted.
  EXPECT_EQ(dynamic_table_capacity, MaxInsertSizeWithoutEvictingGivenEntry(2));
  // Second entry must stay.
  EXPECT_EQ(dynamic_table_capacity - entry_size2,
            MaxInsertSizeWithoutEvictingGivenEntry(1));
  // First and second entry must stay.
  EXPECT_EQ(dynamic_table_capacity - entry_size2 - entry_size1,
            MaxInsertSizeWithoutEvictingGivenEntry(0));

  // Third entry evicts first one.
  const uint64_t entry_size3 = QpackEntry::Size("last", "entry");
  InsertEntry("last", "entry");
  EXPECT_EQ(1u, dropped_entry_count());
  // Table can take an entry up to its capacity if all entries are allowed to be
  // evicted.
  EXPECT_EQ(dynamic_table_capacity, MaxInsertSizeWithoutEvictingGivenEntry(3));
  // Third entry must stay.
  EXPECT_EQ(dynamic_table_capacity - entry_size3,
            MaxInsertSizeWithoutEvictingGivenEntry(2));
  // Second and third entry must stay.
  EXPECT_EQ(dynamic_table_capacity - entry_size3 - entry_size2,
            MaxInsertSizeWithoutEvictingGivenEntry(1));
}

TEST_F(QpackEncoderHeaderTableTest, DrainingIndex) {
  EXPECT_TRUE(SetDynamicTableCapacity(4 * QpackEntry::Size("foo", "bar")));

  // Empty table: no draining entry.
  EXPECT_EQ(0u, draining_index(0.0));
  EXPECT_EQ(0u, draining_index(1.0));

  // Table with one entry.
  InsertEntry("foo", "bar");
  // Any entry can be referenced if none of the table is draining.
  EXPECT_EQ(0u, draining_index(0.0));
  // No entry can be referenced if all of the table is draining.
  EXPECT_EQ(1u, draining_index(1.0));

  // Table with two entries is at half capacity.
  InsertEntry("foo", "bar");
  // Any entry can be referenced if at most half of the table is draining,
  // because current entries only take up half of total capacity.
  EXPECT_EQ(0u, draining_index(0.0));
  EXPECT_EQ(0u, draining_index(0.5));
  // No entry can be referenced if all of the table is draining.
  EXPECT_EQ(2u, draining_index(1.0));

  // Table with four entries is full.
  InsertEntry("foo", "bar");
  InsertEntry("foo", "bar");
  // Any entry can be referenced if none of the table is draining.
  EXPECT_EQ(0u, draining_index(0.0));
  // In a full table with identically sized entries, |draining_fraction| of all
  // entries are draining.
  EXPECT_EQ(2u, draining_index(0.5));
  // No entry can be referenced if all of the table is draining.
  EXPECT_EQ(4u, draining_index(1.0));
}

TEST_F(QpackEncoderHeaderTableTest, CompactEntryLayoutAndEmptyStrings) {
  QpackDynamicEntry::Ptr empty = QpackDynamicEntry::Create("", "", 42);
  EXPECT_EQ(empty->name(), "");
  EXPECT_EQ(empty->value(), "");
  EXPECT_EQ(empty->index(), 42u);
  EXPECT_EQ(empty->Size(), kQpackEntrySizeOverhead);
  EXPECT_EQ(empty->AllocatedSize(), sizeof(QpackDynamicEntry));

  constexpr absl::string_view kName = "content-type";
  constexpr absl::string_view kValue = "text/html";
  QpackDynamicEntry::Ptr normal = QpackDynamicEntry::Create(kName, kValue, 7);
  EXPECT_EQ(normal->name(), kName);
  EXPECT_EQ(normal->value(), kValue);
  EXPECT_EQ(normal->index(), 7u);
  EXPECT_EQ(normal->Size(), QpackEntry::Size(kName, kValue));
  EXPECT_EQ(normal->AllocatedSize(),
            sizeof(QpackDynamicEntry) + kName.size() + kValue.size());
}

TEST_F(QpackEncoderHeaderTableTest, CompactAndLegacyDifferentialParity) {
  SetQuicReloadableFlag(quic_compact_qpack_encoder_header_table, false);
  QpackEncoderHeaderTable legacy;
  SetQuicReloadableFlag(quic_compact_qpack_encoder_header_table, true);
  QpackEncoderHeaderTable compact;

  constexpr uint64_t kCap = 512;
  ASSERT_TRUE(legacy.SetMaximumDynamicTableCapacity(kCap));
  ASSERT_TRUE(compact.SetMaximumDynamicTableCapacity(kCap));
  ASSERT_TRUE(legacy.SetDynamicTableCapacity(kCap));
  ASSERT_TRUE(compact.SetDynamicTableCapacity(kCap));

  const std::pair<absl::string_view, absl::string_view> kInputs[] = {
      {"", ""},
      {"x-empty-val", ""},
      {"", "empty-name"},
      {"foo", "bar"},
      {"foo", "bar"},
      {"foo", "baz"},
      {":method", "GET"},
      {":method", "TRACE"},
      {"x-long-header-name-exceeding-sso",
       "a-very-long-header-value-that-definitely-exceeds-sso-threshold-123456"},
      {"cache-control", "public, max-age=3600"},
      {"set-cookie", "session=abc123; Path=/; Secure; HttpOnly"},
      {"foo", "bar"},
      {"x-custom-1", "val1"},
      {"x-custom-2", "val2"},
      {"x-custom-3", "val3"},
      {"cache-control", "no-store"},
  };

  auto check_parity = [&]() {
    EXPECT_EQ(compact.dynamic_table_size(), legacy.dynamic_table_size());
    EXPECT_EQ(compact.dynamic_table_capacity(),
              legacy.dynamic_table_capacity());
    EXPECT_EQ(compact.inserted_entry_count(), legacy.inserted_entry_count());
    EXPECT_EQ(compact.dropped_entry_count(), legacy.dropped_entry_count());
    for (float frac : {0.0f, 0.25f, 0.5f, 0.75f, 1.0f}) {
      EXPECT_EQ(compact.draining_index(frac), legacy.draining_index(frac));
    }
    for (uint64_t idx = legacy.dropped_entry_count();
         idx <= legacy.inserted_entry_count() + 1; ++idx) {
      EXPECT_EQ(compact.MaxInsertSizeWithoutEvictingGivenEntry(idx),
                legacy.MaxInsertSizeWithoutEvictingGivenEntry(idx));
    }
    for (const auto& [n, v] : kInputs) {
      QpackEncoderHeaderTable::MatchResult lm = legacy.FindHeaderField(n, v);
      QpackEncoderHeaderTable::MatchResult cm = compact.FindHeaderField(n, v);
      EXPECT_EQ(cm.match_type, lm.match_type);
      if (lm.match_type != QpackEncoderHeaderTable::MatchType::kNoMatch) {
        EXPECT_EQ(cm.is_static, lm.is_static);
        EXPECT_EQ(cm.index, lm.index);
      }
      QpackEncoderHeaderTable::MatchResult lnm = legacy.FindHeaderName(n);
      QpackEncoderHeaderTable::MatchResult cnm = compact.FindHeaderName(n);
      EXPECT_EQ(cnm.match_type, lnm.match_type);
      if (lnm.match_type != QpackEncoderHeaderTable::MatchType::kNoMatch) {
        EXPECT_EQ(cnm.is_static, lnm.is_static);
        EXPECT_EQ(cnm.index, lnm.index);
      }
    }
  };

  // Run multiple rounds forcing full wraparound and duplicate evictions.
  for (int round = 0; round < 4; ++round) {
    for (const auto& [n, v] : kInputs) {
      uint64_t lidx = legacy.InsertEntry(n, v);
      uint64_t cidx = compact.InsertEntry(n, v);
      EXPECT_EQ(cidx, lidx);
      check_parity();
    }
  }

  // Shrink capacity down to half, then to 0, verifying empty cleanup.
  EXPECT_TRUE(legacy.SetDynamicTableCapacity(200));
  EXPECT_TRUE(compact.SetDynamicTableCapacity(200));
  check_parity();

  EXPECT_TRUE(legacy.SetDynamicTableCapacity(0));
  EXPECT_TRUE(compact.SetDynamicTableCapacity(0));
  check_parity();

  // Re-expand and insert again after emptying.
  EXPECT_TRUE(legacy.SetDynamicTableCapacity(kCap));
  EXPECT_TRUE(compact.SetDynamicTableCapacity(kCap));
  const uint64_t legacy_reinsert_index =
      legacy.InsertEntry("after-empty", "works");
  const uint64_t compact_reinsert_index =
      compact.InsertEntry("after-empty", "works");
  EXPECT_EQ(compact_reinsert_index, legacy_reinsert_index);
  check_parity();

  QpackEncoderHeaderTable::MatchResult legacy_field_match =
      legacy.FindHeaderField("after-empty", "works");
  QpackEncoderHeaderTable::MatchResult compact_field_match =
      compact.FindHeaderField("after-empty", "works");
  EXPECT_EQ(legacy_field_match.match_type,
            QpackEncoderHeaderTable::MatchType::kNameAndValue);
  EXPECT_EQ(compact_field_match.match_type, legacy_field_match.match_type);
  EXPECT_FALSE(legacy_field_match.is_static);
  EXPECT_EQ(compact_field_match.is_static, legacy_field_match.is_static);
  EXPECT_EQ(legacy_field_match.index, legacy_reinsert_index);
  EXPECT_EQ(compact_field_match.index, legacy_field_match.index);

  QpackEncoderHeaderTable::MatchResult legacy_name_match =
      legacy.FindHeaderName("after-empty");
  QpackEncoderHeaderTable::MatchResult compact_name_match =
      compact.FindHeaderName("after-empty");
  EXPECT_EQ(legacy_name_match.match_type,
            QpackEncoderHeaderTable::MatchType::kName);
  EXPECT_EQ(compact_name_match.match_type, legacy_name_match.match_type);
  EXPECT_FALSE(legacy_name_match.is_static);
  EXPECT_EQ(compact_name_match.is_static, legacy_name_match.is_static);
  EXPECT_EQ(legacy_name_match.index, legacy_reinsert_index);
  EXPECT_EQ(compact_name_match.index, legacy_name_match.index);
}

class MockObserver : public QpackDecoderHeaderTable::Observer {
 public:
  ~MockObserver() override = default;

  MOCK_METHOD(void, OnInsertCountReachedThreshold, (), (override));
  MOCK_METHOD(void, Cancel, (), (override));
};

class QpackDecoderHeaderTableTest
    : public QpackHeaderTableTest<QpackDecoderHeaderTable> {
 protected:
  ~QpackDecoderHeaderTableTest() override = default;

  void ExpectEntryAtIndex(bool is_static, uint64_t index,
                          absl::string_view expected_name,
                          absl::string_view expected_value) const {
    const auto* entry = table_.LookupEntry(is_static, index);
    ASSERT_TRUE(entry);
    EXPECT_EQ(expected_name, entry->name());
    EXPECT_EQ(expected_value, entry->value());
  }

  void ExpectNoEntryAtIndex(bool is_static, uint64_t index) const {
    EXPECT_FALSE(table_.LookupEntry(is_static, index));
  }

  void RegisterObserver(uint64_t required_insert_count,
                        QpackDecoderHeaderTable::Observer* observer) {
    table_.RegisterObserver(required_insert_count, observer);
  }

  void UnregisterObserver(uint64_t required_insert_count,
                          QpackDecoderHeaderTable::Observer* observer) {
    table_.UnregisterObserver(required_insert_count, observer);
  }
};

TEST_F(QpackDecoderHeaderTableTest, LookupStaticEntry) {
  ExpectEntryAtIndex(kStaticEntry, 0, ":authority", "");

  ExpectEntryAtIndex(kStaticEntry, 1, ":path", "/");

  // 98 is the last entry.
  ExpectEntryAtIndex(kStaticEntry, 98, "x-frame-options", "sameorigin");

  ASSERT_EQ(99u, QpackStaticTableVector().size());
  ExpectNoEntryAtIndex(kStaticEntry, 99);
}

TEST_F(QpackDecoderHeaderTableTest, InsertAndLookupDynamicEntry) {
  // Dynamic table is initially entry.
  ExpectNoEntryAtIndex(kDynamicEntry, 0);
  ExpectNoEntryAtIndex(kDynamicEntry, 1);
  ExpectNoEntryAtIndex(kDynamicEntry, 2);
  ExpectNoEntryAtIndex(kDynamicEntry, 3);

  // Insert one entry.
  InsertEntry("foo", "bar");

  ExpectEntryAtIndex(kDynamicEntry, 0, "foo", "bar");

  ExpectNoEntryAtIndex(kDynamicEntry, 1);
  ExpectNoEntryAtIndex(kDynamicEntry, 2);
  ExpectNoEntryAtIndex(kDynamicEntry, 3);

  // Insert a different entry.
  InsertEntry("baz", "bing");

  ExpectEntryAtIndex(kDynamicEntry, 0, "foo", "bar");

  ExpectEntryAtIndex(kDynamicEntry, 1, "baz", "bing");

  ExpectNoEntryAtIndex(kDynamicEntry, 2);
  ExpectNoEntryAtIndex(kDynamicEntry, 3);

  // Insert an entry identical to the most recently inserted one.
  InsertEntry("baz", "bing");

  ExpectEntryAtIndex(kDynamicEntry, 0, "foo", "bar");

  ExpectEntryAtIndex(kDynamicEntry, 1, "baz", "bing");

  ExpectEntryAtIndex(kDynamicEntry, 2, "baz", "bing");

  ExpectNoEntryAtIndex(kDynamicEntry, 3);
}

TEST_F(QpackDecoderHeaderTableTest, EvictByInsertion) {
  EXPECT_TRUE(SetDynamicTableCapacity(40));

  // Entry size is 3 + 3 + 32 = 38.
  InsertEntry("foo", "bar");
  EXPECT_EQ(1u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  ExpectEntryAtIndex(kDynamicEntry, 0u, "foo", "bar");

  // Inserting second entry evicts the first one.
  InsertEntry("baz", "qux");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  ExpectNoEntryAtIndex(kDynamicEntry, 0u);
  ExpectEntryAtIndex(kDynamicEntry, 1u, "baz", "qux");
}

TEST_F(QpackDecoderHeaderTableTest, EvictByUpdateTableSize) {
  ExpectNoEntryAtIndex(kDynamicEntry, 0u);
  ExpectNoEntryAtIndex(kDynamicEntry, 1u);

  // Entry size is 3 + 3 + 32 = 38.
  InsertEntry("foo", "bar");
  InsertEntry("baz", "qux");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  ExpectEntryAtIndex(kDynamicEntry, 0u, "foo", "bar");
  ExpectEntryAtIndex(kDynamicEntry, 1u, "baz", "qux");

  EXPECT_TRUE(SetDynamicTableCapacity(40));
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  ExpectNoEntryAtIndex(kDynamicEntry, 0u);
  ExpectEntryAtIndex(kDynamicEntry, 1u, "baz", "qux");

  EXPECT_TRUE(SetDynamicTableCapacity(20));
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(2u, dropped_entry_count());

  ExpectNoEntryAtIndex(kDynamicEntry, 0u);
  ExpectNoEntryAtIndex(kDynamicEntry, 1u);
}

TEST_F(QpackDecoderHeaderTableTest, EvictOldestOfIdentical) {
  EXPECT_TRUE(SetDynamicTableCapacity(80));

  // Entry size is 3 + 3 + 32 = 38.
  // Insert same entry twice.
  InsertEntry("foo", "bar");
  InsertEntry("foo", "bar");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  ExpectEntryAtIndex(kDynamicEntry, 0u, "foo", "bar");
  ExpectEntryAtIndex(kDynamicEntry, 1u, "foo", "bar");
  ExpectNoEntryAtIndex(kDynamicEntry, 2u);

  // Inserting third entry evicts the first one, not the second.
  InsertEntry("baz", "qux");
  EXPECT_EQ(3u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  ExpectNoEntryAtIndex(kDynamicEntry, 0u);
  ExpectEntryAtIndex(kDynamicEntry, 1u, "foo", "bar");
  ExpectEntryAtIndex(kDynamicEntry, 2u, "baz", "qux");
}

TEST_F(QpackDecoderHeaderTableTest, EvictOldestOfSameName) {
  EXPECT_TRUE(SetDynamicTableCapacity(80));

  // Entry size is 3 + 3 + 32 = 38.
  // Insert two entries with same name but different values.
  InsertEntry("foo", "bar");
  InsertEntry("foo", "baz");
  EXPECT_EQ(2u, inserted_entry_count());
  EXPECT_EQ(0u, dropped_entry_count());

  ExpectEntryAtIndex(kDynamicEntry, 0u, "foo", "bar");
  ExpectEntryAtIndex(kDynamicEntry, 1u, "foo", "baz");
  ExpectNoEntryAtIndex(kDynamicEntry, 2u);

  // Inserting third entry evicts the first one, not the second.
  InsertEntry("baz", "qux");
  EXPECT_EQ(3u, inserted_entry_count());
  EXPECT_EQ(1u, dropped_entry_count());

  ExpectNoEntryAtIndex(kDynamicEntry, 0u);
  ExpectEntryAtIndex(kDynamicEntry, 1u, "foo", "baz");
  ExpectEntryAtIndex(kDynamicEntry, 2u, "baz", "qux");
}

TEST_F(QpackDecoderHeaderTableTest, RegisterObserver) {
  StrictMock<MockObserver> observer1;
  RegisterObserver(1, &observer1);
  EXPECT_CALL(observer1, OnInsertCountReachedThreshold);
  InsertEntry("foo", "bar");
  EXPECT_EQ(1u, inserted_entry_count());
  Mock::VerifyAndClearExpectations(&observer1);

  // Registration order does not matter.
  StrictMock<MockObserver> observer2;
  StrictMock<MockObserver> observer3;
  RegisterObserver(3, &observer3);
  RegisterObserver(2, &observer2);

  EXPECT_CALL(observer2, OnInsertCountReachedThreshold);
  InsertEntry("foo", "bar");
  EXPECT_EQ(2u, inserted_entry_count());
  Mock::VerifyAndClearExpectations(&observer3);

  EXPECT_CALL(observer3, OnInsertCountReachedThreshold);
  InsertEntry("foo", "bar");
  EXPECT_EQ(3u, inserted_entry_count());
  Mock::VerifyAndClearExpectations(&observer2);

  // Multiple observers with identical |required_insert_count| should all be
  // notified.
  StrictMock<MockObserver> observer4;
  StrictMock<MockObserver> observer5;
  RegisterObserver(4, &observer4);
  RegisterObserver(4, &observer5);

  EXPECT_CALL(observer4, OnInsertCountReachedThreshold);
  EXPECT_CALL(observer5, OnInsertCountReachedThreshold);
  InsertEntry("foo", "bar");
  EXPECT_EQ(4u, inserted_entry_count());
  Mock::VerifyAndClearExpectations(&observer4);
  Mock::VerifyAndClearExpectations(&observer5);
}

TEST_F(QpackDecoderHeaderTableTest, UnregisterObserver) {
  StrictMock<MockObserver> observer1;
  StrictMock<MockObserver> observer2;
  StrictMock<MockObserver> observer3;
  StrictMock<MockObserver> observer4;
  RegisterObserver(1, &observer1);
  RegisterObserver(2, &observer2);
  RegisterObserver(2, &observer3);
  RegisterObserver(3, &observer4);

  UnregisterObserver(2, &observer3);

  EXPECT_CALL(observer1, OnInsertCountReachedThreshold);
  EXPECT_CALL(observer2, OnInsertCountReachedThreshold);
  EXPECT_CALL(observer4, OnInsertCountReachedThreshold);
  InsertEntry("foo", "bar");
  InsertEntry("foo", "bar");
  InsertEntry("foo", "bar");
  EXPECT_EQ(3u, inserted_entry_count());
}

TEST_F(QpackDecoderHeaderTableTest, Cancel) {
  StrictMock<MockObserver> observer;
  auto table = std::make_unique<QpackDecoderHeaderTable>();
  table->RegisterObserver(1, &observer);

  EXPECT_CALL(observer, Cancel);
  table.reset();
}

}  // namespace
}  // namespace test
}  // namespace quic
