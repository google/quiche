// Copyright 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <optional>
#include <string>

#include "absl/strings/string_view.h"
#include "quiche/common/platform/api/quiche_fuzztest.h"
#include "quiche/common/platform/api/quiche_test.h"
#include "quiche/common/structured_headers.h"

namespace quiche {
namespace structured_headers {
namespace {

using ::fuzztest::Arbitrary;
using ::testing::Eq;
using ::testing::Optional;

// Verifies parse-serialize round-tripping, canonical serialization idempotence,
// and strict-implies-lenient monotonicity for an RFC 8941/9651 parser pair.
template <typename ParseFn, typename SerializeFn>
void VerifyParseRoundTrip(absl::string_view input, ParseFn parse,
                          SerializeFn serialize) {
  auto verify_mode = [&](bool strict) {
    auto parsed = parse(input, strict);
    if (!parsed.has_value()) {
      return parsed;
    }
    std::optional<std::string> serialized = serialize(*parsed);
    EXPECT_TRUE(serialized.has_value())
        << "Failed to serialize parsed value (strict=" << strict << ")";
    if (serialized.has_value()) {
      auto reparsed = parse(*serialized, /*strict=*/true);
      EXPECT_THAT(reparsed, Optional(Eq(*parsed)))
          << "Round-trip parse mismatch for serialized=" << *serialized
          << " (strict=" << strict << ")";
      if (reparsed.has_value()) {
        EXPECT_THAT(serialize(*reparsed), Optional(Eq(*serialized)))
            << "Canonical serialization not idempotent (strict=" << strict
            << ")";
      }
    }
    return parsed;
  };

  auto lenient_result = verify_mode(/*strict=*/false);
  auto strict_result = verify_mode(/*strict=*/true);

  // Strict parsing must accept a subset of lenient parsing and produce equal
  // values.
  if (strict_result.has_value()) {
    EXPECT_THAT(lenient_result, Optional(Eq(*strict_result)));
  }
}

void ParseBareItemRoundTrips(absl::string_view input) {
  VerifyParseRoundTrip(
      input,
      [](absl::string_view str, bool strict) {
        return ParseBareItem(str, strict);
      },
      [](const Item& item) { return SerializeItem(item); });

  for (bool strict : {false, true}) {
    if (std::optional<Item> bare = ParseBareItem(input, strict);
        bare.has_value()) {
      EXPECT_THAT(ParseItem(input, strict),
                  Optional(Eq(ParameterizedItem(*bare))));
    }
  }
}
FUZZ_TEST(StructuredHeadersFuzzer, ParseBareItemRoundTrips)
    .WithDomains(Arbitrary<std::string>())
    .WithSeeds({"",
                "0",
                "999999999999999",
                "-999999999999999",
                "1000000000000000",
                "0.0",
                "-0.0",
                "0.000",
                "-0.000",
                "1.",
                "-1.",
                "999999999999.999",
                "-999999999999.999",
                "0.5015",
                "?0",
                "?1",
                "\"\"",
                "\"hello \\\"world\\\\\\\"\"",
                "foo",
                "*bar/baz:1",
                "::",
                ":YQ==:",
                ":YQ=:",
                ":YQ=.:",
                ":    :",
                "  42  "});

void ParseItemRoundTrips(absl::string_view input) {
  VerifyParseRoundTrip(
      input,
      [](absl::string_view str, bool strict) { return ParseItem(str, strict); },
      [](const ParameterizedItem& item) { return SerializeItem(item); });

  for (bool strict : {false, true}) {
    if (std::optional<ParameterizedItem> item = ParseItem(input, strict);
        item.has_value() && item->params.empty()) {
      EXPECT_THAT(ParseBareItem(input, strict), Optional(Eq(item->item)));
    }
  }
}
FUZZ_TEST(StructuredHeadersFuzzer, ParseItemRoundTrips)
    .WithDomains(Arbitrary<std::string>())
    .WithSeeds({"1;a=1;b=?0;c", "foo;a=1;a=2", "1.;p=:YQ=:", "\"str\";*k=1.5",
                "-0.0;k=-0.0"});

void ParseListRoundTrips(absl::string_view input) {
  VerifyParseRoundTrip(
      input,
      [](absl::string_view str, bool strict) { return ParseList(str, strict); },
      [](const List& list) { return SerializeList(list); });
}
FUZZ_TEST(StructuredHeadersFuzzer, ParseListRoundTrips)
    .WithDomains(Arbitrary<std::string>())
    .WithSeeds({"", "1, 2, 3", "(), (1 2);a=b, foo;bar=?0",
                "(\"a\" :YQ==:);x, 1.0, ?1", "1., :YQ=:"});

void ParseDictionaryRoundTrips(absl::string_view input) {
  VerifyParseRoundTrip(
      input,
      [](absl::string_view str, bool strict) {
        return ParseDictionary(str, strict);
      },
      [](const Dictionary& dict) { return SerializeDictionary(dict); });
}
FUZZ_TEST(StructuredHeadersFuzzer, ParseDictionaryRoundTrips)
    .WithDomains(Arbitrary<std::string>())
    .WithSeeds({"", "a=1, b=?0, c, d=(1 2);p=3", "a=1, a=2",
                "*k=\"v\";p1=1;p1=2, flag;x", "d=1., b=:YQ=:"});

// Draft 09 formats have no serializer; verify crash-freedom.
void CanParseDraft09WithoutCrashing(absl::string_view input) {
  ParseListOfLists(input);
  ParseParameterisedList(input);
}
FUZZ_TEST(StructuredHeadersFuzzer, CanParseDraft09WithoutCrashing)
    .WithDomains(Arbitrary<std::string>())
    .WithSeeds({"", "\"foo\";\"bar\", \"baz\"", "abc_123;a=1;b=2, ghi;q=\"9\"",
                "*aGVsbG8=*", "9223372036854775807"});

}  // namespace
}  // namespace structured_headers
}  // namespace quiche
