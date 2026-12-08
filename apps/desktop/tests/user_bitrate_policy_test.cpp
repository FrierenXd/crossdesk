#include <cstdlib>
#include <iostream>

#include "user_bitrate_policy.h"

namespace {

using namespace crossdesk::account;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond << "\n"; \
      std::exit(1);                                                          \
    }                                                                        \
  } while (false)

void TestNormalize() {
  CHECK(NormalizeUserMaxBitrateBps(0) == kDefaultUserMaxBitrateBps);
  CHECK(NormalizeUserMaxBitrateBps(-5000000) == kDefaultUserMaxBitrateBps);
  CHECK(NormalizeUserMaxBitrateBps(100000) == kMinUserMaxBitrateBps);
  CHECK(NormalizeUserMaxBitrateBps(12'000'000) == 12'000'000);
  CHECK(NormalizeUserMaxBitrateBps(50'000'000) == 50'000'000);
  CHECK(NormalizeUserMaxBitrateBps(500'000'000) == kMaxUserMaxBitrateBps);
}

void TestResolveLoggedOutAndLoggedIn() {
  // Logged-out clients always default to 20 Mbps regardless of stale value.
  CHECK(ResolveEffectiveMaxBitrateBps(false, 8'000'000) == 20'000'000);
  CHECK(ResolveEffectiveMaxBitrateBps(false, 50'000'000) == 20'000'000);
  CHECK(ResolveEffectiveMaxBitrateBps(false, 0) == 20'000'000);

  // Logged-in clients honor their server-configured cap.
  CHECK(ResolveEffectiveMaxBitrateBps(true, 8'000'000) == 8'000'000);
  CHECK(ResolveEffectiveMaxBitrateBps(true, 35'000'000) == 35'000'000);
  // Fallback to 20 Mbps if legacy server omitted the field.
  CHECK(ResolveEffectiveMaxBitrateBps(true, 0) == 20'000'000);
}

void TestClampStartBitrate() {
  CHECK(ClampStartBitrateBps(8'000'000, 20'000'000) == 8'000'000);
  CHECK(ClampStartBitrateBps(8'000'000, 4'000'000) == 4'000'000);
  CHECK(ClampStartBitrateBps(20'000'000, 10'000'000) == 10'000'000);
  CHECK(ClampStartBitrateBps(0, 6'000'000) == 6'000'000);
}

void TestGalleryBitrateCap() {
  CHECK(ApplyGalleryBitrateCap(0, 20'000'000) == 0);
  CHECK(ApplyGalleryBitrateCap(5'432'123, 20'000'000) == 5'432'000);
  CHECK(ApplyGalleryBitrateCap(15'000'000, 8'000'000) == 8'000'000);
  CHECK(ApplyGalleryBitrateCap(12'345'678, 10'500'999) == 10'500'000);
}

}  // namespace

int main() {
  TestNormalize();
  TestResolveLoggedOutAndLoggedIn();
  TestClampStartBitrate();
  TestGalleryBitrateCap();
  std::cout << "user_bitrate_policy_test: PASS\n";
  return 0;
}
