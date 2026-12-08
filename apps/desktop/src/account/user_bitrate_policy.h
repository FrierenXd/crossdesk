#ifndef CROSSDESK_ACCOUNT_USER_BITRATE_POLICY_H_
#define CROSSDESK_ACCOUNT_USER_BITRATE_POLICY_H_

#include <algorithm>

namespace crossdesk::account {

inline constexpr int kDefaultUserMaxBitrateBps = 20'000'000;
inline constexpr int kMinUserMaxBitrateBps = 300'000;
inline constexpr int kMaxUserMaxBitrateBps = 100'000'000;

inline int NormalizeUserMaxBitrateBps(int max_bitrate_bps) {
  if (max_bitrate_bps <= 0) {
    return kDefaultUserMaxBitrateBps;
  }
  return (std::min)((std::max)(max_bitrate_bps, kMinUserMaxBitrateBps),
                    kMaxUserMaxBitrateBps);
}

inline int ResolveEffectiveMaxBitrateBps(bool logged_in,
                                         int user_max_bitrate_bps) {
  if (!logged_in) {
    return kDefaultUserMaxBitrateBps;
  }
  return NormalizeUserMaxBitrateBps(user_max_bitrate_bps);
}

inline int ClampStartBitrateBps(int start_bitrate_bps, int max_bitrate_bps) {
  const int effective_max = NormalizeUserMaxBitrateBps(max_bitrate_bps);
  if (start_bitrate_bps <= 0) {
    return effective_max;
  }
  return (std::min)(start_bitrate_bps, effective_max);
}

inline int ApplyGalleryBitrateCap(int allocated_bps, int max_bitrate_bps) {
  if (allocated_bps <= 0) {
    return 0;
  }
  const int capped =
      (std::min)(allocated_bps, NormalizeUserMaxBitrateBps(max_bitrate_bps));
  return capped / 1000 * 1000;
}

}  // namespace crossdesk::account

#endif  // CROSSDESK_ACCOUNT_USER_BITRATE_POLICY_H_
