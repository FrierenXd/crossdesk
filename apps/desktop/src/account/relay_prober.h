#ifndef CROSSDESK_ACCOUNT_RELAY_PROBER_H_
#define CROSSDESK_ACCOUNT_RELAY_PROBER_H_

#include <vector>

#include "account_types.h"

namespace crossdesk::account {

// Probes the given relay nodes in parallel using lightweight RFC 5389 UDP STUN
// Binding requests (3 rounds per node) and returns measured median RTT and
// packet loss percentage for each node.
std::vector<RelayProbeSample> ProbeRelayNodes(
    const std::vector<RelayNodeInfo>& nodes);

}  // namespace crossdesk::account

#endif  // CROSSDESK_ACCOUNT_RELAY_PROBER_H_
