#include "relay_prober.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidNativeSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
using NativeSocket = int;
constexpr NativeSocket kInvalidNativeSocket = -1;
#endif

namespace crossdesk::account {

namespace {

constexpr uint16_t kStunBindingRequest = 0x0001;
constexpr uint16_t kStunBindingSuccess = 0x0101;
constexpr uint32_t kStunMagicCookie = 0x2112A442;
constexpr int kProbeRounds = 3;
constexpr int kRoundSpacingMs = 120;
constexpr int kFinalWaitMs = 800;

void CloseNativeSocket(NativeSocket sock) {
  if (sock == kInvalidNativeSocket) return;
#ifdef _WIN32
  closesocket(sock);
#else
  close(sock);
#endif
}

void SetNonBlocking(NativeSocket sock) {
#ifdef _WIN32
  u_long mode = 1;
  ioctlsocket(sock, FIONBIO, &mode);
#else
  const int flags = fcntl(sock, F_GETFL, 0);
  if (flags >= 0) {
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
  }
#endif
}

struct ScopedWinsock {
#ifdef _WIN32
  bool initialized = false;
  ScopedWinsock() {
    WSADATA data{};
    initialized = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
  }
  ~ScopedWinsock() {
    if (initialized) WSACleanup();
  }
#endif
};

struct ProbeTask {
  RelayNodeInfo node;
  NativeSocket sock = kInvalidNativeSocket;
  sockaddr_storage dest{};
  int dest_len = 0;
  std::array<std::array<uint8_t, 12>, kProbeRounds> tx_ids{};
  std::array<std::chrono::steady_clock::time_point, kProbeRounds> sent_at{};
  std::array<bool, kProbeRounds> sent{};
  std::array<bool, kProbeRounds> received{};
  std::vector<double> rtts_ms;
};

void BuildStunPacket(const std::array<uint8_t, 12>& tx_id,
                     std::array<uint8_t, 20>& out) {
  out[0] = static_cast<uint8_t>((kStunBindingRequest >> 8) & 0xFF);
  out[1] = static_cast<uint8_t>(kStunBindingRequest & 0xFF);
  out[2] = 0;
  out[3] = 0;
  out[4] = static_cast<uint8_t>((kStunMagicCookie >> 24) & 0xFF);
  out[5] = static_cast<uint8_t>((kStunMagicCookie >> 16) & 0xFF);
  out[6] = static_cast<uint8_t>((kStunMagicCookie >> 8) & 0xFF);
  out[7] = static_cast<uint8_t>(kStunMagicCookie & 0xFF);
  std::memcpy(out.data() + 8, tx_id.data(), tx_id.size());
}

bool ResolveUdpEndpoint(const std::string& host, int port,
                        sockaddr_storage& out_addr, int& out_len,
                        int& out_family) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = nullptr;
  const std::string port_str = std::to_string(port);
  if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
    return false;
  }
  bool ok = false;
  addrinfo* chosen = res;
  for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
    if (cur->ai_family == AF_INET) {
      chosen = cur;
      break;
    }
  }
  if (chosen && chosen->ai_addr &&
      chosen->ai_addrlen <= sizeof(sockaddr_storage)) {
    std::memcpy(&out_addr, chosen->ai_addr, chosen->ai_addrlen);
    out_len = static_cast<int>(chosen->ai_addrlen);
    out_family = chosen->ai_family;
    ok = true;
  }
  freeaddrinfo(res);
  return ok;
}

double ProbeTcpConnectMs(const std::string& host, int port, bool& ok) {
  ok = false;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const std::string port_str = std::to_string(port);
  if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
    return 0.0;
  }
  NativeSocket sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (sock == kInvalidNativeSocket) {
    freeaddrinfo(res);
    return 0.0;
  }
  SetNonBlocking(sock);
  const auto start = std::chrono::steady_clock::now();
#ifdef _WIN32
  const int rc = connect(sock, res->ai_addr, static_cast<int>(res->ai_addrlen));
#else
  const int rc = connect(sock, res->ai_addr, res->ai_addrlen);
#endif
  freeaddrinfo(res);

  if (rc == 0) {
    ok = true;
  } else {
#ifdef _WIN32
    WSAPOLLFD pfd{};
    pfd.fd = sock;
    pfd.events = POLLWRNORM;
    if (WSAPoll(&pfd, 1, kFinalWaitMs) > 0 && (pfd.revents & POLLWRNORM)) {
      int sock_err = 0;
      int err_len = sizeof(sock_err);
      if (getsockopt(sock, SOL_SOCKET, SO_ERROR,
                     reinterpret_cast<char*>(&sock_err), &err_len) == 0 &&
          sock_err == 0) {
        ok = true;
      }
    }
#else
    pollfd pfd{};
    pfd.fd = sock;
    pfd.events = POLLOUT;
    if (poll(&pfd, 1, kFinalWaitMs) > 0 && (pfd.revents & POLLOUT)) {
      int sock_err = 0;
      socklen_t err_len = sizeof(sock_err);
      if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &sock_err, &err_len) == 0 &&
          sock_err == 0) {
        ok = true;
      }
    }
#endif
  }
  const double elapsed =
      std::chrono::duration<double, std::milli>(
          std::chrono::steady_clock::now() - start)
          .count();
  CloseNativeSocket(sock);
  return ok ? std::max(1.0, elapsed) : 0.0;
}

}  // namespace

std::vector<RelayProbeSample> ProbeRelayNodes(
    const std::vector<RelayNodeInfo>& nodes) {
  std::vector<RelayProbeSample> results;
  if (nodes.empty()) return results;

#ifdef _WIN32
  ScopedWinsock winsock;
#endif
  std::random_device rd;
  std::mt19937_64 rng(rd());

  std::vector<ProbeTask> tasks;
  tasks.reserve(nodes.size());
  for (const auto& node : nodes) {
    ProbeTask task;
    task.node = node;
    for (int round = 0; round < kProbeRounds; ++round) {
      for (size_t idx = 0; idx < 12; ++idx) {
        task.tx_ids[round][idx] = static_cast<uint8_t>(rng() & 0xFF);
      }
    }
    if (node.supports_udp) {
      int family = AF_INET;
      if (ResolveUdpEndpoint(node.host, node.port, task.dest, task.dest_len,
                             family)) {
        task.sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
        if (task.sock != kInvalidNativeSocket) {
          SetNonBlocking(task.sock);
        }
      }
    }
    tasks.push_back(std::move(task));
  }

  const auto drain_responses = [&](int wait_ms) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
    while (true) {
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) break;
      const int remaining_ms = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      if (remaining_ms <= 0) break;

#ifdef _WIN32
      std::vector<WSAPOLLFD> pfds;
#else
      std::vector<pollfd> pfds;
#endif
      std::vector<size_t> task_indices;
      pfds.reserve(tasks.size());
      task_indices.reserve(tasks.size());
      for (size_t i = 0; i < tasks.size(); ++i) {
        if (tasks[i].sock == kInvalidNativeSocket) continue;
#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = tasks[i].sock;
        pfd.events = POLLRDNORM;
#else
        pollfd pfd{};
        pfd.fd = tasks[i].sock;
        pfd.events = POLLIN;
#endif
        pfds.push_back(pfd);
        task_indices.push_back(i);
      }
      if (pfds.empty()) break;

#ifdef _WIN32
      const int ready =
          WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), remaining_ms);
#else
      const int ready =
          poll(pfds.data(), static_cast<nfds_t>(pfds.size()), remaining_ms);
#endif
      if (ready <= 0) break;

      const auto recv_time = std::chrono::steady_clock::now();
      for (size_t idx = 0; idx < pfds.size(); ++idx) {
#ifdef _WIN32
        if (!(pfds[idx].revents & POLLRDNORM)) continue;
#else
        if (!(pfds[idx].revents & POLLIN)) continue;
#endif
        ProbeTask& task = tasks[task_indices[idx]];
        uint8_t buf[512];
        while (true) {
#ifdef _WIN32
          const int got =
              recvfrom(task.sock, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                       nullptr, nullptr);
#else
          const ssize_t got =
              recvfrom(task.sock, buf, sizeof(buf), 0, nullptr, nullptr);
#endif
          if (got < 20) break;
          const uint16_t msg_type =
              static_cast<uint16_t>((buf[0] << 8) | buf[1]);
          const uint32_t cookie =
              (static_cast<uint32_t>(buf[4]) << 24) |
              (static_cast<uint32_t>(buf[5]) << 16) |
              (static_cast<uint32_t>(buf[6]) << 8) |
              static_cast<uint32_t>(buf[7]);
          if (msg_type != kStunBindingSuccess || cookie != kStunMagicCookie) {
            continue;
          }
          for (int round = 0; round < kProbeRounds; ++round) {
            if (!task.sent[round] || task.received[round]) continue;
            if (std::memcmp(buf + 8, task.tx_ids[round].data(), 12) == 0) {
              task.received[round] = true;
              const double rtt_ms =
                  std::chrono::duration<double, std::milli>(
                      recv_time - task.sent_at[round])
                      .count();
              task.rtts_ms.push_back(std::max(1.0, rtt_ms));
              break;
            }
          }
        }
      }
    }
  };

  for (int round = 0; round < kProbeRounds; ++round) {
    for (auto& task : tasks) {
      if (task.sock == kInvalidNativeSocket) continue;
      std::array<uint8_t, 20> pkt{};
      BuildStunPacket(task.tx_ids[round], pkt);
      task.sent_at[round] = std::chrono::steady_clock::now();
#ifdef _WIN32
      const int sent_bytes = sendto(
          task.sock, reinterpret_cast<const char*>(pkt.data()),
          static_cast<int>(pkt.size()), 0,
          reinterpret_cast<const sockaddr*>(&task.dest), task.dest_len);
#else
      const ssize_t sent_bytes = sendto(
          task.sock, pkt.data(), pkt.size(), 0,
          reinterpret_cast<const sockaddr*>(&task.dest),
          static_cast<socklen_t>(task.dest_len));
#endif
      if (sent_bytes > 0 && static_cast<size_t>(sent_bytes) == pkt.size()) {
        task.sent[round] = true;
      }
    }
    drain_responses(round + 1 < kProbeRounds ? kRoundSpacingMs : kFinalWaitMs);
  }

  results.reserve(tasks.size());
  for (auto& task : tasks) {
    CloseNativeSocket(task.sock);
    task.sock = kInvalidNativeSocket;

    RelayProbeSample sample;
    sample.node_id = task.node.id;
    if (!task.rtts_ms.empty()) {
      std::sort(task.rtts_ms.begin(), task.rtts_ms.end());
      sample.rtt_ms = task.rtts_ms[task.rtts_ms.size() / 2];
      int sent_count = 0;
      for (bool s : task.sent) {
        if (s) ++sent_count;
      }
      if (sent_count > 0) {
        sample.loss_pct =
            std::max(0.0, 100.0 * (sent_count - static_cast<int>(task.rtts_ms.size())) /
                              sent_count);
      } else {
        sample.loss_pct = 0.0;
      }
      sample.ok = true;
    } else if (task.node.supports_tcp) {
      bool tcp_ok = false;
      const double tcp_ms =
          ProbeTcpConnectMs(task.node.host, task.node.port, tcp_ok);
      if (tcp_ok) {
        sample.rtt_ms = tcp_ms;
        sample.loss_pct = 0.0;
        sample.ok = true;
      }
    }
    results.push_back(sample);
  }
  return results;
}

}  // namespace crossdesk::account
