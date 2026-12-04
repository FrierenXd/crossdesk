/*
 * @Author: DI JUNKUN
 * @Date: 2025-11-11
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#include "version_checker.h"

#include <httplib.h>
#include "common/windows_tls_verify.h"
#include <nlohmann/json.hpp>

#include "rd_log.h"
#include "linux_update_download.h"
#ifndef __OHOS__
#include "updater/update_core.h"
#include "updater/update_platform.h"
#endif

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

namespace crossdesk {

namespace {

constexpr const char* kAcceleratedVersionManifestUrl =
    "https://uu.chengyifei.top/downloads/latest/version.json";
constexpr const char* kVersionManifestUrl =
    "https://github.com/FrierenXd/crossdesk/releases/latest/download/version.json";
constexpr const char* kGitHubDownloadPrefix =
    "https://github.com/FrierenXd/crossdesk/releases/download/";
constexpr const char* kAcceleratedDownloadPrefix =
    "https://uu.chengyifei.top/downloads/";
constexpr const char* kReleasesFallbackUrl =
    "https://github.com/FrierenXd/crossdesk/releases";

std::string ToAcceleratedDownloadUrl(const std::string& url) {
  const std::size_t prefix_len = std::char_traits<char>::length(kGitHubDownloadPrefix);
  if (url.rfind(kGitHubDownloadPrefix, 0) == 0 && url.size() > prefix_len) {
    return std::string(kAcceleratedDownloadPrefix) + url.substr(prefix_len);
  }
  return url;
}

void LogHttpError(const char* source, const httplib::Result& result) {
  LOG_WARN("Failed to fetch version.json from {}: error={}, message={}",
           source, static_cast<int>(result.error()), httplib::to_string(result.error()));
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
  LOG_WARN("version.json ({}) SSL error={}, OpenSSL error={}", source,
           result.ssl_error(), result.ssl_openssl_error());
#endif
}

#if defined(CPPHTTPLIB_OPENSSL_SUPPORT) && defined(__linux__)
bool PathExists(const std::string& path) {
  if (path.empty()) {
    return false;
  }

  std::error_code ec;
  return std::filesystem::exists(path, ec);
}

std::string GetEnvPathIfExists(const char* key) {
  const char* value = std::getenv(key);
  if (!value) {
    return "";
  }

  const std::string path = value;
  return PathExists(path) ? path : "";
}

std::string FindFirstExistingPath(
    const std::vector<std::string>& candidates) {
  for (const auto& candidate : candidates) {
    if (PathExists(candidate)) {
      return candidate;
    }
  }
  return "";
}

void ConfigureLinuxCaCerts(httplib::Client* cli) {
  const std::string ca_file = [&]() {
    const std::string env_path = GetEnvPathIfExists("SSL_CERT_FILE");
    if (!env_path.empty()) {
      return env_path;
    }

    return FindFirstExistingPath({
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    });
  }();

  const std::string ca_dir = [&]() {
    const std::string env_path = GetEnvPathIfExists("SSL_CERT_DIR");
    if (!env_path.empty()) {
      return env_path;
    }

    return FindFirstExistingPath({
        "/etc/ssl/certs",
        "/etc/pki/tls/certs",
        "/etc/openssl/certs",
    });
  }();

  if (ca_file.empty() && ca_dir.empty()) {
    LOG_WARN("No Linux CA bundle found for version.json request; relying on OpenSSL defaults");
    return;
  }

  cli->set_ca_cert_path(ca_file, ca_dir);
  LOG_DEBUG("Configured version.json TLS CA bundle: file={}, dir={}",
            ca_file.empty() ? "<none>" : ca_file,
            ca_dir.empty() ? "<none>" : ca_dir);
}
#endif

bool SplitHttpsUrl(const std::string& url, std::string& origin, std::string& path) {
  constexpr const char* kScheme = "https://";
  if (url.rfind(kScheme, 0) != 0) return false;
  const auto host_start = std::char_traits<char>::length(kScheme);
  const auto path_pos = url.find('/', host_start);
  if (path_pos == std::string::npos) {
    if (host_start >= url.size()) return false;
    origin = url;
    path = "/";
    return true;
  }
  if (path_pos == host_start) return false;
  origin = url.substr(0, path_pos);
  path = url.substr(path_pos);
  return true;
}

bool IsRedirectStatus(int status) {
  return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

std::optional<httplib::Result> FetchVersionManifestFromUrl(
    const std::string& initial_url) {
  std::string current_url = initial_url;
  for (int hop = 0; hop < 5; ++hop) {
    std::string origin;
    std::string path;
    if (!SplitHttpsUrl(current_url, origin, path)) {
      LOG_WARN("Rejected non-HTTPS version.json URL: {}", current_url);
      return std::nullopt;
    }

    httplib::Client cli(origin);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(10);
    cli.set_write_timeout(5);
    cli.set_max_timeout(15000);
    cli.set_follow_location(false);
    ConfigureWindowsTlsVerification(&cli, origin);

#if defined(CPPHTTPLIB_OPENSSL_SUPPORT) && defined(__linux__)
    ConfigureLinuxCaCerts(&cli);
#endif

    auto res = cli.Get(path);
    if (!res) return res;
    if (IsRedirectStatus(res->status) && res->has_header("Location")) {
      const std::string location = res->get_header_value("Location");
      if (!location.empty() && location[0] == '/') {
        current_url = origin + location;
      } else {
        current_url = location;
      }
      continue;
    }
    return res;
  }
  LOG_WARN("Too many redirects while fetching version.json");
  return std::nullopt;
}

}  // namespace

std::optional<VersionInfo> CheckUpdate() {
  struct ManifestCandidate {
    const char* name;
    const char* url;
    bool accelerated;
  };
  constexpr ManifestCandidate kCandidates[] = {
      {"portal-mirror", kAcceleratedVersionManifestUrl, true},
      {"github-direct", kVersionManifestUrl, false},
  };

  for (const auto& candidate : kCandidates) {
    auto maybe_res = FetchVersionManifestFromUrl(candidate.url);
    if (!maybe_res) {
      continue;
    }
    auto& res = *maybe_res;
    if (!res) {
      LogHttpError(candidate.name, res);
      continue;
    }
    if (res->status != 200) {
      LOG_WARN("Failed to fetch version.json from {}: HTTP status={}",
               candidate.name, res->status);
      continue;
    }
    try {
      const auto manifest = nlohmann::json::parse(res->body);
      auto info = ParseVersionInfo(manifest);
      if (!info) {
        LOG_WARN("version.json from {} does not contain a valid version",
                 candidate.name);
        continue;
      }
#if defined(__OHOS__)
      // A Linux package cannot be installed by Harmony's package manager.
      // Until the manifest has a Harmony artifact, use the release website.
      info->download_url = kReleasesFallbackUrl;
#elif defined(__linux__)
      std::string architecture;
#if defined(__x86_64__)
      architecture = "amd64";
#elif defined(__aarch64__)
      architecture = "arm64";
#endif
      std::error_code error;
      const auto executable = std::filesystem::read_symlink("/proc/self/exe", error);
      info->download_url = LinuxUpdateDownloadUrl(
          manifest, *info, architecture,
          error ? std::filesystem::path{} : executable.parent_path());
#endif
#ifndef __OHOS__
      const auto platform = updater::PlatformKey(updater::ExecutablePath(),
#if CROSSDESK_PORTABLE
                                                 true
#else
                                                 false
#endif
      );
#if !defined(__linux__)
      info->download_url = updater::DownloadUrl(manifest.dump(), platform, info->version);
#endif
#if !CROSSDESK_PORTABLE
      if (updater::DownloadUrl(manifest.dump(), platform, info->version) != kReleasesFallbackUrl)
        info->update_envelope = updater::SignedDownload(manifest.dump(), platform);
#endif
#endif
      if (candidate.accelerated) {
        info->download_url = ToAcceleratedDownloadUrl(info->download_url);
      }
      LOG_INFO("Fetched version.json via {}: latest_version={}, releaseDate={}, patch={}",
               candidate.name, info->version, info->release_date, info->patch);
      return info;
    } catch (const std::exception& e) {
      LOG_WARN("Failed to parse version.json from {}: {}", candidate.name, e.what());
    }
  }
  return std::nullopt;
}

}  // namespace crossdesk
