#include "linux_update_download.h"

#include <fstream>
#include <nlohmann/json.hpp>
#if defined(__linux__)
#include <unistd.h>
#endif

namespace crossdesk {

namespace {
constexpr const char* kDownloadPrefix =
    "https://github.com/FrierenXd/crossdesk/releases/download/";
constexpr const char* kReleasesFallback =
    "https://github.com/FrierenXd/crossdesk/releases";

std::string MatchDownload(const nlohmann::json& manifest,
                          const VersionInfo& latest,
                          const std::string& key,
                          const std::string& filename) {
  try {
    const auto& download = manifest.at("downloads").at(key);
    const auto version = ParseVersionInfoJSON(download.dump());
    // A partial release can leave older downloads in the merged manifest.
    if (!version || version->version != latest.version ||
        IsNewerVersionWithMetadata(version->version, latest.version,
                                   latest.release_date, latest.patch)) {
      return {};
    }
    const std::string url =
        std::string(kDownloadPrefix) + "v" + latest.version + "/" + filename;
    // Verify the variant in the asset name too, not just the manifest key.
    if (download.at("filename") == filename && download.at("url") == url) {
      return url;
    }
  } catch (const nlohmann::json::exception&) {
  }
  return {};
}
}  // namespace

std::string LinuxUpdateDownloadUrl(const nlohmann::json& manifest,
                                   const VersionInfo& latest,
                                   const std::string& architecture,
                                   const std::filesystem::path& executable_dir) {
  const std::string fallback = kReleasesFallback;
  if ((architecture != "amd64" && architecture != "arm64") ||
      executable_dir.empty()) {
    return fallback;
  }

  std::string package_name = "crossdesk";
  const auto marker = executable_dir / "package-name";
  std::error_code error;
  const bool has_marker = std::filesystem::exists(marker, error);
  if (error) return fallback;
  if (has_marker) {
    std::ifstream file(marker);
    if (!std::getline(file, package_name)) return fallback;
  }
  std::string key = "linux-" + architecture;
  if (package_name == "crossdesk-virtual-desktop-xfce") {
    key += "-virtual-desktop-xfce";
  } else if (package_name != "crossdesk") {
    return fallback;
  }

#if defined(__linux__)
  if (package_name == "crossdesk" && architecture == "amd64" &&
      access("/usr/bin/apt-get", X_OK) != 0 &&
      (access("/usr/bin/dnf", X_OK) == 0 || access("/usr/bin/rpm", X_OK) == 0)) {
    const std::string rpm_filename =
        "crossdesk-linux-amd64-v" + latest.version + ".el9.rpm";
    const std::string rpm_url =
        MatchDownload(manifest, latest, "linux-amd64-rpm", rpm_filename);
    if (!rpm_url.empty()) return rpm_url;
  }
#endif

  const std::string filename =
      package_name + "-linux-" + architecture + "-v" + latest.version + ".deb";
  const std::string url = MatchDownload(manifest, latest, key, filename);
  return url.empty() ? fallback : url;
}

}  // namespace crossdesk
