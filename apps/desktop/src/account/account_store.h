#ifndef CROSSDESK_ACCOUNT_STORE_H_
#define CROSSDESK_ACCOUNT_STORE_H_

#include <filesystem>

#include "account_types.h"

namespace crossdesk::account {

class AccountStore {
 public:
  explicit AccountStore(std::filesystem::path config_dir);

  SessionData Load() const;
  bool Save(const SessionData& session) const;
  bool Clear() const;

 private:
  std::filesystem::path file_path_;
};

}  // namespace crossdesk::account

#endif  // CROSSDESK_ACCOUNT_STORE_H_
