#pragma once

#include "config.h"

#include <credentialprovider.h>
#include <functional>
#include <memory>

namespace quickunlock {

class PhoneRelay {
public:
    virtual ~PhoneRelay() = default;
    virtual Json Post(std::string_view path, const Json& body) = 0;
    virtual Json Get(std::string_view path) = 0;
};

struct ProviderServices {
    std::function<std::optional<Config>()> loadConfig;
    std::function<Digest()> newChallenge;
    std::function<std::unique_ptr<PhoneRelay>(std::string_view)> connect;
    std::function<void(const Config&, CREDENTIAL_PROVIDER_USAGE_SCENARIO,
                       CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION&)> serialize;
    std::function<bool(std::function<void()>)> startWorker;
};

HRESULT CreateProvider(std::shared_ptr<const ProviderServices> services, REFIID iid, void** result);

}
