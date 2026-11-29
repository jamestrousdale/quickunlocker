#include "provider.h"
#include "serialization.h"

#include <algorithm>
#include <atomic>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <thread>
#include <utility>

using namespace quickunlock;

namespace {

constexpr UINT_PTR AdviseContext = 17;
constexpr std::string_view RequestId = "0123456789abcdef";

void Require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct Release {
    void operator()(IUnknown* object) const noexcept { object->Release(); }
};

template<class T>
using ComPtr = std::unique_ptr<T, Release>;

struct FreeCom {
    void operator()(void* memory) const noexcept { CoTaskMemFree(memory); }
};

class Signal {
public:
    Signal() : handle_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {
        Require(handle_ != nullptr, "Could not create a test signal.");
    }
    ~Signal() { CloseHandle(handle_); }
    Signal(const Signal&) = delete;
    Signal& operator=(const Signal&) = delete;

    bool Set() const { return SetEvent(handle_) != FALSE; }
    bool Wait() const { return WaitForSingleObject(handle_, 4000) == WAIT_OBJECT_0; }

private:
    HANDLE handle_;
};

template<class Interface, const IID& Id>
class ComObject : public Interface {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        *out = nullptr;
        if (iid != IID_IUnknown && iid != Id) return E_NOINTERFACE;
        *out = static_cast<Interface*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        const auto count = --refs_;
        if (!count) delete this;
        return count;
    }

protected:
    virtual ~ComObject() = default;

private:
    std::atomic_ulong refs_{1};
};

class User final : public ComObject<ICredentialProviderUser, IID_ICredentialProviderUser> {
public:
    explicit User(std::wstring sid) : sid_(std::move(sid)) {}

    HRESULT STDMETHODCALLTYPE GetSid(LPWSTR* sid) override {
        const auto bytes = (sid_.size() + 1) * sizeof(wchar_t);
        *sid = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (!*sid) return E_OUTOFMEMORY;
        std::copy_n(sid_.c_str(), sid_.size() + 1, *sid);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetProviderID(GUID*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetStringValue(REFPROPERTYKEY, LPWSTR*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetValue(REFPROPERTYKEY, PROPVARIANT*) override { return E_NOTIMPL; }

private:
    std::wstring sid_;
};

class Users final : public ComObject<ICredentialProviderUserArray, IID_ICredentialProviderUserArray> {
public:
    explicit Users(std::wstring sid) : user_(new User(std::move(sid))) {}

    HRESULT STDMETHODCALLTYPE SetProviderFilter(REFGUID) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS*) override {
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetCount(DWORD* count) override {
        *count = 1;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetAt(DWORD index, ICredentialProviderUser** user) override {
        *user = nullptr;
        if (index) return E_INVALIDARG;
        *user = user_.get();
        (*user)->AddRef();
        return S_OK;
    }

private:
    ComPtr<User> user_;
};

class Events final : public ComObject<ICredentialProviderEvents, IID_ICredentialProviderEvents> {
public:
    void EnableMarshaling() {
        IUnknown* raw = nullptr;
        Require(SUCCEEDED(CoCreateFreeThreadedMarshaler(static_cast<IUnknown*>(this), &raw)),
                "Could not marshal the test LogonUI callback.");
        marshaler_.reset(raw);
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        if (iid == IID_IMarshal && marshaler_) return marshaler_->QueryInterface(iid, out);
        return ComObject::QueryInterface(iid, out);
    }

    HRESULT STDMETHODCALLTYPE CredentialsChanged(UINT_PTR context) override {
        return context == AdviseContext && ready.Set() ? S_OK : E_FAIL;
    }

    Signal ready;

private:
    ComPtr<IUnknown> marshaler_;
};

class ControlledRelay final : public PhoneRelay {
public:
    ControlledRelay(const Json& fixture, const Signal& pending, const Signal& approve)
        : fixture_(fixture), pending_(pending), approve_(approve) {}

    Json Post(std::string_view path, const Json& body) override {
        Require(path == "/api/unlock-requests" && body.at("pc_name") == "lab-pc" &&
                    body.at("challenge") == fixture_.at("challenge"),
                "The relay did not receive the unlock challenge for the configured PC.");
        return {{"id", std::string(RequestId)}};
    }

    Json Get(std::string_view path) override {
        Require(path == "/api/unlock-requests/0123456789abcdef?wait=5",
                "The provider polled a different unlock request.");
        if (firstPoll_) {
            firstPoll_ = false;
            Require(pending_.Set(), "Could not signal the pending phone request.");
            return {{"status", "pending"}};
        }
        Require(approve_.Wait(), "The test never approved the request.");
        return {{"status", "approved"}, {"assertion", fixture_.at("cases").at("valid")}};
    }

private:
    const Json& fixture_;
    const Signal& pending_;
    const Signal& approve_;
    bool firstPoll_ = true;
};

void ExpectSerialization(ICredentialProviderCredential& credential,
                         CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE expected) {
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response{};
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION packet{};
    CREDENTIAL_PROVIDER_STATUS_ICON icon{};
    PWSTR rawText = nullptr;
    const auto hr = credential.GetSerialization(&response, &packet, &rawText, &icon);
    const std::unique_ptr<BYTE, FreeCom> bytes(packet.rgbSerialization);
    const std::unique_ptr<wchar_t, FreeCom> text(rawText);
    Require(SUCCEEDED(hr) && response == expected && !text, "Unexpected credential serialization result.");
    if (expected == CPGSR_RETURN_CREDENTIAL_FINISHED) {
        Require(bytes && packet.cbSerialization > 0 && packet.clsidCredentialProvider == ProviderId,
                "The approved phone request did not produce a credential for Windows.");
    } else {
        Require(!bytes && packet.cbSerialization == 0, "A credential was returned without a fresh approval.");
    }
}

void VerifyUnlock(const Json& fixture) {
    const Config config{
        fixture.at("origin").get<std::string>(), fixture.at("rp_id").get<std::string>(), "lab-pc",
        L"WORKGROUP", L"Test User", L"S-1-5-21-1234-1234-1234-1001",
        {{fixture.at("cases").at("valid").at("credential_id").get<std::string>(),
          DecodeBase64Url(fixture.at("public_key").get<std::string>())}},
    };
    const auto challengeBytes = DecodeBase64Url(fixture.at("challenge").get<std::string>());
    Digest challenge{};
    Require(challengeBytes.size() == challenge.size(), "Fixture has an invalid challenge.");
    std::copy(challengeBytes.begin(), challengeBytes.end(), challenge.begin());

    const Signal pending;
    const Signal approve;
    const ComPtr<Events> events(new Events());
    events->EnableMarshaling();
    const ComPtr<Users> users(new Users(config.sid));
    std::jthread worker;
    const auto services = std::make_shared<const ProviderServices>(ProviderServices{
        [&] { return config; },
        [&] { return challenge; },
        [&](std::string_view origin) {
            Require(origin == config.origin, "The provider connected to a different relay.");
            return std::make_unique<ControlledRelay>(fixture, pending, approve);
        },
        [](const Config& selected, auto scenario, auto& packet) {
            Password password;
            constexpr std::wstring_view synthetic = L"QuickUnlocker CTest only";
            synthetic.copy(password.value, synthetic.size());
            SerializeWithPassword(selected, scenario, password, packet);
        },
        [&](std::function<void()> run) {
            if (worker.joinable()) return false;
            worker = std::jthread([run = std::move(run)] {
                if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
                    run();
                    CoUninitialize();
                }
            });
            return true;
        },
    });

    ICredentialProvider* rawProvider = nullptr;
    Require(SUCCEEDED(CreateProvider(services, IID_ICredentialProvider,
                                     reinterpret_cast<void**>(&rawProvider))) && rawProvider,
            "Could not create the credential provider.");
    const ComPtr<ICredentialProvider> provider(rawProvider);
    Require(SUCCEEDED(provider->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0)),
            "The provider did not accept workstation unlock.");
    ICredentialProviderSetUserArray* rawUserAccess = nullptr;
    Require(SUCCEEDED(provider->QueryInterface(IID_ICredentialProviderSetUserArray,
                                               reinterpret_cast<void**>(&rawUserAccess))) && rawUserAccess,
            "The provider does not accept a Windows user array.");
    const ComPtr<ICredentialProviderSetUserArray> userAccess(rawUserAccess);
    Require(SUCCEEDED(provider->Advise(events.get(), AdviseContext)),
            "Could not connect the provider to the test LogonUI.");

    DWORD count = 0, index = 0;
    BOOL autoLogon = TRUE;
    const ComPtr<Users> otherUsers(new Users(L"S-1-5-21-1234-1234-1234-1002"));
    Require(SUCCEEDED(userAccess->SetUserArray(otherUsers.get())) &&
                SUCCEEDED(provider->GetCredentialCount(&count, &index, &autoLogon)) &&
                count == 0 && !worker.joinable(),
            "The unlock tile appeared for a different Windows account.");

    Require(SUCCEEDED(userAccess->SetUserArray(users.get())) &&
                SUCCEEDED(provider->GetCredentialCount(&count, &index, &autoLogon)) &&
                count == 1 && index == CREDENTIAL_PROVIDER_NO_DEFAULT && !autoLogon,
            "The configured account should show a tile before approval.");
    Require(pending.Wait(), "The worker did not receive a pending unlock request.");
    ICredentialProviderCredential* rawCredential = nullptr;
    Require(SUCCEEDED(provider->GetCredentialAt(0, &rawCredential)) && rawCredential,
            "The unlock tile could not be opened.");
    const ComPtr<ICredentialProviderCredential> credential(rawCredential);
    ExpectSerialization(*credential, CPGSR_NO_CREDENTIAL_NOT_FINISHED);

    Require(approve.Set() && events->ready.Wait(), "LogonUI was not notified of the signed phone approval.");
    Require(SUCCEEDED(provider->GetCredentialCount(&count, &index, &autoLogon)) &&
                count == 1 && index == 0 && autoLogon,
            "Windows was not offered the approved tile for automatic unlock.");
    ExpectSerialization(*credential, CPGSR_RETURN_CREDENTIAL_FINISHED);
    ExpectSerialization(*credential, CPGSR_NO_CREDENTIAL_NOT_FINISHED);
    Require(SUCCEEDED(provider->UnAdvise()), "The provider could not disconnect from LogonUI.");
}

}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return 1;
    int result = 0;
    try {
        std::ifstream file(argv[1]);
        const std::string json{std::istreambuf_iterator<char>(file), {}};
        VerifyUnlock(ParseJson(json));
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        result = 1;
    }
    CoUninitialize();
    return result;
}
