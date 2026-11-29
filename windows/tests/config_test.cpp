#include "config.h"

#include <array>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

using namespace quickunlock;

namespace {

void Require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

class RegistrySandbox {
public:
    RegistrySandbox()
        : path_(L"Software\\QuickunlockerCTest-" + std::to_wstring(GetCurrentProcessId()) +
                L"-" + std::to_wstring(GetTickCount64())) {
        HKEY scratch = nullptr;
        DWORD disposition = 0;
        Require(RegCreateKeyExW(HKEY_CURRENT_USER, path_.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                               KEY_ALL_ACCESS, nullptr, &scratch, &disposition) == ERROR_SUCCESS,
                "Could not create the isolated test registry.");
        if (disposition != REG_CREATED_NEW_KEY) {
            RegCloseKey(scratch);
            throw std::runtime_error("The test registry key already exists.");
        }
        const auto status = RegOverridePredefKey(HKEY_LOCAL_MACHINE, scratch);
        RegCloseKey(scratch);
        if (status != ERROR_SUCCESS) {
            RegDeleteTreeW(HKEY_CURRENT_USER, path_.c_str());
            throw std::runtime_error("Could not redirect the test process registry.");
        }
    }

    ~RegistrySandbox() {
        RegOverridePredefKey(HKEY_LOCAL_MACHINE, nullptr);
        RegDeleteTreeW(HKEY_CURRENT_USER, path_.c_str());
    }
    RegistrySandbox(const RegistrySandbox&) = delete;
    RegistrySandbox& operator=(const RegistrySandbox&) = delete;

private:
    std::wstring path_;
};

void RequireRejectedConfiguration(const Config& config, std::string_view expected) {
    SaveConfig(config);
    try {
        (void)LoadConfig();
    } catch (const std::runtime_error& error) {
        Require(std::string_view(error.what()) == expected, "The saved enrollment failed for the wrong reason.");
        return;
    }
    throw std::runtime_error("Invalid enrollment was accepted from the registry.");
}

void TestConfiguration(const Json& fixture) {
    Require(!LoadConfig(), "A fresh installation already has configuration.");
    Config config{
        fixture.at("origin").get<std::string>(), fixture.at("rp_id").get<std::string>(), "lab-pc",
        L"WORKGROUP", L"Jos\u00E9", L"S-1-5-21-1234-1234-1234-1001",
        {{"dGVzdC1jcmVkZW50aWFs", DecodeBase64Url(fixture.at("public_key").get<std::string>())}},
    };
    SaveConfig(config);
    Require(LoadConfig() == config, "Enrollment did not preserve the account and its pinned passkey.");

    config.pcName = "replacement-pc";
    SaveConfig(config);
    Require(LoadConfig() == config, "Re-enrollment did not replace the previous configuration.");

    auto invalid = config;
    invalid.sid = L"WORKGROUP\\Jos\u00E9";
    RequireRejectedConfiguration(invalid, "Invalid account SID.");

    invalid = config;
    invalid.username.clear();
    RequireRejectedConfiguration(invalid, "Invalid sign-in configuration.");

    invalid = config;
    invalid.pins.begin()->second = {0};
    RequireRejectedConfiguration(invalid, "Invalid pinned public key.");

    SaveConfig(config);
    Require(LoadConfig() == config, "A valid enrollment could not be restored after a rejected configuration.");
}

void TestRegistration() {
    const std::filesystem::path dll = LR"(C:\Program Files\Quickunlocker\quickunlocker.dll)";
    const auto server = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + ProviderIdText + L"\\InprocServer32";
    const auto provider = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\"
                                       L"Credential Providers\\") + ProviderIdText;

    RegisterProvider(dll);
    std::array<wchar_t, MAX_PATH> filename{};
    DWORD size = sizeof(filename);
    Require(RegGetValueW(HKEY_LOCAL_MACHINE, server.c_str(), nullptr, RRF_RT_REG_SZ, nullptr,
                         filename.data(), &size) == ERROR_SUCCESS && dll == filename.data(),
            "The registered COM server does not point to the installed DLL.");
    Require(RegGetValueW(HKEY_LOCAL_MACHINE, provider.c_str(), nullptr, RRF_RT_REG_SZ, nullptr,
                         nullptr, &size) == ERROR_SUCCESS,
            "The credential provider was not registered with LogonUI.");

    UnregisterProvider();
    for (const auto* key : {server.c_str(), provider.c_str()}) {
        Require(RegGetValueW(HKEY_LOCAL_MACHINE, key, nullptr, RRF_RT_REG_SZ, nullptr,
                             nullptr, &size) == ERROR_FILE_NOT_FOUND,
                "Uninstall left a credential-provider entry behind.");
    }
    UnregisterProvider();
}

}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    try {
        const RegistrySandbox isolated;
        std::ifstream input(argv[1]);
        const std::string fixture{std::istreambuf_iterator<char>(input), {}};
        TestConfiguration(ParseJson(fixture));
        TestRegistration();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
