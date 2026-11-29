#include "serialization.h"

#include <bcrypt.h>
#include <ntsecapi.h>
#include <wincred.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <iterator>
#include <string>
#include <memory>
#include <stdexcept>
#include <string_view>

using namespace quickunlock;

namespace {

struct FreeSerialization {
    void operator()(BYTE* buffer) const noexcept { CoTaskMemFree(buffer); }
};

// The Windows buffer contains byte offsets rather than process-local pointers.
std::wstring_view Unpack(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& packet,
                         const UNICODE_STRING& field) {
    const auto offset = reinterpret_cast<std::uintptr_t>(field.Buffer);
    if (offset < sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) || offset > packet.cbSerialization ||
        field.Length > packet.cbSerialization - offset ||
        offset % alignof(wchar_t) || field.Length % sizeof(wchar_t)) {
        throw std::runtime_error("The credential contains a string outside its serialized buffer.");
    }
    return {reinterpret_cast<const wchar_t*>(packet.rgbSerialization + offset),
            field.Length / sizeof(wchar_t)};
}

void CheckPacket(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION& packet, const Config& config,
                 KERB_LOGON_SUBMIT_TYPE expected, std::wstring_view dummy) {
    const std::unique_ptr<BYTE, FreeSerialization> bytes(packet.rgbSerialization);
    if (!bytes || packet.cbSerialization < sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) ||
        packet.clsidCredentialProvider != ProviderId) {
        throw std::runtime_error("Windows did not receive a credential package for this provider.");
    }

    const auto& logon = reinterpret_cast<const KERB_INTERACTIVE_UNLOCK_LOGON*>(bytes.get())->Logon;
    if (logon.MessageType != expected || Unpack(packet, logon.LogonDomainName) != config.domain ||
        Unpack(packet, logon.UserName) != config.username) {
        throw std::runtime_error("The credential package does not describe the selected Windows account.");
    }

    std::wstring protectedValue(Unpack(packet, logon.Password));
    if (protectedValue.empty() || protectedValue == dummy) {
        throw std::runtime_error("The credential package did not protect its password.");
    }
    Password unprotected;
    DWORD size = static_cast<DWORD>(std::size(unprotected.value));
    if (!CredUnprotectW(FALSE, protectedValue.data(), static_cast<DWORD>(protectedValue.size() + 1),
                        unprotected.value, &size) || std::wstring_view(unprotected.value) != dummy) {
        throw std::runtime_error("Windows could not recover the synthetic password from the credential package.");
    }
}

void TestSerialization(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, KERB_LOGON_SUBMIT_TYPE expected) {
    Config config;
    config.domain = L"WORKGROUP";
    config.username = L"Jos\u00E9";
    constexpr std::wstring_view dummy = L"Quickunlocker-CTest dummy password";
    Password password;
    dummy.copy(password.value, dummy.size());

    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION packet{};
    SerializeWithPassword(config, scenario, password, packet);
    CheckPacket(packet, config, expected, dummy);
}

std::wstring TestSid() {
    // A random synthetic SID keeps the LSA entry separate from real accounts and concurrent tests.
    std::array<DWORD, 4> parts{};
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(parts.data()), sizeof(parts),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        throw std::runtime_error("Could not generate a test SID.");
    }
    std::wstring sid = L"S-1-5-21";
    for (auto part : parts) sid += L"-" + std::to_wstring(part);
    return sid;
}

void StoreAndSerialize(const Config& config, std::wstring_view dummy) {
    Password password;
    dummy.copy(password.value, dummy.size());
    StorePassword(config.sid, password);

    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION packet{};
    Serialize(config, CPUS_UNLOCK_WORKSTATION, packet);
    CheckPacket(packet, config, KerbWorkstationUnlockLogon, dummy);
}

void RequireDeletedSecret(const Config& config) {
    Password password;
    try {
        LoadPassword(config.sid, password);
    } catch (const std::runtime_error& error) {
        const auto missing = "LSA operation failed: " + std::to_string(ERROR_FILE_NOT_FOUND);
        if (error.what() == missing) return;
        throw;
    }
    throw std::runtime_error("Windows still returned the synthetic password after removal.");
}

void TestLsaPasswordLifecycle() {
    Config config;
    config.domain = L"WORKGROUP";
    config.username = L"Jos\u00E9";
    config.sid = TestSid();
    try {
        StoreAndSerialize(config, L"Synthetic initial password \u00E9");
        StoreAndSerialize(config, L"Rotated \u00E9");
        DeletePassword(config.sid);
        RequireDeletedSecret(config);
        DeletePassword(config.sid);
    } catch (...) {
        try {
            DeletePassword(config.sid);
        } catch (const std::exception& error) {
            std::cerr << "Could not clean up the test LSA secret: " << error.what() << '\n';
        }
        throw;
    }
}

}

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--lsa") {
            TestLsaPasswordLifecycle();
            return 0;
        }
        if (argc != 1) return 1;
        TestSerialization(CPUS_LOGON, KerbInteractiveLogon);
        TestSerialization(CPUS_UNLOCK_WORKSTATION, KerbWorkstationUnlockLogon);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
