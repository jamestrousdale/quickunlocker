#include "serialization.h"

#include <ntsecapi.h>
#include <wincred.h>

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

void TestSerialization(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, KERB_LOGON_SUBMIT_TYPE expected) {
    Config config;
    config.domain = L"WORKGROUP";
    config.username = L"Jos\u00E9";
    constexpr std::wstring_view dummy = L"Quickunlocker-CTest dummy password";
    Password password;
    dummy.copy(password.value, dummy.size());

    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION packet{};
    SerializeWithPassword(config, scenario, password, packet);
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

}

int main() {
    try {
        TestSerialization(CPUS_LOGON, KerbInteractiveLogon);
        TestSerialization(CPUS_UNLOCK_WORKSTATION, KerbWorkstationUnlockLogon);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
