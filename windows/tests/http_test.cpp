#include "http.h"

#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

using namespace quickunlock;

namespace {

template<class Operation>
bool Rejects(Operation&& operation, std::string_view expected) {
    try {
        operation();
    } catch (const std::runtime_error& error) {
        if (error.what() == expected) return true;
        std::cerr << "Expected " << expected << " Got: " << error.what() << '\n';
        return false;
    }
    std::cerr << "Expected an error: " << expected << '\n';
    return false;
}

bool CheckEncoding() {
    const std::string utf8 = "\xC3\xA9\xF0\x9F\x94\x90";
    const auto wide = ToWide(utf8);
    if (wide != L"\u00E9\U0001F510" || ToUtf8(wide) != utf8) return false;
    if (!ToWide("").empty() || !ToUtf8(L"").empty()) return false;
    return Rejects([] { (void)ToWide("\xC3"); }, "Invalid UTF-8.") &&
        Rejects([] { (void)ToUtf8(std::wstring(1, static_cast<wchar_t>(0xd800))); }, "Invalid UTF-16.");
}

bool CheckCapabilities() {
    const std::string minimum = "Ab9-_0123456789Z";
    return IsCapability(minimum) && IsCapability(std::string(64, 'A')) &&
        !IsCapability(minimum.substr(1)) && !IsCapability(std::string(65, 'A')) &&
        !IsCapability("Ab9+/0123456789Z");
}

bool CheckOrigins() {
    const HttpClient standard{"https://localhost"};
    const HttpClient custom{"https://localhost:8443"};
    if (standard.Host() != "localhost" || custom.Host() != "localhost") return false;
    if (!Rejects([] { (void)HttpClient{"http://localhost"}; }, "Expected an HTTPS origin.")) return false;
    if (!Rejects([] { (void)HttpClient{"https://localhost/relay"}; }, "Expected a lowercase HTTPS hostname.")) {
        return false;
    }
    for (const auto origin : {"https://localhost:0", "https://localhost:443", "https://localhost:65536",
                              "https://localhost:08443", "https://localhost:8443x"}) {
        if (!Rejects([&] { (void)HttpClient{origin}; }, "Invalid HTTPS port.")) return false;
    }
    return Rejects([&] { (void)standard.Get("/enroll"); }, "Invalid relay API path.") &&
        Rejects([&] { (void)custom.Post("/api/" + std::string(251, 'a'), Json::object()); },
                "Invalid relay API path.");
}

bool CheckHttps(std::string_view origin) {
    const HttpClient client(origin);
    if (client.Get("/api/status") != Json{{"status", "ready"}}) {
        std::cerr << "GET did not return the relay status.\n";
        return false;
    }
    if (client.Post("/api/enroll", Json{{"pc", "lab-pc"}}) != Json{{"enrolled", true}}) {
        std::cerr << "POST did not enroll the test PC.\n";
        return false;
    }
    return Rejects([&] { (void)client.Get("/api/unavailable"); }, "Relay returned HTTP 503.") &&
        Rejects([&] { (void)client.Get("/api/redirect"); }, "Relay returned HTTP 302.") &&
        Rejects([&] { (void)client.Get("/api/large"); }, "Relay body is too large.");
}

}

int main(int argc, char** argv) {
    if (argc == 2) {
        try {
            return CheckHttps(argv[1]) ? 0 : 1;
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc != 1) return 1;

    if (!CheckEncoding()) {
        std::cerr << "UTF conversion checks failed.\n";
        return 1;
    }
    if (!CheckCapabilities()) {
        std::cerr << "Capability format checks failed.\n";
        return 1;
    }
    if (!CheckOrigins()) {
        std::cerr << "Relay origin and path checks failed.\n";
        return 1;
    }
    return 0;
}
