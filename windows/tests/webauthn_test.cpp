#include "webauthn.h"

#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

using namespace quickunlock;

namespace {

template<class Operation>
bool RejectsInput(Operation operation) {
    try {
        operation();
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}

bool VerifyBase64Url() {
    // RFC 4648 URL-safe alphabet and zero pad bits for a two-byte token.
    const Bytes bytes{0xfb, 0xff};
    if (EncodeBase64Url(bytes) != "-_8" || DecodeBase64Url("-_8") != bytes) {
        std::cerr << "The base64url wire representation changed.\n";
        return false;
    }
    if (!RejectsInput([] { (void)DecodeBase64Url("-_9"); }) ||
        !RejectsInput([] { (void)DecodeBase64Url("-_8="); })) {
        std::cerr << "An alternate encoding of the same token was accepted.\n";
        return false;
    }

    return true;
}

bool VerifyJsonGuards() {
    const auto requests = ParseJson(R"([{"id":"first"},{"id":"second"}])");
    if (requests.at(0).at("id") != "first" || requests.at(1).at("id") != "second") {
        std::cerr << "Repeated field names across relay records were rejected.\n";
        return false;
    }

    // Bound the cost of untrusted relay responses, including well-formed JSON.
    const std::string payload(65534, 'a');
    const auto atLimit = "\"" + payload + "\"";
    if (ParseJson(atLimit) != payload) {
        std::cerr << "A relay response at the size limit did not round-trip.\n";
        return false;
    }
    const auto oversized = "\"" + payload + "a\"";
    const auto deeplyNested = std::string(16, '[') + "null" + std::string(16, ']');
    if (!RejectsInput([&] { (void)ParseJson(oversized); }) ||
        !RejectsInput([&] { (void)ParseJson(deeplyNested); })) {
        std::cerr << "An over-limit relay response was accepted.\n";
        return false;
    }
    return true;
}

}

int main(int argc, char** argv) {
    if (argc != 2 || !VerifyBase64Url() || !VerifyJsonGuards()) return 1;
    const auto challenge = RandomChallenge();
    if (challenge == RandomChallenge() || DecodeBase64Url(EncodeBase64Url(challenge)) !=
        Bytes(challenge.begin(), challenge.end())) {
        std::cerr << "Challenge or base64url failed.\n";
        return 1;
    }
    if (Fingerprint({}) != "E3B0-C442-98FC-1C14-9AFB") {
        std::cerr << "Fingerprint failed.\n";
        return 1;
    }
    try {
        (void)ParseJson(R"({"duplicate":1,"duplicate":2})");
        std::cerr << "Duplicate JSON accepted.\n";
        return 1;
    } catch (const std::exception&) {}
    std::ifstream input(argv[1]);
    const std::string fixture{std::istreambuf_iterator<char>(input), {}};
    const auto cases = ParseJson(fixture);
    const auto bytes = DecodeBase64Url(cases.at("challenge").get<std::string>());
    if (bytes.size() != Digest{}.size()) return 1;
    Digest verifyChallenge{};
    std::copy(bytes.begin(), bytes.end(), verifyChallenge.begin());
    const auto rp = cases.at("rp_id").get<std::string>();
    const auto origin = cases.at("origin").get<std::string>();
    const Pins pins{{"dGVzdC1jcmVkZW50aWFs", DecodeBase64Url(cases.at("public_key").get<std::string>())}};
    for (const auto& [name, assertion] : cases.at("cases").items()) {
        if ((!VerifyAssertion(assertion, verifyChallenge, rp, origin, pins).empty()) != (name == "valid")) {
            std::cerr << "Unexpected result: " << name << '\n';
            return 1;
        }
    }
    return 0;
}
