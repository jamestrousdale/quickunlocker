# Build and test Quickunlocker

Run development commands from the repository root unless stated otherwise. The
[CI workflow](https://github.com/jamestrousdale/quickunlocker/actions/workflows/ci-checks.yaml)
covers Python checks, Windows builds and CTest, Mustard coverage reports, and
Linux container builds on arm64 and amd64. Automated checks exercise the
protocol and test binaries. The Windows secure desktop and physical wake require
separate acceptance testing.

## Python relay and gateway

Install the pinned tools through mise and sync the Python environment.

```sh
mise install
mise run python:uv-sync
mise run ci-checks
```

Run only the Python integration suite or generate its Cobertura report.

```sh
uv run --locked pytest -q
mise run python:check:coverage
uv run --locked coverage xml -o coverage-python.xml
```

The suite uses a software P-256 authenticator. It exercises registration, reuse,
expiry, long polling, Wake-on-LAN packet construction and rate limits, and the
verifier's rejection of forged or stale responses. Gateway tests exercise the
same workflow through the JSON proxy and check its response filtering. The relay
integration suite binds a loopback socket for one test.

## Windows build and tests

Use Windows x64 with Visual Studio C++ tools, the Windows SDK and CMake. The
CMake build downloads checksum-verified copies of nlohmann/json and the Nayuki
QR encoder.

```powershell
cmake -S windows -B windows/build -A x64
cmake --build windows/build --config Release
ctest --test-dir windows/build -C Release --output-on-failure --no-tests=error
```

| CTest target               | Scope                                                                                                                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `webauthn`                 | Fixed valid and invalid assertions against the Windows verifier.                                                             |
| `credential_provider`      | Loads the DLL, checks COM object lifetime and verifies that no tile appears without an advised session and matching account. |
| `setup_enrollment`         | Checks enrollment origin, fingerprint comparison and rejection of pin substitution.                                          |
| `http_client`              | Checks UTF conversion, relay origins, and request input validation without sending network requests.                         |
| `configuration`            | Saves and reloads enrollment, then registers and removes the provider in an isolated registry.                               |
| `credential_serialization` | Packages a synthetic password for logon and unlock and verifies that Windows can unprotect it.                               |
| `phone_unlock_flow`        | Exercises a configured COM tile from pending to signed approval, then verifies that Windows gets one credential.             |

The hosted Windows CI job also runs two administrator-level tests. To run them
locally, enable `-DQUICKUNLOCKER_WINDOWS_INTEGRATION=ON` at CMake configure time
and run CTest from an elevated PowerShell 7 session with Python 3.10+ available.

- `winhttp_loopback_tls` uses a loopback HTTPS server to verify JSON GET and
  POST, HTTP error handling, redirect rejection, and the response size limit. It
  generates a temporary certificate authority and removes its root from the
  machine trust store after the test.
- `lsa_password_lifecycle` stores and rotates a synthetic password under a
  random test SID, verifies that credential serialization uses the current
  password, and checks that deletion makes the secret unavailable.

The phone unlock tests also verify that an expired request starts a new
challenge, that removing or changing enrollment prevents credential delivery,
and that an approval arriving after LogonUI disconnects produces neither a
notification nor a credential. If the stored password cannot be loaded, a new
phone approval is required even after the password becomes available again.

For Windows coverage, install Ninja and LLVM x64 22 or newer alongside the
Visual Studio C++ toolchain. The CI job uses LLVM 22.1.8. With LLVM installed
under `%ProgramFiles%\LLVM`, run this command from PowerShell:

```powershell
./windows/collect-coverage.ps1
```

To use another LLVM installation, pass its root directory with
`-LlvmRoot 'C:\Tools\LLVM'`.

Pass `-WindowsIntegration` from an elevated session to include the HTTPS and LSA
tests in the coverage report, as CI does.

The script runs CTest in a separate clang-cl coverage build, merges its profiles
and writes `windows/build/coverage/coverage-cpp.lcov`. Mustard combines the
required `python` and `cpp` flags in one project report. The default patch check
requires 100% coverage of changed Python lines. The Windows patch check is
informational. The combined project check compares both flags against the latest
verified baseline that contains both. The first successful run on the default
branch with both flags publishes that baseline and the three README badges.

## Test against a running relay

Use the simulator to confirm that the browser and Pi can enroll and approve
before modifying Windows sign-in.

```sh
uv run --locked python pc-sim/unlock_client.py --relay https://unlock.home.example.com \
  enroll --pc-name lab-pc --mac 02:00:00:00:00:01
uv run --locked python pc-sim/unlock_client.py --relay https://unlock.home.example.com \
  unlock --pc-name lab-pc
```

Use an appropriate wired MAC for the PC you want to wake. Open the enrollment
link on the phone to pin the key. Approve the simulator's unlock in the phone
app and look for `VERIFIED` in the terminal. Set `PIN_FILE` to a temporary path
if you want to isolate a test from your normal simulator pins.

## Verify the deployment on Windows and the LAN

Use a Windows x64 VM snapshot for credential-provider testing. Enrollment
requires an adapter the guest reports as active wired hardware. Use a supported
physical Windows PC if the VM cannot supply one.

1. Confirm built-in sign-in and a second administrator account. Configure,
   enroll and register the provider.
2. Lock the PC, approve from the phone, and confirm sign-in. Repeat from a fresh
   Windows logon screen. Verify the fallback password and PIN.
3. Let a challenge expire, then approve a fresh one. Stop and restart the relay
   during a poll and verify that fallback sign-in still works.
4. Check passkey reuse across PCs, revocation, password changes and
   uninstallation. Verify the provider and secret are removed after running
   `unregister`.
5. Verify Wake from sleep against a wired physical PC. Test shutdown wake if the
   hardware supports it. For the independent gateway, verify that the phone and
   PC use its HTTPS origin and that both certificate chains validate.

Record versions, the deployment topology, and observed results. Redact
enrollment and polling URLs from logs.
