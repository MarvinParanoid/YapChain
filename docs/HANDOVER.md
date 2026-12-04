# YapChain: continuation notes (end-of-day freeze, 2026-12-04)

Notes for resuming development from GitHub. Development is **frozen**: no work is in progress. The complete handover is kept outside this
public repository:
- the private YapLab repository, `docs/HANDOVER.md`;
- a local handover directory with the offline dependency archives, evidence archives and verified Git bundles.

## 1. Status

- **Release.** `v0.1.0-alpha.1` is the first YapChain release label: an annotated tag on `62eee30`. It contains:
  - the accepted protocol v2 core;
  - the M2.11 ecosystem tooling: SDK, read contract, public gateway and CLI convergence.

  Release notes: `docs/RELEASE-NOTES-v0.1.0-alpha.1.md`. Summary: `docs/research/m2.11-release-summary.md`.
- **CI on `62eee30`:**
  - `ci` 47417221562 ✅ 15/15;
  - `ci` on the tag 47424714060 ✅ 15/15;
  - `containers` 47417221532 ✅: images, acceptance and the release gate on x86_64 and aarch64.

  Runs: `https://github.com/MarvinParanoid/YapChain/actions/runs/<id>`.
- **Security exceptions.** `deploy/security/exceptions.json` holds 20 entries; they expire 2027-03-03 and are reviewed by 2027-02-17 (`docs/security/exception-maintenance.md`).
- **Deployment.** Nothing is deployed. No testnet exists. No network pins are active.
- **Consumers** in their own repositories, both with tag `v0.1.0-alpha.1` and with pins unchanged:
  - YapScan `8bef5df`: pins `14fc93d` by source;
  - YapWallet `b3bb6a7`: pins the WASM SDK of `72dcb76` by hash.

  Neither has remote CI yet.

## 2. Branches on GitHub

| Branch | Revision | Status |
|---|---|---|
| `main` | this commit (after `62eee30`) | released code plus these notes |
| `archive/m2.11e-strict-executed-proposal` | `dfa1ef9` | original CLI proposal; preserved, superseded by the merged convergence |
| `cli/m2.11e-strict-executed` | `ff8f852` | superseded CLI proposal; preserved |
| `exp/m2.11c-wasm-poc` | `a0cf4aa` | disposable WASM proof of concept. **Never merge** |
| `research/m2.8.2-ridle` | `38078c3` | R-idle research. **Not for merge** |

`ci` runs automatically on every pushed branch. A failure on the research or experiment branches does not concern
`main`.

These branches were merged into `main` and exist only locally:
- `sdk/m2.11a`;
- `feat/m2.11b-read-contract`;
- `feat/m2.11d-public-gateway`;
- `cli/m2.11e-convergence`;
- `integ/m2.11`.

## 3. Resuming

```sh
git clone git@github.com:MarvinParanoid/YapChain.git && cd YapChain
python3 -I tools/deps/fetch_deps.py --dest ../yap-deps --group all          # pinned archives, verified by SHA-256
cmake --preset debug -DYAP_DEPS_DIR=../yap-deps
cmake --build build/debug
ctest --test-dir build/debug -LE "live|fault"                              # expected: 302/302
python3 -I scripts/localnet/localnet.py build-cometbft --deps-dir ../yap-deps --out build/cometbft   # for the live tests (needs Go)
cmake --preset debug -DYAP_DEPS_DIR=../yap-deps -DYAP_COMETBFT_BIN=$PWD/build/cometbft/cometbft
ctest --test-dir build/debug -L live -LE fault
```

**Toolchain:** GCC ≥ 13 or Clang ≥ 18, CMake ≥ 3.25, Ninja, libcurl ≥ 7.85, Python 3, Go (for CometBFT), and Docker
(for the images and container tests).

**Container images:** `python3 -I scripts/ops/yapnode.py build` from a clean tree (`docs/operations.md`).

**Python:** CI runs Python 3.12. Run stdlib-sensitive tests, such as the gateway tests in `tests/ops/`, under 3.12 as
well as under a newer local Python.

**Process rules:**
- Verify every commit individually: zero warnings plus the non-live suite.
- Run mutation tests only in disposable copies.
- No force-push. Never move a published tag.
- `containers` can fail on snapshot.ubuntu.com. That is an infrastructure failure: rerun it; do not change pins.

**Recommended first task when resuming:**
1. Reproduce the build and the 302/302 non-live suite.
2. Create the GitHub pre-releases (§5).
3. Wait for the owner's authorisation of the next milestone.

## 4. Open items, blockers, deferred decisions

- **Not authorised:**
  - VPS or deployment;
  - DNS/TLS;
  - testnet initialisation;
  - faucet;
  - network pins;
  - participant admission;
  - consensus or storage changes.

  Admission follows `docs/closed-testnet-admission.md`, which also requires the owner-dispatched `extended` workflow.
- **Open:** H2, H3, D-6. M2.9d (single-host validation) is deferred.
- **Deferred:**
  - ERR_NONCE resolution through the SDK `decide`;
  - persisted economic flows (O1);
  - authenticated event history (O2);
  - historical queries;
  - dual-stack IPv6 for the gateway;
  - distributed rate limiting;
  - the ecosystem soak;
  - multi-host validation;
  - remote CI for YapScan and YapWallet.
- **YapWallet:** real-device Android and iOS validation before mobile admission.
- **YapScan:** a production startup guard against its dev credentials before any deployment.

## 5. Owner actions

Create the GitHub pre-releases. The automation token gets 403. Run:

```sh
gh release create v0.1.0-alpha.1 --repo MarvinParanoid/YapChain --prerelease --verify-tag --title "YapChain v0.1.0-alpha.1" --notes-file docs/RELEASE-NOTES-v0.1.0-alpha.1.md
```

Run the same command in the YapScan and YapWallet checkouts, with their repository and title.

## 6. Credentials and configuration (locations only)

YapChain itself has no production secrets: nothing is deployed, and test keys are generated by the tests. To work
from a new machine you need:
- an SSH key authorised for push to github.com/MarvinParanoid (`~/.ssh/config`, `Host github.com`);
- a GitHub CLI login (`gh auth login`);
- the Git identity in `~/.gitconfig`.

Keep keys in a password manager or encrypted storage, never in Git. Do not regenerate existing keys.
