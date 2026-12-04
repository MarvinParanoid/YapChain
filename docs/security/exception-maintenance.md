# Vulnerability exceptions: maintenance procedure

**Active exceptions:** `deploy/security/exceptions.json` (20 entries: 16 by the owner decision of 2026-12-03, M2.9.1, and 4 by the extension of 2026-12-04, M2.11, [m2.9.1-cometbft-dependencies.md §10](m2.9.1-cometbft-dependencies.md)).
**Review deadline: 2027-02-17.** **Expiry: 2027-03-03** — after it the release gate blocks again; nothing renews
automatically.

## When
- by the review deadline (2027-02-17), and
- whenever a CometBFT release in the pinned line appears, a scan reports a new Critical/High finding, or a change
  touches `docker/cometbft-entrypoint.sh`, the CometBFT build, or the node configuration keys the exceptions depend on.

## Steps (one operator, about an hour; no extra tooling)
1. **Upstream:** check https://github.com/cometbft/cometbft/releases for a maintained release of the pinned line (or
   a successor the project could adopt) whose `go.mod` raises the affected modules. A release that fixes them is the
   preferred remediation (pin it with the ADR-0027 procedure; full regression).
2. **Fresh data:** build the images (`yapnode.py build`), then for each image
   `tools/ci/sbom_scan.py scan --image … --name … --out build/sbom --update-db`; record the database build time.
3. **New findings:** every Critical/High without an exception blocks (`sbom_scan.py gate --exceptions
   deploy/security/exceptions.json build/sbom/*/report.json`). Analyse each like M2.9.1: identifiers, versions, fixes,
   whether the code is compiled in (`govulncheck -mode=binary` on the extracted binary; `go list -deps ./cmd/cometbft`
   in the verified source tree), the importers of the vulnerable package, and the configuration that reaches it.
   Medium findings: escalate only with credible material impact.
4. **Revalidate each existing exception:**
   - absent-code entries: the package is still absent (`go list -deps`, govulncheck module level only);
   - configuration-dependent entries: the importers are unchanged, the entrypoint guards are present in the scan
     report (`entrypoint_guards`), and `yapnode.py inventory --verify` on the deployment reports no unsupported
     configuration. Enabling the gRPC listener, the gRPC ABCI client, go-libp2p, a remote signer or `CMT_*` overrides
     **invalidates** the corresponding entries immediately.
5. **Decide:** remove entries whose finding is gone; propose renewal only for still-justified entries, with a new
   expiry, to the owner (an entry counts only with `owner_approved: true`); or prepare a dependency remediation when a
   fix is justified (a separate owner decision if it changes the CometBFT module set; full regression of the binary).
6. **Record** the outcome in `docs/security/` (date, scan DB time, decisions) and commit.
