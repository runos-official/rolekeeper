# Changelog

All notable changes to rolekeeper are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release pipeline checks that `VERSION` has a section here (`## vX.Y.Z`).

## v0.2.2

### Security
- **The build uses Go 1.26.12 instead of Go 1.26.10.** It carries the fixes for
  GO-2026-6859, GO-2026-7037, GO-2026-7039, GO-2026-7049, GO-2026-7051 and
  GO-2026-7052 in the standard library.
- **go-jose is v4.1.6 instead of v4.1.5.** It carries the fix for GO-2026-6810.
  A program that uses this module gets at least this version of go-jose.

### Changed
- **The applier compares the whole spec of the deny policy and its binding.** The
  values that the API server fills in itself are known and are no difference;
  they are the same in Kubernetes 1.30 to 1.36.

### Added
- **The status names what the last applied pass covered.** `status.json` has a
  new entry `last_applied` with the version, the digest, the envelope hash, the
  namespaces and the time of the last full bundle that this process applied.
  Before, a status after a failed fetch or a failed pass held the new namespaces
  and the new envelope hash beside the result of the older pass, so a reader
  could not tell which bundle was applied. A pass that fails, lags or changes
  only the deny list leaves the entry as it was. It is missing until the first
  applied pass of the process, after it retired, and when the status has no room
  for it. The other fields do not change.

## v0.2.1

### Security
- **The repair of the deny policy removes what someone else added.** Before,
  the applier repaired the deny policy, its binding and the deny list with a
  server-side apply alone. A server-side apply removes only the list entries
  and map keys that its own field manager wrote. An entry that someone else
  added stayed. For example, a match condition that reads `false`, added to
  the policy by hand, switched the deny list off, and every repair left it
  there. Now the repair of these three objects is the apply and then a JSON
  patch that sets the whole `spec` (policy, binding) or the whole `data` and
  `binaryData` (deny list). The applier's RBAC does not change: both
  requests use the patch verb on `runos-deny-writes` only. The lab client
  (`reconcile.Kubectl` with `ServerSide`) does the same. Measured against a
  local kube-apiserver v1.34.1 with the `deploy/relay.yaml` RBAC: a hand-added
  match condition, an `Audit` action on the binding and a hand-added deny
  list key are all gone after one repair, and a person on the list is cut
  again.
- **The pod patches only its own admission objects.** Before, the ClusterRole
  `roid-k8s-applier` in `deploy/relay.yaml` let the pod patch every
  ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding on the
  cluster. A pod that was taken over could then switch off any admission
  policy, including a guard that an installer puts in front of the pod's own
  writes. The patch now names the deny policy and its binding
  (`runos-deny-writes`). Get and list stay cluster-wide, because Kubernetes
  cannot limit list to a name. The in-place repair of the deny policy works
  as before. Re-apply `deploy/relay.yaml` to take the narrower role. A test
  in `deploy` pins the rule.

## v0.2.0

This repository is now the source of rolekeeper. Before this release it was a
published copy of code that lived in a private repository; from here on the code,
the tests and the release tools are edited, reviewed and released here, and pull
requests are welcome. The applier does not behave differently: the same bundles
are accepted and refused, and the same objects are applied. The pod's
configuration, its manifests and its image are as before. The version changes
because the Go packages moved.

### Changed
- **The packages are importable.** The `internal/` directory is gone. Other
  modules can import `github.com/runos-official/rolekeeper/` followed by one of:
  `applier`, `bundle`, `compile`, `conformance`, `deploy`, `kobj`, `kubeapi`,
  `reconcile`, `signer`, `signer/jws`, `signer/keys`, `signer/revlog`,
  `signer/roottrust` and `signer/token`. The API is v0: it may change between
  minor versions. RunOS imports these packages instead of keeping its own copy.
- **Test names and test file names changed.** They no longer carry review or
  tracking ids; they say what they test. A test that you ran by name has a new
  name. No test was removed.
- **`compile` no longer says that its projection lives elsewhere.** The package
  comment now says what the package holds.

### Added
- **Unit tests for the packages that lost tests in the move.** `compile` (lint,
  the deny list, `Held`, `ClaimGroups`), `reconcile` (the reconciler against an
  in-memory cluster, the deny-list safety rules and the kubectl client), `kobj`
  and `signer` have hand-built tests. Measured coverage with the race detector
  is `compile` 97.7%, `reconcile` 96.0%, `kobj` 99.2% and `signer` 97.4%.
- **Coverage floors.** `scripts/coverage-floors.txt` holds the lowest coverage of
  each package, `scripts/coverage-floors` checks it, and CI and the release
  checks run it. `make coverage` runs it locally.
- **Conformance vectors.** `testdata/conformance/vectors.json` is a frozen set
  of signed bundles, fresh tokens, refusals and a key set, each with the outcome
  a verifier must reach, made with TEST-ONLY keys. The package `conformance`
  runs it. `docs/conformance.md` says how the signing side regenerates and runs
  it.
- **Public-safety gates for a repository that people push to.** The leak checks
  now also read commit messages and file names (`scripts/msgcheck.py`), with
  `commit-msg` and `pre-push` hooks. `scripts/denycheck.py --hash WORD` adds a
  name to the rules without writing it into the repository.
- **CI runs on `dev` and `main`.** It runs on every push and pull request to
  either branch: formatting, `go mod tidy` and `go mod verify`, `go vet`, a
  build without cgo, the tests with the race detector, the coverage floors,
  `staticcheck`, `govulncheck`, the leak gates and an image build. The leak gates
  also run for every other branch.

### Removed
- **The record of a generating export.** `SOURCE`, `scripts/treehash.py`, the
  `make sourcecheck` target and the CI and release steps that checked them.

## v0.1.1

No change to what the binary does. This release adds the way it is released:
a candidate (`vX.Y.Z-rc.N`) and its final are cut from the same commit by a
release pipeline that runs the checks first, and the image digest, platforms
and attestation are read back and verified.

### Added
- **Release candidates.** The release workflow accepts `vX.Y.Z-rc.N` tags and
  builds the same multi-architecture, attested image for them.
- **Release checks.** `scripts/release-check.sh` runs every gate without a side
  effect before a tag is cut. `scripts/image-digest.sh` reads the digest and
  platforms of a published image back from the registry.

## v0.1.0

First public release. rolekeeper is the in-cluster component that keeps
Kubernetes RBAC roles and the deny list in line with the access decisions that
RunOS's identity service signs. It was the roid Kubernetes applier before, in a
private image that clusters could not pull. This release publishes the same
code, the verifying and applying side only, in a public image.

### Added
- **`--version` and `--help`.** The binary prints its version or its main
  settings and exits. It takes no other argument, as before.

### Changed
- **The image is `ghcr.io/runos-official/rolekeeper`.** It is public. It uses the
  same distroless base and the same non-root user (65532) as the image it
  replaces. A pod that ran the old image changes only its image reference.
- **The binary is `/rolekeeper`.** It is the image entry point. The environment
  variables (`ROID_K8S_*`) and their meaning are unchanged.
- **The relay transport only.** The pull transport's enrolment with a service
  account token is not part of this build.

### Security
- Releases carry a keyless build-provenance attestation and a software bill of
  materials.
