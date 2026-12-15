# Ubuntu portability assessment

Scope: the original migration proposal, followed by the [0.5.0-dev implementation status](#implementation-status-050-dev-source). The frozen 0.4 package is unchanged and remains Fedora-only.

## Why RPM is required

`checker-core/src/environment.rs` queries `/usr/bin/rpm` against `/usr/lib/sysimage/rpm` for installed package names, versions, releases and architectures. Its process-local cache keys the RPM executable and database files by inode, device, size, mtime and ctime, watches the WAL, and checks the key again after collection. Missing inventory, races, collector failures and excessive output/time fail closed.

`checker-core/src/engine.rs::source` sorts that inventory and hashes it with the current command/executable bindings and `/proc/sys/kernel/osrelease`. This helps invalidate evidence after compiler or system-library packages change even when the project source does not. RPM is not used as the check runner or installer. Removing the query without a replacement would weaken freshness; installing RPM on Ubuntu would inventory the wrong package manager.

## Ubuntu implementation proposal

1. Add an internal Linux inventory provider for dpkg alongside RPM. Select from fixed trusted system paths, not repository configuration, mutable PATH lookup or a caller-supplied command. Hash the provider identity and inventory format into the environment signature so changing providers makes old evidence stale.
2. On Ubuntu, use `/usr/bin/dpkg-query --show` with an explicit format containing package name, architecture, version and installation status. `dpkg-query` queries installed database status by default. Include transitional/error package states in the normalized output; reject malformed or incomplete output rather than silently omitting entries. [Ubuntu dpkg-query manual](https://manpages.ubuntu.com/manpages/jammy/man1/dpkg-query.1.html).
3. Key `/var/lib/dpkg/status`, the directory and pending update fragments under `/var/lib/dpkg/updates`, together with the trusted executable. Ensure the snapshot is stable before and after collection; refuse results during uncertain transitions. Cover atomic database replacements and update fragments in cache invalidation. Keep the existing size/time limits and fail closed behavior. Review the database update semantics before choosing the final cache key.
4. Preserve RPM behavior and tests on Fedora. Add provider-focused tests for database mutation, same-length rewrite, collector failure, malformed output, changed provider and preservation of stale evidence. Package provenance and approval binding must not become caller-overridable.
5. Build a separately versioned package against a documented minimum glibc and verify its dynamic dependencies. The existing binary requires glibc 2.39+; assess Ubuntu 24.04 x86_64 as the initial candidate rather than advertising all Ubuntu releases. Verify Python, Git and bubblewrap executable locations on the actual target.
6. Run source-free installation, project tracking, exact human approval, passing/failing checks, source/environment staleness, shared-writer restart, changed-version update and removal in an ordinary Ubuntu environment. Retain existing Fedora checks. Container namespace exceptions cannot establish ordinary-host compatibility.

## Sandbox and runtime work

`checker-core/src/security.rs` binds the hash of `/usr/bin/bwrap` into approval and constructs restricted filesystem mounts. `checker-core/src/runner.rs` uses Linux memfd and process groups for bounded output, timeout and descendant cleanup. Installing bubblewrap alone does not establish that its namespaces can be created under the target machine's policy.

Ubuntu AppArmor can restrict unprivileged user namespaces, requiring applications to be explicitly allowed. Check the actual package/profile combination and report actionable setup failures; do not instruct users to disable system protections globally to obtain a passing trial. [Ubuntu AppArmor documentation](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/).

The Python launchers use `/usr/bin/python3` and `/usr/bin/git` as deliberate executable choices. Those locations need target verification; general PATH discovery would require a trusted resolution and approval policy. The proposed first Ubuntu release retains Python instead of introducing an unrelated runtime rewrite.

## macOS is a separate port

Replacing RPM is insufficient for macOS. The runner currently returns an unknown outcome outside Linux. Security and service code also depend on Linux process identity, procfs, namespaces and bubblewrap. A macOS port needs a reviewed sandbox and descendant cleanup, trusted process/TTY identity for human approval, an environment freshness model, compatible packaging, and its own adversarial and recipient trials. No macOS support claim is made.

## Decision

Prioritize a dpkg inventory provider and a source-free Ubuntu 24.04 x86_64 qualification in a new release after the current first-use workflow succeeds. This assessment implements the investigation milestone; it does not implement Ubuntu support. The next implementation plan must add explicit provider and platform checks before code is shipped.

## Implementation status (0.5.0-dev source)

Proposal steps 1–4 are implemented in `checker-core/src/environment.rs`. Step 5 is partly done: binaries were built on Ubuntu 24.04 and need GLIBC_2.39, which is what Ubuntu 24.04 ships. Step 6 is partly done: everything except a human-approved passing check, an ordinary non-container host and AppArmor.

**Provider selection.** RPM is used when `/usr/lib/sysimage/rpm` and `/usr/bin/rpm` exist, so Fedora environment signatures are unchanged. Otherwise dpkg is used when `/var/lib/dpkg/status` and `/usr/bin/dpkg-query` exist. With neither, the checker fails closed. Selection uses only these fixed paths; configuration, PATH and callers cannot choose a provider or a database.

**dpkg inventory.** `dpkg-query --admindir /var/lib/dpkg --show` with format `${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}`. It keeps every state, including transitional, half-installed and config-files. Output is refused if it has a wrong field count, an empty name or status, non-UTF-8 bytes, or no packages. A `#inventory-provider dpkg-query v1` header line is hashed into the environment signature, so dpkg evidence can never match RPM evidence.

**dpkg cache key.** The key covers the `status` file (inode, device, size, mtime, ctime, so atomic replacement is detected), `/usr/bin/dpkg-query` and the `updates/` directory. Any journal fragment in `updates/` means dpkg is mid-transaction, and the inventory is refused rather than guessed. The key is checked again after collection, and a cached value is never reused across providers. The existing 8 MiB and 30 s limits still apply.

**Tests.** Cache-lifecycle and mid-collection mutation tests run for every provider whose fixed executable is installed, and fail if there is none. New tests cover cross-provider cache reuse, pending-journal refusal, malformed and empty output, a real `dpkg-query` against a private database, and an engine test. That engine test copies the host status file, records passing evidence, simulates an atomic package upgrade, and confirms only the environment signature changes, the evidence turns stale, and a pending journal or missing database fails closed. The RPM engine test runs only on RPM hosts, and the dpkg engine test only on dpkg hosts.

### Validated on Ubuntu 24.04.5 x86_64 (container) — 2026-12-15

[Receipt](receipts/ubuntu-source-qualification.json). Host: Ubuntu 24.04.5 LTS, kernel namespaces available, `bubblewrap` from the Ubuntu archive, RPM **not** installed.

- `cargo test --workspace --locked`: 97 passed, 0 failed. Before this change, 28 tests failed (24 without bubblewrap installed, 15 with it).
- `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check`: clean.
- `check-source-version.py`, `check-first-example.py`, `check-engineering-docs.py`: pass.
- Packaged 0.5.0-dev from Ubuntu-built binaries. `test-global-plugin.py` with Codex 0.161.0, run as an unprivileged UID 1000 user: 75/75 assertions. These cover native install, multi-project routing, plan and claim persistence, update, removal, and missing-grant refusal.
- `test-live-approval-negative.py` as UID 1000: all negative controls pass.
- Unprivileged `bwrap --unshare-all` works in this container.

### Not yet established

- **Human-approved passing check on Ubuntu.** This needs a person at an interactive terminal, by design; no agent may create a grant.
- **Ordinary Ubuntu desktop or server host.** A container is not one.
- **AppArmor user-namespace restriction.** Ubuntu 23.10+ sets `kernel.apparmor_restrict_unprivileged_userns=1`. Unless an AppArmor profile grants `/usr/bin/bwrap` the `userns` permission, sandbox setup fails. The run then ends `unknown` ("sandbox setup or executable launch was not confirmed"), never `passed`. This container has no AppArmor, so it was not exercised. Before claiming support, verify the stock Ubuntu packages on a real host. If a profile is needed, document a profile scoped to `/usr/bin/bwrap`. Do not tell users to disable the restriction globally.
- **Packaging.** An installable 0.5 Ubuntu package with release pins, checksums and an Ubuntu install guide.
