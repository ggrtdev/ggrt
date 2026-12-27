# AGENTS.md

Guidance for AI coding agents working in this repository. For user-facing
docs, see [README.md](README.md) and [docs/](docs/README.md).

## Project

ggrt is a routing stack in Rust: a Cargo workspace (`Cargo.toml`) with these
crates:

- `ggrt` - the routing library and the daemon binaries. One module and
  cargo feature per protocol. Users import this crate.
  - `src/bgp` - BGP (`ggrt::bgp`). `mod.rs` re-exports the `Server` handle,
    configs and route types for library users.
    - `wire` - wire format: OPEN/UPDATE/NOTIFICATION/ROUTE-REFRESH codecs,
      communities, multiprotocol, BGP-LS, EVPN.
    - `peer` - per-peer FSM, one file per state (`state_*.rs`).
    - `table` - BGP's route tables: Adj-RIB-In / Loc-RIB / Adj-RIB-Out,
      path IDs (ADD-PATH), stale paths (graceful restart / LLGR).
    - `server` - the server loop, config application, route propagation,
      management ops. `server/handle.rs` is the `Server` handle.
    - `policy`, `rpki` (RTR), `bmp`, `grpc`.
  - `src/krib` - krib (`ggrt::krib`): routes from every protocol,
    selection, next hop resolution, and kernel installs.
  - Shared by all protocols:
    - `src/conf` - the `ggrt.conf` config language: parser and BGP config
      model.
    - `src/net` - `IpNetwork`, the prefix trie (`trie`) and per-OS
      socket code (`linux.rs` / `bsd.rs`).
    - `src/telemetry` - metric sinks (CloudWatch EMF, JSON, Prometheus).
  - `src/bin/ggrtd.rs` - the router: krib and every protocol.
    `src/bin/ggbgpd.rs` - BGP and krib. Both run `src/bin/daemon.rs`.
  - `src/sh` - ggsh, the "gg shell" CLI that talks to the daemon over gRPC.
    It is its own binary, not a module of the library.
  - `tests/` - integration tests, one file per area, prefixed by protocol
    (`bgp_*.rs`). They run in-process servers and talk BGP to them.
    `sh_*.rs` run the real `ggbgpd` and `ggsh`. Shared helpers are in
    `tests/utils`.
  - `examples/` - library examples, built by `make lint`.
- `proto/` - the gRPC APIs, one file per service (`bgp.proto`, `krib.proto`),
  and the config messages they share (`config.proto`). Compiled by
  `ggrt/build.rs`.
- `docker/` - Dockerfile and compose file.
- `docs/` - user and developer docs, plain Markdown.
- `tests/` - tests that aren't part of the `ggrt` crate.
  - `system` - pytest system tests against release binaries
    (`test_linux_*.py` need root).
  - `load` - load tests against a release `ggbgpd` (excluded from
    `make test`).
  - `fuzz` - cargo-fuzz targets, in their own workspace.
- `script/` - protoc setup, cross builds, license headers, FreeBSD setup and tests.

`ggbgpd` takes `--config ggrt.conf` (brace-delimited). Routing config has
no CLI flags. `ggsh` is the operator shell, e.g. `ggsh show bgp summary`.

## Direction

- ggrt is a routing stack: several protocols and krib in one repo.
- BGP is the first protocol and the current focus.
- krib does interfaces, next hop resolution and kernel installs. More
  protocols will follow: OSPF, static and BFD.
- `ggrt::conf`, `ggrt::net`, `ggrt::telemetry`, `ggsh` and `proto/` are
  shared by all protocols.
- Each protocol is a module of the `ggrt` crate (`ggrt::bgp`, later
  `ggrt::ospf`). There is no crate per protocol.
- One process: `ggrtd` runs krib and every protocol with a `service`
  block in `ggrt.conf`, as tasks. `ggbgpd` is BGP and krib, for users
  who run just BGP. See [docs/krib/design.md](docs/krib/design.md).
- One release tarball carries both binaries. Two Docker images:
  `roggnet/ggrt` runs `ggrtd`, `roggnet/ggbgpd` runs `ggbgpd`.

## Docs

`docs/` has one directory per section of the website: `ggrt`, `bgp`, `krib`
and `contributing`. Each `_index.md` is only an index: one line and links.

- [docs/ggrt/](docs/ggrt/_index.md) - what all protocols share:
  installation, configuration file, ggsh, gRPC API, metrics, embedding in Rust, and
  [design](docs/ggrt/design.md).
- [docs/bgp/](docs/bgp/_index.md) - BGP
  [configuration](docs/bgp/configuration.md), [policy](docs/bgp/policy.md),
  [design](docs/bgp/design.md) (server and peer tasks, tables, how a route
  flows), and a page per feature: [sessions](docs/bgp/sessions.md) (FSM,
  collisions), [graceful restart](docs/bgp/graceful-restart.md), ADD-PATH,
  next hop, RPKI, BMP, BGP-LS and tunnels.
- [docs/krib/](docs/krib/_index.md) - krib
  [configuration](docs/krib/configuration.md), and its specs:
  [design](docs/krib/design.md) (kernel installs, interfaces, the rib, next
  hop groups and resolution) and [future work](docs/krib/future-work.md).
- [docs/contributing/](docs/contributing/_index.md) -
  [rules](docs/contributing/rules.md) for code and docs,
  [dev setup](docs/contributing/setup.md), building and testing, macOS via a
  Lima VM, and
  [testing](docs/contributing/testing.md): how to write tests, test helpers,
  `FakePeer`.

Specs live in their protocol's directory: one page per feature for what it
does today, and one for future work if it needs it.

Read the relevant one before changing that area. Update it when you change
behavior it describes. Before working on a feature with a spec, read it;
when you build something from its future work, move it up into what the
feature does today. How to write docs is in the
[rules](docs/contributing/rules.md#docs).

## Commands

You need `protoc` >= 3.15. `make setup` installs it if it's missing. `make test`
runs tests with `cargo-nextest` and installs it if it's missing. The system
tests need Python >= 3.12 and `pytest`, from OS packages.

```bash
make                # setup + cargo build --release
make lint           # clippy, warnings are errors
make test           # lint, all tests with nextest, then systest
make ci             # make test + systest-linux (needs sudo), same as CI
make test-freebsd   # CI's FreeBSD tests in the Lima VM "freebsd"
make fmt            # cargo fmt
make systest        # system tests that need no root (also systest-linux)
make loadtest       # load tests, release build, single-threaded
make build version=v0.6.3-dev platform=linux/arm64   # cross build into release/<version>/
```

To run a subset of tests, run `cargo test` directly:

```bash
cargo test -p ggrt --test bgp_collision
cargo test -p ggrt --lib bgp::table::
cargo test -p ggrt --test sh_bgp
```

`script/test-repeat.sh [runs]` runs the suite repeatedly to find flaky tests.

`make test` takes minutes. During development, run the tests you need
directly. Before you push, run `make ci` on the exact commit you push,
including after a rebase.

`make lint` and `make ci` must pass on Linux. On macOS, run them in a
Linux VM, see [docs/contributing/setup.md](docs/contributing/setup.md). On a macOS
host, clippy fails on dead code in the Linux/BSD-only paths in `src/net`, and
the socket tests need Linux.

## Rules

Read [docs/contributing/rules.md](docs/contributing/rules.md) before you write
or review code or docs, and check your diff against it before you commit. When a
maintainer corrects something that applies beyond the change at hand, propose a
rule for that page.

## Conventions

- Run `make fmt`, and make sure `make lint` passes
  (`-D warnings`).
- New `.rs` files start with the Apache 2.0 license header used in existing
  files, with the **current year**: `Copyright <year> ggrt Authors`.
  `script/license.sh` adds it to files that are missing it. Older files say
  `bgpgg Authors`. Leave those as they are.
- Commit messages are a short imperative sentence with no prefix, e.g.
  `Fix attr extended length for route propagation`. PRs are squash-merged
  into one commit (GitHub appends `(#NN)`).
- Keep PR descriptions simple: one or two sentences on what changed and why.
  Add bullets only for things a reviewer can't see in the diff. Don't list
  every change, restate the code, or explain how you tested unless it was
  unusual.
- Add or update tests alongside behavior changes. Protocol behavior gets an
  integration test in `ggrt/tests`. ggsh commands get one in
  `ggrt/tests/sh_*.rs`.
- Don't bump versions by hand. The Release workflow sets the version in
  `Cargo.toml`, commits `Release vX.Y.Z`, and tags. Nightlies are cut
  automatically.

## Testing rules

- Always write tests. Keep them simple and table-driven. Don't split a test
  into many functions unless you need to.
- Fold a new case into an existing test when it fits cleanly, e.g. a table
  row or a few lines. If it doesn't, add a new test.
- Don't use `sleep()` to wait for something. Use `poll_until()` to wait for a
  condition, or `poll_while()` to check that one stays true.
- Use `FakePeer` when you need exact control over the FSM or want to send
  malformed messages.
- If a system test depends on its addresses or routes, list them in a table in
  the docstring, then say what must happen.

Read [docs/contributing/testing.md](docs/contributing/testing.md) before you
write or review a test. It has all the rules, examples and helpers.

## Gotchas

- **Cross-platform**: CI runs the tests on Linux and on FreeBSD (in a slow
  QEMU VM, `NEXTEST_TEST_THREADS=2`). Put OS-specific socket code behind
  `src/net/{linux,bsd}.rs` and `cfg(target_os)`. Don't assume Linux-only
  APIs. Tests with timing assumptions must be generous, or they flake on BSD.
  When you change socket code, run `make test-freebsd` before you push.
- **Wire encoding**: for bugs in what we send (e.g. attribute lengths,
  capabilities), the fix is on the encode/transmit path. Peers will reset the
  session with a NOTIFICATION on malformed bytes. Cover both encode and decode
  with tests, and check RFC limits (e.g. use the extended-length flag when an
  attribute is over 255 bytes).
- **Proto changes**: edit the file in `proto/`. The Rust code is generated at
  build time. Large `oneof` variants are boxed in `ggrt/build.rs`. Add new
  ones there if clippy complains about large enum variants.
- **Release binaries** are built with `cross` (musl, static) for Linux
  x86_64/aarch64/armv7/i686 and FreeBSD. See `Cross.toml` and
  `script/build.sh`.
