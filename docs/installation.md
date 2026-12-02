# Installation

Download a [prebuilt release archive](https://github.com/nyx-sec/nyx/releases) for your platform and add the executable to your `PATH`. If you have [cargo-binstall](https://github.com/cargo-bins/cargo-binstall), it can fetch and install the release binary.

```bash
cargo binstall nyx-scanner
nyx --version
```

## Supported platforms

Release binaries are published for:

| Platform | Archive |
|---|---|
| Linux x86_64 | `nyx-x86_64-unknown-linux-gnu.zip` |
| Linux ARM64 | `nyx-aarch64-unknown-linux-gnu.zip` |
| macOS Intel | `nyx-x86_64-apple-darwin.zip` |
| macOS Apple Silicon | `nyx-aarch64-apple-darwin.zip` |
| Windows x86_64 | `nyx-x86_64-pc-windows-msvc.zip` |

On Linux and macOS the archive contains `target/<target>/release/nyx`. Extract it and put that executable on your `PATH`. The Windows archive contains `nyx.exe` at its root.

## Verify the download

The release workflow publishes `SHA256SUMS`, Sigstore bundles, GitHub build attestations, and a CycloneDX SBOM. For example, verify the Linux x86_64 archive with GitHub CLI:

```bash
gh attestation verify nyx-x86_64-unknown-linux-gnu.zip --repo nyx-sec/nyx
```

To check the download against `SHA256SUMS`, compare the line for your archive with the output of `sha256sum <archive>` on Linux, `shasum -a 256 <archive>` on macOS, or `Get-FileHash <archive> -Algorithm SHA256` in PowerShell.

## Windows

```powershell
Expand-Archive -Path nyx-x86_64-pc-windows-msvc.zip -DestinationPath .
# Run from the extracted directory, or add it to your user PATH.
.\nyx.exe --version
```

## Build from source

Use the Rust toolchain minimum listed in the [crate manifest](https://github.com/nyx-sec/nyx/blob/master/Cargo.toml). To compile the published crate and install the executable with Cargo, run:

```bash
cargo install --locked nyx-scanner
```

To build from a checkout:

```bash
git clone https://github.com/nyx-sec/nyx.git
cd nyx
cargo build --locked --release --bin nyx
# Binary at target/release/nyx
```

Release binaries and the published crate include the browser UI. In a source checkout, Cargo embeds the assets in `src/server/assets/dist/`. If they are missing, the build attempts to generate them with npm and otherwise embeds a placeholder. See [Contributing](https://github.com/nyx-sec/nyx/blob/master/CONTRIBUTING.md) for the frontend build.

Optional features:

| Flag | Adds |
|---|---|
| `--no-default-features` | Build the static-only CLI. Add `--features serve` to include the browser UI. This build uses the `nyx-static` local data directory for its index and target registry. |
| `--features smt` | Builds vendored Z3 with CMake 3.26+ and a C++20 compiler for path-constraint solving. Distributors should include Z3's MIT license in their attribution. |
| `--features smt-system-z3` | Links against a system-installed Z3 4.13.3 or newer |

## Upgrading

Nyx stores its scanner version in the project's index database. When the binary's version differs from the stored version, the index is wiped on the next scan and rebuilt against the new engine. You'll see one info-level log line:

```
engine version changed (<old> → <new>), rebuilding index
```

No flag needed. If you see this on *every* scan, the metadata row isn't being persisted; file an issue.

## Corrupt database recovery

Run `nyx index status .` from the affected project to locate its SQLite database. Stop Nyx processes using it and back it up if you need its saved scan history. From the same project directory, `nyx clean` removes its database and the next indexed scan recreates it.
