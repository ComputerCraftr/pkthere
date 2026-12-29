# Builds and profiling

For a native release, follow the [quickstart](../README.md#quickstart).
Release builds use optimization level 3, fat LTO and one codegen unit.
On Apple Silicon a native release targets macOS AArch64.

- For portable AArch64 Linux builds, use the pinned Cross backend.
- On x86_64 Linux, use the host `musl-gcc` builder.
- For local profiling, keep CPU-tuned builds separate from portable artifacts.

## Portable AArch64 Linux-musl

Build the statically linked AArch64 artifact through the pinned Cross/Docker backend.

```bash
python3 -B -m docker.alpine.portable_build aarch64 \
  --backend cross \
  --evidence-dir cross-artifacts
```

The resulting executable has this path.

```text
target/aarch64-unknown-linux-musl/release/pkthere
```

The same command stages the Alpine runtime and tests in `.artifacts/alpine`.
On an AArch64 Docker host, build the image from that stage before testing.

```bash
docker buildx build --platform linux/arm64 --load \
  --file docker/alpine/Dockerfile \
  --tag pkthere-alpine-reality .
python3 -B -m docker.alpine.ci all --artifact-dir docker-artifacts
```

The command requires Docker, the pinned `cross` version used by CI, `file`, and
GNU `readelf`. On Apple Silicon, Cross uses the configured Docker backend, such
as Colima, while retaining the same pinned target image and artifact pipeline as
CI.

For a local AArch64 Docker server, replace `--backend cross` with
`--backend native-container` to build inside an Alpine container.
The default `auto` mode selects a backend using the Docker server architecture.
CI uses the pinned Cross backend to verify portable artifacts.

## Portable x86_64 Linux-musl

Build the x86_64 artifact with the host musl toolchain.

```bash
python3 -B -m docker.alpine.portable_build x86_64 \
  --evidence-dir docker-artifacts
```

Install the `x86_64-unknown-linux-musl` Rust target, a compatible `musl-gcc`,
`file` and GNU `readelf` before running the build.

## Separate CPU-tuned application build

`docker/rust_build/Dockerfile` builds only the `pkthere` application. It is
separate from the reproducible CI test-artifact builder above and is not used to
stage Alpine test executables.

This example uses a Linux/ARM64 Docker-compatible builder such as Docker
Desktop or Colima on Apple Silicon.

```bash
docker buildx build \
  --platform linux/arm64 \
  --file docker/rust_build/Dockerfile \
  --target export \
  --output type=local,dest=.artifacts/rust_build_portable \
  .
```

The default `portable` profile requires `TARGET_CPU=generic`. Use the following options to tune for the CPU visible to the build container.

```bash
docker buildx build \
  --platform linux/arm64 \
  --file docker/rust_build/Dockerfile \
  --target export \
  --build-arg BUILD_PROFILE=cpu_tuned \
  --build-arg TARGET_CPU=native \
  --output type=local,dest=.artifacts/rust_build_cpu_tuned \
  .
```

The tuned executable may not run on other ARMv8 systems. The exported `out/evidence/build-profile.txt` records the selected profile and CPU.

## Reproducible artifact verification

The portable builder performs these checks.

- Clear ambient Rust, compiler, and linker flags.
- Perform a final linked release build.
- Verify the expected ELF machine type.
- Reject a `PT_INTERP` dynamic interpreter.
- Reject `DT_NEEDED` shared-library dependencies.
- Require `file` to identify a static or static-PIE executable.

A successful linker exit alone is not treated as proof of a portable static artifact.

## Host-only CPU tuning

For a local, non-distributable build, native CPU tuning may be enabled explicitly.

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --locked --release
```

- Do not combine `target-cpu=native` with `--target`.
- Do not use it for portable or distributable artifacts.
- Inside Docker, Cross, Colima, or another virtual machine, `native` means the CPU features exposed to that guest, which may differ from the host CPU.

## macOS Time Profiler build

On macOS, build a release-optimized executable with frame pointers and a
matching packed `.dSYM`.

```bash
python3 -B -m ci.pkthere_ci macos-profile \
  --cpu-policy portable \
  --log .artifacts/macos-profile.log
```

The runner selects the native Apple target explicitly, clears ambient compiler
flags, verifies the executable and dSYM UUIDs, runs `dwarfdump --verify`, and
records hashes and toolchain evidence in `macos-profile-artifacts`. Use
`--cpu-policy native` only for local profiling on the same Mac. Portable and
native artifacts use separate target directories.

Return to the [documentation index](README.md).
