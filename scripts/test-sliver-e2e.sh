#!/usr/bin/env bash
set -euo pipefail

# Optionally read the pinned commit from an existing checkout; never modify it.
# With no argument, fetch that commit from BishopFox/sliver.
repo="$(cd "$(dirname "$0")/.." && pwd)"
revision="$(cat "${repo}/testdata/sliver/revision")"
target_arch="${TARGET_ARCH:-$(go env GOHOSTARCH)}"
server_arch="$(go env GOHOSTARCH)"
compression="${COMPRESSION:-all}"
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Sliver E2E execution requires macOS" >&2
  exit 1
fi
case "${target_arch}" in
  arm64) zig_target=aarch64-macos ;;
  amd64) zig_target=x86_64-macos ;;
  *) echo "Unsupported target architecture: ${target_arch}" >&2; exit 1 ;;
esac
case "${compression}" in
  all|raw|aplib) ;;
  *) echo "COMPRESSION must be all, raw, or aplib" >&2; exit 1 ;;
esac
if [[ "${server_arch}" != "${target_arch}" ]]; then
  if [[ "${server_arch}/${target_arch}" != arm64/amd64 ]]; then
    echo "Cannot execute ${target_arch} on ${server_arch}" >&2
    exit 1
  fi
  /usr/bin/arch -x86_64 /usr/bin/true
fi
make -C "${repo}" check-zig
export GOCACHE="${GOCACHE:-${repo}/.go-cache}"
export GOMODCACHE="${GOMODCACHE:-${repo}/.go-modcache}"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-${repo}/.zig-cache}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-${repo}/.zig-cache}"
mkdir -p "${repo}/.e2e"
work="$(mktemp -d "${repo}/.e2e/run-${target_arch}.XXXXXX")"
trap 'rm -rf "${work}"' EXIT
results="${RESULTS_DIR:-${repo}/.e2e/results-${target_arch}-${compression}}"
mkdir -p "${results}"
results="$(cd "${results}" && pwd)"
rm -f "${results}/test.log" "${results}/server.log" "${results}/provenance.txt" \
  "${results}/runner-raw.log" "${results}/runner-aplib.log" \
  "${results}/runner-skipreg-raw.log" "${results}/runner-skipreg-aplib.log" \
  "${results}/compiler-raw.log" "${results}/compiler-aplib.log" \
  "${results}/compiler-skipreg-raw.log" "${results}/compiler-skipreg-aplib.log"
mkdir -p "${work}/sliver"
if [[ $# -gt 0 ]]; then
  git -C "$1" archive "${revision}" | tar -x -C "${work}/sliver"
else
  git init -q "${work}/source"
  git -C "${work}/source" fetch --quiet --depth=1 https://github.com/BishopFox/sliver.git "${revision}"
  git -C "${work}/source" archive FETCH_HEAD | tar -x -C "${work}/sliver"
fi
sliver="${work}/sliver"

# Keep Sliver's bundled Zig and the compiler used by Beignet in agreement.
sliver_zig="$(sed -n 's/^[[:space:]]*zigVersion[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${sliver}/util/assets/constants.go")"
if [[ "${sliver_zig}" != "$(cat "${repo}/.zig-version")" ]]; then
  echo "Pinned Sliver uses Zig ${sliver_zig}; update the Sliver revision with .zig-version" >&2
  exit 1
fi

# Only public compiler assets are cached. Runtime profiles, keys and implants
# stay in the harness's temporary directories and are removed after each run.
asset_cache="${SLIVER_ASSET_CACHE:-${repo}/.e2e/assets}"
if [[ -f "${asset_cache}/revision" ]] && [[ "$(cat "${asset_cache}/revision")" == "${revision}" ]]; then
  cp -R "${asset_cache}/fs/." "${sliver}/server/assets/fs/"
else
  (cd "${sliver}" && go run -buildvcs=false -mod=vendor -trimpath ./util/cmd/assets --no-colors)
  mkdir -p "${asset_cache}"
  mkdir -p "${asset_cache}/fs"
  cp -R "${sliver}/server/assets/fs/." "${asset_cache}/fs/"
  printf '%s\n' "${revision}" > "${asset_cache}/revision"
fi

cp "${repo}/testdata/sliver/beignet_test.go" "${sliver}/test/e2e/beignet_test.go"
(cd "${repo}" && CGO_ENABLED=0 go build -trimpath -o "${work}/beignet" ./cli)
zig cc -target "${zig_target}" -o "${work}/runner" "${repo}/testdata/runner/runner.c"
(
  cd "${sliver}"
  CGO_ENABLED=0 GOOS=darwin GOARCH="${server_arch}" go build \
    -buildvcs=false -mod=vendor -trimpath -tags go_sqlite,server \
    -o "${work}/sliver-server" ./server
  CGO_ENABLED=0 GOOS=darwin GOARCH="${target_arch}" go test -c \
    -buildvcs=false -mod=vendor -trimpath -tags client,go_sqlite \
    -o "${work}/beignet-e2e" ./test/e2e
)

# The cross-architecture local run uses Rosetta for the test driver and runner.
# Sliver's cross compiler discovery needs explicit Darwin compiler settings.
if [[ "${server_arch}" != "${target_arch}" ]]; then
  sdk="$(xcrun --sdk macosx --show-sdk-path)"
  export SLIVER_DARWIN_CC_64="$(xcrun --find clang) -arch x86_64 -isysroot ${sdk}"
  # This Sliver revision assigns the platform-specific CXX override to CC.
  # Its generic CXX setting correctly selects the C++ compiler.
  unset SLIVER_DARWIN_CXX_64
  export SLIVER_CXX_64="$(xcrun --find clang++) -arch x86_64 -isysroot ${sdk}"
fi
{
  printf 'Sliver revision: %s\nTarget: darwin/%s\nCompression: %s\n' "${revision}" "${target_arch}" "${compression}"
  go version
  printf 'Zig: %s\n' "$(zig version)"
  sw_vers
  shasum -a 256 "${work}/beignet" "${work}/sliver-server" "${work}/runner"
} > "${results}/provenance.txt"

# The skip-registration case only applies to the arm64 dyld4 loading path.
beignet_tests='^TestBeignetMTLSE2E$'
if [[ "${target_arch}" == arm64 ]]; then
  beignet_tests='^TestBeignetMTLSE2E$|^TestBeignetMTLSSkipRegistrationE2E$'
fi

"${work}/beignet-e2e" \
  -test.v -test.run "${beignet_tests}" -test.timeout 40m \
  -repo "${sliver}" -server "${work}/sliver-server" \
  -server-arch "${server_arch}" -target-os darwin -target-arch "${target_arch}" \
  -results "${results}" -transports mtls -implant-modes session \
  -e2e-timeout 35m -startup-timeout 5m -connect-timeout 90s -command-timeout 30s \
  -beignet "${work}/beignet" -beignet-runner "${work}/runner" \
  -beignet-compression "${compression}" 2>&1 | tee "${results}/test.log"
