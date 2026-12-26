#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${CAPHE_TOOL_BIN:-${XDG_CACHE_HOME:-${HOME}/.cache}/caphe/bin}"
TOOLS="poutine,actionlint"
POUTINE_VERSION="1.1.4"
ACTIONLINT_VERSION="1.7.8"
LLAMA_VERSION="b12359"
SYFT_VERSION="1.57.1"
GRYPE_VERSION="0.121.3"
GITLEAKS_VERSION="8.30.1"
OPENGREP_VERSION="2.2.0"
ZIZMOR_VERSION="1.33.1"
OPA_VERSION="1.23.3"
OSV_VERSION="2.8.1"
KUBESCAPE_VERSION="4.0.23"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --tools) TOOLS="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$(uname -s)" in Darwin) os=darwin; poutine_os=Darwin ;; Linux) os=linux; poutine_os=Linux ;; *) echo "unsupported OS" >&2; exit 2 ;; esac
case "$(uname -m)" in x86_64|amd64) arch=amd64; poutine_arch=x86_64 ;; arm64|aarch64) arch=arm64; poutine_arch=arm64 ;; *) echo "unsupported architecture" >&2; exit 2 ;; esac

mkdir -p "$BIN_DIR"
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

verify_checksum() {
  local file="$1" checksums="$2" asset="$3" expected actual
  expected=$(awk -v name="$asset" '$2 == name {print $1}' "$checksums")
  [[ -n "$expected" ]] || { echo "checksum missing for $asset" >&2; return 1; }
  if command -v shasum >/dev/null 2>&1; then actual=$(shasum -a 256 "$file" | awk '{print $1}'); else actual=$(sha256sum "$file" | awk '{print $1}'); fi
  [[ "$actual" == "$expected" ]] || { echo "checksum mismatch for $asset" >&2; return 1; }
}

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'; else sha256sum "$1" | awk '{print $1}'; fi
}

install_poutine() {
  local asset="poutine_${poutine_os}_${poutine_arch}.tar.gz" base="https://github.com/boostsecurityio/poutine/releases/download/v${POUTINE_VERSION}"
  curl -fsSL "$base/$asset" -o "$tmp_dir/$asset"
  curl -fsSL "$base/poutine_${POUTINE_VERSION}_checksums.txt" -o "$tmp_dir/poutine-checksums.txt"
  verify_checksum "$tmp_dir/$asset" "$tmp_dir/poutine-checksums.txt" "$asset"
  tar -xzf "$tmp_dir/$asset" -C "$tmp_dir" poutine
  install -m 0755 "$tmp_dir/poutine" "$BIN_DIR/poutine"
  "$BIN_DIR/poutine" version
}

install_actionlint() {
  local asset="actionlint_${ACTIONLINT_VERSION}_${os}_${arch}.tar.gz" base="https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}"
  curl -fsSL "$base/$asset" -o "$tmp_dir/$asset"
  curl -fsSL "$base/actionlint_${ACTIONLINT_VERSION}_checksums.txt" -o "$tmp_dir/actionlint-checksums.txt"
  verify_checksum "$tmp_dir/$asset" "$tmp_dir/actionlint-checksums.txt" "$asset"
  tar -xzf "$tmp_dir/$asset" -C "$tmp_dir" actionlint
  install -m 0755 "$tmp_dir/actionlint" "$BIN_DIR/actionlint"
  "$BIN_DIR/actionlint" -version
}

install_llama_cpp() {
  local asset llama_os expected dest
  case "$os-$arch" in
    linux-amd64) asset="llama-${LLAMA_VERSION}-bin-ubuntu-x64.tar.gz"; expected="0bc1f091e8916102b6d8f2cf944233a620e90a0f856c72d0ce41150c65c2e72e" ;;
    linux-arm64) asset="llama-${LLAMA_VERSION}-bin-ubuntu-arm64.tar.gz"; expected="dc7aa17a67884619b7223870aca9fd6addbc01717713b04a714add1c31137359" ;;
    darwin-amd64) asset="llama-${LLAMA_VERSION}-bin-macos-x64.tar.gz"; expected="25320d529077ef5a3d16e7b5da26438f221d88c8c0930a32b0c79457f5eede56" ;;
    darwin-arm64) asset="llama-${LLAMA_VERSION}-bin-macos-arm64.tar.gz"; expected="82b00abc740160e1b9980e6cc79c117345fa34af058c80e6c0a69aa8ddccde75" ;;
    *) echo "no prebuilt llama.cpp binary for $os/$arch; set CAPHE_LLAMA_SERVER or add llama-server to PATH" >&2; return 2 ;;
  esac
  if [[ -x "$BIN_DIR/llama.cpp-$LLAMA_VERSION/llama-server" ]]; then
    echo "llama.cpp $LLAMA_VERSION already installed at $BIN_DIR/llama.cpp-$LLAMA_VERSION/llama-server"
    return 0
  fi
  curl -fsSL "https://github.com/ggml-org/llama.cpp/releases/download/${LLAMA_VERSION}/${asset}" -o "$tmp_dir/$asset"
  local actual
  if command -v shasum >/dev/null 2>&1; then actual=$(shasum -a 256 "$tmp_dir/$asset" | awk '{print $1}'); else actual=$(sha256sum "$tmp_dir/$asset" | awk '{print $1}'); fi
  [[ "$actual" == "$expected" ]] || { echo "checksum mismatch for $asset" >&2; return 1; }
  tar -xzf "$tmp_dir/$asset" -C "$tmp_dir"
  dest="$BIN_DIR/llama.cpp-$LLAMA_VERSION"
  rm -rf "$dest"
  mv "$tmp_dir/llama-$LLAMA_VERSION" "$dest"
  if [[ ! -x "$dest/llama-server" ]]; then
    [[ -x "$dest/bin/llama-server" ]] || { echo "llama-server missing from ${asset}" >&2; return 1; }
  fi
  "$dest/llama-server" --version >/dev/null 2>&1 || "$dest/bin/llama-server" --version >/dev/null 2>&1 || true
  echo "Installed llama.cpp $LLAMA_VERSION to $dest"
}

install_release_binary() {
  local name="$1" repo="$2" version="$3" asset="$4" expected="$5"
  curl -fsSL "https://github.com/$repo/releases/download/v${version}/${asset}" -o "$tmp_dir/$asset"
  local actual; actual=$(sha256_of "$tmp_dir/$asset")
  [[ "$actual" == "$expected" ]] || { echo "checksum mismatch for $asset" >&2; return 1; }
  tar -xzf "$tmp_dir/$asset" -C "$tmp_dir" "$name"
  install -m 0755 "$tmp_dir/$name" "$BIN_DIR/$name"
  "$BIN_DIR/$name" version >/dev/null 2>&1 || "$BIN_DIR/$name" --version >/dev/null 2>&1 || true
  echo "Installed $name $version to $BIN_DIR/$name"
}

install_direct_binary() {
  local name="$1" repo="$2" version="$3" asset="$4" expected="$5" actual
  curl -fsSL "https://github.com/$repo/releases/download/v${version}/${asset}" -o "$tmp_dir/$asset"
  actual=$(sha256_of "$tmp_dir/$asset")
  [[ "$actual" == "$expected" ]] || { echo "checksum mismatch for $asset" >&2; return 1; }
  install -m 0755 "$tmp_dir/$asset" "$BIN_DIR/$name"
  "$BIN_DIR/$name" version >/dev/null 2>&1 || "$BIN_DIR/$name" --version >/dev/null 2>&1 || { echo "$name failed its version check" >&2; return 1; }
  echo "Installed $name $version to $BIN_DIR/$name"
}

install_syft() {
  local asset expected
  case "$os-$arch" in
    linux-amd64) asset="syft_${SYFT_VERSION}_linux_amd64.tar.gz"; expected="bf52519eb57f675d47c07d43213cb6dff6449f3d6d1147ff6701ed91f44eef0c" ;;
    linux-arm64) asset="syft_${SYFT_VERSION}_linux_arm64.tar.gz"; expected="aa3d3e07344f590bcce8d31043b752daa76c8a56c2aa34ceeee63c6168152582" ;;
    darwin-amd64) asset="syft_${SYFT_VERSION}_darwin_amd64.tar.gz"; expected="2355758c1142982a67b309604c5d75effdbe638a57c771979ea8fd1a16656abc" ;;
    darwin-arm64) asset="syft_${SYFT_VERSION}_darwin_arm64.tar.gz"; expected="e0a74a5d2688d1254b4e17b71f068a83215e3625f846265bf6614c7ba06f3a96" ;;
    *) echo "no prebuilt syft for $os/$arch" >&2; return 2 ;;
  esac
  install_release_binary syft anchore/syft "$SYFT_VERSION" "$asset" "$expected"
}

install_grype() {
  local asset expected
  case "$os-$arch" in
    linux-amd64) asset="grype_${GRYPE_VERSION}_linux_amd64.tar.gz"; expected="e9da18cc1429e786722e32161288103600efffd8e483c90761f90485bd1bec85" ;;
    linux-arm64) asset="grype_${GRYPE_VERSION}_linux_arm64.tar.gz"; expected="b7815598d48da78bfd16f5b98ef28e1bb09c03d34fc8c3e350f99b6ccb3c7cba" ;;
    darwin-amd64) asset="grype_${GRYPE_VERSION}_darwin_amd64.tar.gz"; expected="65bfb1b3b30d32e9dab156a60003c7146e619f649992be227bf09c9ccbf44f7e" ;;
    darwin-arm64) asset="grype_${GRYPE_VERSION}_darwin_arm64.tar.gz"; expected="54336f2cd8cdee8b3d8ea83462561ff7fa9293498054c7c53a193db44bfea4c8" ;;
    *) echo "no prebuilt grype for $os/$arch" >&2; return 2 ;;
  esac
  install_release_binary grype anchore/grype "$GRYPE_VERSION" "$asset" "$expected"
}

install_gitleaks() {
  local garch asset expected
  case "$arch" in amd64) garch=x64 ;; arm64) garch=arm64 ;; *) echo "unsupported architecture" >&2; return 2 ;; esac
  case "$os-$garch" in
    linux-x64) asset="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; expected="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;;
    linux-arm64) asset="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"; expected="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;;
    darwin-x64) asset="gitleaks_${GITLEAKS_VERSION}_darwin_x64.tar.gz"; expected="dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709" ;;
    darwin-arm64) asset="gitleaks_${GITLEAKS_VERSION}_darwin_arm64.tar.gz"; expected="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5" ;;
    *) echo "no prebuilt gitleaks for $os/$arch" >&2; return 2 ;;
  esac
  install_release_binary gitleaks gitleaks/gitleaks "$GITLEAKS_VERSION" "$asset" "$expected"
}

install_opengrep() {
  local asset expected actual
  case "$os-$arch" in
    linux-amd64) asset="opengrep_linux_x86"; expected="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74" ;;
    linux-arm64) asset="opengrep_linux_aarch64"; expected="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca" ;;
    darwin-amd64) asset="opengrep_osx_x86"; expected="764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc" ;;
    darwin-arm64) asset="opengrep_osx_arm64"; expected="d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618" ;;
    *) echo "no prebuilt opengrep for $os/$arch" >&2; return 2 ;;
  esac
  curl -fsSL "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${asset}" -o "$tmp_dir/$asset"
  actual=$(sha256_of "$tmp_dir/$asset")
  [[ "$actual" == "$expected" ]] || { echo "checksum mismatch for $asset" >&2; return 1; }
  install -m 0755 "$tmp_dir/$asset" "$BIN_DIR/opengrep"
  "$BIN_DIR/opengrep" --version
  echo "Installed opengrep $OPENGREP_VERSION to $BIN_DIR/opengrep"
}

install_zizmor() {
  local asset expected
  case "$os-$arch" in
    linux-amd64) asset="zizmor-x86_64-unknown-linux-gnu.tar.gz"; expected="3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43" ;;
    linux-arm64) asset="zizmor-aarch64-unknown-linux-gnu.tar.gz"; expected="aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35" ;;
    darwin-amd64) asset="zizmor-x86_64-apple-darwin.tar.gz"; expected="8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29" ;;
    darwin-arm64) asset="zizmor-aarch64-apple-darwin.tar.gz"; expected="68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011" ;;
    *) echo "no pinned zizmor binary for $os/$arch" >&2; return 2 ;;
  esac
  install_release_binary zizmor zizmorcore/zizmor "$ZIZMOR_VERSION" "$asset" "$expected"
}

install_opa() {
  local asset="opa_${os}_${arch}" expected
  case "$os-$arch" in
    linux-amd64) expected="c6baaefd4d426a92ec01dad00aa0602c5c7feada316d6d0939b1222adfeda022" ;;
    linux-arm64) expected="8b9501c680ffe9dc083fc396a530ae7e6992e57c99b09ef50b52a14ce95dffec" ;;
    darwin-amd64) expected="dd9596c39197c7aed6d828c96e44dab7014897f0dc50de1cb2f9c62a7fb8198d" ;;
    darwin-arm64) expected="25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1" ;;
    *) echo "no pinned opa binary for $os/$arch" >&2; return 2 ;;
  esac
  install_direct_binary opa open-policy-agent/opa "$OPA_VERSION" "$asset" "$expected"
}

install_osv_scanner() {
  local asset="osv-scanner_${os}_${arch}" expected
  case "$os-$arch" in
    linux-amd64) expected="57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f" ;;
    linux-arm64) expected="883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc" ;;
    darwin-amd64) expected="a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45" ;;
    darwin-arm64) expected="93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5" ;;
    *) echo "no pinned osv-scanner binary for $os/$arch" >&2; return 2 ;;
  esac
  install_direct_binary osv-scanner google/osv-scanner "$OSV_VERSION" "$asset" "$expected"
}

install_kubescape() {
  local asset="kubescape_${KUBESCAPE_VERSION}_${os}_${arch}" expected
  case "$os-$arch" in
    linux-amd64) expected="f45a23693afc143b0930bc8980c392f575fb9f833e17322ea8ba6e90aa4083b2" ;;
    linux-arm64) expected="566daed2ffb4526d3f871432f0782be2e4a2a63aad051169daca7a6276aeffaf" ;;
    darwin-amd64) expected="07cf552eee77faf692a27c0e6e34a5c9ac8a0269f361387c97372589fd9b67da" ;;
    darwin-arm64) expected="bc7cb899df58bc9c8bf20d2f64f8f3f576e16328cbfe682e5ccb0b25fccbda59" ;;
    *) echo "no pinned kubescape binary for $os/$arch" >&2; return 2 ;;
  esac
  install_direct_binary kubescape kubescape/kubescape "$KUBESCAPE_VERSION" "$asset" "$expected"
}

IFS=',' read -r -a requested <<< "$TOOLS"
for tool in "${requested[@]}"; do
  case "$tool" in
    poutine) install_poutine ;;
    actionlint) install_actionlint ;;
    llama.cpp) install_llama_cpp ;;
    syft) install_syft ;;
    grype) install_grype ;;
    gitleaks) install_gitleaks ;;
    opengrep) install_opengrep ;;
    zizmor) install_zizmor ;;
    opa) install_opa ;;
    osv-scanner) install_osv_scanner ;;
    kubescape) install_kubescape ;;
    *) echo "unsupported managed tool: $tool" >&2; exit 2 ;;
  esac
done

echo "Installed managed tools to $BIN_DIR"
echo "Add this line to your shell profile:"
echo "  export PATH=\"$BIN_DIR:\$PATH\""
echo "To uninstall these managed tools, delete this dedicated directory: $BIN_DIR"
