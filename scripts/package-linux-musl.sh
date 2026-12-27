#!/usr/bin/env bash
set -Eeuo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
target="x86_64-unknown-linux-musl"
target_env="x86_64_unknown_linux_musl"
mkdir -p "$repo_root/target"
tools_dir="$(mktemp -d "$repo_root/target/linux-musl-tools.XXXXXX")"
package_dir=""
cleanup() {
  rm -rf -- "$tools_dir"
  if [[ -n "$package_dir" ]]; then
    rm -rf -- "$package_dir"
  fi
}
trap cleanup EXIT

for tool in rustup tar file; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required tool: $tool." >&2
    exit 1
  fi
done

# 显式启用 crt-static：部分 musl-gcc 环境默认产出动态链接 musl 的 PIE，
# 不满足 CentOS 7 等无 musl 动态库环境的静态发布要求。
static_crt="-C target-feature=+crt-static"
if command -v musl-gcc >/dev/null 2>&1; then
  linker="$(command -v musl-gcc)"
  cc="$linker"
  ar="$(command -v ar)"
  ranlib="$(command -v ranlib)"
  rustflags="$static_crt"
elif command -v zig >/dev/null 2>&1; then
  zig="$(command -v zig)"
  linker="$tools_dir/zig-cc"
  cc="$linker"
  ar="$tools_dir/zig-ar"
  ranlib="$tools_dir/zig-ranlib"
  rustflags="-C link-self-contained=no $static_crt"
  cat > "$linker" <<EOF
#!/usr/bin/env bash
args=()
has_target=false
while (( \$# )); do
  case "\$1" in
    --target=x86_64-unknown-linux-musl)
      args+=(--target=x86_64-linux-musl)
      has_target=true
      ;;
    --target)
      shift
      if [[ "\${1:-}" == "x86_64-unknown-linux-musl" ]]; then
        args+=(--target=x86_64-linux-musl)
        has_target=true
      else
        args+=(--target "\${1:-}")
      fi
      ;;
    -target)
      shift
      if [[ "\${1:-}" == "x86_64-unknown-linux-musl" ]]; then
        args+=(-target x86_64-linux-musl)
        has_target=true
      else
        args+=(-target "\${1:-}")
      fi
      ;;
    *)
      args+=("\$1")
      ;;
  esac
  shift || true
done
if [[ "\$has_target" == false ]]; then
  args=(--target=x86_64-linux-musl "\${args[@]}")
fi
exec "$zig" cc "\${args[@]}"
EOF
  cat > "$ar" <<EOF
#!/usr/bin/env bash
exec "$zig" ar "\$@"
EOF
  cat > "$ranlib" <<EOF
#!/usr/bin/env bash
exec "$zig" ranlib "\$@"
EOF
  chmod +x "$linker" "$ar" "$ranlib"
else
  echo "Install musl-tools (musl-gcc) or Zig to cross-build a static Linux binary." >&2
  exit 1
fi

rustup target add --toolchain stable "$target"
cd "$repo_root"
env \
  "RUSTC=$(rustup which rustc --toolchain stable)" \
  "RUSTDOC=$(rustup which rustdoc --toolchain stable)" \
  "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=$linker" \
  "CC_${target_env}=$cc" \
  "AR_${target_env}=$ar" \
  "RANLIB_${target_env}=$ranlib" \
  "RUSTFLAGS=$rustflags" \
  rustup run stable cargo build --locked --release --target "$target"

binary="target/$target/release/rdp-web-gateway"
file_output="$(file "$binary")"
echo "$file_output"
if [[ "$file_output" != *"statically linked"* ]]; then
  echo "Build did not produce a statically linked musl executable." >&2
  exit 1
fi

dist_dir="$repo_root/dist"
mkdir -p "$dist_dir"
package_dir="$(mktemp -d)"

install -m 0755 "$binary" "$package_dir/rdp-web-gateway"
tar -czf "$dist_dir/rdp-web-gateway-linux-musl-x86_64.tar.gz" \
  -C "$package_dir" rdp-web-gateway

echo "Package created: $dist_dir/rdp-web-gateway-linux-musl-x86_64.tar.gz"
