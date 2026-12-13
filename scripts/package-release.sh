#!/usr/bin/env bash
# Build the Linux x86-64 release layout, tarball, individual assets and
# SHA256SUMS. Run from the repository root after `cargo test`.
set -euo pipefail

version="${1:-$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)}"
[ -n "$version" ] || { echo "package-release: cannot read Cargo.toml version" >&2; exit 2; }
name="jev-proxy-v${version}-linux-x86_64"
stage_root="target/release/stage"
stage="$stage_root/$name"
assets="target/release/assets"
tarball="target/release/$name.tar.gz"

cargo build --release --locked

rm -rf "$stage" "$tarball" "$assets"
mkdir -p "$stage/bin" "$stage/lib/dsh-jev" "$stage/config" "$stage/share/doc/jev-proxy" "$assets"
chmod 0755 "$stage" "$stage/bin" "$stage/lib" "$stage/lib/dsh-jev" "$stage/config" \
    "$stage/share" "$stage/share/doc" "$stage/share/doc/jev-proxy"

install -m 0755 target/release/jev-proxy "$stage/lib/dsh-jev/jev-proxy"
install -m 0755 scripts/dsh-jev-launcher.py "$stage/bin/dsh-jev"
for module in jev-bridge.mjs jev-evidence.mjs jev-progress.mjs; do
    install -m 0600 "bridge/home/tea/config/dsh/$module" "$stage/lib/dsh-jev/$module"
done
install -m 0600 config.example.toml "$stage/config/jev.toml.example"
install -m 0644 README.md CHANGELOG.md LICENSE "$stage/share/doc/jev-proxy/"
if [ -f "docs/release-notes-$version.md" ]; then
    install -m 0644 "docs/release-notes-$version.md" "$stage/share/doc/jev-proxy/"
fi

cat > "$stage/install.sh" <<'INSTALL'
#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
: "${HOME:?HOME is required}"
install -Dm755 "$root/bin/dsh-jev" "$HOME/.local/bin/dsh-jev"
install -Dm700 "$root/lib/dsh-jev/jev-proxy" "$HOME/.local/lib/dsh-jev/jev-proxy"
for module in jev-bridge.mjs jev-evidence.mjs jev-progress.mjs; do
    install -Dm600 "$root/lib/dsh-jev/$module" "$HOME/.local/lib/dsh-jev/$module"
done
if [ -e "$HOME/.config/dsh/jev.toml" ]; then
    printf 'kept existing %s\n' "$HOME/.config/dsh/jev.toml"
else
    install -Dm600 "$root/config/jev.toml.example" "$HOME/.config/dsh/jev.toml"
    printf 'installed example %s; review it before use\n' "$HOME/.config/dsh/jev.toml"
fi
printf 'installed; configure API keys, then run %s --check\n' "$HOME/.local/bin/dsh-jev"
INSTALL
chmod 0755 "$stage/install.sh"

tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -C "$stage_root" -cf - "$name" | gzip -9n > "$tarball"
chmod 0644 "$tarball"

install -m 0755 target/release/jev-proxy "$assets/jev-proxy-v${version}-linux-x86_64"
install -m 0755 scripts/dsh-jev-launcher.py "$assets/dsh-jev-v${version}"
for module in jev-bridge.mjs jev-evidence.mjs jev-progress.mjs; do
    install -m 0600 "bridge/home/tea/config/dsh/$module" "$assets/$module"
done
install -m 0600 config.example.toml "$assets/jev.toml.example"
install -m 0755 "$stage/install.sh" "$assets/install.sh"

(
    cd "$assets"
    sha256sum \
        "jev-proxy-v${version}-linux-x86_64" \
        "dsh-jev-v${version}" \
        jev-bridge.mjs jev-evidence.mjs jev-progress.mjs \
        jev.toml.example install.sh > SHA256SUMS
    sha256sum "../$name.tar.gz" | sed "s#$(dirname "../$name.tar.gz")/##" >> SHA256SUMS
)
chmod 0644 "$assets/SHA256SUMS"

printf 'tarball: %s\nassets:  %s\n' "$tarball" "$assets"
