#!/bin/sh
set -eu

umask 077
export HOME
HOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-generate-key 'Ostoya Lab APT Fixture' rsa2048 sign 0
aptly repo create -distribution=lab -component=main fixtures
for version in 1.0 2.0; do
    package="$HOME/ostoya-lab-fixture-$version"
    install -d -m 0755 "$package/DEBIAN" "$package/usr/share/ostoya-lab-fixture"
    cat > "$package/DEBIAN/control" <<CONTROL
Package: ostoya-lab-fixture
Version: $version
Architecture: all
Maintainer: Ostoya Lab
Description: Harmless Ostoya lab fixture
CONTROL
    printf '%s\n' "$version" > "$package/usr/share/ostoya-lab-fixture/version"
    chmod 0755 "$package" "$package/usr" "$package/usr/share"
    chmod 0644 "$package/DEBIAN/control" "$package/usr/share/ostoya-lab-fixture/version"
    dpkg-deb --build "$package" "$package.deb"
    aptly repo add fixtures "$package.deb"
done
aptly publish repo -architectures=amd64 -batch fixtures
gpg --export 'Ostoya Lab APT Fixture' > "$HOME/.aptly/public/lab-archive-keyring.gpg"
exec aptly serve -listen=:8080
