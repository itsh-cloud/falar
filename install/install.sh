#!/bin/sh
# Installs the falar binary for this machine from a GitHub release and
# checks it against the release's SHA256SUMS.
#
#   FALAR_VERSION       a release tag such as v0.1.0; default latest
#   FALAR_INSTALL_DIR   default $HOME/.local/bin
#   FALAR_DOWNLOAD_URL  an https mirror of the releases; default
#                       https://github.com/itsh-cloud/falar/releases
#
# Everything runs inside main, called on the last line, so a download cut
# short runs nothing.

set -eu

die() {
	echo "falar install: $*" >&2
	exit 1
}

# sha256 prints the SHA-256 of a file with sha256sum, or shasum on macOS.
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1"
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1"
	else
		die "neither sha256sum nor shasum is installed to check the download"
	fi
}

is_hash() {
	[ "${#1}" -eq 64 ] || return 1
	case $1 in
	*[!0-9a-f]*) return 1 ;;
	esac
}

fetch() {
	curl -fsSL --proto '=https' --proto-redir '=https' -o "$2" "$1"
}

main() {
	version=${FALAR_VERSION:-latest}
	dir=${FALAR_INSTALL_DIR:-$HOME/.local/bin}
	releases=${FALAR_DOWNLOAD_URL:-https://github.com/itsh-cloud/falar/releases}
	releases=${releases%/}

	case $version in
	latest) base=$releases/latest/download ;;
	*[!A-Za-z0-9._-]* | [!v]*) die "FALAR_VERSION must be latest or a release tag such as v0.1.0" ;;
	*) base=$releases/download/$version ;;
	esac

	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) die "unsupported platform: $(uname -s) $(uname -m)" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "unsupported platform: $(uname -s) $(uname -m)" ;;
	esac
	asset=falar-$os-$arch

	command -v curl >/dev/null 2>&1 || die "curl is needed to download falar"
	new=
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"; [ -z "$new" ] || rm -f "$new"' EXIT
	trap 'exit 1' HUP INT TERM

	fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download $base/SHA256SUMS"
	want=$(awk -v a="$asset" '$2 == a { n++; h = $1 } END { if (n == 1) print h }' "$tmp/SHA256SUMS")
	if [ "$os" = darwin ] && ! awk -v a="$asset" '$2 == a { f = 1 } END { exit !f }' "$tmp/SHA256SUMS"; then
		die "no macOS build in this release yet"
	fi
	is_hash "$want" || die "SHA256SUMS has no single valid entry for $asset"

	fetch "$base/$asset" "$tmp/$asset" || die "could not download $base/$asset"
	got=$(sha256 "$tmp/$asset" | awk '{ print $1 }')
	is_hash "$got" || die "could not compute the checksum of $asset"
	[ "$got" = "$want" ] || die "checksum mismatch for $asset: expected $want, got $got"

	mkdir -p "$dir"
	new=$dir/.falar.new.$$
	cp "$tmp/$asset" "$new"
	chmod 0755 "$new"
	mv -f "$new" "$dir/falar"

	echo "Installed falar to $dir/falar."
	case :$PATH: in
	*:"$dir":*) ;;
	*) echo "$dir is not on your PATH; add it, for example in your shell's profile." ;;
	esac
	echo "Next, run falar login, then falar setup."
}

main "$@"
