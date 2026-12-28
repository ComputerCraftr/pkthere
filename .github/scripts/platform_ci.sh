#!/bin/sh
set -eu

usage() {
	echo "usage: platform_ci.sh prepare-freebsd VERSION | revoke-raw-capability PRIVILEGED_BINARY" >&2
	exit 64
}

run_privileged() {
	if [ "$(id -u)" -eq 0 ]; then
		"$@"
	else
		sudo "$@"
	fi
}

prepare_freebsd() {
	version="${1:-}"
	if [ "$version" != "v1" ]; then
		echo "unsupported FreeBSD CI preparation version: $version" >&2
		exit 1
	fi
	pkg install -y bash git python314 rust
	if ! pw usershow pkthere-ci >/dev/null 2>&1; then
		pw useradd pkthere-ci -m -s /bin/sh
	fi
	pw usershow pkthere-ci >/dev/null 2>&1
}

revoke_raw_capability() {
	privileged_binary="${1:-}"
	if [ -z "$privileged_binary" ]; then
		usage
	fi
	if [ -e "$privileged_binary" ]; then
		run_privileged rm -f -- "$privileged_binary"
	fi
	if [ -e "$privileged_binary" ]; then
		echo "privileged binary still exists after revocation: $privileged_binary" >&2
		exit 1
	fi
}

command="${1:-}"
if [ "$#" -gt 0 ]; then
	shift
fi
case "$command" in
	prepare-freebsd)
		[ "$#" -eq 1 ] || usage
		prepare_freebsd "$1"
		;;
	revoke-raw-capability)
		[ "$#" -eq 1 ] || usage
		revoke_raw_capability "$1"
		;;
	*) usage ;;
esac
