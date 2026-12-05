#!/bin/sh
# Verify every threshold signature in an output directory with OpenSSL's
# independent ML-DSA (FIPS 204) implementation.
#
# For each case it checks that:
#   1. the genuine (pk, msg, ctx, sig) verifies, and
#   2. three tampered variants are rejected: a changed message, a changed
#      context string, and one flipped signature bit.
# A tampered variant that verifies is reported as a failure.
#
# Usage: verify.sh [out-dir]

out=${1:-out}
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0

check() { # dir msgfile ctxhex sigfile
	# An empty context string is FIPS 204's default; pass no option for it.
	if [ -n "$3" ]; then
		set -- "$1" "$2" "$3" "$4" -pkeyopt "hexcontext-string:$3"
	else
		set -- "$1" "$2" "$3" "$4"
	fi
	d=$1 m=$2 s=$4
	shift 4
	openssl pkeyutl -verify -pubin -inkey "$d/pk.pem" -rawin -in "$m" \
		-sigfile "$s" "$@" >/dev/null 2>&1
}

for d in "$out"/*/; do
	d=${d%/}
	name=$(basename "$d")
	ctx=$(cat "$d/ctx.hex")

	# Harnesses that write a DER public key get a PEM copy for OpenSSL.
	if [ ! -f "$d/pk.pem" ] && [ -f "$d/pk.der" ]; then
		openssl pkey -pubin -inform DER -in "$d/pk.der" -out "$d/pk.pem" || exit 1
	fi

	# Tampered inputs.
	{ cat "$d/msg.bin"; printf x; } >"$tmp/msg"
	# Change only the first hex digit of the context string; for an empty
	# context, use a one-byte context instead.
	case $ctx in
	'') badctx=00 ;;
	f*) badctx="0${ctx#?}" ;;
	*) badctx="f${ctx#?}" ;;
	esac
	python3 -I -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[40]^=1; open(sys.argv[2],"wb").write(b)' \
		"$d/sig.bin" "$tmp/sig"

	status=ok
	check "$d" "$d/msg.bin" "$ctx" "$d/sig.bin" || status="GENUINE-REJECTED"
	check "$d" "$tmp/msg" "$ctx" "$d/sig.bin" && status="$status BAD-MSG-ACCEPTED"
	check "$d" "$d/msg.bin" "$badctx" "$d/sig.bin" && status="$status BAD-CTX-ACCEPTED"
	check "$d" "$d/msg.bin" "$ctx" "$tmp/sig" && status="$status BAD-SIG-ACCEPTED"

	if [ "$status" = ok ]; then
		pass=$((pass + 1))
	else
		fail=$((fail + 1))
		echo "FAIL $name: $status"
	fi
done

echo "openssl: $(openssl version)"
echo "passed: $pass  failed: $fail"
[ "$fail" -eq 0 ]
