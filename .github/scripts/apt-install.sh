#!/usr/bin/env bash
# apt-get update and install for the CI jobs, bounded in time: a mirror that stalls (a 463 MB
# libstdc++-arm-none-eabi-newlib download took 9 minutes on one run, against under a minute usually) makes
# the attempt fail after its limit and start again, resuming the partial download, instead of holding the
# job for hours. Only the downloads are killed on a timeout: the install itself then runs from the local
# cache, unbounded, because interrupting dpkg while it unpacks would leave its database to repair.
# Usage: apt-install.sh package...
set -u
sudo=""
[ "$(id -u)" -ne 0 ] && sudo="sudo"
opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::ForceIPv4=true)

attempt() { # attempt <seconds> <apt-get arguments...>
    local limit=$1; shift
    for i in 1 2 3; do
        $sudo timeout -k 10 "$limit" apt-get "${opts[@]}" "$@" && return 0
        echo "apt-get $1: attempt $i failed or timed out after ${limit}s" >&2
    done
    return 1
}

attempt 120 update || exit 1
attempt 300 install --download-only -y --no-install-recommends "$@" || exit 1
$sudo apt-get "${opts[@]}" install -y --no-install-recommends "$@"
