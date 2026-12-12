#!/bin/sh

# Private keys in the OpenSSH format, with an empty comment, to compare with
# export_key(format="OpenSSH") byte for byte (generated with OpenSSH 10.6p2)

set -e
set -x

for bits in 256 384 521; do
    ssh-keygen -q -t ecdsa -b $bits -C "" -N "" -f openssh_export_p$bits
    ssh-keygen -q -t ecdsa -b $bits -C "" -N secret -a 4 -f openssh_export_p${bits}_pw
done
ssh-keygen -q -t ed25519 -C "" -N "" -f openssh_export_ed25519
ssh-keygen -q -t ed25519 -C "" -N secret -a 4 -f openssh_export_ed25519_pw
rm openssh_export_*.pub
