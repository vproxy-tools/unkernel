#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
# Generate missing OpenSSH host keys on first boot so sshd is ready without
# baking shared private keys into the read-only image. ED25519 is created
# synchronously (fast) and the slower ECDSA/RSA keys are completed in the
# background via ssh-keygen -A.

[ -x /usr/bin/ssh-keygen ] || exit 0
[ -d /etc/ssh ] || exit 0
# Unlock default locked root password so empty-password SSH login works
# without overwriting a password set later by the user.
if grep -q '^root:\*:' /etc/shadow 2>/dev/null; then
	sed -i 's/^root:\*:/root::/' /etc/shadow
fi
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
	/usr/bin/ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key >/dev/null 2>&1 || true
fi
if [ ! -f /etc/ssh/ssh_host_ecdsa_key ] || [ ! -f /etc/ssh/ssh_host_rsa_key ]; then
	(/usr/bin/ssh-keygen -A >/dev/null 2>&1) </dev/null &
fi
