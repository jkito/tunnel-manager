#!/bin/sh
# Runs the live tunnel-manager test inside a minimal Ubuntu container.
# The container gets its own user and network namespace, so no sudo is
# needed and the host firewall is never touched: the VPN lockdown only
# applies inside the container.
#
# Requires rootless podman (or docker) with a subuid range that maps
# container uid 65534, since the openvpn config drops to "nobody".
# label=disable keeps SELinux from blocking the read-only source mount
# without relabeling the host tree.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
runtime=${RUNTIME:-podman}
image=${IMAGE:-docker.io/library/ubuntu:24.04}

exec "$runtime" run --rm \
	--cap-add NET_ADMIN \
	--device /dev/net/tun \
	--security-opt label=disable \
	--volume "$repo":/src:ro \
	"$image" \
	bash -c '
		set -eu
		mkdir /work && cd /work
		apt-get update -qq
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
			ca-certificates curl make openvpn iproute2 iptables policykit-1 dbus >/dev/null

		# work on a copy so nothing writes back into the source mount
		tar -C /src --exclude=.codegraph --exclude=.git --exclude=bin -cf - . | tar -xf -
		curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION:-1.27.5}.linux-amd64.tar.gz"
		tar -C /usr/local -xzf /tmp/go.tgz
		rm /tmp/go.tgz
		export PATH=/usr/local/go/bin:/usr/sbin:/usr/bin:/sbin:/bin

		go version
		# install the helper like a production machine, then bring up the
		# system bus so pkexec can authorize against polkitd
		make install-root
		dbus-uuidgen > /etc/machine-id
		mkdir -p /run/dbus
		dbus-daemon --system --fork

		# TUNNEL_MANAGER_LIVE_PKEXEC runs the CLIs unprivileged, so the
		# tunnel goes through pkexec exactly like on a users machine
		TUNNEL_MANAGER_LIVE=1 TUNNEL_MANAGER_LIVE_PKEXEC=1 go test -count=1 -v ./test/live/...
	'
