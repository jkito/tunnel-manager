# Tunnel Manager

## Architecture

A Network management library and CLI for LEAP bitmaks vpn platform, this is a cross platform network tunnel management library that handles, Firewall, Openvpn and the obfsvpn bridge
on the client machine, this is meant to be used by the bitmask, riseup VPN clients on the desktop

Given a menshen.Gateway and menshe.Bridge (optionally) it is capable of fully setting up the VPN tunnel on the machine, with all the necessary firewall rules to allow traffic only to
pass via the openvpn gateway and optionally obsfucated via the obfs4 bridge

The library follows the following directory structure:
```
.
├── cmd
│   ├── bitmask-root
│   └── tunnel-manager
└── pkg
    ├── bridge
    ├── firewall
    ├── helper
    └── openvpn
```
the names of the directory are meaningful, each directory contains the golang code files necessary for the packages specific purpose such as handling firewall or the openvpn process, the packages are
meant to be imported as dependencies by other applications

there is a `cmd` package top level that has a CLI tool that is mostly meant for testing the library using Ginkgo for behavior testing end to end, then there's the `bitmask-root` which is
the privileged helper running as a service on windows as a launchd daemon on macOS and as a privileged systemd service (root) on Linux to handle the firewall rules and the openvpn operations
which are privileged and need root access, so the helper exposes a REST api over unix socket on windows and macOS that the main pkg/tunnel-manager uses in its connect, disconnect methods
on Linux using the binary with a polkit profile seems like one approach or using the systemd service and the same REST api over unix socket would also work, but would like to avoid a long ruinning
process if running one-shot commands works without any major limitations

For handling the firewall on all the three platforms and various linux distributions we use the golang library: https://github.com/glayben/go-firewall


## User facing API

The user facing API is not part of this library: it lives in bitmask-core, which pieces together the firewall, openvpn, helper and bridge modules into one API for the VPN clients. The cmd/tunnel-manager CLI in
this repository shows the direct wiring of the modules and serves as the reference for that integration; a backup of a previous TunnelManager abstraction is kept under _backup/ for reference

## Current Limitations and Further research

- Identify a library for managing the openvpn process on all the platforms, on macOS we package the openvpn binary, for linux we depend on the distro provided package, for windows we
package the official openvpn client, and use the windows service and communicate to it via namedpipes

- Parsing and communicating with the openvpn process using the management interface

## Implementing the openvpn and obfsvpn modules
- use a set of gateway addresses to verify it during the Implementing phase
- once connected make sure that all traffic flows throug the tun device and everything else is blocked

