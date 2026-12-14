# meshd

Standalone network-only Rust mesh daemon. Extraction is in progress; the
daemon and its provider API are experimental and are not approved for a
production cutover. No task execution or application authorization belongs in
the daemon.

The project is licensed under AGPL-3.0-only; see [LICENSE](LICENSE).
Code extracted from [mesh-core](https://github.com/megamen32/mesh-core)
retains its original MIT copyright and permission notice in
[UPSTREAM-MIT-LICENSE](UPSTREAM-MIT-LICENSE). The roster and named-service
implementation and the initial peer contract fixture originate from
[mesh-core at 1c45842](https://github.com/megamen32/mesh-core/tree/1c45842);
the new daemon is a network-only extraction, not a complete replacement.

## Scope and known gaps

The candidate local API is documented in
[the peer contract](docs/PEER_CONTRACT_V1.md); the complete Russian design is
[MESHD_SPEC_V1.md in mesh-core](https://github.com/megamen32/mesh-core/blob/1171d4d/docs/MESHD_SPEC_V1.md).
Being listed in a signed roster is not application authorization. GPTAdmin
and other applications own pairing, Hub identity and access policy. A lost
response has an unknown outcome and is not automatically replayed.

For an isolated Linux test, build and run the real local fixture:

```sh
cargo build --locked --bin meshd --bin mesh-roster
MESHD="$PWD/target/debug/meshd" MESH_ROSTER="$PWD/target/debug/mesh-roster" node tests/meshd_peer_contract.mjs
```

The fixture uses disposable keys, loopback addresses and local echo sockets;
it does not touch installed services. A passing fixture demonstrates only its
assertions, not the unverified features listed below.

A separate local relay-only fixture requires an existing iroh-relay 1.5.0
binary and starts its own disposable relay:

```sh
MESHD="$PWD/target/debug/meshd" MESH_ROSTER="$PWD/target/debug/mesh-roster" \
  IROH_RELAY=/path/to/iroh-relay node tests/meshd-relay-only.mjs
```

It checks the named request via that relay, authenticated sender, duplicate
coalescing and request-key collision. It does not prove discovery without
relay hints, relay failover, public internet traversal or production behavior.

An explicit local signed-roster reload applies membership without a daemon
restart; see the peer contract for acknowledgement and in-flight semantics.
Automatic propagation, active connection closure, key rotation, discovery
without direct hints, relay failover, non-Linux platforms and production
deployment are not yet verified here. Existing products and their URL/TLS/OAuth
paths remain unchanged.
