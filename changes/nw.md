Added

- Support Nowhere NW3 nodes imported through official `nowhere://` share links, with TCP and UDP over TLS 1.3 or QUIC, certificate pins and optional Morph masking.
- Support Nowhere client environment settings for handshake/setup/idle deadlines, QUIC memory and UDP budgets, and Morph Prelude policies.
- Match official 3.3.0 client authentication, TLS policy, UDP framing, reassembly, timeouts and connection lifecycle within honk's relay and runtime interfaces.
- Support Nowhere 3.4.0 AES-128-CTR Morph on TLS and QUIC with `cipher=aes`, and follow the updated QUIC transport window profiles.
- Support Nowhere 3.5.0 Core Morph on TLS and QUIC with `grade=core`.
- Follow Nowhere 3.6.1 with Core/AES Morph defaults and one addressed UDP association per client source on TLS and QUIC. UDP requires Nowhere 3.6.0 or newer on the peer.
