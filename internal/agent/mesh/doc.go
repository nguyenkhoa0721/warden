// Package mesh runs a server's WireGuard interface, chooses a path to each
// peer, and can act as a relay for other servers.
//
// # Probing paths without touching the live session
//
// WireGuard has one endpoint per peer, so a standby path cannot be tried
// through the kernel without moving live traffic onto it. Instead the agent
// sends its own small datagrams from a raw socket that uses WireGuard's listen
// port as source port. They share the 5-tuple, and therefore the NAT mapping
// and firewall treatment, of real WireGuard packets to the same destination.
// WireGuard drops them because their first byte is not a WireGuard message
// type; the peer's agent receives a copy on its own raw socket, narrowed by a
// BPF filter to that port and that first byte. Neither kernel's endpoint moves.
//
// A ping and its pong are authenticated with a key derived from the two
// WireGuard static keys, so only the two ends can produce them; a relay
// forwards them but cannot forge them. A path is healthy when a round trip
// over it succeeds.
//
// Limits: a probe proves that UDP datagrams of that shape get through, not
// that WireGuard does (a middlebox that recognises and drops WireGuard is not
// detected); it needs the agent running on both ends, and when the peer's
// agent is down every path looks dead and nothing is switched; it needs
// CAP_NET_RAW.
//
// # Switching
//
// Both ends decide independently, from the same approved order and from round
// trips that fail for both of them at once. WireGuard's roaming carries one
// end's choice to the other, and the other end adopts it.
//
// Moving to a relay removes the peer and adds it again, which makes WireGuard
// handshake at once. A relay learns which pair a data packet belongs to only
// from the handshake, so without this it would drop the old session's packets
// until WireGuard gave up on them. Packets sent meanwhile are queued by
// WireGuard, and TCP connections survive. Moving back to the direct path only
// changes the endpoint.
//
// # Relay
//
// The relay holds no WireGuard key and cannot read or alter traffic. A node
// registers by proving it holds the private key of an approved public key: the
// relay sends its own public key and a cookie bound to the source address, and
// the node answers with a MAC keyed by the Diffie-Hellman of the two. Only
// datagrams from a registered address are forwarded, and only to the
// registered address of an approved partner. Among several partners the relay
// picks one by mac1 (handshake messages, which names the receiver) and by the
// receiver index learned from those handshakes (everything else).
//
// Someone who can send packets to the relay, without an approved private key:
//   - gets no answer and no forwarding for a key that is not approved;
//   - knowing an approved public key, gets a challenge smaller than the request
//     that caused it, sent to the source address: no amplification, and no
//     state is kept;
//   - can make the relay spend CPU rejecting packets, or fill its link, as
//     with any public UDP port.
//
// Someone who can also see a node's traffic can replay its datagrams from the
// same source address (timestamps stop an old registration from moving the
// mapping back), spoof that address to inject WireGuard packets the far end
// will reject, or drop packets, which being on the path already allows. A
// malicious approved node can use only the pairs it is part of, within the
// bandwidth cap, which all pairs share.
package mesh
