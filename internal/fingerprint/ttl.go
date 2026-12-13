package fingerprint

// OSFromTTL infers an OS family from an observed IP TTL (or IPv6 hop limit).
//
// Stacks start packets at a small set of default initial TTLs: 64 for
// Linux/macOS/BSD and most Unix-like systems, 128 for Windows, and 255 for
// much network gear. silmap records a TTL for OS inference only from NBT-NS
// and the Windows Browser protocol, whose broadcasts carry the host's own
// default TTL and are not routed, so the observed value equals the sender's
// initial TTL and no hop-decrement correction is needed. The multicast
// discovery protocols (mDNS, LLMNR, SSDP, WS-Discovery) are deliberately
// excluded: they transmit at a protocol-fixed TTL (255 by RFC for mDNS/LLMNR,
// a small multicast scope for SSDP/WSD) that reflects the protocol, not the
// host's stack, so it is not an OS signal.
//
// The signal is suggestive, not proof: an initial TTL of 64 cannot tell Linux
// from macOS from an embedded box, so the family stays deliberately coarse
// ("Unix-like") and the confidence stays below a DHCP vendor class. A value is
// read as the nearest initial TTL at or above it (1..64, 65..128, 225..255),
// so a TTL that did lose a few hops still matches; 0 and 129..224, below no
// plausible initial TTL, yield ("", 0).
func OSFromTTL(ttl uint8) (family string, confidence float64) {
	switch {
	case ttl == 0:
		return "", 0
	case ttl >= 225: // initial 255
		return "network-device", 0.3
	case ttl >= 65 && ttl <= 128: // initial 128
		return "Windows", 0.5
	case ttl >= 1 && ttl <= 64: // initial 64
		return "Unix-like", 0.4
	}
	// 129..224: no plausible initial TTL within a sane hop count.
	return "", 0
}
