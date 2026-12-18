package sensor

import "testing"

// pinnedDefaultBPF is today's default filter, spelled out: an accidental edit
// of DefaultBPF (which changes what a plain run captures) fails here.
const pinnedDefaultBPF = "arp or vrrp or ip proto 88 or ip proto 89 or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 or (udp and (port 5353 or port 5355 or port 137 or port 138 or port 67 or port 68 or port 1900 or port 3702 or port 1985 or port 5678 or port 520))"

// pinnedIPv6Filter is the opt-in filter, spelled out for the same reason.
const pinnedIPv6Filter = pinnedDefaultBPF + " or (ip6 and (src net fe80::/10 or dst net fe80::/10 or dst net ff00::/8) and ((ip6[6] == 58 or (ip6[6] == 0 and ip6[40] == 58)) or udp port 547 or udp port 521))"

// TestDefaultFilter pins both filters: with the ROE opt-in off the filter is
// byte-for-byte DefaultBPF, and only with it on does it widen.
func TestDefaultFilter(t *testing.T) {
	if DefaultBPF != pinnedDefaultBPF {
		t.Errorf("DefaultBPF changed:\n got %s\nwant %s", DefaultBPF, pinnedDefaultBPF)
	}
	if got := DefaultFilter(false); got != pinnedDefaultBPF {
		t.Errorf("DefaultFilter(false) = %q, want exactly DefaultBPF", got)
	}
	if got := DefaultFilter(true); got != pinnedIPv6Filter {
		t.Errorf("DefaultFilter(true) = %q, want %q", got, pinnedIPv6Filter)
	}
}
