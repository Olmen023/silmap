package sensor

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"
)

func TestCheckLiveLinkType(t *testing.T) {
	if err := checkLiveLinkType("eth0", layers.LinkTypeEthernet); err != nil {
		t.Fatalf("Ethernet refused: %v", err)
	}
	cases := []struct {
		name string
		lt   layers.LinkType
		num  int
	}{
		{"linux SLL", layers.LinkTypeLinuxSLL, 113},
		{"raw IP (12)", layers.LinkType(12), 12},
		{"raw IP (101)", layers.LinkTypeRaw, 101},
		{"loopback NULL", layers.LinkTypeNull, 0},
		{"monitor-mode radiotap", layers.LinkTypeIEEE80211Radio, 127},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkLiveLinkType("any", c.lt)
			if err == nil {
				t.Fatalf("link type %d accepted, want refused", c.num)
			}
			msg := err.Error()
			if strings.HasPrefix(msg, "silmap: ") {
				t.Errorf("error %q has the prefix main adds", msg)
			}
			for _, want := range []string{
				`live capture on "any" refused`,
				fmt.Sprintf("link type is %d ", c.num),
				"only Ethernet (1) is supported",
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not contain %q", msg, want)
				}
			}
		})
	}
}
