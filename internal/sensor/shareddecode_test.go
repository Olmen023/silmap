package sensor

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"

	"silmap/internal/model"
)

// packetSpy keeps the Packet each Parse call receives.
type packetSpy struct{ got []gopacket.Packet }

func (*packetSpy) Protocol() model.Protocol { return model.ProtoARP }

func (p *packetSpy) Parse(f Frame) (*model.Event, bool) {
	p.got = append(p.got, f.Packet)
	return nil, false
}

// TestRunDecodesOncePerFrame: Run decodes each frame once and every parser gets
// that same decoded packet in Frame.Packet.
func TestRunDecodesOncePerFrame(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	eth := make([]byte, 60)
	eth[12], eth[13] = 0x08, 0x06
	p1, p2 := &packetSpy{}, &packetSpy{}
	s := New(r, newEndedSource(Frame{Iface: "eth0", Data: eth}), audit, p1, p2)
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(p1.got) != 1 || len(p2.got) != 1 {
		t.Fatalf("parsers saw %d and %d frames, want 1 and 1", len(p1.got), len(p2.got))
	}
	if p1.got[0] == nil || p1.got[0] != p2.got[0] {
		t.Errorf("parsers got different packets (%p, %p), want one shared decode", p1.got[0], p2.got[0])
	}
}
