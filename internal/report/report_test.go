package report

import (
	"bytes"
	"strings"
	"testing"

	"silmap/internal/model"
)

func TestSummary(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.20", Vendor: "VMware"},
		{IP: "10.0.0.60", Hostnames: []string{"FILESERV"}, Role: "server"},
		{IP: "10.0.0.70", OS: "Windows"},
	}
	var b bytes.Buffer
	Summary(&b, hosts)
	out := b.String()

	for _, want := range []string{
		"3 host(s)",
		"Virtual machines: 10.0.0.20 (VMware)",
		"Servers: 10.0.0.60 FILESERV",
		"Windows=1",
		"Domain controllers: (none)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q in:\n%s", want, out)
		}
	}
}
