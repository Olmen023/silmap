package fingerprint

import "testing"

func TestOSFromService(t *testing.T) {
	if fam, conf := OSFromService("afp"); fam != "Apple" || conf <= 0 {
		t.Errorf(`OSFromService("afp") = (%q, %v), want Apple with conf > 0`, fam, conf)
	}
	if fam, _ := OSFromService("http"); fam != "" {
		t.Errorf(`OSFromService("http") = %q, want "" (generic)`, fam)
	}
	if fam, _ := OSFromService(""); fam != "" {
		t.Errorf(`OSFromService("") = %q, want ""`, fam)
	}
}
