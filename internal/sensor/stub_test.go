package sensor

import "testing"

// TestStubSourceCloses checks the placeholder source: Close stops it promptly
// and its Frames channel then drains to closed without yielding any frame.
func TestStubSourceCloses(t *testing.T) {
	s := NewStubSource()
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil { // idempotent
		t.Fatalf("second Close: %v", err)
	}
	for f := range s.Frames() {
		t.Errorf("stub source yielded a frame: %+v", f)
	}
}
