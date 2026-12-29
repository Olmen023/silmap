package main

import (
	"os"
	"strings"
	"testing"
)

// -active-max 0 means the default, not "send none": the help and the README
// flag table must say so.
func TestActiveMaxZeroIsDocumented(t *testing.T) {
	if !strings.Contains(activeMaxUsage, "0 or less means the default") {
		t.Errorf("-active-max help = %q, want it to say 0 means the default", activeMaxUsage)
	}
	b, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "| `-active-max`") {
			if !strings.Contains(line, "0 or less is replaced by the default") {
				t.Errorf("README -active-max row does not say 0 means the default:\n%s", line)
			}
			return
		}
	}
	t.Error("README has no -active-max row")
}
