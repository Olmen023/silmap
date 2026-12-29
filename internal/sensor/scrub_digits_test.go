package sensor

import (
	"testing"

	"silmap/internal/model"
)

// TestScrubNonASCIIDigits: an out-of-scope address written with other decimal
// digits, dots or full-width hex is redacted like the ASCII one, at ingest; an
// in-scope one and ordinary non-Latin text are kept as written.
func TestScrubNonASCIIDigits(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)} // 10.0.0.0/24
	for _, addr := range []string{
		"１９２.１６８.５.９",                                     // full-width digits
		"192。168。5。9",                                     // ideographic full stop
		"192．168．5．9",                                     // full-width full stop
		"192｡168｡5｡9",                                     // half-width ideographic full stop
		"١٩٢.١٦٨.٥.٩",                                     // Arabic-Indic digits
		"𝟏𝟗𝟐.𝟏𝟔𝟖.𝟓.𝟗",                                     // mathematical bold digits
		"𝟙𝟡𝟚.𝟙𝟞𝟠.𝟝.𝟡",                                     // double-struck: mid-run in Nd
		"९९.१६८.५.९",                                      // Devanagari
		"２００１：db8：：1",                                     // IPv6, full-width colon
		"2001:ＤＢ8::ｆ",                                     // IPv6, full-width hex letters
		"０ｘＣ０.０Ｘａ８.５.９",                                   // inet_aton hex
		"９.５.１６８.１９２.in-addr.arpa",                        // reverse lookup
		"192\u2024168\u20245\u20249",                      // one dot leader
		"192\ufe52168\ufe525\ufe529",                      // small full stop
		"2001\u2236db8\u2236\u22361",                      // ratio sign
		"2001\ua789db8\ua789\ua7891",                      // modifier letter colon
		"2001\ufe55db8\ufe55\ufe551",                      // small colon
		"ip-１９２-１６８-５-９",                                  // cloud host name
		"1\ufe0f\u20e39\ufe0f\u20e32\ufe0f\u20e3.168.5.9", // keycaps
		"1\u03329\u03322\u0332.168.5.9",                   // underlined
	} {
		ev := model.Event{Protocol: model.ProtoDHCP, Hostname: addr, Device: "dev " + addr, Summary: "host " + addr}
		s.scopeFacts(&ev)
		if ev.Hostname != "" || ev.Device != "dev "+outOfScope || ev.Summary != "host "+outOfScope {
			t.Errorf("%q: hostname %q, device %q, summary %q", addr, ev.Hostname, ev.Device, ev.Summary)
		}
	}
	for _, keep := range []string{
		"１０.０.０.５", "10。0。0。5", "gw ١٠.٠.٠.٥",
		"プリンタ１。事務室", "路由器。local", "حاسوب ٣", "ＮＡＳ：２", "Jose\u0301 1\ufe0f\u20e3",
	} {
		ev := model.Event{Protocol: model.ProtoDHCP, Hostname: keep, Device: keep, Summary: keep}
		s.scopeFacts(&ev)
		if ev.Hostname != keep || ev.Device != keep || ev.Summary != keep {
			t.Errorf("%q not kept: hostname %q, device %q, summary %q", keep, ev.Hostname, ev.Device, ev.Summary)
		}
	}
}
